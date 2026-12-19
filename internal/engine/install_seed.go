package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/render"
	"github.com/andaru-project/andaru/internal/reset"
)

// Message keys of the first boot's console text and the install seed's apply.
const (
	consoleFingerprint   msg.Key = "api.console.fingerprint"
	consoleResetDone     msg.Key = "api.console.resetConfirmed"
	consoleSeedConfirmed msg.Key = "api.console.seedConfirmed"
	consoleSeedFailed    msg.Key = "api.console.seedFailed"
	consoleSeedPending   msg.Key = "api.console.seedPending"
	consoleSeedRefused   msg.Key = "api.console.seedRefused"
	consoleSeedReturned  msg.Key = "api.console.seedRolledBack"
	consoleWeb           msg.Key = "api.console.web"
	installSeedNotSaved  msg.Key = "api.installSeed.notSaved"
	installSeedNotActive msg.Key = "api.installSeed.notApplied"
)

const (
	// seedConfirmSeconds is the longest rollback timer an apply may have: the operator may be walking from the console
	// to a laptop.
	seedConfirmSeconds = 600
	// consoleIssue is shown above the console's login prompt (agetty reads /run/issue.d).
	consoleIssue = "/run/issue.d/50-andaru.issue"
)

// installSeed saves and applies the installer's or a factory reset's seed (docs/dev/install-seed.md) once, as the first configuration,
// confirms that apply itself, and finishes it once the apply is confirmed. Its record says how far it went.
type installSeed struct {
	stateDir string
	keptRoot string
	box      reset.Box
	// root serves the engine's root API, through which the seed is saved and applied as any root client's would be.
	root http.Handler
	// restore is the store's, which saves a kept LAN: its objects keep their IDs, which the API's changes assign.
	restore func(context.Context, authz.Actor, config.Version, config.RestoreDocuments) (config.RestoreResult, error)
	audits  interface {
		Append(context.Context, audit.Event) (audit.Event, error)
	}
	// refused is why the seed was not applied on this start, for the console; confirmed says its apply was confirmed
	// since the engine started, and factoryReset that the seed was a reset's.
	mu           sync.Mutex
	refused      *msg.Error
	confirmed    bool
	factoryReset bool
	// applying says the seed's apply request runs: its generation reads as never started until realize's checks pass.
	applying bool
	// confirming makes one confirmation at a time; lastRefusal is the last one's refusal, logged once.
	confirming  sync.Mutex
	lastRefusal string
	// storeFailed says whether the store failed, after which it saves nothing more until the engine restarts.
	storeFailed func() bool
	// failAt lets tests stop the seed at the named step, as a power cut would.
	failAt string
}

// The seed in the state directory, and its record once its save began.
const (
	seedFile       = "install-seed.json"
	seedRecordFile = "install-seed.applied.json"
)

func (s *installSeed) path() string   { return filepath.Join(s.stateDir, seedFile) }
func (s *installSeed) record() string { return filepath.Join(s.stateDir, seedRecordFile) }

// first is the seed's generation: the first one, since the seed applies only on a box that has none.
func (s *installSeed) first() (*generation.Generation, error) {
	_, all, err := generation.List(generation.Dir(s.stateDir))
	if err != nil || len(all) == 0 {
		return nil, err
	}
	return &all[len(all)-1], nil
}

// finish deletes the seed's record once its generation is confirmed, and records the setup as complete. A seed that
// rolled back goes too once a later configuration is confirmed: the box no longer needs it. It runs at start and
// after each change to an apply.
// It reports whether it deleted the record.
func (s *installSeed) finish(ctx context.Context) bool {
	if _, err := os.Lstat(s.record()); err != nil {
		return false
	}
	pointers, all, err := generation.List(generation.Dir(s.stateDir))
	if err != nil || len(all) == 0 || pointers.Confirmed == nil {
		return false
	}
	if all[len(all)-1].State.State == generation.Confirmed {
		record, _, _ := s.readRecord()
		s.mu.Lock()
		s.confirmed, s.factoryReset = true, record.FactoryReset
		s.mu.Unlock()
		if _, err = s.audits.Append(ctx, audit.Event{
			Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: audit.ActionSetupCompleted,
			Result: audit.ResultSuccess, Category: audit.CategoryProtected,
		}); err != nil {
			slog.ErrorContext(ctx, "audit the install settings' confirmation", "error", err)
			return false
		}
	}
	if err = errors.Join(os.Remove(s.record()), syncStateDir(s.stateDir)); err != nil {
		slog.ErrorContext(ctx, "delete the install settings", "error", err)
	}
	return err == nil
}

// deleteOthers starts the deletion of the installation that a factory reset replaced, and of what a reset that failed
// left, once a configuration is confirmed and neither the seed nor its record is left. Until then the other
// installation, in the boot menu, is the way back. It runs at start and when finish deletes the record.
func (s *installSeed) deleteOthers(ctx context.Context) {
	if !s.box.OthersLeft() {
		return
	}
	for _, path := range []string{s.path(), s.record()} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return
		}
	}
	// A refused seed leaves neither, but no confirmed generation either.
	if pointers, _, err := generation.List(generation.Dir(s.stateDir)); err != nil || pointers.Confirmed == nil {
		return
	}
	if err := s.box.StartCleanup(ctx); err != nil {
		slog.ErrorContext(ctx, "start the deletion of the other installations", "error", err)
	}
}

// fresh reports a box that never ran a configuration: no generation and no kept copy.
func (s *installSeed) fresh() (bool, error) {
	if g, err := s.first(); err != nil || g != nil {
		return false, err
	}
	for _, name := range []string{"first", "last-lan"} {
		if _, err := os.Lstat(filepath.Join(s.keptRoot, name)); !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return true, nil
}

// save saves the seed as the first configuration, if the box is fresh and the seed was never saved: the operator chose
// these settings on the console, so there is no remote lockout to guard against, and a reboot before anyone signs in
// keeps them (#465). A seed that fails the checks saves nothing; why is kept for the console. It runs at start before
// the API serves any client, so the seed's save is the store's first.
//
// The seed is renamed to its record before it is saved, and the record holds it until it names the version the seed
// saved. A record still holding the seed is a save that a power cut or a crash interrupted, which the next start makes
// again (#493); a save the store answered is never left that way.
func (s *installSeed) save(ctx context.Context) {
	record, recorded, err := s.readRecord()
	if err != nil {
		slog.ErrorContext(ctx, "read the install settings' record", "error", err)
		return
	}
	if record.SavedVersion != "" {
		return
	}
	from := s.path()
	if recorded {
		from = s.record()
	}
	raw, err := os.ReadFile(from)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if fresh, ferr := s.fresh(); err != nil || ferr != nil || !fresh {
		if err = errors.Join(err, ferr); err != nil {
			slog.ErrorContext(ctx, "the install settings are not applied", "error", err)
		}
		return
	}
	seed, refused := config.ReadInstallSeed(raw)
	clear(raw)
	var body []byte
	var lan config.RestoreDocuments
	if refused == nil {
		if seed.LAN != nil {
			lan, err = config.KeptDeclaration(seed.LAN, *seed.DHCP)
		} else {
			body, err = seed.Batch()
		}
		if err != nil {
			refused = msg.Wrap(installSeedNotSaved, err)
		}
	}
	if refused != nil {
		s.refuse(ctx, refused)
		return
	}
	if !recorded {
		if err = errors.Join(os.Rename(s.path(), s.record()), syncStateDir(s.stateDir)); err != nil {
			slog.ErrorContext(ctx, "record the install settings' save", "error", err)
			return
		}
	}
	if s.stopsAt("save") {
		return
	}
	var code int
	var reply, version string
	if seed.LAN != nil {
		code, reply, version = s.saveLAN(ctx, lan)
	} else {
		code, reply, version = s.call(ctx, "/api/v1/config/changes", body)
		clear(body)
	}
	switch {
	case code == http.StatusOK:
	case code == http.StatusPreconditionFailed && recorded:
		// The head moved from the empty store, and only the seed saved before the API served: its interrupted save
		// made the store's first version. The apply refuses it if anyone saved since.
		version = "1"
	default:
		s.refuse(ctx, msg.Wrap(installSeedNotSaved, errors.New(reply)))
		// What the store refused is never the seed's to save: the record goes. A store that failed in its commit may have
		// saved it, and saves nothing more before the next start, which finishes the seed from its record. Any other
		// failure saved nothing, and clients may save before the next start: the seed goes back, as if this start
		// never tried, so a save of theirs is never taken for the seed's.
		switch {
		case code >= 400 && code < 500:
			err = errors.Join(os.Remove(s.record()), syncStateDir(s.stateDir))
		case s.storeFailed != nil && s.storeFailed():
		default:
			// A record left holding the seed would take a later save for the seed's: it goes if the seed cannot go back.
			if err = os.Rename(s.record(), s.path()); err != nil {
				err = errors.Join(err, os.Remove(s.record()))
			}
			err = errors.Join(err, syncStateDir(s.stateDir))
		}
		if err != nil {
			slog.ErrorContext(ctx, "keep or drop the install settings", "error", err)
		}
		return
	}
	if s.stopsAt("record") {
		return
	}
	// The record now names the version the seed saved: only an apply of it is the seed's to make.
	content, _ := json.Marshal(seedRecord{SavedVersion: version, FactoryReset: seed.Reset != nil})
	if err = errors.Join(writeFileAtomic(s.record(), content, 0o600), syncStateDir(s.stateDir)); err != nil {
		slog.ErrorContext(ctx, "record the install settings' version", "error", err)
	}
}

// apply applies the version the record names, with the longest rollback timer, and confirms that apply, once: only
// while no apply ran yet, so an apply a start cut short is made at the next one, and never one over another. The apply
// API refuses the version if anyone saved since.
func (s *installSeed) apply(ctx context.Context) {
	record, _, err := s.readRecord()
	if err != nil || record.SavedVersion == "" {
		return
	}
	if fresh, err := s.fresh(); err != nil || !fresh {
		if err != nil {
			slog.ErrorContext(ctx, "the install settings are not applied", "error", err)
		}
		return
	}
	if s.stopsAt("apply") {
		return
	}
	request, _ := json.Marshal(map[string]any{"savedVersion": record.SavedVersion, "confirmTimeoutSeconds": seedConfirmSeconds})
	s.mu.Lock()
	s.applying = true
	s.mu.Unlock()
	code, reply, _ := s.call(ctx, "/api/v1/applies", request)
	if code != http.StatusOK {
		s.refuse(ctx, msg.Wrap(installSeedNotActive, errors.New(reply))) // ends applying with the refusal
		return
	}
	s.mu.Lock()
	s.applying = false
	s.mu.Unlock()
	s.confirm(ctx)
}

// seedRecord is the record's content once the seed is saved; until then the record holds the seed itself, whose
// fields it ignores.
type seedRecord struct {
	SavedVersion string `json:"savedVersion"`
	FactoryReset bool   `json:"factoryReset,omitempty"`
}

func (s *installSeed) stopsAt(step string) bool { return s.failAt == step }

func (s *installSeed) readRecord() (seedRecord, bool, error) {
	var record seedRecord
	raw, err := os.ReadFile(s.record())
	if errors.Is(err, fs.ErrNotExist) {
		return record, false, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &record)
	}
	return record, err == nil, err
}

// confirm confirms the seed's apply while it awaits confirmation. It runs after the apply and on each of the console's
// rounds, so an apply that settled late, or one an engine restart cut short, is confirmed too. It confirms only the
// generation the seed's own apply stored: never one an administrator made, though of the version the seed saved.
func (s *installSeed) confirm(ctx context.Context) {
	s.confirming.Lock()
	defer s.confirming.Unlock()
	record, _, err := s.readRecord()
	if err != nil || record.SavedVersion == "" {
		return
	}
	g, err := s.first()
	if err != nil || g == nil || g.State.State != generation.Awaiting || !g.Seed {
		return
	}
	code, reply, _ := s.call(ctx, "/api/v1/applies/"+strconv.Itoa(g.ID)+"/confirmation", nil)
	if code == http.StatusOK {
		slog.InfoContext(ctx, "confirmed the install settings", "generation", g.ID)
		s.lastRefusal = ""
		return
	}
	if refusal := strconv.Itoa(g.ID) + " " + strconv.Itoa(code) + " " + reply; refusal != s.lastRefusal {
		slog.ErrorContext(ctx, "the install settings are not confirmed", "generation", g.ID, "status", code, "error", reply)
		s.lastRefusal = refusal
	}
}

func (s *installSeed) refuse(ctx context.Context, why *msg.Error) {
	slog.ErrorContext(ctx, "the install settings are not applied", "error", why)
	s.mu.Lock()
	s.refused, s.applying = why, false
	s.mu.Unlock()
}

// seedRequestKey marks a request the install seed makes; only this process can set it, never a client.
type seedRequestKey struct{}

// call posts body to the root API as root, and returns the status, the error's message and the saved version.
func (s *installSeed) call(ctx context.Context, path string, body []byte) (int, string, string) {
	ctx = context.WithValue(context.WithValue(ctx, peerKey{}, peerIdentity{uid: 0, verified: true}), seedRequestKey{}, true)
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.root.ServeHTTP(w, r)
	code, text := answer(w)
	return code, text, w.Header().Get("Andaru-Saved-Version")
}

// saveLAN saves a kept LAN's documents as the empty store's first version, and answers as call does.
func (s *installSeed) saveLAN(ctx context.Context, lan config.RestoreDocuments) (int, string, string) {
	saved, err := s.restore(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, "0", lan)
	if err == nil {
		return http.StatusOK, "", string(saved.SavedVersion)
	}
	w := httptest.NewRecorder()
	writeConfigurationError(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil), err)
	code, text := answer(w)
	return code, text, ""
}

// answer is the status and the error's message of the API's answer w.
func answer(w *httptest.ResponseRecorder) (int, string) {
	var reply errorResponse
	_ = json.Unmarshal(w.Body.Bytes(), &reply)
	text := reply.Error.Message
	for _, f := range reply.Error.Findings {
		if f.Severity == "error" {
			text = f.Message
			break
		}
	}
	return w.Code, text
}

// consoleText is what the console shows above its login prompt: where the web interface is and its certificate, and
// how the install settings stand.
func (s *installSeed) consoleText() string {
	var lines []string
	if conf, err := os.ReadFile(filepath.Join(systemRoot, render.WebConf)); err == nil {
		var origins []string
		fields := strings.Fields(string(conf))
		for i, f := range fields {
			if f == "--origin" && i+1 < len(fields) {
				origins = append(origins, fields[i+1])
			}
		}
		lines = append(lines, msg.New(consoleWeb).With(map[string]any{"urls": strings.Join(origins, " ")}).Error())
		if sum := generation.WebCertificateSHA256(systemRoot); sum != "" {
			lines = append(lines, msg.New(consoleFingerprint).With(map[string]any{"fingerprint": sum}).Error())
		}
	}
	// The flags and the generation are read together: the seed's apply cannot start, or end, between them.
	s.mu.Lock()
	refused, confirmed, factoryReset, applying := s.refused, s.confirmed, s.factoryReset, s.applying
	var g *generation.Generation
	_, err := os.Lstat(s.record())
	recorded := err == nil
	if recorded && !confirmed && refused == nil {
		g, _ = s.first()
	}
	s.mu.Unlock()
	if confirmed && factoryReset {
		lines = append(lines, msg.New(consoleResetDone).Error())
	} else if confirmed {
		lines = append(lines, msg.New(consoleSeedConfirmed).Error())
	} else if refused != nil {
		lines = append(lines, msg.New(consoleSeedRefused).With(map[string]any{"detail": refused.Error()}).Error())
	} else if recorded {
		if g != nil && (g.State.State == generation.Awaiting || g.State.State == generation.Activating) && g.Deadline != nil {
			lines = append(lines, msg.New(consoleSeedPending).With(map[string]any{"id": g.ID, "deadline": g.Deadline.UTC().Format("15:04 UTC")}).Error())
		} else if g != nil && g.State.State == generation.RolledBack {
			lines = append(lines, msg.New(consoleSeedReturned).Error())
		} else if g != nil && g.State.State == generation.Failed && !applying {
			// While the seed's apply request runs, its generation reads as never started until its checks pass, and a
			// refusal is recorded before the request answers. A failed apply may have changed nothing: nothing returned.
			lines = append(lines, msg.New(consoleSeedFailed).Error())
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n\n"
}

// showOnConsole confirms the seed's apply if it awaits confirmation and keeps the console's text current, every few
// seconds, until ctx ends. agetty shows it the next time it draws the login prompt, which a change asks it to do now.
func (s *installSeed) showOnConsole(ctx context.Context) {
	shown := "\x00"
	for {
		s.confirm(ctx)
		if text := s.consoleText(); text != shown {
			if werr := writeConsole(text); werr != nil {
				slog.WarnContext(ctx, "show the web interface on the console", "error", werr)
			} else {
				shown = text
				// kmscon, which Fedora CoreOS runs on the screen, shows no issue file; agetty does, and starting it
				// stops kmscon on tty1. A no-op once it runs.
				_ = exec.CommandContext(ctx, "/usr/bin/systemctl", "--no-block", "start", "getty@tty1.service").Run()
				_ = exec.CommandContext(ctx, "/usr/sbin/agetty", "--reload").Run()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func writeConsole(text string) error {
	if text == "" {
		if err := os.Remove(consoleIssue); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeFileAtomic(consoleIssue, []byte(text), 0o644)
}

func syncStateDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
