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
	"slices"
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
	consoleSeedConfirmed msg.Key = "api.console.seedConfirmed"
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

// installSeed applies the installer's seed (docs/dev/install-seed.md) once, as the first configuration, confirms that
// apply itself, and finishes it once the apply is confirmed. Renaming the seed to its record, before anything is
// saved, is what makes it once.
type installSeed struct {
	stateDir string
	keptRoot string
	resetDir string
	// root serves the engine's root API, through which the seed is saved and applied as any root client's would be.
	root   http.Handler
	audits interface {
		Append(context.Context, audit.Event) (audit.Event, error)
	}
	// refused is why the seed was not applied on this start, for the console; confirmed says its apply was confirmed
	// since the engine started.
	mu        sync.Mutex
	refused   *msg.Error
	confirmed bool
	// confirming makes one confirmation at a time; lastRefusal is the last one's refusal, logged once. saved is the
	// version the seed saved on this start, should the record not hold it.
	confirming  sync.Mutex
	lastRefusal string
	saved       string
}

func (s *installSeed) path() string   { return filepath.Join(s.stateDir, "install-seed.json") }
func (s *installSeed) record() string { return filepath.Join(s.stateDir, "install-seed.applied.json") }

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
func (s *installSeed) finish(ctx context.Context) {
	if _, err := os.Lstat(s.record()); err != nil {
		return
	}
	pointers, all, err := generation.List(generation.Dir(s.stateDir))
	if err != nil || len(all) == 0 || pointers.Confirmed == nil {
		return
	}
	if all[len(all)-1].State.State == generation.Confirmed {
		s.mu.Lock()
		s.confirmed = true
		s.mu.Unlock()
		if _, err = s.audits.Append(ctx, audit.Event{
			Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: audit.ActionSetupCompleted,
			Result: audit.ResultSuccess, Category: audit.CategoryProtected,
		}); err != nil {
			slog.ErrorContext(ctx, "audit the install settings' confirmation", "error", err)
			return
		}
	}
	if err = errors.Join(os.Remove(s.record()), syncStateDir(s.stateDir)); err != nil {
		slog.ErrorContext(ctx, "delete the install settings", "error", err)
	}
}

// fresh reports a box that never ran a configuration: no generation, no kept copy and no reset journal.
func (s *installSeed) fresh() (bool, error) {
	if g, err := s.first(); err != nil || g != nil {
		return false, err
	}
	for _, name := range []string{"first", "last-lan"} {
		if _, err := os.Lstat(filepath.Join(s.keptRoot, name)); !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	active, _, err := reset.Active(s.resetDir)
	return !active && err == nil, err
}

// apply saves the seed, applies it and confirms that apply, if the box is fresh and the seed was never applied: the
// operator chose these settings on the console, so there is no remote lockout to guard against, and a reboot before
// anyone signs in keeps them (#465). A seed that fails the checks applies nothing; why is kept for the console. Until
// the confirmation succeeds, the apply has the longest rollback timer, as any other.
func (s *installSeed) apply(ctx context.Context) {
	raw, err := os.ReadFile(s.path())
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
	if refused == nil {
		if body, err = seed.Batch(); err != nil {
			refused = msg.Wrap(installSeedNotSaved, err)
		}
	}
	if refused != nil {
		s.refuse(ctx, refused)
		return
	}
	// The record first: from here on the seed is never applied again by itself.
	if err = errors.Join(os.Rename(s.path(), s.record()), syncStateDir(s.stateDir)); err != nil {
		slog.ErrorContext(ctx, "record the install settings' apply", "error", err)
		return
	}
	code, reply, version := s.call(ctx, "/api/v1/config/changes", body)
	clear(body)
	if code != http.StatusOK {
		s.refuse(ctx, msg.Wrap(installSeedNotSaved, errors.New(reply)))
		// The store refused what the seed holds, so nothing later is the seed's: its record goes. A failure of the
		// store itself keeps the record, for the operator.
		if code >= 400 && code < 500 {
			if err = errors.Join(os.Remove(s.record()), syncStateDir(s.stateDir)); err != nil {
				slog.ErrorContext(ctx, "delete the install settings", "error", err)
			}
		}
		return
	}
	// The record now names the version the seed saved: only an apply of it is the seed's to confirm.
	s.confirming.Lock()
	s.saved = version
	s.confirming.Unlock()
	recorded, _ := json.Marshal(seedRecord{SavedVersion: version})
	if err = errors.Join(writeFileAtomic(s.record(), recorded, 0o600), syncStateDir(s.stateDir)); err != nil {
		slog.ErrorContext(ctx, "record the install settings' version", "error", err)
	}
	request, _ := json.Marshal(map[string]any{"savedVersion": version, "confirmTimeoutSeconds": seedConfirmSeconds})
	if code, reply, _ = s.call(ctx, "/api/v1/applies", request); code != http.StatusOK {
		s.refuse(ctx, msg.Wrap(installSeedNotActive, errors.New(reply)))
		return
	}
	s.confirm(ctx)
}

// seedRecord is the record's content once the seed is saved; until then the record holds the seed itself.
type seedRecord struct {
	SavedVersion string `json:"savedVersion"`
}

// confirm confirms the seed's apply while it awaits confirmation. It runs after the apply and on each of the console's
// rounds, so an apply that settled late, or one an engine restart cut short, is confirmed too. It confirms only the
// first apply, of the version the seed saved: never one an administrator made later, or of their own changes.
func (s *installSeed) confirm(ctx context.Context) {
	s.confirming.Lock()
	defer s.confirming.Unlock()
	raw, err := os.ReadFile(s.record())
	var record seedRecord
	if err != nil || json.Unmarshal(raw, &record) != nil {
		return
	}
	if record.SavedVersion == "" {
		record.SavedVersion = s.saved
	}
	g, err := s.first()
	if err != nil || g == nil || g.State.State != generation.Awaiting || g.SavedVersion != record.SavedVersion {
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
	s.refused = why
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
	var reply errorResponse
	_ = json.Unmarshal(w.Body.Bytes(), &reply)
	text := reply.Error.Message
	for _, f := range reply.Error.Findings {
		if f.Severity == "error" {
			text = f.Message
			break
		}
	}
	return w.Code, text, w.Header().Get("Andaru-Saved-Version")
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
	s.mu.Lock()
	refused, confirmed := s.refused, s.confirmed
	s.mu.Unlock()
	if confirmed {
		lines = append(lines, msg.New(consoleSeedConfirmed).Error())
	} else if refused != nil {
		lines = append(lines, msg.New(consoleSeedRefused).With(map[string]any{"detail": refused.Error()}).Error())
	} else if _, err := os.Lstat(s.record()); err == nil {
		if g, _ := s.first(); g != nil && (g.State.State == generation.Awaiting || g.State.State == generation.Activating) && g.Deadline != nil {
			lines = append(lines, msg.New(consoleSeedPending).With(map[string]any{"id": g.ID, "deadline": g.Deadline.UTC().Format("15:04 UTC")}).Error())
		} else if g != nil && slices.Contains([]string{generation.RolledBack, generation.Failed}, g.State.State) {
			lines = append(lines, msg.New(consoleSeedReturned).Error())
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
