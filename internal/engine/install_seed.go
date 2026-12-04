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
	consoleSeedPending   msg.Key = "api.console.seedPending"
	consoleSeedRefused   msg.Key = "api.console.seedRefused"
	consoleSeedReturned  msg.Key = "api.console.seedRolledBack"
	consoleSetupCode     msg.Key = "api.console.setupCode"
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

// installSeed applies the installer's seed (docs/dev/install-seed.md) once, as the first configuration, and finishes
// it when that apply is confirmed. Renaming the seed to its record, before anything is saved, is what makes it once.
type installSeed struct {
	stateDir string
	keptRoot string
	resetDir string
	// root serves the engine's root API, through which the seed is saved and applied as any root client's would be.
	root   http.Handler
	audits interface {
		Append(context.Context, audit.Event) (audit.Event, error)
	}
	// refused is why the seed was not applied on this start, for the console.
	mu      sync.Mutex
	refused *msg.Error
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
	for _, name := range []string{"recovery", "first", "last-lan"} {
		if _, err := os.Lstat(filepath.Join(s.keptRoot, name)); !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	active, _, err := reset.Active(s.resetDir)
	return !active && err == nil, err
}

// apply saves the seed and applies it with the longest rollback timer, if the box is fresh and the seed was never
// applied. A seed that fails the checks applies nothing; why is kept for the console.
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
	if seed.WAN != nil && seed.WAN.PPPoE != nil {
		clear(seed.WAN.PPPoE.Password)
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
		// The store refused what the seed holds, so nothing later is the seed's: its record goes, and with it any
		// password. A failure of the store itself keeps the record, for the operator.
		if code >= 400 && code < 500 {
			if err = errors.Join(os.Remove(s.record()), syncStateDir(s.stateDir)); err != nil {
				slog.ErrorContext(ctx, "delete the install settings", "error", err)
			}
		}
		return
	}
	request, _ := json.Marshal(map[string]any{"savedVersion": version, "confirmTimeoutSeconds": seedConfirmSeconds})
	if code, reply, _ = s.call(ctx, "/api/v1/applies", request); code != http.StatusOK {
		s.refuse(ctx, msg.Wrap(installSeedNotActive, errors.New(reply)))
		return
	}
	slog.InfoContext(ctx, "applied the install settings; confirm the apply", "timeout", seedConfirmSeconds)
}

func (s *installSeed) refuse(ctx context.Context, why *msg.Error) {
	slog.ErrorContext(ctx, "the install settings are not applied", "error", why)
	s.mu.Lock()
	s.refused = why
	s.mu.Unlock()
}

// call posts body to the root API as root, and returns the status, the error's message and the saved version.
func (s *installSeed) call(ctx context.Context, path string, body []byte) (int, string, string) {
	r := httptest.NewRequestWithContext(context.WithValue(ctx, peerKey{}, peerIdentity{uid: 0, verified: true}), http.MethodPost, path, bytes.NewReader(body))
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

// consoleText is what the console shows above its login prompt: where the web interface is and its certificate, the
// setup code while there is no account, and how the install settings stand.
func (s *installSeed) consoleText(revision int64, code string) string {
	var lines []string
	// The addresses a dynamically addressed management segment holds replace web.conf's, as andaru-web reads them.
	conf, err := os.ReadFile(filepath.Join(systemRoot, generation.WebDynamicEnv))
	if err != nil {
		conf, _ = os.ReadFile(filepath.Join(systemRoot, render.WebConf))
	}
	var origins []string
	var args string
	for line := range strings.Lines(string(conf)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ANDARU_WEB_ARGS="); ok {
			args = v
		}
	}
	fields := strings.Fields(args)
	for i, f := range fields {
		if f == "--origin" && i+1 < len(fields) {
			origins = append(origins, fields[i+1])
		}
	}
	if len(origins) > 0 {
		lines = append(lines, msg.New(consoleWeb).With(map[string]any{"urls": strings.Join(origins, " ")}).Error())
		if sum := generation.WebCertificateSHA256(systemRoot); sum != "" {
			lines = append(lines, msg.New(consoleFingerprint).With(map[string]any{"fingerprint": sum}).Error())
		}
	}
	if revision == 0 && code != "" {
		lines = append(lines, msg.New(consoleSetupCode).With(map[string]any{"code": code}).Error())
	}
	s.mu.Lock()
	refused := s.refused
	s.mu.Unlock()
	if refused != nil {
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

// showOnConsole keeps the console's text current, every few seconds, until ctx ends. agetty shows it the next time it
// draws the login prompt, which a change asks it to do now.
func (s *installSeed) showOnConsole(ctx context.Context, revision func(context.Context) (int64, error), code func() (string, error)) {
	shown := "\x00"
	for {
		rev, err := revision(ctx)
		setup := ""
		if err == nil && rev == 0 {
			setup, _ = code()
		}
		if text := s.consoleText(rev, setup); err == nil && text != shown {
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
	// 0600: it holds the setup code, which only root may read; agetty reads it as root.
	return writeFileAtomic(consoleIssue, []byte(text), 0o600)
}

func syncStateDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
