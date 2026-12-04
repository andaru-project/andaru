//go:build !integration

// The root suite runs this package's test binary outside the source tree, where the fixtures are not.
package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/render"
)

type seedAudits struct{ events []audit.Event }

func (a *seedAudits) Append(_ context.Context, e audit.Event) (audit.Event, error) {
	a.events = append(a.events, e)
	return e, nil
}

type seedBench struct {
	seed   *installSeed
	calls  []string
	saved  int
	audits *seedAudits
}

// newSeedBench is a fresh box holding the named fixture as its seed, whose root API saves as version 1 and applies.
func newSeedBench(t *testing.T, fixture string) *seedBench {
	t.Helper()
	b := &seedBench{saved: http.StatusOK, audits: &seedAudits{}}
	dir := t.TempDir()
	b.seed = &installSeed{stateDir: dir, keptRoot: t.TempDir(), resetDir: t.TempDir(), audits: b.audits}
	b.seed.root = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if actor, ok := actorFromRequest(r); !ok || !actor.Root {
			t.Errorf("%s not as root", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		b.calls = append(b.calls, r.URL.Path+" "+string(body))
		if r.URL.Path == "/api/v1/config/changes" && b.saved != http.StatusOK {
			writeJSON(w, r, b.saved, errorResponse{Error: errorBody{Message: "refused"}})
			return
		}
		w.Header().Set("Andaru-Saved-Version", "1")
		writeJSON(w, r, http.StatusOK, map[string]any{})
	})
	if fixture != "" {
		raw, err := os.ReadFile(filepath.Join("../../image/iso/testdata", fixture))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(b.seed.path(), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

// A fresh box saves its seed and applies it with the longest timer, once; the record replaces the seed first.
func TestInstallSeedAppliesOnce(t *testing.T) {
	b := newSeedBench(t, "static-management-serving.json")
	b.seed.apply(t.Context())
	if len(b.calls) != 2 || !strings.HasPrefix(b.calls[0], `/api/v1/config/changes {"expectedSavedVersion":"0","operations":[`) ||
		b.calls[1] != `/api/v1/applies {"confirmTimeoutSeconds":600,"savedVersion":"1"}` {
		t.Fatalf("calls %q", b.calls)
	}
	if _, err := os.Stat(b.seed.path()); !os.IsNotExist(err) {
		t.Fatalf("seed still there: %v", err)
	}
	if _, err := os.Stat(b.seed.record()); err != nil {
		t.Fatal(err)
	}
	b.calls = nil
	b.seed.apply(t.Context())
	if len(b.calls) != 0 {
		t.Fatalf("applied again: %q", b.calls)
	}
}

// A seed the reader refuses applies nothing, stays, and the console says why.
func TestInstallSeedRefused(t *testing.T) {
	b := newSeedBench(t, "")
	if err := os.WriteFile(b.seed.path(), []byte(`{"version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b.seed.apply(t.Context())
	if len(b.calls) != 0 {
		t.Fatalf("calls %q", b.calls)
	}
	if _, err := os.Stat(b.seed.path()); err != nil {
		t.Fatal(err)
	}
	if text := b.seed.consoleText(1, ""); !strings.Contains(text, "The install settings were not applied: ") {
		t.Fatalf("console %q", text)
	}
}

// A seed whose configuration the store refuses is not applied, and the console says why.
func TestInstallSeedNotSaved(t *testing.T) {
	b := newSeedBench(t, "no-wan.json")
	b.saved = http.StatusUnprocessableEntity
	b.seed.apply(t.Context())
	if len(b.calls) != 1 || !strings.Contains(b.seed.consoleText(1, ""), "was not saved: refused") {
		t.Fatalf("calls %q console %q", b.calls, b.seed.consoleText(1, ""))
	}
	if _, err := os.Stat(b.seed.record()); !os.IsNotExist(err) {
		t.Fatalf("record kept: %v", err)
	}
	b = newSeedBench(t, "no-wan.json")
	b.saved = http.StatusServiceUnavailable
	if b.seed.apply(t.Context()); len(b.calls) != 1 {
		t.Fatalf("calls %q", b.calls)
	}
	if _, err := os.Stat(b.seed.record()); err != nil {
		t.Fatalf("record lost to an unavailable store: %v", err)
	}
}

// A box that ran a configuration before, or keeps a copy of one, never takes the seed.
func TestInstallSeedOnlyOnAFreshBox(t *testing.T) {
	for _, kept := range []string{"recovery", "first", "last-lan"} {
		b := newSeedBench(t, "no-wan.json")
		if err := os.Mkdir(filepath.Join(b.seed.keptRoot, kept), 0o700); err != nil {
			t.Fatal(err)
		}
		if b.seed.apply(t.Context()); len(b.calls) != 0 {
			t.Fatalf("kept %s: calls %q", kept, b.calls)
		}
	}
	b := newSeedBench(t, "no-wan.json")
	seedGeneration(t, b.seed.stateDir, generation.RolledBack)
	if b.seed.apply(t.Context()); len(b.calls) != 0 {
		t.Fatalf("generation: calls %q", b.calls)
	}
	b = newSeedBench(t, "no-wan.json")
	if err := os.WriteFile(filepath.Join(b.seed.resetDir, "operation.json"), []byte(`{"phase":"planned"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if b.seed.apply(t.Context()); len(b.calls) != 0 {
		t.Fatalf("reset: calls %q", b.calls)
	}
}

// Confirming the seed's apply deletes the record and audits the setup as complete; a pending or rolled back one keeps
// it, and the console says how it stands.
func TestInstallSeedFinish(t *testing.T) {
	b := newSeedBench(t, "no-key.json")
	b.seed.apply(t.Context())
	seedGeneration(t, b.seed.stateDir, generation.Awaiting)
	b.seed.finish(t.Context())
	if _, err := os.Stat(b.seed.record()); err != nil || len(b.audits.events) != 0 {
		t.Fatalf("pending: %v %v", err, b.audits.events)
	}
	if text := b.seed.consoleText(0, "ABCD-EFGH"); !strings.Contains(text, "run as change 1. Confirm it") || !strings.Contains(text, "ABCD-EFGH") {
		t.Fatalf("console %q", text)
	}
	writeGenerationState(t, b.seed.stateDir, generation.RolledBack)
	if text := b.seed.consoleText(1, ""); !strings.Contains(text, "returned to its factory network") {
		t.Fatalf("console %q", text)
	}
	writeGenerationState(t, b.seed.stateDir, generation.Confirmed)
	b.seed.finish(t.Context())
	if _, err := os.Stat(b.seed.record()); !os.IsNotExist(err) || len(b.audits.events) != 1 || b.audits.events[0].Action != audit.ActionSetupCompleted {
		t.Fatalf("confirmed: %v %v", err, b.audits.events)
	}
}

// A seed that rolled back goes once a later configuration is confirmed, with no setup recorded for it.
func TestInstallSeedFinishAfterRollback(t *testing.T) {
	b := newSeedBench(t, "no-key.json")
	b.seed.apply(t.Context())
	seedGeneration(t, b.seed.stateDir, generation.RolledBack)
	b.seed.finish(t.Context())
	if _, err := os.Stat(b.seed.record()); err != nil {
		t.Fatalf("rolled back: %v", err)
	}
	if _, err := generation.Create(generation.Dir(b.seed.stateDir), generation.Manifest{CreatedAt: time.Now().UTC(), ConfirmTimeoutSeconds: 600}, nil); err != nil {
		t.Fatal(err)
	}
	two := 2
	for name, v := range map[string]any{"pointers.json": generation.Pointers{Confirmed: &two, Live: &two}, "2/state.json": generation.State{State: generation.Confirmed}} {
		raw, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(generation.Dir(b.seed.stateDir), name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b.seed.finish(t.Context())
	if _, err := os.Stat(b.seed.record()); !os.IsNotExist(err) || len(b.audits.events) != 0 {
		t.Fatalf("later confirmed: %v %v", err, b.audits.events)
	}
}

// seedGeneration creates generation 1 in state; pending while it awaits confirmation.
func seedGeneration(t *testing.T, stateDir, state string) {
	t.Helper()
	if _, err := generation.Create(generation.Dir(stateDir), generation.Manifest{CreatedAt: time.Now().UTC(), ConfirmTimeoutSeconds: 600}, nil); err != nil {
		t.Fatal(err)
	}
	writeGenerationState(t, stateDir, state)
}

func writeGenerationState(t *testing.T, stateDir, state string) {
	t.Helper()
	one := 1
	p := generation.Pointers{}
	switch state {
	case generation.Awaiting:
		p.Pending, p.Live = &one, &one
	case generation.Confirmed:
		p.Confirmed, p.Live = &one, &one
	}
	deadline := time.Now().Add(time.Minute)
	for name, v := range map[string]any{"pointers.json": p, "1/state.json": generation.State{State: state, Deadline: &deadline}} {
		raw, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(generation.Dir(stateDir), name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The console shows the web interface where andaru-web listens: the addresses a dynamically addressed management
// segment holds replace web.conf's, and with none yet it shows no web interface.
func TestConsoleShowsTheDynamicManagementAddress(t *testing.T) {
	root := t.TempDir()
	old := systemRoot
	systemRoot = root
	t.Cleanup(func() { systemRoot = old })
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b := newSeedBench(t, "")
	write(render.WebConf, "ANDARU_WEB_ARGS=\nANDARU_WEB_INTERFACE=lan\n")
	if text := b.seed.consoleText(1, ""); strings.Contains(text, "Web interface") {
		t.Fatalf("console with no address %q", text)
	}
	write(generation.WebDynamicEnv, "# static=--listen 192.0.2.7:8443 --origin https://192.0.2.7:8443\n"+
		"ANDARU_WEB_ARGS=--listen 192.0.2.7:8443 --listen 192.0.2.50:8443 --origin https://192.0.2.7:8443 --origin https://192.0.2.50:8443\n")
	if text := b.seed.consoleText(1, ""); !strings.Contains(text, "https://192.0.2.7:8443 https://192.0.2.50:8443\n") {
		t.Fatalf("console %q", text)
	}
}
