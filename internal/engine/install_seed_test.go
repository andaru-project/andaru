//go:build !integration

// The root suite runs this package's test binary outside the source tree, where the fixtures are not.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/reset"
)

type seedAudits struct {
	events []audit.Event
	err    error
}

func (a *seedAudits) Append(_ context.Context, e audit.Event) (audit.Event, error) {
	a.events = append(a.events, e)
	return e, a.err
}

type seedBench struct {
	seed  *installSeed
	calls []string
	saved int
	// head is the store's saved head; a save or an apply naming another version is refused, as the store's and the
	// apply API's are.
	head int
	// applied is the state the apply leaves generation 1 in; none when empty. confirmed is the confirmation's status.
	applied   string
	confirmed int
	audits    *seedAudits
	restore   func(context.Context, authz.Actor, config.Version, config.RestoreDocuments) (config.RestoreResult, error)
}

// newSeedBench is a fresh box holding the named fixture as its seed, whose root API saves as version 1, applies it as
// generation 1 awaiting confirmation, and confirms it.
func newSeedBench(t *testing.T, fixture string) *seedBench {
	t.Helper()
	b := &seedBench{saved: http.StatusOK, applied: generation.Awaiting, confirmed: http.StatusOK, audits: &seedAudits{}}
	dir := t.TempDir()
	b.seed = &installSeed{stateDir: dir, keptRoot: t.TempDir(), audits: b.audits}
	b.seed.root = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if actor, ok := actorFromRequest(r); !ok || !actor.Root {
			t.Errorf("%s not as root", r.URL.Path)
		}
		if seed, _ := r.Context().Value(seedRequestKey{}).(bool); !seed {
			t.Errorf("%s not marked as the install seed's", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		b.calls = append(b.calls, r.URL.Path+" "+string(body))
		var versions struct{ ExpectedSavedVersion, SavedVersion string }
		_ = json.Unmarshal(body, &versions)
		switch {
		case r.URL.Path == "/api/v1/config/changes" && b.saved != http.StatusOK:
			writeJSON(w, r, b.saved, errorResponse{Error: errorBody{Message: "refused"}})
			return
		case r.URL.Path == "/api/v1/config/changes" && versions.ExpectedSavedVersion != strconv.Itoa(b.head):
			writeJSON(w, r, http.StatusPreconditionFailed, errorResponse{Error: errorBody{Message: "head moved"}})
			return
		case r.URL.Path == "/api/v1/config/changes":
			b.head++
		case r.URL.Path == "/api/v1/applies" && versions.SavedVersion != strconv.Itoa(b.head):
			writeJSON(w, r, http.StatusPreconditionFailed, errorResponse{Error: errorBody{Message: "not the head"}})
			return
		case r.URL.Path == "/api/v1/applies" && b.applied != "":
			seedGeneration(t, dir, b.applied)
		case r.URL.Path == "/api/v1/applies/1/confirmation" && b.confirmed != http.StatusOK:
			writeJSON(w, r, b.confirmed, errorResponse{Error: errorBody{Message: "unavailable"}})
			return
		case r.URL.Path == "/api/v1/applies/1/confirmation":
			// As the realizer, which confirms only an apply awaiting confirmation.
			if g, err := b.seed.first(); err != nil || g == nil || g.State.State != generation.Awaiting {
				writeJSON(w, r, http.StatusConflict, errorResponse{Error: errorBody{Message: "not awaiting"}})
				return
			}
			writeGenerationState(t, dir, generation.Confirmed)
			b.seed.finish(r.Context())
		}
		w.Header().Set("Andaru-Saved-Version", strconv.Itoa(b.head))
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

// start is the engine's start: the seed's save, then its apply.
func (b *seedBench) start(ctx context.Context) {
	b.seed.save(ctx)
	b.seed.apply(ctx)
}

// restart is a new engine on the same disk.
func (b *seedBench) restart(ctx context.Context) {
	b.seed = &installSeed{stateDir: b.seed.stateDir, keptRoot: b.seed.keptRoot, root: b.seed.root, restore: b.restore, audits: b.audits}
	b.start(ctx)
}

// A fresh box saves its seed, applies it with the longest timer and confirms it, once; the record replaces the seed
// first, and goes once the apply is confirmed.
func TestInstallSeedAppliesOnce(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.start(t.Context())
	if len(b.calls) != 3 || !strings.HasPrefix(b.calls[0], `/api/v1/config/changes {"expectedSavedVersion":"0","operations":[`) ||
		b.calls[1] != `/api/v1/applies {"confirmTimeoutSeconds":600,"savedVersion":"1"}` || b.calls[2] != `/api/v1/applies/1/confirmation ` {
		t.Fatalf("calls %q", b.calls)
	}
	if _, err := os.Stat(b.seed.path()); !os.IsNotExist(err) {
		t.Fatalf("seed still there: %v", err)
	}
	if _, err := os.Stat(b.seed.record()); !os.IsNotExist(err) || len(b.audits.events) != 1 || b.audits.events[0].Action != audit.ActionSetupCompleted {
		t.Fatalf("record %v, audits %v", err, b.audits.events)
	}
	if text := b.seed.consoleText(); !strings.Contains(text, "The install settings are live and confirmed.") {
		t.Fatalf("console %q", text)
	}
	b.calls = nil
	b.start(t.Context())
	if len(b.calls) != 0 {
		t.Fatalf("applied again: %q", b.calls)
	}
}

// An apply that failed to activate, or is still activating, is not confirmed; one whose confirmation fails waits for
// the administrator's, and the console says until when.
func TestInstallSeedNotConfirmed(t *testing.T) {
	for _, state := range []string{generation.Failed, generation.Activating} {
		b := newSeedBench(t, "management.json")
		b.applied = state
		if b.start(t.Context()); len(b.calls) != 2 {
			t.Fatalf("%s: calls %q", state, b.calls)
		}
		if _, err := os.Stat(b.seed.record()); err != nil || len(b.audits.events) != 0 || b.seed.confirmed {
			t.Fatalf("%s: record %v, audits %v", state, err, b.audits.events)
		}
	}
	b := newSeedBench(t, "management.json")
	b.applied = generation.Failed
	if b.start(t.Context()); !strings.Contains(b.seed.consoleText(), "are not live: the apply failed.") {
		t.Fatalf("failed: console %q", b.seed.consoleText())
	}
	b = newSeedBench(t, "management.json")
	b.confirmed = http.StatusServiceUnavailable
	if b.start(t.Context()); len(b.calls) != 3 {
		t.Fatalf("unconfirmed: calls %q", b.calls)
	}
	if _, err := os.Stat(b.seed.record()); err != nil {
		t.Fatal(err)
	}
	if text := b.seed.consoleText(); !strings.Contains(text, "run as change 1. Confirm it") {
		t.Fatalf("console %q", text)
	}
}

// A seed the reader refuses applies nothing, stays, and the console says why.
func TestInstallSeedRefused(t *testing.T) {
	b := newSeedBench(t, "")
	if err := os.WriteFile(b.seed.path(), []byte(`{"version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b.start(t.Context())
	if len(b.calls) != 0 {
		t.Fatalf("calls %q", b.calls)
	}
	if _, err := os.Stat(b.seed.path()); err != nil {
		t.Fatal(err)
	}
	if text := b.seed.consoleText(); !strings.Contains(text, "The install settings were not applied: ") {
		t.Fatalf("console %q", text)
	}
}

// A seed whose configuration the store refuses is not applied, goes, and the console says why. One the store fails to
// save stays for the next start, which never takes a save made since for the seed's.
func TestInstallSeedNotSaved(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.saved = http.StatusUnprocessableEntity
	b.start(t.Context())
	if len(b.calls) != 1 || !strings.Contains(b.seed.consoleText(), "was not saved: refused") {
		t.Fatalf("calls %q console %q", b.calls, b.seed.consoleText())
	}
	for _, path := range []string{b.seed.path(), b.seed.record()} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s kept: %v", path, err)
		}
	}
	// Someone saved first: the seed is not saved over it, nor takes it for its own.
	b = newSeedBench(t, "management.json")
	b.head = 1
	if b.start(t.Context()); len(b.calls) != 1 || !strings.Contains(b.seed.consoleText(), "was not saved: head moved") {
		t.Fatalf("saved before: calls %q", b.calls)
	}
	b = newSeedBench(t, "management.json")
	b.saved = http.StatusServiceUnavailable
	if b.start(t.Context()); len(b.calls) != 1 {
		t.Fatalf("calls %q", b.calls)
	}
	if _, err := os.Stat(b.seed.path()); err != nil {
		t.Fatalf("seed lost to an unavailable store: %v", err)
	}
	// The next start saves it.
	b.saved = http.StatusOK
	b.calls = nil
	if b.restart(t.Context()); len(b.calls) != 3 || b.head != 1 || len(b.audits.events) != 1 {
		t.Fatalf("after the store came back: calls %q, head %d", b.calls, b.head)
	}
	// A store that failed in its commit may have saved it, and saves nothing more: the next start finishes it, whether
	// the commit landed or not.
	for _, committed := range []int{0, 1} {
		b = newSeedBench(t, "management.json")
		b.saved = http.StatusServiceUnavailable
		b.seed.storeFailed = func() bool { return true }
		b.start(t.Context())
		if _, err := os.Stat(b.seed.record()); err != nil {
			t.Fatalf("record lost to a failed store: %v", err)
		}
		b.saved, b.head, b.calls = http.StatusOK, committed, nil
		if b.restart(t.Context()); len(b.calls) != 3 || b.head != 1 || !b.seed.confirmed {
			t.Fatalf("after the failed store, committed %d: calls %q, head %d", committed, b.calls, b.head)
		}
	}
	// Unless an administrator saved before it.
	b = newSeedBench(t, "management.json")
	b.saved = http.StatusServiceUnavailable
	b.start(t.Context())
	b.saved, b.head, b.calls = http.StatusOK, 1, nil
	if b.restart(t.Context()); len(b.calls) != 1 || !strings.Contains(b.seed.consoleText(), "was not saved: head moved") {
		t.Fatalf("saved since: calls %q", b.calls)
	}
}

// A start cut short at any step of the seed's save and apply is finished by the next one, which saves and applies the
// seed once.
func TestInstallSeedResumes(t *testing.T) {
	for _, step := range []string{"save", "record", "apply"} {
		b := newSeedBench(t, "management.json")
		// As a power cut: a stop before the version is recorded leaves nothing to apply.
		b.seed.failAt = step
		b.start(t.Context())
		b.restart(t.Context())
		applies := 0
		for _, c := range b.calls {
			if strings.HasPrefix(c, "/api/v1/applies ") {
				applies++
			}
		}
		if b.head != 1 || applies != 1 || len(b.audits.events) != 1 || !b.seed.confirmed {
			t.Fatalf("%s: head %d, calls %q, audits %v", step, b.head, b.calls, b.audits.events)
		}
		for _, path := range []string{b.seed.path(), b.seed.record()} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("%s: %s kept: %v", step, path, err)
			}
		}
		b.calls = nil
		if b.restart(t.Context()); len(b.calls) != 0 {
			t.Fatalf("%s: applied again: %q", step, b.calls)
		}
	}
	// The record of the saved version not written, the start applies nothing, and the next one finishes the seed.
	b := newSeedBench(t, "management.json")
	b.seed.failAt = "record"
	if b.start(t.Context()); len(b.calls) != 1 {
		t.Fatalf("applied with no version recorded: %q", b.calls)
	}
	if b.restart(t.Context()); b.head != 1 || len(b.calls) != 4 || !b.seed.confirmed {
		t.Fatalf("not finished: head %d, calls %q", b.head, b.calls)
	}
}

// A seed whose apply ran is never applied again, though it rolled back.
func TestInstallSeedAppliedOnceThoughRolledBack(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.applied = generation.RolledBack
	b.start(t.Context())
	b.calls = nil
	if b.restart(t.Context()); len(b.calls) != 0 {
		t.Fatalf("applied again: %q", b.calls)
	}
}

// A seed saved but not applied before the start was cut short is not applied over a configuration saved since.
func TestInstallSeedResumesNotOverLaterSaves(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.seed.failAt = "apply"
	b.start(t.Context())
	b.head = 2
	b.calls = nil
	if b.restart(t.Context()); len(b.calls) != 1 || !strings.HasPrefix(b.calls[0], "/api/v1/applies ") {
		t.Fatalf("calls %q", b.calls)
	}
	if g, err := b.seed.first(); err != nil || g != nil {
		t.Fatalf("applied: %v %v", g, err)
	}
	if text := b.seed.consoleText(); !strings.Contains(text, "was not applied: not the head") {
		t.Fatalf("console %q", text)
	}
}

// A box that ran a configuration before, or keeps a copy of one, never takes the seed.
func TestInstallSeedOnlyOnAFreshBox(t *testing.T) {
	for _, kept := range []string{"first", "last-lan"} {
		b := newSeedBench(t, "management.json")
		if err := os.Mkdir(filepath.Join(b.seed.keptRoot, kept), 0o700); err != nil {
			t.Fatal(err)
		}
		if b.start(t.Context()); len(b.calls) != 0 {
			t.Fatalf("kept %s: calls %q", kept, b.calls)
		}
	}
	b := newSeedBench(t, "management.json")
	seedGeneration(t, b.seed.stateDir, generation.RolledBack)
	if b.start(t.Context()); len(b.calls) != 0 {
		t.Fatalf("generation: calls %q", b.calls)
	}
}

// Confirming the seed's apply deletes the record and audits the setup as complete; a pending or rolled back one keeps
// it, and the console says how it stands.
func TestInstallSeedFinish(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.applied = ""
	b.start(t.Context())
	seedGeneration(t, b.seed.stateDir, generation.Awaiting)
	b.seed.finish(t.Context())
	if _, err := os.Stat(b.seed.record()); err != nil || len(b.audits.events) != 0 {
		t.Fatalf("pending: %v %v", err, b.audits.events)
	}
	if text := b.seed.consoleText(); !strings.Contains(text, "run as change 1. Confirm it") {
		t.Fatalf("console %q", text)
	}
	writeGenerationState(t, b.seed.stateDir, generation.RolledBack)
	if text := b.seed.consoleText(); !strings.Contains(text, "are not live: the firewall returned to its factory network") {
		t.Fatalf("console %q", text)
	}
	writeGenerationState(t, b.seed.stateDir, generation.Confirmed)
	b.seed.finish(t.Context())
	if _, err := os.Stat(b.seed.record()); !os.IsNotExist(err) || len(b.audits.events) != 1 || b.audits.events[0].Action != audit.ActionSetupCompleted {
		t.Fatalf("confirmed: %v %v", err, b.audits.events)
	}
}

// A seed apply left awaiting confirmation, by an activation that settled late or an engine restart, is confirmed on the
// next round; one that rolled back is not.
func TestInstallSeedConfirmsLater(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.applied = generation.Activating
	b.start(t.Context())
	writeGenerationState(t, b.seed.stateDir, generation.Awaiting)
	b.calls = nil
	b.seed.confirm(t.Context())
	if len(b.calls) != 1 || len(b.audits.events) != 1 || !strings.Contains(b.seed.consoleText(), "live and confirmed") {
		t.Fatalf("calls %q, audits %v, console %q", b.calls, b.audits.events, b.seed.consoleText())
	}
	b.calls = nil
	if b.seed.confirm(t.Context()); len(b.calls) != 0 {
		t.Fatalf("confirmed again: %q", b.calls)
	}
	b = newSeedBench(t, "management.json")
	b.applied = generation.RolledBack
	b.start(t.Context())
	b.calls = nil
	if b.seed.confirm(t.Context()); len(b.calls) != 0 {
		t.Fatalf("rolled back: %q", b.calls)
	}
	// An administrator's apply of the same version after the rollback keeps its own confirmation.
	if _, err := generation.Create(generation.Dir(b.seed.stateDir), generation.Manifest{SavedVersion: "1", CreatedAt: created, ConfirmTimeoutSeconds: 120}, nil); err != nil {
		t.Fatal(err)
	}
	two := 2
	for name, v := range map[string]any{"pointers.json": generation.Pointers{Pending: &two, Live: &two}, "2/state.json": generation.State{State: generation.Awaiting}} {
		raw, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(generation.Dir(b.seed.stateDir), name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if b.seed.confirm(t.Context()); len(b.calls) != 0 {
		t.Fatalf("re-applied: %q", b.calls)
	}
}

// When the seed's apply never ran, the administrator's own apply of other settings is theirs to confirm.
func TestInstallSeedConfirmsOnlyItsOwn(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.applied = ""
	b.start(t.Context())
	if _, err := generation.Create(generation.Dir(b.seed.stateDir), generation.Manifest{SavedVersion: "2", CreatedAt: created, ConfirmTimeoutSeconds: 120}, nil); err != nil {
		t.Fatal(err)
	}
	writeGenerationState(t, b.seed.stateDir, generation.Awaiting)
	b.calls = nil
	if b.seed.confirm(t.Context()); len(b.calls) != 0 {
		t.Fatalf("confirmed another apply: %q", b.calls)
	}
	// A record from before the save names no version.
	b = newSeedBench(t, "management.json")
	if err := os.Rename(b.seed.path(), b.seed.record()); err != nil {
		t.Fatal(err)
	}
	seedGeneration(t, b.seed.stateDir, generation.Awaiting)
	if b.seed.confirm(t.Context()); len(b.calls) != 0 {
		t.Fatalf("confirmed with no version: %q", b.calls)
	}
}

// newAppliedSeed is a seed saved as the head of a box with the real apply API, and not applied yet.
func newAppliedSeed(t *testing.T) (*applyBench, *installSeed) {
	t.Helper()
	b := newApplyBench(t)
	s := &installSeed{stateDir: b.state, keptRoot: t.TempDir(), root: b.h, audits: &seedAudits{}}
	if err := os.WriteFile(s.record(), []byte(`{"savedVersion":"7"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return b, s
}

// When the seed's own apply was refused, an administrator's first apply of the version the seed saved is theirs to
// confirm, also after an engine restart (#640).
func TestInstallSeedLeavesAnAdministratorsApplyOfItsVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, s := newAppliedSeed(t)
		b.hostDown = true
		if s.apply(t.Context()); s.refused == nil || len(b.numbered()) != 0 {
			t.Fatalf("the seed's apply was not refused: generations %q", b.numbered())
		}
		b.hostDown = false
		if got := b.apply(applyBody); got.ID != "1" || got.State != generation.Awaiting {
			t.Fatalf("apply = %+v", got)
		}
		restarted := &installSeed{stateDir: s.stateDir, keptRoot: s.keptRoot, root: s.root, audits: s.audits}
		restarted.apply(t.Context())
		for _, seed := range []*installSeed{s, restarted} {
			seed.confirm(t.Context())
			if g, err := seed.first(); err != nil || g == nil || g.State.State != generation.Awaiting {
				t.Fatalf("after the round: %+v, %v", g, err)
			}
		}
	})
}

// The seed's generation tells whose it is from the moment it is stored: an activation the engine never heard back from,
// before it recorded any state, is confirmed after an engine restart once it awaits confirmation.
func TestInstallSeedConfirmsItsApplyCutShort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, s := newAppliedSeed(t)
		b.skip = true
		s.apply(t.Context())
		if g, err := s.first(); err != nil || g == nil || !g.ReasonIs(generation.ReasonNeverStarted) {
			t.Fatalf("stored: %+v, %v", g, err)
		}
		restarted := &installSeed{stateDir: s.stateDir, keptRoot: s.keptRoot, root: s.root, audits: s.audits}
		restarted.apply(t.Context())
		restarted.confirm(t.Context())
		if got := b.numbered(); len(got) != 1 {
			t.Fatalf("applied again: %q", got)
		}
		b.skip = false
		if err := b.realizer().Activate(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		restarted.confirm(t.Context())
		if g, err := restarted.first(); err != nil || g == nil || g.State.State != generation.Confirmed {
			t.Fatalf("after the round: %+v, %v", g, err)
		}
	})
}

// A seed that rolled back goes once a later configuration is confirmed, with no setup recorded for it.
// While the seed's own apply runs, its generation, which reads as never started until realize's checks pass, is not
// shown as failed.
func TestInstallSeedConsoleWhileItsApplyRuns(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.applied = ""
	b.start(t.Context())
	if _, err := generation.Create(generation.Dir(b.seed.stateDir), generation.Manifest{SavedVersion: "1", CreatedAt: created, ConfirmTimeoutSeconds: 600}, nil); err != nil {
		t.Fatal(err)
	}
	b.seed.applying = true
	if text := b.seed.consoleText(); strings.Contains(text, "apply failed") {
		t.Fatalf("while applying: console %q", text)
	}
	b.seed.applying = false
	if text := b.seed.consoleText(); !strings.Contains(text, "are not live: the apply failed.") {
		t.Fatalf("after: console %q", text)
	}
}

// A refusal by the checks is recorded as a failed generation before the seed's apply request answers: while it runs,
// the console does not call it failed.
func TestInstallSeedConsoleWhileItsRefusedApplyAnswers(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.applied = ""
	b.start(t.Context())
	seedGeneration(t, b.seed.stateDir, generation.Failed)
	b.seed.applying = true
	if text := b.seed.consoleText(); strings.Contains(text, "apply failed") {
		t.Fatalf("while applying: console %q", text)
	}
	b.seed.applying = false
	if text := b.seed.consoleText(); !strings.Contains(text, "are not live: the apply failed.") {
		t.Fatalf("after: console %q", text)
	}
}

// A refused apply records its refusal as it stops applying: the console never shows the apply as failed in between.
func TestInstallSeedRefusalEndsApplying(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.applied = ""
	b.start(t.Context())
	b.seed.applying = true
	b.seed.refuse(t.Context(), msg.New(installSeedNotActive))
	if b.seed.applying {
		t.Fatal("still applying after the refusal")
	}
}

func TestInstallSeedFinishAfterRollback(t *testing.T) {
	b := newSeedBench(t, "management.json")
	b.applied = ""
	b.start(t.Context())
	seedGeneration(t, b.seed.stateDir, generation.RolledBack)
	b.seed.finish(t.Context())
	if _, err := os.Stat(b.seed.record()); err != nil {
		t.Fatalf("rolled back: %v", err)
	}
	if _, err := generation.Create(generation.Dir(b.seed.stateDir), generation.Manifest{CreatedAt: created, ConfirmTimeoutSeconds: 600}, nil); err != nil {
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

// created is when the bench's generations were made, and their deadline is a minute later.
var created = time.Date(2026, 12, 5, 10, 12, 0, 0, time.UTC)

// seedGeneration creates generation 1 in state, as the seed's own apply does; pending while it awaits confirmation.
func seedGeneration(t *testing.T, stateDir, state string) {
	t.Helper()
	if _, err := generation.Create(generation.Dir(stateDir), generation.Manifest{SavedVersion: "1", Seed: true, CreatedAt: created, ConfirmTimeoutSeconds: 600}, nil); err != nil {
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
	deadline := created.Add(time.Minute)
	for name, v := range map[string]any{"pointers.json": p, "1/state.json": generation.State{State: state, Deadline: &deadline}} {
		raw, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(generation.Dir(stateDir), name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The installation that a reset replaced is the way back until a configuration is confirmed on the new one: while the
// seed waits, failed, rolled back or was refused, no start of the engine deletes it, however many there are.
func TestOtherInstallationGoesOnlyOnceConfirmed(t *testing.T) {
	const refused, unfinished = "refused by the store", "confirmed, but its record stays"
	for _, state := range []string{"", generation.Activating, generation.Awaiting, generation.Failed, generation.RolledBack, refused, unfinished, generation.Confirmed} {
		t.Run(state, func(t *testing.T) {
			b := newSeedBench(t, "management.json")
			started := 0
			box := reset.Box{Root: t.TempDir(), Run: func(context.Context, string, ...string) ([]byte, error) {
				started++
				return nil, nil
			}}
			for _, name := range []string{"default", "andaru"} {
				if err := os.MkdirAll(filepath.Join(box.Root, "sysroot/ostree/deploy", name), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			// As in Serve.
			start := func() {
				b.seed.box = box
				b.seed.finish(t.Context())
				b.seed.save(t.Context())
				b.seed.deleteOthers(t.Context())
				b.seed.apply(t.Context())
			}
			b.seed.box = box
			b.seed.deleteOthers(t.Context()) // the seed is not saved yet
			b.applied, b.confirmed = state, http.StatusServiceUnavailable
			switch state {
			case refused:
				b.applied, b.saved = "", http.StatusUnprocessableEntity
			case generation.Confirmed:
				b.applied, b.confirmed = generation.Awaiting, http.StatusOK
			case unfinished:
				b.applied, b.confirmed, b.audits.err = generation.Awaiting, http.StatusOK, errors.New("the audit store is full")
			}
			for range 4 {
				start()
				b.seed = &installSeed{stateDir: b.seed.stateDir, keptRoot: b.seed.keptRoot, root: b.seed.root, audits: b.audits}
			}
			if want := map[bool]int{true: 3}[state == generation.Confirmed]; started != want {
				t.Fatalf("the deletion started %d times, want %d", started, want)
			}
			// Nothing to delete, nothing to start.
			started = 0
			if err := os.Remove(filepath.Join(box.Root, "sysroot/ostree/deploy/default")); err != nil {
				t.Fatal(err)
			}
			if start(); started != 0 {
				t.Fatal("started with no other installation")
			}
		})
	}
}

// A factory reset's seed, whose kept LAN is saved through the store and not as changes, is saved and applied once
// wherever its start is cut short, and the console then speaks of the reset.
func TestInstallSeedOfAFactoryReset(t *testing.T) {
	for _, step := range []string{"", "save", "record", "apply"} {
		b := newSeedBench(t, "")
		if err := os.WriteFile(b.seed.path(), []byte(resetSeed), 0o600); err != nil {
			t.Fatal(err)
		}
		saves := 0
		b.restore = func(_ context.Context, actor authz.Actor, expected config.Version, docs config.RestoreDocuments) (config.RestoreResult, error) {
			if actor.Kind != authz.ActorSystem || actor.ID != "root" || !strings.Contains(string(docs.Configuration), `"kind":"bridge"`) {
				t.Errorf("%s: saved by %+v: %s", step, actor, docs.Configuration)
			}
			if string(expected) != strconv.Itoa(b.head) {
				return config.RestoreResult{}, &config.Fault{Code: "PRECONDITION_FAILED"}
			}
			b.head++
			saves++
			return config.RestoreResult{SavedVersion: config.Version(strconv.Itoa(b.head))}, nil
		}
		b.seed.restore, b.seed.failAt = b.restore, step
		b.start(t.Context())
		if step != "" {
			b.restart(t.Context())
		}
		if want := `/api/v1/applies {"confirmTimeoutSeconds":600,"savedVersion":"1"}`; saves != 1 || len(b.calls) != 2 || b.calls[0] != want || !b.seed.confirmed {
			t.Fatalf("%q: %d saves, calls %q", step, saves, b.calls)
		}
		if text := b.seed.consoleText(); !strings.Contains(text, "The factory reset is done.") || strings.Contains(text, "install settings") {
			t.Fatalf("%q: console %q", step, text)
		}
		for _, path := range []string{b.seed.path(), b.seed.record()} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("%q: %s kept: %v", step, path, err)
			}
		}
	}
	// A LAN that the store refuses is said on the console, as the installer's is.
	b := newSeedBench(t, "")
	if err := os.WriteFile(b.seed.path(), []byte(resetSeed), 0o600); err != nil {
		t.Fatal(err)
	}
	b.seed.restore = func(context.Context, authz.Actor, config.Version, config.RestoreDocuments) (config.RestoreResult, error) {
		return config.RestoreResult{}, &config.Fault{Code: "VALIDATION_FAILED"}
	}
	b.start(t.Context())
	if _, err := os.Stat(b.seed.record()); !os.IsNotExist(err) || len(b.calls) != 0 || !strings.Contains(b.seed.consoleText(), "was not saved: ") {
		t.Fatalf("refused: record %v, calls %q, console %q", err, b.calls, b.seed.consoleText())
	}
}
