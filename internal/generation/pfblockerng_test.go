package generation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// fakePfBlockerNG is systemd's view of Core and its Outpost, and the two: each answers on its socket while it runs, and
// Core says on "asked" what it was asked and which settings file was there then.
type fakePfBlockerNG struct {
	b       *bench
	mu      sync.Mutex
	server  *http.Server // Core, while it runs
	outpost bool         // runs
	calls   []string
	refuses string // the method Core answers with an error
	hangs   string // the method Core never answers
	// dead are the units that start and never listen.
	dead string
}

const (
	bothUnits = OutpostUnit + " " + coreUnit
	// A socket that is there but takes no connection: one that Core has with the Outpost.
	connected = "0000000000000000: 00000003 00000000 00000000 0005 03 1 " + outpostSocket + "\n"
	listens   = "0000000000000000: 00000002 00000000 00010000 0005 01 2 " + outpostSocket + "\n"
)

func newFakePfBlockerNG(b *bench) *fakePfBlockerNG {
	f := &fakePfBlockerNG{b: b}
	root := b.net.root
	writeFile(b.t, root+"/etc/group", "root:x:0:\npfb-core:x:195:\n")
	run := b.r.Run
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if !slices.Contains(args, coreUnit) && !slices.Contains(args, OutpostUnit) {
			return run(ctx, name, args...)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		units := strings.Join(args[1:], " ")
		switch args[0] {
		case "is-active":
			if units == coreUnit && f.server != nil || units == OutpostUnit && f.outpost {
				return []byte("active\n"), nil
			}
			return []byte("inactive\n"), errors.New("exit status 3")
		case "stop", "restart":
			_, err := os.Stat(root + pfblockerng.SettingsFile)
			f.calls = append(f.calls, args[0]+" "+units+map[bool]string{true: " with the file", false: " without it"}[err == nil])
			f.end()
			if args[0] == "restart" {
				f.start()
			}
			return nil, nil
		}
		return nil, errors.New("unexpected: " + strings.Join(args, " "))
	}
	b.t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.end()
	})
	return f
}

func (f *fakePfBlockerNG) end() {
	if f.server != nil {
		f.server.Close()
	}
	f.server, f.outpost = nil, false
	writeFile(f.b.t, f.b.net.root+"/proc/net/unix", connected)
}

func (f *fakePfBlockerNG) start() {
	root := f.b.net.root
	f.outpost = true
	if f.dead != OutpostUnit {
		writeFile(f.b.t, root+"/proc/net/unix", connected+listens)
	}
	f.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, _ := os.ReadFile(root + pfblockerng.SettingsFile)
		method := strings.TrimPrefix(r.URL.Path, "/v1/")
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, method+" "+string(content))
		if method == f.hangs {
			_, _ = io.Copy(io.Discard, r.Body) // only then does the server see that the client is gone
			<-r.Context().Done()
			return
		}
		if method == f.refuses {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "unavailable", "message": "a s3cret"}})
			return
		}
		_, _ = w.Write([]byte("{}"))
	})}
	if f.dead == coreUnit {
		return
	}
	if err := os.MkdirAll(filepath.Dir(root+pfblockerng.CoreSocket), 0o755); err != nil {
		f.b.t.Error(err)
	}
	l, err := net.Listen("unix", root+pfblockerng.CoreSocket)
	if err != nil {
		f.b.t.Error(err)
		return
	}
	go f.server.Serve(l)
}

// took are the calls since the last took.
func (f *fakePfBlockerNG) took() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := strings.Join(f.calls, "; ")
	f.calls = nil
	return out
}

func withSettings(content string) map[string]string {
	return map[string]string{"50-andaru-eth0.network": uplinkDHCP, pfblockerng.SettingsFile: content}
}

func (b *bench) applied(files map[string]string) int {
	b.t.Helper()
	id := b.gen(files)
	if err := b.r.Activate(b.t.Context(), id); err != nil {
		b.t.Fatal(err)
	}
	return id
}

// Both start with the settings file, are told of a changed one, go on undisturbed through an apply that leaves them
// alone, start anew, both of them, when one ended, and stop before the file goes.
func TestPfBlockerNGLifecycle(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(one)
	step := func(what string, files map[string]string, want string) {
		t.Helper()
		id := b.applied(files)
		if got := f.took(); got != want {
			t.Fatalf("%s: %q, not %q", what, got, want)
		}
		if err := b.r.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	step("the first list", withSettings("A"), "restart "+bothUnits+" with the file; GetVersion A; SettingsChanged A")
	if !slices.Contains(b.net.chowns, pfblockerng.SettingsFile+" 0:195") && !slices.ContainsFunc(b.net.chowns, func(c string) bool {
		return strings.HasPrefix(c, "/run/pfblockerng/") && strings.HasSuffix(c, " 0:195")
	}) {
		t.Errorf("the file is not for Core's group: %q", b.net.chowns)
	}
	if info, err := os.Stat(b.net.root + pfblockerng.SettingsFile); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v %v", info, err)
	}
	same := withSettings("A")
	same["50-andaru-eth0.network"] = uplinkStatic
	step("another change", same, "")
	step("a changed list", withSettings("B"), "GetVersion B; SettingsChanged B")
	f.mu.Lock()
	f.outpost = false
	f.mu.Unlock()
	step("after the Outpost ended", withSettings("B"), "restart "+bothUnits+" with the file; GetVersion B; SettingsChanged B")
	f.mu.Lock()
	f.server.Close()
	f.server = nil
	f.mu.Unlock()
	step("after Core ended", withSettings("B"), "restart "+bothUnits+" with the file; GetVersion B; SettingsChanged B")
	step("no list", one, "stop "+coreUnit+" "+OutpostUnit+" with the file")
	if b.exists(pfblockerng.SettingsFile[1:]) {
		t.Fatal("the file stayed")
	}
	step("still none", one, "")
}

// The hooks are root's files that Core's group reads, beside the settings. A hook changed alone tells Core nothing: it reads
// the file at the Update. One that is gone is removed, and a rollback puts the one before back.
func TestPfBlockerNGHooks(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(one)
	hook := pfblockerng.HookDir + "/hook_post_" + strings.Repeat("a", 64) + ".star" // the longest name
	with := func(settings, content string) map[string]string {
		files := withSettings(settings)
		if content != "" {
			files[hook] = content
		}
		return files
	}
	id := b.applied(with("A", "one"))
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(b.net.root + hook); err != nil || info.Mode().Perm() != 0o640 || !slices.ContainsFunc(b.net.chowns, func(c string) bool {
		return strings.HasPrefix(c, pfblockerng.HookDir+"/") && strings.HasSuffix(c, " 0:195") // its temporary name
	}) {
		t.Fatalf("%v %v %q", info, err, b.net.chowns)
	}
	if info, err := os.Stat(b.net.root + pfblockerng.HookDir); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("the hooks' folder: %v %v", info, err) // Core's user reads it
	}
	f.took()
	text := func(path string) string { raw, _ := os.ReadFile(path); return string(raw) }
	id = b.applied(with("A", "two"))
	if got, content := f.took(), text(b.net.root+hook); got != "" || content != "two" {
		t.Fatalf("a changed hook: %q %q", got, content)
	}
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	if content := text(b.net.root + hook); content != "one" {
		t.Fatalf("rolled back: %q", content)
	}
	if err := b.r.Confirm(t.Context(), b.applied(with("A", ""))); err != nil {
		t.Fatal(err)
	}
	if b.exists(hook[1:]) {
		t.Fatal("a hook that is gone stayed")
	}
}

// A rollback takes Core back to the settings before, or stops it when there were none.
func TestPfBlockerNGRollback(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(one)
	id := b.applied(withSettings("A"))
	f.took()
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	if got := f.took(); got != "stop "+coreUnit+" "+OutpostUnit+" with the file" || b.exists(pfblockerng.SettingsFile[1:]) {
		t.Fatalf("to none: %q", got)
	}
	if err := b.r.Confirm(t.Context(), b.applied(withSettings("A"))); err != nil {
		t.Fatal(err)
	}
	id = b.applied(withSettings("B"))
	f.took()
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	if got := f.took(); got != "GetVersion A; SettingsChanged A" {
		t.Fatalf("to the ones before: %q", got)
	}
}

// An apply whose Core does not start, or does not take its settings, fails; what ran before runs again.
func TestPfBlockerNGFails(t *testing.T) {
	for name, c := range map[string]struct {
		breaks func(*fakePfBlockerNG)
		want   string
	}{
		"no answer":     {func(f *fakePfBlockerNG) { f.dead = coreUnit }, "Core is not answering"},
		"only refusals": {func(f *fakePfBlockerNG) { f.refuses = "GetVersion" }, "Core is not answering: unavailable"},
		"not taken":     {func(f *fakePfBlockerNG) { f.refuses = "SettingsChanged" }, "does not take its settings: unavailable"},
		"no job socket": {func(f *fakePfBlockerNG) { f.dead = OutpostUnit }, "Outpost is not ready"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.r.VerifyWait = b.r.Poll
			f := newFakePfBlockerNG(b)
			b.live(one)
			c.breaks(f)
			err := b.r.Activate(t.Context(), b.gen(withSettings("A")))
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "s3cret") {
				t.Fatalf("%v", err)
			}
			if f.outpost || f.server != nil || b.exists(pfblockerng.SettingsFile[1:]) {
				t.Fatal("what failed still runs")
			}
		})
	}
}

// What ran before comes back also when pfBlockerNG has a fault, after a rollback and after an apply that failed.
func TestPfBlockerNGFailsInARestore(t *testing.T) {
	const settings = `{"revision":7,"projections":{}}`
	for name, breaks := range map[string]func(*fakePfBlockerNG){
		"no answer": func(f *fakePfBlockerNG) { f.dead = coreUnit; f.end() },
		"not taken": func(f *fakePfBlockerNG) { f.refuses = "SettingsChanged" },
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.r.VerifyWait = b.r.Poll
			f := newFakePfBlockerNG(b)
			b.live(one)
			before := b.applied(withSettings(settings))
			if err := b.r.Confirm(t.Context(), before); err != nil {
				t.Fatal(err)
			}
			// pfBlockerNG's steps end before the restore's time does, which the add-ons' check needs too.
			var restore, own time.Time
			run := b.r.Run
			b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if slices.Contains(args, coreUnit) {
					own, _ = ctx.Deadline()
				} else if slices.Contains(args, "reload") {
					restore, _ = ctx.Deadline()
				}
				return run(ctx, name, args...)
			}
			restored := func(what string) {
				t.Helper()
				if own.IsZero() || !own.Before(restore) {
					t.Fatalf("%s: pfBlockerNG has until %v, the restore until %v", what, own, restore)
				}
				p, err := readPointers(b.r.dir())
				if err != nil || p.Pending != nil || !is(p.Live, before) {
					t.Fatalf("%s: %+v %v", what, p, err)
				}
				for name, want := range withSettings(settings) {
					if !strings.HasPrefix(name, "/") {
						name = "/run/systemd/network/" + name
					}
					if got, err := os.ReadFile(b.net.root + name); err != nil || string(got) != want {
						t.Fatalf("%s: %s is %q, %v", what, name, got, err)
					}
				}
			}
			other := withSettings(settings)
			other["50-andaru-eth0.network"] = uplinkStatic
			id := b.applied(other)
			f.mu.Lock()
			breaks(f)
			f.mu.Unlock()
			if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
				t.Fatal(err)
			}
			restored("a rollback")
			if err := b.r.Activate(t.Context(), b.gen(withSettings(`{"revision":8,"projections":{}}`))); err == nil {
				t.Fatal("an apply that pfBlockerNG does not take went through")
			}
			restored("an apply that failed")
		})
	}
}

// A rollback to a generation without a list goes on also when both units do not stop.
func TestPfBlockerNGStopFailsInARestore(t *testing.T) {
	b := newBench(t)
	newFakePfBlockerNG(b)
	b.live(one)
	id := b.applied(withSettings("A"))
	run := b.r.Run
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if slices.Equal(args, []string{"stop", coreUnit, OutpostUnit}) {
			return nil, errors.New("timed out")
		}
		return run(ctx, name, args...)
	}
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	if b.exists(pfblockerng.SettingsFile[1:]) {
		t.Fatal("the settings file stayed")
	}
	b.wantDisk(one)
}

// Boot places the file and leaves the start to systemd.
func TestPfBlockerNGBoot(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(withSettings("A"))
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.took(); got != "" || !b.exists(pfblockerng.SettingsFile[1:]) {
		t.Fatalf("%q", got)
	}
}

// The settings file gets its token once the generation that has it is confirmed, never before. A rollback, a boot and an
// apply that changes the settings place it without one again; another apply leaves the file and Core alone.
func TestFollowLists(t *testing.T) {
	const first, second, third = `{"revision":7,"projections":{}}`, `{"revision":8,"projections":{}}`, `{"revision":9,"projections":{}}`
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(one)
	state := func() pfblockerng.FileState {
		t.Helper()
		raw, err := os.ReadFile(b.net.root + pfblockerng.SettingsFile)
		if err != nil {
			t.Fatal(err)
		}
		s, err := pfblockerng.ReadFile(raw)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	follow := func(what string, id int, revision uint64, token string) {
		t.Helper()
		if err := b.r.FollowLists(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if got := state(); got != (pfblockerng.FileState{Revision: revision, Token: token}) {
			t.Fatalf("%s: %+v", what, got)
		}
	}
	if err := b.r.FollowLists(t.Context(), 1); err != nil || b.exists(pfblockerng.SettingsFile[1:]) {
		t.Fatalf("no list is on: %v", err)
	}
	was := b.applied(withSettings(first))
	follow("not confirmed", was, 7, "")
	if err := b.r.Confirm(t.Context(), was); err != nil {
		t.Fatal(err)
	}
	follow("another generation", was-1, 7, "")
	b.net.chowns = nil
	follow("confirmed", was, 7, "7")
	if info, err := os.Stat(b.net.root + pfblockerng.SettingsFile); err != nil || info.Mode().Perm() != 0o640 || len(b.net.chowns) != 1 || !strings.Contains(b.net.chowns[0], " 0:") {
		t.Fatalf("not for Core's group alone: %v %v %q", info, err, b.net.chowns)
	}
	follow("again", was, 7, "7")
	other := withSettings(first)
	other["50-andaru-eth0.network"] = uplinkStatic
	f.took()
	was = b.applied(other)
	if got := state(); got.Token != "7" || f.took() != "" {
		t.Fatalf("another change was not kept from the lists: %+v", got)
	}
	if err := b.r.Confirm(t.Context(), was); err != nil {
		t.Fatal(err)
	}
	later := b.applied(withSettings(third))
	if err := b.r.Confirm(t.Context(), later); err != nil {
		t.Fatal(err)
	}
	follow("one confirmed earlier, with settings of its own", was, 9, "")
	follow("the one that runs", later, 9, "9")
	now := b.applied(withSettings(second))
	follow("the next one, not confirmed", now, 8, "")
	follow("the one before, while the next one is not confirmed", later, 8, "")
	if err := b.r.Rollback(t.Context(), now, "requested"); err != nil {
		t.Fatal(err)
	}
	if got := state(); got.Token != "" {
		t.Fatalf("rolled back: %+v", got)
	}
	follow("rolled back", later, 9, "9")
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := state(); got.Token != "" {
		t.Fatalf("booted: %+v", got)
	}
	follow("after a boot", later, 9, "9")
}
