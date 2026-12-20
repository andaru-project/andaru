package generation

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// fakePfBlockerNG is systemd's view of Core and its Outpost, and the two: each answers on its socket while it runs, and
// Core says on "asked" what it was asked and which settings file was there then.
type fakePfBlockerNG struct {
	b    *bench
	mu   sync.Mutex
	stop []func()
	pid  int
	// starts counts the starts: each has process ids of its own.
	starts int
	calls  []string
	// refuses is the method Core answers with an error, and dead says that Core starts and never answers.
	refuses string
	dead    bool
}

func newFakePfBlockerNG(b *bench) *fakePfBlockerNG {
	f := &fakePfBlockerNG{b: b}
	root := b.net.root
	for _, program := range []string{coreProgram, outpostProgram} {
		writeFile(b.t, root+program, program)
	}
	writeFile(b.t, root+"/etc/group", "root:x:0:\npfb-core:x:195:\n")
	run := b.r.Run
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if i := slices.IndexFunc(args, func(a string) bool { return a == coreUnit || a == outpostUnit }); i < 0 {
			return run(ctx, name, args...)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch args[0] {
		case "show":
			if f.pid == 0 {
				return []byte("0\n"), nil
			}
			return []byte(itoa(f.pid+map[string]int{coreUnit: 0, outpostUnit: 1}[args[len(args)-1]]) + "\n"), nil
		case "stop", "restart":
			_, err := os.Stat(root + pfblockerng.SettingsFile)
			f.calls = append(f.calls, args[0]+map[bool]string{true: " with the file", false: " without it"}[err == nil])
			f.end()
			if args[0] == "restart" {
				f.start()
			}
			return nil, nil
		}
		return nil, errors.New("unexpected: " + strings.Join(args, " "))
	}
	b.t.Cleanup(f.end)
	return f
}

func (f *fakePfBlockerNG) end() {
	for _, stop := range f.stop {
		stop()
	}
	f.stop, f.pid = nil, 0
}

func (f *fakePfBlockerNG) start() {
	t, root := f.b.t, f.b.net.root
	f.starts++
	f.pid = 10 * f.starts
	for i, program := range []string{coreProgram, outpostProgram} {
		exe := filepath.Join(root, "proc", itoa(f.pid+i), "exe")
		if err := errors.Join(os.MkdirAll(filepath.Dir(exe), 0o755), os.Link(root+program, exe)); err != nil {
			t.Error(err)
		}
	}
	listen := func(network, path string) net.Listener {
		if err := os.MkdirAll(filepath.Dir(root+path), 0o755); err != nil {
			t.Error(err)
		}
		l, err := net.Listen(network, root+path)
		if err != nil {
			t.Error(err)
			return nil
		}
		f.stop = append(f.stop, func() { l.Close() })
		return l
	}
	listen("unixpacket", outpostSocket)
	if f.dead {
		return
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, _ := os.ReadFile(root + pfblockerng.SettingsFile)
		method := strings.TrimPrefix(r.URL.Path, "/v1/")
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, method+" "+string(content))
		if method == f.refuses {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "unavailable", "message": "a s3cret"}})
			return
		}
		_, _ = w.Write([]byte("{}"))
	})}
	if l := listen("unix", coreSocket); l != nil {
		go server.Serve(l)
		f.stop = append(f.stop, func() { server.Close() })
	}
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
// alone, start anew when they ended or their program changed, and stop before the file goes.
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
	step("the first list", withSettings("A"), "restart with the file; GetVersion A; SettingsChanged A")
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
	f.end()
	f.mu.Unlock()
	step("after they ended", withSettings("B"), "restart with the file; GetVersion B; SettingsChanged B")
	if err := os.Remove(b.net.root + outpostProgram); err != nil {
		t.Fatal(err)
	}
	writeFile(t, b.net.root+outpostProgram, "newer")
	step("a new program", withSettings("B"), "restart with the file; GetVersion B; SettingsChanged B")
	step("no list", one, "stop with the file")
	if b.exists(pfblockerng.SettingsFile[1:]) {
		t.Fatal("the file stayed")
	}
	step("still none", one, "")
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
	if got := f.took(); got != "stop with the file" || b.exists(pfblockerng.SettingsFile[1:]) {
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
		"no answer": {func(f *fakePfBlockerNG) { f.dead = true }, "Core is not answering"},
		"refused":   {func(f *fakePfBlockerNG) { f.refuses = "SettingsChanged" }, "does not take its settings: unavailable"},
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
			if f.pid != 0 || b.exists(pfblockerng.SettingsFile[1:]) {
				t.Fatal("what failed still runs")
			}
		})
	}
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
