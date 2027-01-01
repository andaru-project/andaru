package generation

import (
	"bytes"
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
	invalid bool   // that error is that the settings are not valid
	once    bool   // it answers so once
	hangs   string // the method Core never answers
	// dead are the units that start and never listen.
	dead string
	// told counts the changes that pfB-DNS was told of. dns are its next states, the last of which stays; without one it
	// serves by what it was told.
	told int
	dns  []dnsState
}

// dnsState is a state of pfB-DNS: how many of the changes it was told of it does not follow yet, and the listeners it has not, of
// loopback's and the two that withDNS has.
type dnsState struct {
	state   pfblockerng.DNSState
	behind  int
	refused []string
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
			named := args[1:]
			f.end(named...)
			if args[0] == "restart" {
				f.start(named...)
			}
			return nil, nil
		}
		return nil, errors.New("unexpected: " + strings.Join(args, " "))
	}
	b.t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.end(coreUnit, OutpostUnit)
	})
	return f
}

func (f *fakePfBlockerNG) end(units ...string) {
	if slices.Contains(units, coreUnit) && f.server != nil {
		f.server.Close()
		f.server = nil
	}
	if slices.Contains(units, OutpostUnit) {
		f.outpost = false
		writeFile(f.b.t, f.b.net.root+"/proc/net/unix", connected)
	}
}

func (f *fakePfBlockerNG) start(units ...string) {
	root := f.b.net.root
	if slices.Contains(units, OutpostUnit) {
		f.outpost = true
		if f.dead != OutpostUnit {
			writeFile(f.b.t, root+"/proc/net/unix", connected+listens)
		}
	}
	if !slices.Contains(units, coreUnit) {
		return
	}
	f.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, _ := os.ReadFile(root + pfblockerng.SettingsFile)
		method := strings.TrimPrefix(r.URL.Path, "/v1/")
		f.mu.Lock()
		defer f.mu.Unlock()
		shown := string(content)
		if state, err := pfblockerng.ReadFile(content); err == nil && state.ServesDNS {
			shown = "with DNS"
		}
		f.calls = append(f.calls, method+" "+shown)
		if method == f.hangs {
			_, _ = io.Copy(io.Discard, r.Body) // only then does the server see that the client is gone
			<-r.Context().Done()
			return
		}
		if method == f.refuses {
			status, code := http.StatusServiceUnavailable, "unavailable"
			if f.invalid {
				status, code = http.StatusBadRequest, "invalid_argument"
			}
			if f.once {
				f.refuses = ""
			}
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": "a s3cret"}})
			return
		}
		answer := map[string]any{}
		switch method {
		case "SettingsChanged":
			f.told++
			answer = map[string]any{"dnsInstance": "one", "dnsGeneration": f.told}
		case "GetDNSStatus":
			now := dnsState{state: pfblockerng.DNSServing}
			if len(f.dns) > 0 {
				now = f.dns[0]
			}
			if len(f.dns) > 1 {
				f.dns = f.dns[1:]
			}
			var listeners []map[string]string
			for _, a := range []string{"127.0.0.1", "::1", dnsOn, dnsElsewhere} {
				listeners = append(listeners, map[string]string{"address": net.JoinHostPort(a, "53"), "state": map[bool]string{true: "refused", false: "listening"}[slices.Contains(now.refused, a)]})
			}
			answer = map[string]any{"instance": "one", "generation": f.told - now.behind, "outcome": map[string]any{"state": now.state}, "status": map[string]any{"listeners": listeners}}
		}
		_ = json.NewEncoder(w).Encode(answer)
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
// alone, start anew when they ended, each by itself, and stop before the file goes.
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
	step("after the Outpost ended", withSettings("B"), "restart "+OutpostUnit+" with the file; GetVersion B; SettingsChanged B")
	f.mu.Lock()
	f.server.Close()
	f.server = nil
	f.mu.Unlock()
	step("after Core ended", withSettings("B"), "restart "+coreUnit+" with the file; GetVersion B; SettingsChanged B")
	step("no list", one, "stop "+coreUnit+" "+OutpostUnit+" with the file")
	if b.exists(pfblockerng.SettingsFile[1:]) {
		t.Fatal("the file stayed")
	}
	step("still none", one, "")
}

func TestPfBlockerNGUnchangedInputsKeepTheirPlacement(t *testing.T) {
	r := Realizer{Root: t.TempDir(), Chown: os.Chown}
	settings := placed{path: pfblockerng.SettingsFile, mode: 0o640, uid: os.Geteuid(), gid: os.Getegid(), data: []byte("settings")}
	hook := settings
	hook.path, hook.data = pfblockerng.HookDir+"/hook_pre_test.star", []byte("hook")
	target := []placed{settings, hook}
	if err := r.place(nil, target); err != nil {
		t.Fatal(err)
	}
	held, err := r.held(target)
	if err != nil {
		t.Fatal(err)
	}
	stat := func(name string) os.FileInfo {
		t.Helper()
		info, err := os.Stat(r.Root + name)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	settingsBefore, hookBefore := stat(settings.path), stat(hook.path)
	hooksBefore := stat(pfblockerng.HookDir)
	network := placed{path: "/run/systemd/network/50-andaru-eth0.network", mode: 0o644, uid: -1, gid: -1, data: []byte("changed network")}
	if err := r.place(held, append(target, network)); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(settingsBefore, stat(settings.path)) || !os.SameFile(hookBefore, stat(hook.path)) || !hooksBefore.ModTime().Equal(stat(pfblockerng.HookDir).ModTime()) {
		t.Fatal("an unrelated network change replaced the settings or hook")
	}
	if err := os.Chmod(r.Root+settings.path, 0o600); err != nil {
		t.Fatal(err)
	}
	held, err = r.held(target)
	if err != nil {
		t.Fatal(err)
	}
	hook.data = []byte("changed hook")
	if err := r.place(held, []placed{settings, hook}); err != nil {
		t.Fatal(err)
	}
	if stat(settings.path).Mode().Perm() != settings.mode || os.SameFile(hookBefore, stat(hook.path)) {
		t.Fatal("a wrong mode was not repaired or a changed hook was not replaced")
	}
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
		"not valid":     {func(f *fakePfBlockerNG) { f.refuses, f.invalid = "SettingsChanged", true }, "does not take its settings: invalid_argument"},
		"no job socket": {func(f *fakePfBlockerNG) { f.dead = OutpostUnit }, "Outpost is not ready"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.r.VerifyWait = 10 * b.r.Poll
			f := newFakePfBlockerNG(b)
			b.live(one)
			c.breaks(f)
			err := b.r.Activate(t.Context(), b.gen(withSettings("A")))
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "s3cret") {
				t.Fatalf("%v", err)
			}
			if asked := strings.Count(f.took(), "SettingsChanged"); f.invalid && asked != 1 {
				t.Errorf("asked %d times to take what is not valid", asked)
			}
			if f.outpost || f.server != nil || b.exists(pfblockerng.SettingsFile[1:]) {
				t.Fatal("what failed still runs")
			}
		})
	}
}

// A Core that cannot read its settings just then is told of them again.
func TestPfBlockerNGRefusesOnce(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(one)
	f.refuses, f.once = "SettingsChanged", true
	b.applied(withSettings("A"))
	if got := strings.Count(f.took(), "SettingsChanged"); got != 2 {
		t.Fatalf("told %d times", got)
	}
}

// What ran before comes back also when pfBlockerNG has a fault, after a rollback and after an apply that failed.
func TestPfBlockerNGFailsInARestore(t *testing.T) {
	const settings = `{"revision":7,"projections":{}}`
	for name, breaks := range map[string]func(*fakePfBlockerNG){
		"no answer": func(f *fakePfBlockerNG) { f.dead = coreUnit; f.end(coreUnit, OutpostUnit) },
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

// The addresses that withDNS serves DNS on: the box has the first, and never the second.
const (
	dnsOn        = "192.0.2.1"
	dnsElsewhere = "203.0.113.7"
)

// withDNS are the files of a box in recursive mode, where pfB-DNS answers DNS and Unbound resolves for it.
func withDNS() map[string]string {
	content, _ := pfblockerng.ForDNS().File(nil, pfblockerng.DNSRecursive)
	files := withSettings(content)
	files["50-andaru-eth0.network"], files[unboundFile] = uplinkStatic, "server:\n\tinterface: 127.0.0.1@10053\n"
	files[pfblockerng.PlatformFile] = string(pfblockerng.Platform{Listen: [][]string{{dnsOn, dnsElsewhere}}, Domain: "lan"}.Document())
	return files
}

// withForwarding are the files of a box in forward mode, where pfB-DNS asks the upstream servers and Unbound does not run.
func withForwarding() map[string]string {
	content, _ := pfblockerng.ForDNS().File(nil, pfblockerng.DNSForward)
	files := withSettings(content)
	files["50-andaru-eth0.network"] = uplinkStatic
	files[pfblockerng.PlatformFile] = string(pfblockerng.Platform{Listen: [][]string{{dnsOn, dnsElsewhere}}, Domain: "lan", Upstreams: []pfblockerng.Upstream{{Address: "192.0.2.53:53"}}}.Document())
	return files
}

// An apply waits until pfB-DNS follows the settings and serves on the addresses that the box has, also when only those change.
func TestPfBlockerNGServesDNS(t *testing.T) {
	const asked, told = "GetDNSStatus with DNS", "SettingsChanged with DNS"
	serving, noLAN := dnsState{state: pfblockerng.DNSServing}, dnsState{state: pfblockerng.DNSServing, refused: []string{dnsOn, dnsElsewhere}}
	for name, c := range map[string]struct {
		states []dnsState
		// wait are the calls once Core was told, and address what the kernel says of dnsOn.
		wait    []string
		address string
		fails   string
	}{
		"at once":            {nil, []string{asked, asked}, "", ""},
		"once it started":    {[]dnsState{{state: pfblockerng.DNSStarting}, serving}, []string{asked, asked, asked}, "", ""},
		"once it follows":    {[]dnsState{{state: pfblockerng.DNSServing, behind: 1}, serving}, []string{asked, asked, asked}, "", ""},
		"once told again":    {[]dnsState{{state: pfblockerng.DNSFailed}, serving}, []string{asked, told, asked, asked}, "", ""},
		"once it listens":    {[]dnsState{noLAN, noLAN, serving}, []string{asked, asked, told, asked}, "", ""},
		"of another box":     {[]dnsState{{state: pfblockerng.DNSServing, refused: []string{dnsElsewhere}}}, []string{asked, asked}, "", ""},
		"tentative":          {[]dnsState{noLAN}, []string{asked, asked}, `"tentative":true`, ""},
		"another host's":     {[]dnsState{noLAN}, []string{asked, asked}, `"dadfailed":true`, ""},
		"never by a failure": {[]dnsState{{state: pfblockerng.DNSFailed}}, nil, "", "it did not start"},
		"never on LAN":       {[]dnsState{noLAN}, nil, "", "does not serve on " + dnsOn},
		"never on loopback":  {[]dnsState{{state: pfblockerng.DNSServing, refused: []string{"::1"}}}, nil, "", "does not serve on ::1"},
		"never this one":     {[]dnsState{{state: pfblockerng.DNSServing, behind: 1}}, nil, "", "does not follow its settings yet"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			f := newFakePfBlockerNG(b)
			run := b.r.Run
			b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				out, err := run(ctx, name, args...)
				if slices.Equal(args, []string{"-d", "-j", "address", "show"}) {
					out = append([]byte(`[{"ifindex":1,"ifname":"lo","link_type":"loopback","operstate":"UNKNOWN","mtu":65536,"flags":["UP"],"address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"},{"family":"inet6","local":"::1","prefixlen":128,"scope":"host"}]},`), out[1:]...)
				}
				if c.address != "" {
					out = bytes.ReplaceAll(out, []byte(`"local":"`+dnsOn+`"`), []byte(c.address+`,"local":"`+dnsOn+`"`))
				}
				return out, err
			}
			if c.fails != "" {
				b.live(map[string]string{"50-andaru-eth0.network": uplinkStatic})
				f.dns = c.states
				b.r.VerifyWait = b.r.Poll
				if err := b.r.Activate(t.Context(), b.gen(withDNS())); err == nil || !strings.Contains(err.Error(), c.fails) {
					t.Fatalf("%v", err)
				}
				if f.outpost || f.server != nil || b.exists(pfblockerng.SettingsFile[1:]) {
					t.Fatal("what failed still runs")
				}
				return
			}
			before := withDNS()
			before[pfblockerng.PlatformFile] = string(pfblockerng.Platform{Listen: [][]string{{dnsElsewhere}}, Domain: "lan"}.Document())
			b.live(before)
			f.mu.Lock()
			f.start(coreUnit, OutpostUnit)
			f.dns = c.states
			f.mu.Unlock()
			b.applied(withDNS())
			if got, want := f.took(), strings.Join(append([]string{"GetVersion with DNS", told}, c.wait...), "; "); got != want {
				t.Fatalf("%q, not %q", got, want)
			}
		})
	}
}

// A restore goes on without a Core that does not take its settings. The address sync tells it again, as nothing else does
// without a list.
func TestSyncTellsPfBDNSItsSettings(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(withDNS())
	f.mu.Lock()
	f.start(coreUnit, OutpostUnit)
	f.mu.Unlock()
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.took(); got != "SettingsChanged with DNS" {
		t.Fatalf("%q", got)
	}
}

// A Core that refuses its settings still hears of the platform.
func TestSyncTellsARefusingCoreOfThePlatform(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(withDNS())
	f.runs(true)
	f.refuse("SettingsChanged")
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.took(); got != "SettingsChanged with DNS; PlatformChanged with DNS" {
		t.Fatalf("%q", got)
	}
}

// Core serves before the later services are gone on to, in an apply and in a restore: one of them that fails, or takes all the
// time a restore has, leaves the box its DNS.
func TestPfBlockerNGOrder(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(withDNS())
	f.runs(true)
	run := b.r.Run
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if slices.Contains(args, syslogs[0].unit) && args[0] != "is-active" {
			f.mu.Lock()
			f.calls = append(f.calls, "a later service")
			f.mu.Unlock()
		}
		return run(ctx, name, args...)
	}
	inOrder := func(what string) {
		t.Helper()
		if got := f.took(); !strings.HasPrefix(got, "GetVersion with DNS; SettingsChanged with DNS; GetDNSStatus with DNS; a later service") {
			t.Fatalf("%s: %q", what, got)
		}
	}
	other := withDNS()
	other[syslogs[0].conf] = "x"
	id := b.applied(other)
	inOrder("an apply")
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	inOrder("a restore")
}

// Core leaves port 53 before Unbound takes it, in an apply and in a rollback, and takes it after Unbound left it.
func TestPfBlockerNGLeavesDNSToUnbound(t *testing.T) {
	forward := func(settings string) map[string]string {
		files := map[string]string{"50-andaru-eth0.network": uplinkStatic, unboundFile: "server:\n\tinterface: 127.0.0.1\n"}
		if settings != "" {
			files[pfblockerng.SettingsFile] = settings
		}
		return files
	}
	for name, settings := range map[string]string{"with lists": "A", "without": ""} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			f := newFakePfBlockerNG(b)
			b.live(forward(""))
			run := b.r.Run
			b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if slices.Equal(args, []string{"restart", unboundUnit}) {
					f.mu.Lock()
					f.calls = append(f.calls, "restart Unbound")
					f.mu.Unlock()
				}
				return run(ctx, name, args...)
			}
			const stops, serves = "stop " + coreUnit + " " + OutpostUnit + " with the file; restart Unbound",
				"restart Unbound; restart " + bothUnits + " with the file; GetVersion with DNS; SettingsChanged with DNS; GetDNSStatus with DNS"
			forwards := stops
			if settings != "" {
				forwards += "; restart " + bothUnits + " with the file; GetVersion A; SettingsChanged A"
			}
			took := func(what, want string) {
				t.Helper()
				if got := f.took(); got != want {
					t.Fatalf("%s: %q, not %q", what, got, want)
				}
			}
			if err := b.r.Confirm(t.Context(), b.applied(withDNS())); err != nil {
				t.Fatal(err)
			}
			took("to pfB-DNS", serves+"; GetDNSStatus with DNS") // the second is the check of the whole apply
			id := b.applied(forward(settings))
			took("to Unbound", forwards)
			if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
				t.Fatal(err)
			}
			if settings != "" { // Core runs, for the lists
				took("rolled back to pfB-DNS", strings.Replace(serves, "restart "+bothUnits+" with the file; ", "", 1))
			} else {
				took("rolled back to pfB-DNS", serves)
			}
			if err := b.r.Confirm(t.Context(), b.applied(forward(settings))); err != nil {
				t.Fatal(err)
			}
			f.took()
			other := forward(settings)
			other["50-andaru-eth0.network"] = uplinkDHCP
			if err := b.r.Confirm(t.Context(), b.applied(other)); err != nil {
				t.Fatal(err)
			}
			took("another change", "") // no Update is interrupted
			id = b.applied(withDNS())
			f.took()
			if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
				t.Fatal(err)
			}
			took("rolled back to Unbound", forwards)
		})
	}
}

// pfB-DNS forwards without Unbound, which stops before Core has the port, and takes it back once Core left it when a generation
// where it forwarded itself is restored. Between the modes of pfB-DNS Core goes on.
func TestPfBlockerNGForwards(t *testing.T) {
	const (
		stops, starts, told = "restart Unbound without settings", "restart Unbound", "GetVersion with DNS; SettingsChanged with DNS; GetDNSStatus with DNS"
		start               = "restart " + bothUnits + " with the file; "
	)
	byUnbound := map[string]string{"50-andaru-eth0.network": uplinkStatic, unboundFile: "server:\n\tinterface: 127.0.0.1\n"}
	for name, c := range map[string]struct {
		before, after     map[string]string
		applied, restored string
	}{
		"after Unbound did":    {byUnbound, withForwarding(), stops + "; " + start + told, "stop " + coreUnit + " " + OutpostUnit + " with the file; " + starts},
		"after recursive mode": {withDNS(), withForwarding(), stops + "; " + told, starts + "; " + told},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			f := newFakePfBlockerNG(b)
			b.live(c.before)
			f.runs(len(c.before[pfblockerng.SettingsFile]) > 0)
			run := b.r.Run
			b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if slices.Equal(args, []string{"restart", unboundUnit}) {
					call := starts
					if !b.exists(unboundFile[1:]) { // its unit does not start then
						call = stops
					}
					f.mu.Lock()
					f.calls = append(f.calls, call)
					f.mu.Unlock()
				}
				return run(ctx, name, args...)
			}
			id := b.applied(c.after)
			if got, want := f.took(), c.applied+"; GetDNSStatus with DNS"; got != want { // the last is the check of the whole apply
				t.Errorf("applied: %q, not %q", got, want)
			}
			if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
				t.Fatal(err)
			}
			if got := f.took(); got != c.restored {
				t.Errorf("rolled back: %q, not %q", got, c.restored)
			}
		})
	}
}

// Without a DNS service Unbound does not start, so Core, which the lists still need, goes on and only hears of it.
func TestPfBlockerNGOutlivesTheDNSService(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(withDNS())
	f.runs(true)
	without := withSettings("A")
	without["50-andaru-eth0.network"] = uplinkStatic
	b.applied(without)
	if got := f.took(); got != "GetVersion A; SettingsChanged A" {
		t.Fatalf("%q", got)
	}
}

// Who has the port that Unbound takes behind pfB-DNS leaves it first, in an apply and in a rollback: the way out that the user
// is told of when an apply is refused for that port.
func TestUnboundPortChangesHands(t *testing.T) {
	const (
		socket = "/run/systemd/system/andaru-addon-proxy.socket"
		wg     = "50-andaru-wg0.netdev"
	)
	listens := func(set map[string]string, path, port string) map[string]string {
		set["50-andaru-eth0.network"] = uplinkStatic
		switch path {
		case sshConf:
			set[path] = "Port " + port + "\n"
		case socket:
			set[path] = "[Socket]\nListenStream=[::]:" + port + "\n" // alone: its service would need a host user
		default:
			set[path] = "[NetDev]\nName=wg0\nKind=wireguard\n\n[WireGuard]\nListenPort=" + port + "\n"
		}
		return set
	}
	for name, c := range map[string]struct {
		path, port string
		// The units stopped for the one that takes the port, before Unbound starts and before the network's files are read.
		apply, rollback string
	}{
		"SSH":          {sshConf, "10053", sshUnit, unboundUnit},
		"an add-on":    {socket, "10053", "andaru-addon-proxy.service", unboundUnit},
		"WireGuard":    {wg, "10053", "", unboundUnit},
		"another port": {sshConf, "22", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			newFakePfBlockerNG(b)
			b.live(listens(map[string]string{unboundFile: "server:\n\tinterface: 127.0.0.1\n"}, c.path, c.port))
			first := func(what, unit string) {
				t.Helper()
				reload := slices.Index(b.net.argv, "networkctl reload")
				for _, u := range []string{sshUnit, "andaru-addon-proxy.service", unboundUnit} {
					at := slices.Index(b.net.argv, "systemctl stop "+u)
					if stopped := at >= 0 && at < reload; reload < 0 || stopped != (u == unit) {
						t.Errorf("%s: %s stopped first: %v, %q", what, u, stopped, b.net.argv)
					}
				}
			}
			b.net.argv = nil
			id := b.applied(listens(withDNS(), c.path, "2222"))
			first("the apply", c.apply)
			b.net.argv = nil
			if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
				t.Fatal(err)
			}
			first("the rollback", c.rollback)
		})
	}
}

// Which file Core was last told of is known only while the box holds what the generations say: a recovery, which holds files
// without a digest, stops Core whatever file is placed.
func TestPfBlockerNGStopsForUnboundInARecovery(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(withSettings("A"))
	to := []placed{{path: unboundFile}, {path: pfblockerng.SettingsFile, data: []byte("A")}}
	for _, c := range []struct {
		held placed
		want string
	}{
		{to[1], ""},
		{placed{path: pfblockerng.SettingsFile}, "stop " + coreUnit + " " + OutpostUnit + " with the file"},
	} {
		if err := b.r.stopPfBlockerNG(t.Context(), []placed{c.held}, to); err != nil {
			t.Fatal(err)
		}
		if got := f.took(); got != c.want {
			t.Errorf("held %+v: %q, not %q", c.held, got, c.want)
		}
	}
	// Without pfB-DNS nobody asks Core what it does: it may never say.
	if err := b.r.dnsServes(t.Context(), append(to, placed{path: pfblockerng.PlatformFile, data: []byte(withDNS()[pfblockerng.PlatformFile])})); err != nil {
		t.Error(err)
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
