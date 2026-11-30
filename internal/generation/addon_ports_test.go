package generation

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	portsSocket   = "/run/systemd/system/andaru-addon-proxy.socket"
	portsSocketIf = "/run/systemd/system/andaru-addon-proxy@"
	portsDropIn   = "/run/systemd/system/sys-subsystem-net-devices-%s.device.d/andaru-addon-proxy.conf"
)

// portsGeneration is the rootless add-on with a socket unit for addresses and one for the interface dev.
func portsGeneration(t *testing.T, dir, version, port, dev string) int {
	t.Helper()
	m, files := rootlessAddonFiles(version, "A="+version+"\n")
	files[portsSocket] = []byte("[Socket]\nListenStream=203.0.113.5:" + port + "\nFreeBind=yes\n")
	files[portsSocketIf+dev+".socket"] = []byte("[Socket]\nListenStream=[::]:9443\nBindToDevice=" + dev + "\n")
	files[strings.Replace(portsDropIn, "%s", dev, 1)] = []byte("[Unit]\nWants=andaru-addon-proxy.service\n")
	m.Files = nil
	for _, path := range slices.Sorted(func(yield func(string) bool) {
		for p := range files {
			if !yield(p) {
				return
			}
		}
	}) {
		m.Files = append(m.Files, FileEntry{Path: path, Mode: modeFor(path)})
	}
	id, err := Create(Dir(dir), m, files)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// A port change stops the add-on, which takes its socket units down with it (PartOf=), while systemd still runs the
// old units; only then does daemon-reload load the new ones, and the start brings the sockets up before the service
// (Requires= and After=). A rollback does the same with the previous units.
func TestAddonPortChangeOrder(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(root+"/etc", 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"passwd": "andaru-addon-proxy:x:901:902::/var/lib/andaru-addons/proxy:/usr/sbin/nologin\n",
		"subuid": "andaru-addon-proxy:1000000:65536\n",
		"subgid": "andaru-addon-proxy:1000000:65536\n",
	} {
		if err := os.WriteFile(root+"/etc/"+name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var cmds []string
	healthy := true
	r := Realizer{
		StateDir: dir, Root: root, Now: time.Now, VerifyWait: 250 * time.Millisecond, Poll: 25 * time.Millisecond, LockWait: time.Second,
		Chown:  func(string, int, int) error { return nil },
		fchown: func(string, int, int) error { return nil },
		HealthGet: func(context.Context, string) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			if healthy {
				return 200, nil
			}
			return 503, nil
		},
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			cmds = append(cmds, filepath.Base(name)+" "+strings.Join(args, " "))
			mu.Unlock()
			switch {
			case filepath.Base(name) == "systemctl" && len(args) >= 4 && args[0] == "show":
				return []byte("active\n"), nil
			case filepath.Base(name) == "networkctl":
				return []byte(`{"Interfaces":[]}`), nil
			case filepath.Base(name) == "ip":
				return []byte(`[]`), nil
			}
			return nil, nil
		},
	}
	const (
		stop   = "systemctl stop andaru-addon-proxy.service"
		reload = "systemctl daemon-reload"
		start  = "systemctl start --no-block andaru-addon-proxy.service"
	)
	// ordered checks that the add-on stopped before the reload that loads its new units, and started after it.
	ordered := func(t *testing.T, cmds []string) {
		t.Helper()
		s := slices.Index(cmds, stop)
		if s < 0 || slices.Contains(cmds[:s], reload) {
			t.Fatalf("not stopped before daemon-reload: %q", cmds)
		}
		rl := s + slices.Index(cmds[s:], reload)
		if rl < s || slices.Index(cmds[rl:], start) < 0 {
			t.Fatalf("not reloaded, then started: %q", cmds)
		}
	}
	id1 := portsGeneration(t, dir, "1", "443", "ens18")
	if err := r.Activate(t.Context(), id1); err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if err := r.Confirm(t.Context(), id1); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{portsSocket, portsSocketIf + "ens18.socket", strings.Replace(portsDropIn, "%s", "ens18", 1)} {
		if _, err := os.Stat(root + path); err != nil {
			t.Fatalf("%s not placed: %v", path, err)
		}
	}

	// The change fails its health check, so the previous units come back the same way.
	mu.Lock()
	cmds, healthy = nil, false
	mu.Unlock()
	id2 := portsGeneration(t, dir, "2", "8443", "ens19")
	if err := r.Activate(t.Context(), id2); err == nil {
		t.Fatal("unhealthy change activated")
	}
	mu.Lock()
	got := slices.Clone(cmds)
	mu.Unlock()
	ordered(t, got)
	second := slices.Index(got, start) + 1
	ordered(t, got[second:])
	if data, _ := os.ReadFile(root + portsSocket); !strings.Contains(string(data), ":443\n") {
		t.Fatalf("socket after rollback:\n%s", data)
	}
	if _, err := os.Stat(root + portsSocketIf + "ens19.socket"); !os.IsNotExist(err) {
		t.Fatalf("the change's interface unit stayed: %v", err)
	}
	if _, err := os.Stat(root + portsSocketIf + "ens18.socket"); err != nil {
		t.Fatalf("the previous interface unit is gone: %v", err)
	}

	// A factory reset removes the socket units and drop-ins with the service.
	if err := r.cleanupAddonsOnTeardown(t.Context()); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	for _, path := range []string{portsSocket, portsSocketIf + "ens18.socket", strings.Replace(portsDropIn, "%s", "ens18", 1)} {
		if _, err := os.Stat(root + path); !os.IsNotExist(err) {
			t.Errorf("%s left: %v", path, err)
		}
	}
}

func TestAddonSocketPaths(t *testing.T) {
	for path, want := range map[string]string{
		"/run/systemd/system/andaru-addon-proxy.socket":                                         "proxy",
		"/run/systemd/system/andaru-addon-my-proxy@ens18.30.socket":                             "my-proxy",
		"/run/systemd/system/sys-subsystem-net-devices-wg\\x2dhome.device.d/andaru-addon-a.conf": "a",
		"/run/systemd/system/andaru-addon-proxy@a@b.socket":                                     "",
		"/run/systemd/system/andaru-addon-proxy@.socket":                                        "",
	} {
		got, ok := addonSlugFromPath(path)
		if got != want || ok != (want != "") || allowed(path) != (want != "") {
			t.Errorf("%s: slug %q, %v, allowed %v; want %q", path, got, ok, allowed(path), want)
		}
	}
}
