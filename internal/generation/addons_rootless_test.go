package generation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
)

// rootlessAddonFiles is a rootless add-on's generation: its service, environment, a secret and a settings file.
func rootlessAddonFiles(version, env string) (Manifest, map[string][]byte) {
	service := `# andaru-health-url: http://127.0.0.1:8405/healthz 200
# andaru-image: ` + testAddonDigest + `
[Unit]
Description=Andaru Add-on: Proxy
ConditionPathExists=!/run/andaru-boot/safe-mode

[Service]
User=andaru-addon-proxy
Group=andaru-addon-proxy
Delegate=yes
RuntimeDirectory=andaru-addon-proxy
Environment=XDG_RUNTIME_DIR=/run/andaru-addon-proxy
ExecStart=/usr/bin/podman --cgroup-manager=cgroupfs run --rm --replace --name andaru-addon-proxy --cgroups=split --network=host -v /var/lib/andaru-addons/proxy/data:/var/lib/proxy:Z,U -v /run/andaru-addons/proxy/secrets:/run/andaru/secrets:ro,Z,U -v /run/andaru-addons/proxy/bus:/run/andaru/bus:ro,Z,U -v /run/andaru-addons/bus-socket:/run/andaru/bus-socket:ro,z --env-file=/run/andaru-addons/proxy/andaru-addon-proxy.env ` + testAddonDigest + `
SuccessExitStatus=143
`
	files := map[string][]byte{
		"/run/systemd/system/andaru-addon-proxy.service":                 []byte(service),
		"/run/andaru-addons/proxy/andaru-addon-proxy.env":                []byte(env),
		"/run/andaru-addons/proxy/secrets/andaru-addon-proxy-tok.secret": []byte("s3cret"),
		"/run/andaru-addons/proxy/settings/routes.json":                  []byte("[]\n"),
	}
	m := Manifest{SavedVersion: version, CreatedAt: time.Now().UTC(), ConfirmTimeoutSeconds: 60}
	for _, path := range slices.Sorted(func(yield func(string) bool) {
		for p := range files {
			if !yield(p) {
				return
			}
		}
	}) {
		m.Files = append(m.Files, FileEntry{Path: path, Mode: modeFor(path)})
	}
	return m, files
}

func TestRootlessAddonApplyOwnershipAndRollback(t *testing.T) {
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
	owned := map[string]string{}
	healthCode := 200
	r := Realizer{
		StateDir: dir, Root: root, Now: time.Now, Uptime: fixedUptime, VerifyWait: 250 * time.Millisecond, Poll: 25 * time.Millisecond, LockWait: time.Second,
		Chown: func(string, int, int) error { return nil },
		fchown: func(name string, uid, gid int) error {
			mu.Lock()
			defer mu.Unlock()
			owned[strings.TrimPrefix(filepath.Clean(name), root)] = itoa(uid) + ":" + itoa(gid)
			return nil
		},
		HealthGet: func(context.Context, string) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			return healthCode, nil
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
	m1, f1 := rootlessAddonFiles("1", "A=1\n")
	id1, err := Create(Dir(dir), m1, f1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Activate(t.Context(), id1); err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if data, err := os.ReadFile(root + "/run/systemd/system/andaru-addon-proxy.service"); err != nil || !strings.Contains(string(data), "User=andaru-addon-proxy") {
		t.Fatalf("service not placed: %v", err)
	}
	// Everything the add-on's Podman mounts is its user's; the shared directories only let it pass.
	for _, path := range []string{
		"/var/lib/andaru-addons/proxy", "/var/lib/andaru-addons/proxy/data",
		"/run/andaru-addons/proxy", "/run/andaru-addons/proxy/bus", "/run/andaru-addons/proxy/secrets",
		"/run/andaru-addons/proxy/secrets/andaru-addon-proxy-tok.secret", "/run/andaru-addons/proxy/settings/routes.json",
		"/run/andaru-addons/proxy/andaru-addon-proxy.env",
	} {
		if owned[path] != "901:902" {
			t.Errorf("%s owned by %q, want 901:902", path, owned[path])
		}
	}
	for path, mode := range map[string]os.FileMode{"/var/lib/andaru-addons": 0o711, "/run/andaru-addons": 0o711, "/run/andaru-addons/bus-socket": 0o755, "/var/lib/andaru-addons/proxy/data": 0o700} {
		if info, err := os.Stat(root + path); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v %v, want %o", path, info, err, mode)
		}
		if owned[path] != "" && path != "/var/lib/andaru-addons/proxy/data" {
			t.Errorf("%s given to %s", path, owned[path])
		}
	}
	if !slices.Contains(cmds, "systemctl start --no-block andaru-addon-proxy.service") {
		t.Fatalf("not started: %q", cmds)
	}
	if err := r.Confirm(t.Context(), id1); err != nil {
		t.Fatal(err)
	}
	if refs, err := ReferencedAddonImages(dir); err != nil || !refs[addon.StagedKey("proxy", "user", testAddonDigest)] || refs[addon.StagedKey("proxy", "root", testAddonDigest)] {
		t.Fatalf("refs = %v, %v", refs, err)
	}
	if err := r.AddonControl(t.Context(), "restart", "proxy"); err != nil {
		t.Fatalf("AddonControl: %v", err)
	}

	// An unhealthy change rolls back: the previous files return and the add-on restarts on them.
	mu.Lock()
	healthCode, cmds = 503, nil
	mu.Unlock()
	m2, f2 := rootlessAddonFiles("2", "A=2\n")
	id2, err := Create(Dir(dir), m2, f2)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Activate(t.Context(), id2); err == nil {
		t.Fatal("unhealthy add-on activated")
	}
	if env, _ := os.ReadFile(root + "/run/andaru-addons/proxy/andaru-addon-proxy.env"); string(env) != "A=1\n" {
		t.Fatalf("env after rollback = %q", env)
	}
	if n := slices.Index(cmds, "systemctl start --no-block andaru-addon-proxy.service"); n < 0 || slices.Index(cmds[n+1:], "systemctl start --no-block andaru-addon-proxy.service") < 0 {
		t.Fatalf("want a start for the change and one for the rollback: %q", cmds)
	}

	// A factory reset removes the unit, the add-on's state and its user.
	if err := os.MkdirAll(root+"/var/lib/andaru-addons/proxy/.local", 0o700); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	cmds = nil
	mu.Unlock()
	if err := r.cleanupAddonsOnTeardown(t.Context()); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if _, err := os.Stat(root + "/run/systemd/system/andaru-addon-proxy.service"); !os.IsNotExist(err) {
		t.Fatalf("service left: %v", err)
	}
	if _, err := os.Stat(root + "/var/lib/andaru-addons/proxy"); !os.IsNotExist(err) {
		t.Fatalf("state left: %v", err)
	}
	if !slices.Contains(cmds, "systemctl stop andaru-addon-proxy.service") || !slices.Contains(cmds, "userdel andaru-addon-proxy") {
		t.Fatalf("teardown cmds = %q", cmds)
	}
}

func TestAddonUnitAndImage(t *testing.T) {
	for path, want := range map[string]string{
		"/run/systemd/system/andaru-addon-proxy.service":    "proxy",
		"/run/containers/systemd/andaru-addon-ts.container": "ts",
		"/run/systemd/system/andaru-pppoe-ppp0.service":     "",
		"/run/systemd/system/andaru-addon-Bad.service":      "",
	} {
		if got, _ := AddonUnit(path); got != want {
			t.Errorf("AddonUnit(%s) = %q, want %q", path, got, want)
		}
	}
	if got := AddonImage([]byte("# andaru-image: a@sha256:1\n[Service]\n")); got != "a@sha256:1" {
		t.Fatalf("service image = %q", got)
	}
	if got := AddonImage([]byte("[Container]\nImage=b@sha256:2\n")); got != "b@sha256:2" {
		t.Fatalf("quadlet image = %q", got)
	}
}

// The add-on's user owns its runtime and state directories, so it may have put links in them: root never follows
// one out, whether it gives files away, writes the generation's files, a bus token or a certificate.
func TestAddonDirectoriesNeverFollowTheUsersLinksOut(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("root's\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var given []string
	r := Realizer{Root: root, fchown: func(name string, _, _ int) error {
		given = append(given, filepath.Clean(name))
		return nil
	}}
	run := root + "/run/andaru-addons/proxy"
	for _, dir := range []string{run + "/settings", run + "/bus"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A symlink in place of a file, of the secrets and certs directories, and of the bus token.
	for link, target := range map[string]string{
		run + "/settings/routes.json": victim,
		run + "/secrets":              outside,
		run + "/certs":                outside,
		run + "/bus/token":            victim,
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	// A hard link to a file of root's.
	if err := os.Link(victim, run+"/settings/hard"); err != nil {
		t.Fatal(err)
	}
	u := addon.User{UID: 901, GID: 902, SubUID: 1000000, SubGID: 1000000}
	if err := r.ensureAddonDirsOf("proxy", &u, nil); err != nil {
		t.Fatalf("ensureAddonDirsOf: %v", err)
	}
	for _, name := range given {
		if strings.HasPrefix(name, outside) || strings.HasSuffix(name, "routes.json") || strings.HasSuffix(name, "token") || strings.HasSuffix(name, "hard") {
			t.Fatalf("gave away %s", name)
		}
	}
	if err := r.placeAddonFile(placed{path: "/run/andaru-addons/proxy/secrets/andaru-addon-proxy-tok.secret", mode: 0o400, data: []byte("s3cret")}, false); err == nil {
		t.Fatal("wrote through a symlinked secrets directory")
	}
	// A file symlink is replaced, never written through.
	if err := r.placeAddonFile(placed{path: "/run/andaru-addons/proxy/settings/routes.json", mode: 0o400, data: []byte("[]\n")}, false); err != nil {
		t.Fatalf("place over a symlink: %v", err)
	}
	if info, err := os.Lstat(run + "/settings/routes.json"); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("routes.json = %v, %v", info, err)
	}
	if err := r.writeAddonBusToken("proxy", "tok"); err != nil {
		t.Fatalf("bus token over a symlink: %v", err)
	}
	if err := r.syncAddonCertificates(map[string]map[string]string{"proxy": {"web.key": "KEY"}}); err == nil {
		t.Fatal("certificates written through a symlinked certs directory")
	}
	entries, _ := os.ReadDir(outside)
	if data, _ := os.ReadFile(victim); string(data) != "root's\n" || len(entries) != 1 {
		t.Fatalf("outside touched: %q, %d entries", data, len(entries))
	}
}

// A factory reset keeps the state of an add-on whose stop failed: its container may still use it, and the retry
// that stops it removes the state then.
func TestTeardownKeepsTheStateOfAnAddonThatDidNotStop(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"/etc", "/run/systemd/system", "/var/lib/andaru-addons/proxy/data", "/var/lib/andaru-addons/gone"} {
		if err := os.MkdirAll(root+dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(root+"/etc/passwd", []byte("andaru-addon-proxy:x:901:902::/var/lib/andaru-addons/proxy:/usr/sbin/nologin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/run/systemd/system/andaru-addon-proxy.service", []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var cmds []string
	r := Realizer{Root: root, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmds = append(cmds, filepath.Base(name)+" "+strings.Join(args, " "))
		if filepath.Base(name) == "systemctl" && args[0] == "stop" {
			return nil, errors.New("timeout")
		}
		return nil, nil
	}}
	if err := r.cleanupAddonsOnTeardown(t.Context()); err == nil {
		t.Fatal("teardown hid the failed stop")
	}
	for _, dir := range []string{"/var/lib/andaru-addons/proxy/data", "/var/lib/andaru-addons/gone"} {
		if _, err := os.Stat(root + dir); err != nil {
			t.Fatalf("%s removed while an add-on still runs: %v", dir, err)
		}
	}
	if slices.Contains(cmds, "userdel andaru-addon-proxy") {
		t.Fatalf("user of the running add-on removed: %q", cmds)
	}
	if err := os.MkdirAll(root+"/run/andaru-addons/proxy/secrets", 0o700); err != nil {
		t.Fatal(err)
	}
	// The retry, once the add-on stops, removes everything.
	cmds = nil
	r.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmds = append(cmds, filepath.Base(name)+" "+strings.Join(args, " "))
		return nil, nil
	}
	if err := r.cleanupAddonsOnTeardown(t.Context()); err != nil {
		t.Fatalf("retry: %v", err)
	}
	for _, dir := range []string{"/var/lib/andaru-addons/proxy", "/var/lib/andaru-addons/gone", "/run/andaru-addons/proxy"} {
		if _, err := os.Stat(root + dir); !os.IsNotExist(err) {
			t.Fatalf("%s kept after the retry: %v", dir, err)
		}
	}
}
