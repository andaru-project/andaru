package generation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	reloadRoutes = "/run/andaru-addons/proxy/settings/routes.json"
	reloadCmd    = "systemctl try-reload-or-restart andaru-addon-proxy.service"
	reloadStop   = "systemctl stop andaru-addon-proxy.service"
	reloadStart  = "systemctl start --no-block andaru-addon-proxy.service"
)

// reloadGeneration is the rootless add-on with routes as its settings file and env as its environment; reloads gives
// its service an ExecReload=.
func reloadGeneration(t *testing.T, dir, routes, env string, reloads bool) int {
	t.Helper()
	m, files := rootlessAddonFiles(routes, env)
	files[reloadRoutes] = []byte(routes)
	if reloads {
		svc := "/run/systemd/system/andaru-addon-proxy.service"
		files[svc] = []byte(strings.Replace(string(files[svc]), "SuccessExitStatus=143\n",
			"ExecReload=/usr/bin/podman --cgroup-manager=cgroupfs kill --signal=HUP andaru-addon-proxy\nSuccessExitStatus=143\n", 1))
	}
	id, err := Create(Dir(dir), m, files)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// reloadRealizer runs the add-on proxy's user on a fake host; failReloads is how many reloads fail from now on (-1: all).
type reloadRealizer struct {
	Realizer
	mu          sync.Mutex
	cmds        []string
	failReloads int
	unhealthy   bool
}

func newReloadRealizer(t *testing.T) *reloadRealizer {
	t.Helper()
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
	rr := &reloadRealizer{}
	rr.Realizer = Realizer{
		StateDir: dir, Root: root, Now: time.Now, VerifyWait: 250 * time.Millisecond, Poll: 25 * time.Millisecond, LockWait: time.Second,
		Chown:  func(string, int, int) error { return nil },
		fchown: func(string, int, int) error { return nil },
		HealthGet: func(context.Context, string) (int, error) {
			rr.mu.Lock()
			defer rr.mu.Unlock()
			if rr.unhealthy {
				return 503, nil
			}
			return 200, nil
		},
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			rr.mu.Lock()
			defer rr.mu.Unlock()
			cmd := filepath.Base(name) + " " + strings.Join(args, " ")
			rr.cmds = append(rr.cmds, cmd)
			switch {
			case cmd == reloadCmd && rr.failReloads != 0:
				rr.failReloads--
				return nil, errors.New("exit status 1")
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
	return rr
}

// apply activates and confirms id, or only activates it when it must fail, and returns the commands it ran.
func (rr *reloadRealizer) apply(t *testing.T, id int, fails int, wantErr bool) []string {
	t.Helper()
	rr.mu.Lock()
	rr.cmds, rr.failReloads = nil, fails
	rr.mu.Unlock()
	err := rr.Activate(t.Context(), id)
	if (err != nil) != wantErr {
		t.Fatalf("Activate %d: %v", id, err)
	}
	if err == nil {
		if err := rr.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	rr.mu.Lock()
	defer rr.mu.Unlock()
	return slices.Clone(rr.cmds)
}

func count(cmds []string, cmd string) int {
	n := 0
	for _, c := range cmds {
		if c == cmd {
			n++
		}
	}
	return n
}

// A settings-only change reloads an add-on that reloads its settings; anything else restarts it. A failed reload fails
// the apply, which puts the previous settings back and reloads again; a failed second reload restarts the add-on.
func TestAddonSettingsReload(t *testing.T) {
	rr := newReloadRealizer(t)
	settings := func() string {
		data, _ := os.ReadFile(rr.Root + reloadRoutes)
		return string(data)
	}
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)

	// Settings only: a reload, no restart.
	cmds := rr.apply(t, reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", true), 0, false)
	if count(cmds, reloadCmd) != 1 || slices.Contains(cmds, reloadStop) || settings() != "[2]" {
		t.Fatalf("settings change: %q, settings %q", cmds, settings())
	}

	// The reload fails: the apply fails, and its rollback reloads the previous settings.
	cmds = rr.apply(t, reloadGeneration(t, rr.StateDir, "[3]", "A=1\n", true), 1, true)
	if count(cmds, reloadCmd) != 2 || slices.Contains(cmds, reloadStop) || settings() != "[2]" {
		t.Fatalf("failed reload: %q, settings %q", cmds, settings())
	}

	// The second reload fails too: the add-on restarts on the previous settings.
	cmds = rr.apply(t, reloadGeneration(t, rr.StateDir, "[4]", "A=1\n", true), -1, true)
	first := slices.Index(cmds, reloadCmd)
	second := first + 1 + slices.Index(cmds[first+1:], reloadCmd)
	if count(cmds, reloadCmd) != 2 || !slices.Contains(cmds[second:], reloadStop) || !slices.Contains(cmds[second:], reloadStart) || settings() != "[2]" {
		t.Fatalf("failed second reload: %q, settings %q", cmds, settings())
	}

	// The restart left it on its previous files, so the same settings change reloads again.
	cmds = rr.apply(t, reloadGeneration(t, rr.StateDir, "[5]", "A=1\n", true), 0, false)
	if count(cmds, reloadCmd) != 1 || slices.Contains(cmds, reloadStop) {
		t.Fatalf("after a restart: %q", cmds)
	}

	// Anything but settings restarts it.
	cmds = rr.apply(t, reloadGeneration(t, rr.StateDir, "[6]", "A=2\n", true), 0, false)
	if slices.Contains(cmds, reloadCmd) || !slices.Contains(cmds, reloadStop) {
		t.Fatalf("environment change: %q", cmds)
	}
}

// An add-on that does not reload its settings is recreated by a settings change.
func TestAddonSettingsRecreate(t *testing.T) {
	rr := newReloadRealizer(t)
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", false), 0, false)
	cmds := rr.apply(t, reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", false), 0, false)
	if slices.Contains(cmds, reloadCmd) || !slices.Contains(cmds, reloadStop) {
		t.Fatalf("settings change: %q", cmds)
	}
}

// A mark left from files that are neither those being replaced nor those coming, as after an interruption and a
// fallback to another generation, restarts the add-on: it may run other units.
func TestAddonStaleReloadMark(t *testing.T) {
	rr := newReloadRealizer(t)
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)
	if err := os.WriteFile(rr.Root+addonStampPath("proxy"), []byte(addonReloading+"0123"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmds := rr.apply(t, reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", true), 0, false)
	if slices.Contains(cmds, reloadCmd) || !slices.Contains(cmds, reloadStop) {
		t.Fatalf("stale mark: %q", cmds)
	}
}

// A changed settings file takes its directory's owner, which Podman gave the container's user (:U), so a running add-on
// that reloads can read it.
func TestAddonSettingsKeepTheirDirectorysOwner(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/run/andaru-addons/proxy/settings", 0o700); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 4242, 4343
		if err := os.Chown(root+"/run/andaru-addons/proxy/settings", uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	var owners []string
	r := Realizer{Root: root, fchown: func(name string, uid, gid int) error {
		owners = append(owners, filepath.Base(filepath.Dir(name))+":"+strconv.Itoa(uid)+":"+strconv.Itoa(gid))
		return nil
	}}
	if err := r.placeAddonFile(placed{path: reloadRoutes, mode: 0o400, data: []byte("[1]")}, false); err != nil {
		t.Fatal(err)
	}
	want := "settings:" + strconv.Itoa(uid) + ":" + strconv.Itoa(gid)
	if len(owners) != 1 || owners[0] != want {
		t.Fatalf("owners %q, want %q", owners, want)
	}
}

// A reload that succeeded is undone by another when the apply fails later; if that one fails, the add-on restarts.
func TestAddonReloadUndoneByRestart(t *testing.T) {
	rr := newReloadRealizer(t)
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)
	id := reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", true)
	rr.mu.Lock()
	rr.cmds, rr.unhealthy = nil, true
	rr.mu.Unlock()
	// The apply's reload succeeds and its health check fails; the rollback's reload then fails.
	rr.Run = func(run func(context.Context, string, ...string) ([]byte, error)) func(context.Context, string, ...string) ([]byte, error) {
		return func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmd := filepath.Base(name) + " " + strings.Join(args, " ")
			rr.mu.Lock()
			if cmd == reloadCmd && count(rr.cmds, reloadCmd) == 1 {
				rr.failReloads = 1
			}
			rr.mu.Unlock()
			return run(ctx, name, args...)
		}
	}(rr.Run)
	if err := rr.Activate(t.Context(), id); err == nil {
		t.Fatal("unhealthy change activated")
	}
	rr.mu.Lock()
	cmds := slices.Clone(rr.cmds)
	rr.mu.Unlock()
	first := slices.Index(cmds, reloadCmd)
	second := first + 1 + slices.Index(cmds[first+1:], reloadCmd)
	if count(cmds, reloadCmd) != 2 || !slices.Contains(cmds[second:], reloadStop) || !slices.Contains(cmds[second:], reloadStart) {
		t.Fatalf("failed rollback reload: %q", cmds)
	}
}

// An add-on that last ran on files other than those being replaced, as after an interrupted apply that fell back to
// another generation, restarts: a reload would keep its other units' state.
func TestAddonReloadNeedsTheFilesItRan(t *testing.T) {
	rr := newReloadRealizer(t)
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)
	if err := os.WriteFile(rr.Root+addonStampPath("proxy"), []byte("0123"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmds := rr.apply(t, reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", true), 0, false)
	if slices.Contains(cmds, reloadCmd) || !slices.Contains(cmds, reloadStop) {
		t.Fatalf("stale stamp: %q", cmds)
	}
}

// Safe mode or the settings hold keeps add-ons off: a settings change stops the add-on, with no reload.
func TestAddonHeldIsNotReloaded(t *testing.T) {
	rr := newReloadRealizer(t)
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)
	if err := os.WriteFile(filepath.Join(rr.StateDir, SafeModeNextFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmds := rr.apply(t, reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", true), 0, false)
	if slices.Contains(cmds, reloadCmd) || !slices.Contains(cmds, reloadStop) || slices.Contains(cmds, reloadStart) {
		t.Fatalf("held: %q", cmds)
	}
}

// A rollback at the confirmation deadline reloads the previous settings, and restarts the add-on if that fails.
func TestAddonReloadAtTheDeadline(t *testing.T) {
	for _, fails := range []int{0, 1} {
		rr := newReloadRealizer(t)
		rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)
		id := reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", true)
		if err := rr.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		rr.mu.Lock()
		rr.cmds, rr.failReloads = nil, fails
		rr.mu.Unlock()
		rr.Now = func() time.Time { return time.Now().Add(time.Hour) }
		if err := rr.Rollback(t.Context(), id, "deadline"); err != nil {
			t.Fatalf("Rollback: %v", err)
		}
		rr.mu.Lock()
		cmds := slices.Clone(rr.cmds)
		rr.mu.Unlock()
		if count(cmds, reloadCmd) != 1 || slices.Contains(cmds, reloadStop) != (fails == 1) {
			t.Errorf("fails %d: %q", fails, cmds)
		}
		if data, _ := os.ReadFile(rr.Root + reloadRoutes); string(data) != "[1]" {
			t.Errorf("fails %d: settings %q", fails, data)
		}
	}
}

// Once its new settings are in place, the add-on may read them before it is reloaded (a crash restarts it), so an
// apply that fails before the reload still reloads the previous settings.
func TestAddonReloadDueOncePlaced(t *testing.T) {
	rr := newReloadRealizer(t)
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)
	failed := false
	rr.failAt = func(step string) error {
		if step == "place:remove" && !failed {
			failed = true
			return errors.New("interrupted")
		}
		return nil
	}
	cmds := rr.apply(t, reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", true), 0, true)
	if count(cmds, reloadCmd) != 1 || slices.Contains(cmds, reloadStop) {
		t.Fatalf("rollback after placing: %q", cmds)
	}
}

// A hold that begins during the apply stops the add-on it was going to reload, as it does the changed ones.
func TestAddonHeldDuringTheApply(t *testing.T) {
	rr := newReloadRealizer(t)
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)
	rr.Run = func(run func(context.Context, string, ...string) ([]byte, error)) func(context.Context, string, ...string) ([]byte, error) {
		return func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if len(args) == 1 && args[0] == "daemon-reload" {
				_ = os.WriteFile(filepath.Join(rr.StateDir, SafeModeNextFile), nil, 0o600)
			}
			return run(ctx, name, args...)
		}
	}(rr.Run)
	cmds := rr.apply(t, reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", true), 0, false)
	if slices.Contains(cmds, reloadCmd) || !slices.Contains(cmds, reloadStop) {
		t.Fatalf("held during the apply: %q", cmds)
	}
}

// A reload back to the files the add-on ran before is the last chance, outside a rollback too: if it fails, the
// add-on restarts and the apply goes on.
func TestAddonReloadBackRestarts(t *testing.T) {
	rr := newReloadRealizer(t)
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[0]", "A=1\n", true), 0, false)
	ran, err := os.ReadFile(rr.Root + addonStampPath("proxy"))
	if err != nil {
		t.Fatal(err)
	}
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)
	if err := os.WriteFile(rr.Root+addonStampPath("proxy"), append([]byte(addonReloading), ran...), 0o600); err != nil {
		t.Fatal(err)
	}
	cmds := rr.apply(t, reloadGeneration(t, rr.StateDir, "[0]", "A=1\n", true), -1, false)
	r := slices.Index(cmds, reloadCmd)
	if r < 0 || !slices.Contains(cmds[r:], reloadStop) || !slices.Contains(cmds[r:], reloadStart) {
		t.Fatalf("reload back: %q", cmds)
	}
}
