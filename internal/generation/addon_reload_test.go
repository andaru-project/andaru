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
		Chown:     func(string, int, int) error { return nil },
		fchown:    func(string, int, int) error { return nil },
		HealthGet: func(context.Context, string) (int, error) { return 200, nil },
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
	second := slices.Index(cmds, reloadCmd) + 1 + slices.Index(cmds[slices.Index(cmds, reloadCmd)+1:], reloadCmd)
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

// An add-on marked as reloading when Andaru stopped is reloaded again, and restarted if that fails.
func TestAddonInterruptedReload(t *testing.T) {
	rr := newReloadRealizer(t)
	rr.apply(t, reloadGeneration(t, rr.StateDir, "[1]", "A=1\n", true), 0, false)
	if err := os.WriteFile(rr.Root+addonStampPath("proxy"), []byte(addonReloading), 0o600); err != nil {
		t.Fatal(err)
	}
	cmds := rr.apply(t, reloadGeneration(t, rr.StateDir, "[2]", "A=1\n", true), -1, false)
	r := slices.Index(cmds, reloadCmd)
	if r < 0 || count(cmds, reloadCmd) != 1 || !slices.Contains(cmds[r:], reloadStop) || !slices.Contains(cmds[r:], reloadStart) {
		t.Fatalf("interrupted reload: %q", cmds)
	}
}

// A changed settings file takes its directory's owner, which Podman gave the container's user (:U), so a running add-on
// that reloads can read it.
func TestAddonSettingsKeepTheirDirectorysOwner(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/run/andaru-addons/proxy/settings", 0o700); err != nil {
		t.Fatal(err)
	}
	var owners []string
	r := Realizer{Root: root, fchown: func(name string, uid, gid int) error {
		owners = append(owners, filepath.Base(filepath.Dir(name))+":"+strconv.Itoa(uid)+":"+strconv.Itoa(gid))
		return nil
	}}
	if err := r.placeAddonFile(placed{path: reloadRoutes, mode: 0o400, data: []byte("[1]")}, false); err != nil {
		t.Fatal(err)
	}
	want := "settings:" + strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid())
	if len(owners) != 1 || owners[0] != want {
		t.Fatalf("owners %q, want %q", owners, want)
	}
}
