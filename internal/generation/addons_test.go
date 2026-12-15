package generation

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
)

const testAddonDigest = "ghcr.io/tailscale/tailscale@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testAddonFiles(healthURL string, extraEnv string) (Manifest, map[string][]byte) {
	hdr := ""
	if healthURL != "" {
		hdr = "# andaru-health-url: " + healthURL + " 200\n"
	}
	container := hdr + `[Unit]
Description=Andaru Add-on: Tailscale
After=andaru-network-boot.service systemd-networkd.service andaru-engine.service
ConditionPathExists=!/run/andaru-boot/safe-mode
ConditionPathExists=!/var/lib/andaru/safe-mode-next
ConditionPathExists=!/run/andaru-boot/addons-held
ConditionKernelCommandLine=!andaru.safe=1

[Container]
Image=` + testAddonDigest + `
Pull=never
Network=host
NoNewPrivileges=true
DropCapability=ALL
AddCapability=NET_ADMIN
AddDevice=/dev/net/tun
Volume=/var/lib/andaru-addons/tailscale/state:/var/lib/tailscale:Z
Volume=/run/andaru-addons/tailscale/secrets:/run/andaru/secrets:ro,Z
EnvironmentFile=/run/andaru-addons/tailscale/andaru-addon-tailscale.env

[Service]
Restart=on-failure
RestartSec=5
TimeoutStopSec=5
`
	env := "ANDARU_ADDON_SLUG=tailscale\n" + extraEnv
	secret := "tskey-secret-value"
	files := map[string][]byte{
		"/run/containers/systemd/andaru-addon-tailscale.container":                    []byte(container),
		"/run/andaru-addons/tailscale/andaru-addon-tailscale.env":                     []byte(env),
		"/run/andaru-addons/tailscale/secrets/andaru-addon-tailscale-auth_key.secret": []byte(secret),
		"/run/andaru-addons/tailscale/settings/routes.json":                           []byte("[]\n"),
	}
	m := Manifest{
		SavedVersion:          "1",
		CreatedAt:             time.Now().UTC(),
		ConfirmTimeoutSeconds: 60,
		Files: []FileEntry{
			{Path: "/run/containers/systemd/andaru-addon-tailscale.container", Mode: "0600"},
			{Path: "/run/andaru-addons/tailscale/andaru-addon-tailscale.env", Mode: "0600"},
			{Path: "/run/andaru-addons/tailscale/secrets/andaru-addon-tailscale-auth_key.secret", Mode: "0400"},
			{Path: "/run/andaru-addons/tailscale/settings/routes.json", Mode: "0400"},
		},
	}
	return m, files
}

func TestAddonActivateHealthFailureRollbackAndSafeMode(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	var mu sync.Mutex
	var cmds []string
	unitState := "active"
	healthCode := 200

	r := Realizer{
		StateDir:   dir,
		Root:       root,
		Now:        time.Now,
		Uptime:     fixedUptime,
		VerifyWait: 250 * time.Millisecond,
		Poll:       25 * time.Millisecond,
		LockWait:   time.Second,
		Chown:      func(string, int, int) error { return nil },
		HealthGet: func(_ context.Context, _ string) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			// Gen 1's add-on stays healthy: gen 2's failure restores it, and the restore checks it too.
			if env, _ := os.ReadFile(root + "/run/andaru-addons/tailscale/andaru-addon-tailscale.env"); strings.Contains(string(env), "TS_HOSTNAME=gw1") {
				return 200, nil
			}
			return healthCode, nil
		},
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if _, ok := ctx.Deadline(); !ok && filepath.Base(name) == "systemctl" && args[0] == "restart" {
				t.Errorf("%q ran without a limit", args)
			}
			mu.Lock()
			cmds = append(cmds, filepath.Base(name)+" "+strings.Join(args, " "))
			st := unitState
			mu.Unlock()
			if filepath.Base(name) == "systemctl" && len(args) >= 4 && args[0] == "show" && args[2] == "ActiveState" {
				return []byte(st + "\n"), nil
			}
			if filepath.Base(name) == "networkctl" && len(args) >= 1 && args[0] == "list" {
				return []byte(`{"Interfaces":[]}`), nil
			}
			if filepath.Base(name) == "ip" {
				return []byte(`[]`), nil
			}
			return nil, nil
		},
	}

	// 1. Activate generation 1 with healthy add-on.
	m1, f1 := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME=gw1\n")
	id1, err := Create(Dir(dir), m1, f1)
	if err != nil {
		t.Fatalf("Create gen 1: %v", err)
	}
	if err := r.Activate(t.Context(), id1); err != nil {
		t.Fatalf("Activate gen 1: %v", err)
	}
	// Verify secret file mode is 0400 and storage dir created.
	secStat, err := os.Stat(root + "/run/andaru-addons/tailscale/secrets/andaru-addon-tailscale-auth_key.secret")
	if err != nil {
		t.Fatalf("stat secret: %v", err)
	}
	if secStat.Mode().Perm() != 0o400 {
		t.Fatalf("secret mode = %o, want 0400", secStat.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(root, "var", "lib", "andaru-addons", "tailscale", "state")); err != nil {
		t.Fatalf("storage dir not created: %v", err)
	}
	if err := r.Confirm(t.Context(), id1); err != nil {
		t.Fatalf("Confirm gen 1: %v", err)
	}
	// Verify unchanged add-on secret preserves its inode across an unrelated apply (preserving :Z/:U).
	secPath := root + "/run/andaru-addons/tailscale/secrets/andaru-addon-tailscale-auth_key.secret"
	settingsPath := root + "/run/andaru-addons/tailscale/settings/routes.json"
	origInfo, err := os.Lstat(secPath)
	if err != nil {
		t.Fatal(err)
	}
	origSettings, err := os.Lstat(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	m1b, f1b := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME=gw1\n")
	m1b.SavedVersion = "1b"
	id1b, err := Create(Dir(dir), m1b, f1b)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Activate(t.Context(), id1b); err != nil {
		t.Fatalf("Activate unchanged add-on gen 1b: %v", err)
	}
	afterInfo, err := os.Lstat(secPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(origInfo, afterInfo) {
		t.Fatal("unchanged add-on secret inode was replaced during unrelated apply (would strip :Z/:U)")
	}
	if afterSettings, err := os.Lstat(settingsPath); err != nil || !os.SameFile(origSettings, afterSettings) {
		t.Fatalf("unchanged add-on settings file was replaced during unrelated apply (would strip :Z/:U): %v", err)
	}
	if err := r.Confirm(t.Context(), id1b); err != nil {
		t.Fatalf("Confirm gen 1b: %v", err)
	}

	// ReferencedAddonImages reports gen 1's digest.
	refs, err := ReferencedAddonImages(dir)
	if err != nil {
		t.Fatalf("ReferencedAddonImages: %v", err)
	}
	if !refs[addon.StagedKey("tailscale", "root", testAddonDigest)] {
		t.Fatalf("expected digest %s in refs %+v", testAddonDigest, refs)
	}

	// Manual AddonControl works on applied add-on and rejects unknown slug.
	if err := r.AddonControl(t.Context(), "restart", "tailscale"); err != nil {
		t.Fatalf("AddonControl restart: %v", err)
	}
	if err := r.AddonControl(t.Context(), "restart", "other"); !errors.Is(err, ErrAddonNotApplied) {
		t.Fatalf("AddonControl unknown err = %v, want ErrAddonNotApplied", err)
	}

	// 2. Activate generation 2 with failing health check -> automatic rollback to gen 1, gen 2 marked failed.
	mu.Lock()
	healthCode = 503
	mu.Unlock()
	m2, f2 := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME=gw2\n")
	m2.SavedVersion = "2"
	id2, err := Create(Dir(dir), m2, f2)
	if err != nil {
		t.Fatalf("Create gen 2: %v", err)
	}
	if err := r.Activate(t.Context(), id2); err == nil {
		t.Fatal("expected Activate gen 2 to fail on 503 health check")
	}
	g2, err := Read(Dir(dir), id2)
	if err != nil {
		t.Fatalf("Read gen 2: %v", err)
	}
	if g2.State.State != Failed {
		t.Fatalf("gen 2 state = %q, want %q", g2.State.State, Failed)
	}
	// Restored env file must be gen 1's TS_HOSTNAME=gw1.
	restoredEnv, err := os.ReadFile(root + "/run/andaru-addons/tailscale/andaru-addon-tailscale.env")
	if err != nil || !strings.Contains(string(restoredEnv), "TS_HOSTNAME=gw1") {
		t.Fatalf("expected restored gen 1 env, got %q (err=%v)", string(restoredEnv), err)
	}

	// 3. Safe mode active: Activate succeeds even with unhealthy add-on (skips start & readiness),
	// and manual AddonControl refuses with ErrSafeModeActive.
	if err := os.MkdirAll(filepath.Dir(root+SafeModeBootFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+SafeModeBootFile, []byte("boot\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.AddonControl(t.Context(), "restart", "tailscale"); !errors.Is(err, ErrSafeModeActive) {
		t.Fatalf("AddonControl in safe mode err = %v, want ErrSafeModeActive", err)
	}
	mu.Lock()
	cmds = nil
	unitState = "failed"
	mu.Unlock()
	m3, f3 := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME=gw3\n")
	m3.SavedVersion = "3"
	id3, err := Create(Dir(dir), m3, f3)
	if err != nil {
		t.Fatalf("Create gen 3: %v", err)
	}
	if err := r.Activate(t.Context(), id3); err != nil {
		t.Fatalf("Activate gen 3 during safe mode should succeed without starting add-ons: %v", err)
	}
	mu.Lock()
	startedDuringSafeMode := slices.ContainsFunc(cmds, func(c string) bool {
		return strings.Contains(c, "start --no-block andaru-addon-tailscale.service")
	})
	mu.Unlock()
	if startedDuringSafeMode {
		t.Fatalf("add-on unit must not be started during safe mode; cmds=%v", cmds)
	}
	if err := r.Confirm(t.Context(), id3); err != nil {
		t.Fatalf("Confirm gen 3: %v", err)
	}

	// 4. ReleaseAddonsHold starts live add-ons once boot safe mode is cleared.
	_ = os.Remove(root + SafeModeBootFile)
	if err := os.WriteFile(root+AddonsHeldFile, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	cmds = nil
	mu.Unlock()
	if err := r.ReleaseAddonsHold(t.Context()); err != nil {
		t.Fatalf("ReleaseAddonsHold: %v", err)
	}
	mu.Lock()
	startedOnRelease := slices.ContainsFunc(cmds, func(c string) bool {
		return strings.Contains(c, "start --no-block andaru-addon-tailscale.service")
	})
	mu.Unlock()
	if !startedOnRelease {
		t.Fatalf("ReleaseAddonsHold should start live add-on unit; cmds=%v", cmds)
	}

	// 5. Disabling an add-on in gen 4 stops the unit and removes /run/andaru-addons/<slug> while preserving bus-socket.
	if err := os.MkdirAll(root+addonBusSocketHostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	cmds = nil
	mu.Unlock()
	m4 := Manifest{SavedVersion: "4", CreatedAt: time.Now().UTC(), ConfirmTimeoutSeconds: 60}
	id4, err := Create(Dir(dir), m4, map[string][]byte{})
	if err != nil {
		t.Fatalf("Create gen 4: %v", err)
	}
	if err := r.Activate(t.Context(), id4); err != nil {
		t.Fatalf("Activate gen 4: %v", err)
	}
	mu.Lock()
	stoppedOnDisable := slices.ContainsFunc(cmds, func(c string) bool {
		return strings.Contains(c, "stop andaru-addon-tailscale.service")
	})
	mu.Unlock()
	if !stoppedOnDisable {
		t.Fatalf("disabling add-on should stop unit; cmds=%v", cmds)
	}
	if _, err := os.Stat(root + "/run/andaru-addons/tailscale"); !os.IsNotExist(err) {
		t.Fatalf("expected /run/andaru-addons/tailscale removed on disable, err=%v", err)
	}
	if _, err := os.Stat(root + addonBusSocketHostDir); err != nil {
		t.Fatalf("expected shared bus-socket dir preserved, err=%v", err)
	}
	if err := r.Confirm(t.Context(), id4); err != nil {
		t.Fatalf("Confirm gen 4: %v", err)
	}

	// 6. ReleaseAddonsHold with two add-ons: alpha starts, tailscale fails -> alpha is stopped after start,
	// its stamp is cleared, and addons-held is restored fail-closed.
	var failMu sync.Mutex
	var failEvents []string
	failR := r
	failR.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if filepath.Base(name) == "systemctl" && len(args) >= 2 {
			unit := args[len(args)-1]
			failMu.Lock()
			failEvents = append(failEvents, args[0]+" "+unit)
			failMu.Unlock()
			if args[0] == "start" && unit == "andaru-addon-tailscale.service" {
				return nil, errors.New("start failed")
			}
		}
		return nil, nil
	}
	if err := os.WriteFile(root+AddonsHeldFile, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m5, f5 := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME=gw5\n")
	alphaPath := "/run/containers/systemd/andaru-addon-alpha.container"
	f5[alphaPath] = []byte("[Unit]\nDescription=Alpha\n\n[Container]\nImage=" + testAddonDigest + "\nPull=never\nNetwork=host\n\n[Service]\nRestart=on-failure\n")
	m5.Files = append(m5.Files, FileEntry{Path: alphaPath, Mode: "0600"})
	m5.SavedVersion = "5"
	id5, err := Create(Dir(dir), m5, f5)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Activate(t.Context(), id5); err != nil {
		t.Fatalf("Activate gen 5 under hold: %v", err)
	}
	if err := r.Confirm(t.Context(), id5); err != nil {
		t.Fatal(err)
	}
	if err := failR.ReleaseAddonsHold(t.Context()); err == nil {
		t.Fatal("expected ReleaseAddonsHold failure on tailscale unit start error")
	}
	if _, err := os.Stat(root + AddonsHeldFile); err != nil {
		t.Fatalf("expected AddonsHeldFile restored fail-closed after ReleaseAddonsHold failure, err=%v", err)
	}
	failMu.Lock()
	startIdx := slices.Index(failEvents, "start andaru-addon-alpha.service")
	stoppedAfterStart := false
	for i := startIdx + 1; startIdx >= 0 && i < len(failEvents); i++ {
		if failEvents[i] == "stop andaru-addon-alpha.service" {
			stoppedAfterStart = true
			break
		}
	}
	failMu.Unlock()
	if !stoppedAfterStart {
		t.Fatalf("expected alpha (which started) to be stopped after start on partial ReleaseAddonsHold failure; events=%v", failEvents)
	}
	if _, err := os.Stat(root + addonStampPath("alpha")); !os.IsNotExist(err) {
		t.Fatalf("expected alpha stamp removed on failed ReleaseAddonsHold, err=%v", err)
	}

	// 7. Teardown removes per-add-on runtime dirs while preserving bus-socket.
	if err := r.Teardown(t.Context()); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if _, err := os.Stat(root + "/run/andaru-addons/tailscale"); !os.IsNotExist(err) {
		t.Fatalf("expected /run/andaru-addons/tailscale removed on teardown, err=%v", err)
	}
	if _, err := os.Stat(root + addonBusSocketHostDir); err != nil {
		t.Fatalf("expected bus-socket preserved on teardown, err=%v", err)
	}
}

func TestSyncAddonBusTokens(t *testing.T) {
	root := t.TempDir()
	state := t.TempDir()
	r := Realizer{
		Root:     root,
		StateDir: state,
	}

	// Empty sync on clean host is a no-op and does not create /run/andaru-addons.
	if err := r.SyncAddonBusTokens(t.Context(), nil); err != nil {
		t.Fatalf("empty sync: %v", err)
	}
	if _, err := os.Stat(root + "/run/andaru-addons"); !os.IsNotExist(err) {
		t.Fatalf("empty sync created /run/andaru-addons: err=%v", err)
	}

	// Create bus-socket dir to confirm it is never touched.
	busSockDir := root + addonBusSocketHostDir
	if err := os.MkdirAll(busSockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(busSockDir, "bus.sock"), []byte("sock"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write two tokens and verify mode 0400 and content.
	if err := r.SyncAddonBusTokens(t.Context(), map[string]string{
		"alpha": "tok-alpha-1",
		"beta":  "tok-beta-1",
	}); err != nil {
		t.Fatalf("SyncAddonBusTokens: %v", err)
	}
	for slug, want := range map[string]string{"alpha": "tok-alpha-1", "beta": "tok-beta-1"} {
		p := root + "/run/andaru-addons/" + slug + "/bus/token"
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if info.Mode().Perm() != 0o400 {
			t.Fatalf("%s mode = %o, want 0400", p, info.Mode().Perm())
		}
		got, err := os.ReadFile(p)
		if err != nil || string(got) != want {
			t.Fatalf("%s content = %q, err=%v; want %q", p, got, err, want)
		}
	}

	// Rotate alpha and revoke beta: beta's token is removed, alpha's is replaced, bus-socket untouched.
	if err := r.SyncAddonBusTokens(t.Context(), map[string]string{
		"alpha": "tok-alpha-2",
	}); err != nil {
		t.Fatalf("SyncAddonBusTokens rotate: %v", err)
	}
	if got, err := os.ReadFile(root + "/run/andaru-addons/alpha/bus/token"); err != nil || string(got) != "tok-alpha-2" {
		t.Fatalf("alpha rotated = %q, err=%v", got, err)
	}
	if _, err := os.Stat(root + "/run/andaru-addons/beta/bus/token"); !os.IsNotExist(err) {
		t.Fatalf("expected beta token removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(busSockDir, "bus.sock")); err != nil {
		t.Fatalf("bus-socket touched: %v", err)
	}

	// Invalid slug or token rejected before modifying files.
	if err := r.SyncAddonBusTokens(t.Context(), map[string]string{"Bad": "tok"}); err == nil {
		t.Fatal("expected error for invalid slug")
	}
	if err := r.SyncAddonBusTokens(t.Context(), map[string]string{"alpha": "line1\nline2"}); err == nil {
		t.Fatal("expected error for newline in token")
	}
}

// systemd takes an add-on's start before it runs: a rollback whose add-on then fails has not restored it, and stays
// pending for the timer to try again.
func TestRollbackWaitsForTheAddOnsItRestores(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	unitState := "active"
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r := Realizer{
		StateDir: dir, Root: t.TempDir(), Now: func() time.Time { return now }, Uptime: fixedUptime, VerifyWait: 10 * time.Second,
		Poll: time.Millisecond, LockWait: 10 * time.Second, Chown: func(string, int, int) error { return nil },
		HealthGet: func(context.Context, string) (int, error) { return 200, nil },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case filepath.Base(name) == "systemctl" && len(args) >= 4 && args[0] == "show" && args[2] == "ActiveState":
				return []byte(unitState + "\n"), nil
			case filepath.Base(name) == "networkctl" && len(args) >= 1 && args[0] == "list":
				return []byte(`{"Interfaces":[]}`), nil
			case filepath.Base(name) == "ip":
				return []byte(`[]`), nil
			}
			return nil, nil
		},
	}
	var ids []int
	for _, host := range []string{"gw1", "gw2"} {
		m, files := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME="+host+"\n")
		m.SavedVersion = host
		id, err := Create(Dir(dir), m, files)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if host == "gw1" {
			if err := r.Confirm(t.Context(), id); err != nil {
				t.Fatal(err)
			}
		}
		ids = append(ids, id)
	}
	mu.Lock()
	unitState = "failed"
	mu.Unlock()
	if err := r.Rollback(t.Context(), ids[1], "requested"); err == nil {
		t.Fatal("a rollback whose add-on failed succeeded")
	}
	if p, err := readPointers(Dir(dir)); err != nil || !is(p.Pending, ids[1]) {
		t.Fatalf("pointers %+v, %v", p, err)
	}
}

// The restore after a failed activation checks the add-ons it restores too: one that fails leaves the generation
// pending for the timer's rollback, as a converge that fails does (#603).
func TestFailedActivationWaitsForTheAddOnsItRestores(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	unitState := "active"
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r := Realizer{
		StateDir: dir, Root: t.TempDir(), Now: func() time.Time { return now }, Uptime: fixedUptime, VerifyWait: 10 * time.Second,
		Poll: time.Millisecond, LockWait: 10 * time.Second, Chown: func(string, int, int) error { return nil },
		HealthGet: func(context.Context, string) (int, error) { return 200, nil },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case filepath.Base(name) == "systemctl" && len(args) >= 4 && args[0] == "show" && args[2] == "ActiveState":
				return []byte(unitState + "\n"), nil
			case filepath.Base(name) == "networkctl" && len(args) >= 1 && args[0] == "list":
				return []byte(`{"Interfaces":[]}`), nil
			case filepath.Base(name) == "ip":
				return []byte(`[]`), nil
			}
			return nil, nil
		},
	}
	var ids []int
	for _, host := range []string{"gw1", "gw2"} {
		m, files := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME="+host+"\n")
		m.SavedVersion = host
		id, err := Create(Dir(dir), m, files)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := r.Activate(t.Context(), ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := r.Confirm(t.Context(), ids[0]); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	unitState = "failed"
	mu.Unlock()
	if err := r.Activate(t.Context(), ids[1]); err == nil || !strings.Contains(err.Error(), "restoring what ran before failed") {
		t.Fatalf("activate = %v, want a failed restore", err)
	}
	if p, err := readPointers(Dir(dir)); err != nil || !is(p.Pending, ids[1]) {
		t.Fatalf("pointers %+v, %v", p, err)
	}
	if g, err := Read(Dir(dir), ids[1]); err != nil || g.State.State != Activating {
		t.Fatalf("state %+v, %v", g.State, err)
	}
}

// An add-on the previous generation names that fails, as when its image is gone, gives way to last-known-good, as a
// converge that fails does.
func TestRollbackFallsBackToLastKnownGoodWhenAnAddOnFails(t *testing.T) {
	dir, root := t.TempDir(), t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	broken := false
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r := Realizer{
		StateDir: dir, Root: root, Now: func() time.Time { return now }, Uptime: fixedUptime, VerifyWait: 10 * time.Second,
		Poll: time.Millisecond, LockWait: 10 * time.Second, Chown: func(string, int, int) error { return nil },
		HealthGet: func(context.Context, string) (int, error) { return 200, nil },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case filepath.Base(name) == "systemctl" && len(args) >= 4 && args[0] == "show" && args[2] == "ActiveState":
				// The previous generation's add-on no longer starts.
				env, _ := os.ReadFile(root + "/run/andaru-addons/tailscale/andaru-addon-tailscale.env")
				if broken && strings.Contains(string(env), "gw2") {
					return []byte("failed\n"), nil
				}
				return []byte("active\n"), nil
			case filepath.Base(name) == "networkctl" && len(args) >= 1 && args[0] == "list":
				return []byte(`{"Interfaces":[]}`), nil
			case filepath.Base(name) == "ip":
				return []byte(`[]`), nil
			}
			return nil, nil
		},
	}
	var ids []int
	for _, host := range []string{"gw1", "gw2", "gw3"} {
		m, files := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME="+host+"\n")
		m.SavedVersion = host
		id, err := Create(Dir(dir), m, files)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if host != "gw3" {
			if err := r.Confirm(t.Context(), id); err != nil {
				t.Fatal(err)
			}
		}
		ids = append(ids, id)
	}
	mu.Lock()
	broken = true
	mu.Unlock()
	if err := r.Rollback(t.Context(), ids[2], "requested"); err != nil {
		t.Fatal(err)
	}
	p, err := readPointers(Dir(dir))
	if err != nil || p.Pending != nil || !is(p.Live, ids[0]) {
		t.Fatalf("pointers %+v, %v", p, err)
	}
	if g, err := Read(Dir(dir), ids[2]); err != nil || !g.ReasonIs(ReasonRequestedLastKnownGood) {
		t.Fatalf("state %+v, %v", g.State, err)
	}
}

// An apply removes the add-on files the live generation placed and the new one drops, though held never walks the
// add-on's directory.
func TestApplyRemovesTheAddOnFilesItDrops(t *testing.T) {
	dir, root := t.TempDir(), t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r := Realizer{
		StateDir: dir, Root: root, Now: func() time.Time { return now }, Uptime: fixedUptime, VerifyWait: 10 * time.Second,
		Poll: time.Millisecond, LockWait: 10 * time.Second, Chown: func(string, int, int) error { return nil },
		HealthGet: func(context.Context, string) (int, error) { return 200, nil },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch {
			case filepath.Base(name) == "systemctl" && len(args) >= 4 && args[0] == "show" && args[2] == "ActiveState":
				return []byte("active\n"), nil
			case filepath.Base(name) == "networkctl" && len(args) >= 1 && args[0] == "list":
				return []byte(`{"Interfaces":[]}`), nil
			case filepath.Base(name) == "ip":
				return []byte(`[]`), nil
			}
			return nil, nil
		},
	}
	routes := "/run/andaru-addons/tailscale/settings/routes.json"
	for i, drop := range []bool{false, true} {
		m, files := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME=gw1\n")
		m.SavedVersion = []string{"1", "2"}[i]
		if drop {
			delete(files, routes)
			m.Files = slices.DeleteFunc(m.Files, func(f FileEntry) bool { return f.Path == routes })
		}
		id, err := Create(Dir(dir), m, files)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if err := r.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(root + routes); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the dropped settings file stayed: %v", err)
	}
}

// Each candidate has a verb's time of its own: a previous generation whose add-on hangs until its time is up still
// leaves last-known-good its chance.
func TestASlowPreviousGenerationLeavesLastKnownGoodItsTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, root := t.TempDir(), t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		broken := false
		r := Realizer{
			StateDir: dir, Root: root, Now: time.Now, Uptime: fixedUptime, VerifyWait: 10 * time.Second,
			Poll: time.Second, LockWait: 10 * time.Second, Chown: func(string, int, int) error { return nil },
			HealthGet: func(context.Context, string) (int, error) { return 200, nil },
			Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if err := ctx.Err(); err != nil {
					return nil, err // as a command started out of time is killed
				}
				mu.Lock()
				env, _ := os.ReadFile(root + "/run/andaru-addons/tailscale/andaru-addon-tailscale.env")
				hangs := broken && strings.Contains(string(env), "gw2")
				mu.Unlock()
				switch {
				case hangs && filepath.Base(name) == "systemctl" && len(args) > 0 && args[0] == "start":
					<-ctx.Done() // the previous generation's add-on never answers
					return nil, ctx.Err()
				case filepath.Base(name) == "systemctl" && len(args) >= 4 && args[0] == "show" && args[2] == "ActiveState":
					return []byte("active\n"), nil
				case filepath.Base(name) == "networkctl" && len(args) >= 1 && args[0] == "list":
					return []byte(`{"Interfaces":[]}`), nil
				case filepath.Base(name) == "ip":
					return []byte(`[]`), nil
				}
				return nil, nil
			},
		}
		var ids []int
		for _, host := range []string{"gw1", "gw2", "gw3"} {
			m, files := testAddonFiles("http://127.0.0.1:9002/healthz", "TS_HOSTNAME="+host+"\n")
			m.SavedVersion = host
			id, err := Create(Dir(dir), m, files)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Activate(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			if host != "gw3" {
				if err := r.Confirm(t.Context(), id); err != nil {
					t.Fatal(err)
				}
			}
			ids = append(ids, id)
		}
		mu.Lock()
		broken = true
		mu.Unlock()
		if err := r.Rollback(t.Context(), ids[2], "requested"); err != nil {
			t.Fatal(err)
		}
		if p, err := readPointers(Dir(dir)); err != nil || !is(p.Live, ids[0]) {
			t.Fatalf("pointers %+v, %v", p, err)
		}
	})
}

// A failed health probe's error, which may quote the add-on's URL and its query, stays out of the reason.
func TestHealthCheckReasonLeavesOutTheError(t *testing.T) {
	r := Realizer{
		Run: func(context.Context, string, ...string) ([]byte, error) { return []byte("active\n"), nil },
		HealthGet: func(context.Context, string) (int, error) {
			return 0, errors.New(`Get "http://127.0.0.1:9002/healthz?token=probe-credential": invalid Location "/%zz?token=probe-credential"`)
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reason := r.waitAddonReady(ctx, addonHealthSpec{slug: "tailscale", url: "http://127.0.0.1:9002/healthz?token=probe-credential", expectedStatus: 200}, time.Second)
	b, _ := reason.MarshalJSON()
	if reason == nil || reason.Key != addonHealthCheckFailed || strings.Contains(string(b), "probe-credential") {
		t.Fatalf("reason %s", b)
	}
}
