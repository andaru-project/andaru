package reset

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/kept"
)

// box is a host with Andaru's old state, its kept copies, and a fake systemd and engine.
type box struct {
	t        *testing.T
	env      Env
	keptRoot string
	outside  string
	mu       sync.Mutex
	commands []string
	// applied are the saved versions the fake engine was asked to apply; up says whether each comes up.
	applied []string
	up      func(n int) bool
	// pending makes apply n reach awaiting confirmation and stay there, as when the confirm is lost.
	pending func(n int) bool
	// inactive are units systemctl reports inactive before the reset.
	inactive []string
	// active are units systemctl show reports active; realizing and queued are what list-units and list-jobs report for realize units.
	active    map[string]bool
	realizing string
	queued    string
	// show runs at each systemctl show, with its unit.
	show func(unit string)
	// onStop runs at the first systemctl stop, to look at the tree then.
	onStop func()
	// fail makes commands with this prefix fail, once each time it is set.
	fail string
	// applyErr makes apply n report an error after it did its work, as when the confirm's answer is lost.
	applyErr func(n int) bool
	// onList runs, under mu, after each systemctl list-units has answered.
	onList func()
}

func newBox(t *testing.T) *box {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the reset requires root")
	}
	base := t.TempDir()
	b := &box{t: t, keptRoot: filepath.Join(base, "andaru-kept"), outside: filepath.Join(base, "outside"), up: func(int) bool { return true }}
	state := filepath.Join(base, "andaru")
	b.env = Env{
		StateDir: state, Dir: filepath.Join(base, "andaru-reset"), KeptRoot: b.keptRoot,
		Realizer: generation.Realizer{StateDir: state, Root: filepath.Join(base, "root"), Run: b.run, Now: time.Now, LockWait: time.Second},
		Run:      b.run,
		Apply:    b.apply,
		ConsolePassword: func(ctx context.Context, hash []byte) error {
			_, err := b.run(ctx, "console-password", string(hash))
			return err
		},
	}
	if err := os.MkdirAll(filepath.Join(base, "root", "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	b.oldState()
	return b
}

func (b *box) run(_ context.Context, name string, args ...string) ([]byte, error) {
	b.mu.Lock()
	command := filepath.Base(name) + " " + strings.Join(args, " ")
	b.commands = append(b.commands, command)
	stop := b.onStop
	if strings.HasPrefix(command, "systemctl stop") {
		b.onStop = nil
	}
	fail := b.fail != "" && strings.HasPrefix(command, b.fail)
	if fail {
		b.fail = ""
	}
	b.mu.Unlock()
	if fail {
		return nil, errors.New("injected failure: " + command)
	}
	if stop != nil && strings.HasPrefix(command, "systemctl stop") {
		stop()
	}
	if strings.HasPrefix(command, "systemctl is-active --quiet ") && slices.Contains(b.inactive, args[len(args)-1]) {
		return nil, errors.New("inactive")
	}
	if strings.HasPrefix(command, "systemctl show") {
		unit := args[len(args)-1]
		b.mu.Lock()
		show, state := b.show, "inactive"
		if b.active[unit] {
			state = "active"
		}
		b.mu.Unlock()
		if show != nil {
			show(unit)
		}
		return []byte("ActiveState=" + state + "\nUnitFileState=static\n"), nil
	}
	if strings.HasPrefix(command, "systemctl list-units") {
		b.mu.Lock()
		defer b.mu.Unlock()
		out := []byte(b.realizing)
		if b.onList != nil {
			b.onList()
		}
		return out, nil
	}
	if strings.HasPrefix(command, "systemctl list-jobs") {
		b.mu.Lock()
		defer b.mu.Unlock()
		return []byte(b.queued), nil
	}
	return nil, nil
}

// apply is the engine: it makes the saved version a confirmed, live generation when it comes up.
func (b *box) apply(_ context.Context, saved string) (bool, error) {
	b.applied = append(b.applied, saved)
	pending := b.pending != nil && b.pending(len(b.applied))
	if !b.up(len(b.applied)) && !pending {
		return false, nil
	}
	dir := generation.Dir(b.env.StateDir)
	id, err := generation.Create(dir, generation.Manifest{SavedVersion: saved, ConfirmTimeoutSeconds: 120}, nil)
	if err != nil {
		return false, err
	}
	var p generation.Pointers
	data, err := os.ReadFile(filepath.Join(dir, "pointers.json"))
	if err == nil {
		err = json.Unmarshal(data, &p)
	}
	if err != nil {
		return false, err
	}
	if pending {
		p.Pending, p.Live = &id, &id
		write(b.t, filepath.Join(dir, itoa(id), "state.json"), `{"state":"awaiting","previous":null}`)
	} else {
		p.Confirmed, p.Live = &id, &id
	}
	data, _ = json.Marshal(p)
	if err := os.WriteFile(filepath.Join(dir, "pointers.json"), data, 0o600); err != nil {
		return false, err
	}
	if b.applyErr != nil && b.applyErr(len(b.applied)) {
		return false, errors.New("the confirm's answer was lost")
	}
	return !pending, nil
}

// networkFixture is a copy of config's fixture, embedded so the test binary runs without the source tree, as in CI.
//
//go:embed testdata/network.json
var networkFixture []byte

// network is the fixture declaration with its LAN as the management segment, without IPv6.
func network(t *testing.T) map[string]any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(networkFixture, &d); err != nil {
		t.Fatal(err)
	}
	lan := d["segments"].([]any)[1].(map[string]any)
	lan["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "none"}
	d["management"] = map[string]any{"segment": lan["id"]}
	return d
}

// oldState is a box that ran Andaru's network: configuration, an old administrator, a live generation, unrelated files.
func (b *box) oldState() {
	t, ctx := b.t, context.Background()
	cs, err := config.Open(ctx, b.env.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	cs.Close()
	ids, err := identity.Open(ctx, b.env.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = ids.BootstrapAdmin(ctx, "olduser", "", []byte("an-old-admin-password-41")); err != nil {
		t.Fatal(err)
	}
	ids.Close()
	dir := generation.Dir(b.env.StateDir)
	if _, err := generation.Create(dir, generation.Manifest{SavedVersion: "1", ConfirmTimeoutSeconds: 120}, nil); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "1", "state.json"), `{"state":"confirmed","previous":null}`)
	write(t, filepath.Join(dir, "pointers.json"), `{"confirmed":1,"lastKnownGood":null,"pending":null,"live":1}`)
	write(t, filepath.Join(b.env.StateDir, "addons", "plugin", "settings.json"), `{}`)
	if err := os.Symlink(b.outside, filepath.Join(b.env.StateDir, "link-out")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(b.outside, "recovery", "state.json"), `{"untouched":true}`)
	d := network(t)
	value, _ := json.Marshal(d)
	closure, err := config.LANClosure(value)
	if err != nil {
		t.Fatal(err)
	}
	store, err := kept.OpenIn(b.keptRoot, b.env.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Put(ctx, "last-lan", closure, true); err != nil {
		t.Fatal(err)
	}
	first := []byte(`{"kind":"lan-closure","first":true}`)
	if err = store.Put(ctx, "first", first, false); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const resetPassword = "unique-reset-password-41"

var resetHashes = sync.OnceValues(func() (identity.AdminHashes, error) {
	return identity.HashAdminPassword(context.Background(), []byte(resetPassword))
})

// testHashes are the hashes of resetPassword, the admin password every test reset is given.
func testHashes(t testing.TB) identity.AdminHashes {
	t.Helper()
	hashes, err := resetHashes()
	if err != nil {
		t.Fatal(err)
	}
	return hashes
}

// A reset with no verifier would leave a box nobody can sign in to, and one with no console hash a console nobody can
// log in to: both are refused before anything is written.
func TestPlanNeedsAVerifier(t *testing.T) {
	b := newBox(t)
	full := testHashes(t)
	for _, hashes := range []identity.AdminHashes{{}, {Verifier: full.Verifier}, {Console: full.Console}} {
		if _, err := Plan(context.Background(), b.env, hashes, config.ManagementDHCP{}, false, false, Console); err == nil {
			t.Fatalf("a plan with %+v", hashes)
		}
	}
	if _, err := os.Stat(journalPath(b.env.Dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal: %v", err)
	}
}

func (b *box) plan() Operation {
	b.t.Helper()
	op, err := Plan(context.Background(), b.env, testHashes(b.t), config.ManagementDHCP{}, false, false, Console)
	if err != nil {
		b.t.Fatal(err)
	}
	return op
}

// accounts lists the logins left in the identity store.
func (b *box) accounts() []string {
	b.t.Helper()
	ids, err := identity.Open(context.Background(), b.env.StateDir)
	if err != nil {
		b.t.Fatal(err)
	}
	defer ids.Close()
	page, err := ids.ListAccounts(context.Background(), "", 100)
	if err != nil {
		b.t.Fatal(err)
	}
	var out []string
	for _, a := range page.Items {
		out = append(out, a.Login)
	}
	return out
}

// head is the saved declaration the fresh store holds now.
func (b *box) head() map[string]any {
	b.t.Helper()
	cs, err := config.Open(context.Background(), b.env.StateDir)
	if err != nil {
		b.t.Fatal(err)
	}
	defer cs.Close()
	docs, err := cs.Export(context.Background(), "", false)
	if err != nil {
		b.t.Fatal(err)
	}
	var d map[string]any
	if err = json.Unmarshal(docs.Configuration, &d); err != nil {
		b.t.Fatal(err)
	}
	return d
}

func (b *box) ran(prefix string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.ContainsFunc(b.commands, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

// wantDone checks what every finished reset leaves: the last LAN, with no WAN.
func (b *box) wantDone() {
	t := b.t
	t.Helper()
	if _, err := os.Stat(journalPath(b.env.Dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal left: %v", err)
	}
	if _, err := os.Stat(filepath.Join(b.env.StateDir, MarkerName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker left: %v", err)
	}
	if got := b.accounts(); !slices.Equal(got, []string{"admin"}) {
		t.Fatalf("accounts = %v", got)
	}
	for _, gone := range []string{"addons", "link-out"} {
		if _, err := os.Lstat(filepath.Join(b.env.StateDir, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived the wipe", gone)
		}
	}
	if data, err := os.ReadFile(filepath.Join(b.outside, "recovery", "state.json")); err != nil || string(data) != `{"untouched":true}` {
		t.Fatalf("the upgrade copy changed: %q %v", data, err)
	}
	store, _ := kept.OpenIn(b.keptRoot, b.env.StateDir)
	if data, err := store.Read("first"); err != nil || string(data) != `{"kind":"lan-closure","first":true}` {
		t.Fatalf("first/ changed: %q %v", data, err)
	}
	// The fresh tree is a reset tree: boot keeps it fenced.
	if data, err := os.ReadFile(filepath.Join(generation.Dir(b.env.StateDir), "baseline", "manifest.json")); err != nil || string(data) != "{\"reset\":true}\n" {
		t.Fatalf("baseline manifest = %q, %v", data, err)
	}
	if segments := len(b.head()["segments"].([]any)); segments != 1 {
		t.Fatalf("saved head has %d segments, want the management one", segments)
	}
	if b.ran("systemctl reboot") || !b.ran("systemctl start andaru-engine.service") {
		t.Fatalf("units = %q", b.commands)
	}
}

func TestResetOnLastLAN(t *testing.T) {
	b := newBox(t)
	b.onStop = func() {
		if !kept.LiveTreeUsable(b.env.StateDir) {
			t.Error("the tree was wiped before Andaru stopped")
		}
	}
	b.plan()
	op, err := Resume(context.Background(), b.env)
	if err != nil || op.Phase != Up {
		t.Fatalf("phase %s: %v", op.Phase, err)
	}
	if len(b.applied) != 1 {
		t.Fatalf("applied %v", b.applied)
	}
	b.wantDone()
	if dhcp := b.head()["dhcp"]; dhcp != nil {
		t.Fatalf("a DHCP server nobody chose: %v", dhcp)
	}
	ids, _ := identity.Open(context.Background(), b.env.StateDir)
	defer ids.Close()
	page, _ := ids.ListAccounts(context.Background(), "", 10)
	if ok, err := ids.VerifyPassword(context.Background(), page.Items[0].ID, []byte(resetPassword)); err != nil || !ok {
		t.Fatalf("the password the reset was given: %v %v", ok, err)
	}
	// The console's admin gets it too (#535).
	console := testHashes(t).Console
	if !slices.Contains(b.commands, "console-password "+string(console)) || !identity.MatchConsoleHash(console, []byte(resetPassword)) {
		t.Fatalf("the console's password was not given: %v", b.commands)
	}
}

// The management LAN comes back with the DHCP server the reset was given (#541), and with none when it was given none.
func TestResetBringsTheDHCPChosen(t *testing.T) {
	b := newBox(t)
	store, _ := kept.OpenIn(b.keptRoot, b.env.StateDir)
	body, err := store.Read("last-lan")
	if err != nil {
		t.Fatal(err)
	}
	offered, err := config.KeptDHCP(body)
	if err != nil || !offered.Enabled {
		t.Fatalf("offered %+v, %v", offered, err)
	}
	// Not the range offered, so a reset that dropped the choice for the offer would show.
	chosen := config.ManagementDHCP{Enabled: true, First: offered.First, Last: offered.First}
	if _, err = Plan(context.Background(), b.env, testHashes(t), chosen, false, false, Console); err != nil {
		t.Fatal(err)
	}
	if op, err := Resume(context.Background(), b.env); err != nil || op.Phase != Up {
		t.Fatalf("phase %s: %v", op.Phase, err)
	}
	dhcp, _ := b.head()["dhcp"].([]any)
	if len(dhcp) != 1 || !reflect.DeepEqual(dhcp[0].(map[string]any)["ranges"], []any{map[string]any{"first": chosen.First, "last": chosen.Last}}) {
		t.Fatalf("dhcp = %v", b.head()["dhcp"])
	}
}

// A range that no longer fits the kept LAN, which changed after it was checked, costs the DHCP server, not the LAN.
func TestResetDropsADHCPRangeThatNoLongerFits(t *testing.T) {
	b := newBox(t)
	if _, err := Plan(context.Background(), b.env, testHashes(t), config.ManagementDHCP{Enabled: true, First: "203.0.113.10", Last: "203.0.113.20"}, false, false, Console); err != nil {
		t.Fatal(err)
	}
	if op, err := Resume(context.Background(), b.env); err != nil || op.Phase != Up {
		t.Fatalf("phase %s: %v", op.Phase, err)
	}
	if dhcp := b.head()["dhcp"]; dhcp != nil {
		t.Fatalf("dhcp = %v", dhcp)
	}
}

// A reset run from a shell, with its usual umask, still writes the stores' files 0600.
func TestResetUnderShellUmask(t *testing.T) {
	b := newBox(t)
	b.plan()
	defer syscall.Umask(syscall.Umask(0o022))
	if op, err := Resume(context.Background(), b.env); err != nil || op.Phase != Up {
		t.Fatalf("phase %s: %v", op.Phase, err)
	}
}

// A reset empties the settings repository's local repository and inbox, and outbound's clone, and keeps their
// directories.
func TestResetEmptiesSyncTree(t *testing.T) {
	b := newBox(t)
	b.env.SyncDir = filepath.Join(t.TempDir(), "andaru-sync")
	b.env.SyncCache = filepath.Join(b.env.SyncDir, "cache")
	for _, p := range []string{"repo/.git/objects/ab/cdef", "repo/shared/config.json", "in/config.json", "cache/repo/HEAD", "cache/ssh-1/deploy"} {
		file := filepath.Join(b.env.SyncDir, p)
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("old"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	b.plan()
	if op, err := Resume(context.Background(), b.env); err != nil || op.Phase != Up {
		t.Fatalf("phase %s: %v", op.Phase, err)
	}
	for _, dir := range []string{"repo", "in", "cache"} {
		if left, err := os.ReadDir(filepath.Join(b.env.SyncDir, dir)); err != nil || len(left) != 0 {
			t.Errorf("%s after the reset: %v %v", dir, left, err)
		}
	}
	// Outbound reads the local repository, writes the inbox and keeps its cache: it stops before the wipe and starts
	// after it.
	if !b.ran("systemctl stop andaru-outbound.service") || !b.ran("systemctl start andaru-outbound.service") {
		t.Errorf("andaru-outbound was not stopped and started again: %v", b.commands)
	}
}

// logs writes what a box keeps logs in under a root of its own, and returns the files a reset deletes and those it
// empties.
func (b *box) logs() (deleted, emptied []string) {
	b.t.Helper()
	b.env.LogRoot = b.t.TempDir()
	for _, p := range []string{
		"var/log/journal/0123/system.journal", "var/log/journal/0123/system@1.journal", "var/log/journal/0123.firewall/system.journal",
		"run/log/journal/0123/system.journal", "var/lib/rsyslog/imjournal.state", "var/lib/rsyslog/forward-ab.00000001",
		"var/lib/rsyslog/firewall/forward-cd.qi", "var/lib/systemd/coredump/core.andaru.zst", "var/lib/systemd/pstore/1/dmesg.txt",
		"var/lib/lastlog/lastlog2.db",
	} {
		deleted = append(deleted, filepath.Join(b.env.LogRoot, p))
	}
	for _, p := range []string{"var/log/audit/audit.log", "var/log/btmp"} {
		emptied = append(emptied, filepath.Join(b.env.LogRoot, p))
	}
	for _, path := range append(slices.Clone(deleted), emptied...) {
		write(b.t, path, "an old entry")
	}
	if err := os.Symlink(filepath.Join(b.outside, "recovery", "state.json"), filepath.Join(b.env.LogRoot, "var/log/README")); err != nil {
		b.t.Fatal(err)
	}
	return deleted, emptied
}

const restartJournals = "systemctl try-restart systemd-journald.service systemd-journald@*.service"

// A reset deletes the logs, whatever journal namespace or queue holds them. What programs hold open stays, empty, and
// so do the directories, with their owners and labels. One cut before or while it deletes them finishes when it resumes.
func TestResetDeletesLogs(t *testing.T) {
	for _, step := range []string{"", "logs", restartJournals} {
		t.Run(step, func(t *testing.T) {
			b := newBox(t)
			deleted, emptied := b.logs()
			held, err := os.OpenFile(emptied[0], os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			b.plan()
			if step != "" {
				cut := false
				b.env.failAt = func(s string) error {
					if s == step && !cut {
						cut = true
						return errors.New("crash at " + s)
					}
					return nil
				}
				if step == restartJournals {
					b.fail = step
				}
				if op, err := Resume(context.Background(), b.env); err == nil || op.Phase != TornDown {
					t.Fatalf("not cut: phase %s, %v", op.Phase, err)
				}
				write(t, deleted[0], "an old entry, written as the box went down")
			}
			if op, err := Resume(context.Background(), b.env); err != nil || op.Phase != Up {
				t.Fatalf("phase %s: %v", op.Phase, err)
			}
			b.wantDone()
			for _, path := range deleted {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s is left: %v", path, err)
				}
				if _, err := os.Stat(filepath.Dir(path)); err != nil {
					t.Error(err)
				}
			}
			if _, err := held.WriteString("new"); err != nil {
				t.Fatal(err)
			}
			for i, want := range []string{"new", ""} {
				if got, err := os.ReadFile(emptied[i]); err != nil || string(got) != want {
					t.Errorf("%s holds %q, not %q: %v", emptied[i], got, want, err)
				}
			}
			if got, err := os.ReadFile(filepath.Join(b.outside, "recovery", "state.json")); err != nil || len(got) == 0 {
				t.Errorf("the symlink's target went: %q %v", got, err)
			}
			if !b.ran(restartJournals) {
				t.Errorf("the journals were not restarted: %v", b.commands)
			}
		})
	}
}

// A log that cannot be deleted fails the reset, which a retry goes on with, and the journals restart all the same, once
// the other logs are gone. A directory the box does not have is no failure.
func TestUndeletableLogRestartsJournals(t *testing.T) {
	b := newBox(t)
	b.logs()
	dir := filepath.Join(b.env.LogRoot, "run/log")
	for _, gone := range []string{dir, filepath.Join(b.env.LogRoot, "var/lib/systemd/pstore")} {
		if err := os.RemoveAll(gone); err != nil {
			t.Fatal(err)
		}
	}
	write(t, dir, "a file where a directory belongs")
	run := b.env.Run
	b.env.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if slices.Contains(args, "systemd-journald.service") {
			for _, log := range []string{"var/log/journal/0123/system.journal", "var/lib/rsyslog/imjournal.state", "var/lib/lastlog/lastlog2.db"} {
				if _, err := os.Stat(filepath.Join(b.env.LogRoot, log)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s is left as the journals restart: %v", log, err)
				}
			}
		}
		return run(ctx, name, args...)
	}
	b.plan()
	if op, err := Resume(context.Background(), b.env); err == nil || op.Phase != TornDown {
		t.Fatalf("phase %s: %v", op.Phase, err)
	}
	if !b.ran(restartJournals) {
		t.Fatalf("the journals were not restarted: %v", b.commands)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if op, err := Resume(context.Background(), b.env); err != nil || op.Phase != Up {
		t.Fatalf("phase %s: %v", op.Phase, err)
	}
}

// A file that cannot be deleted is reported, and keeps no other one.
func TestUndeletableLogKeepsNoOther(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a"), "an old entry")
	write(t, filepath.Join(dir, "b"), "an old entry")
	err := clearFiles(dir, func(path string) bool {
		if path == "a" { // a directory that is not empty takes its place
			if err := os.Remove(filepath.Join(dir, "a")); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "a", "c"), "")
		}
		return false
	})
	if err == nil {
		t.Error("no failure")
	}
	if _, err := os.Stat(filepath.Join(dir, "b")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("b is left: %v", err)
	}
}

// A reset given up before its teardown, and one whose wipe fails, keep the logs that say why.
func TestFailedResetKeepsLogs(t *testing.T) {
	for name, breakIt := range map[string]func(b *box){
		"given up": func(b *box) {
			write(b.t, filepath.Join(generation.Dir(b.env.StateDir), "baseline", "manifest.json"), "{")
		},
		"wipe fails": func(b *box) {
			b.env.failAt = func(s string) error {
				if s == "wipe:entry" {
					return errors.New("injected failure")
				}
				return nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			deleted, emptied := b.logs()
			b.plan()
			breakIt(b)
			if _, err := Resume(context.Background(), b.env); err == nil {
				t.Fatal("no failure")
			}
			for _, path := range append(deleted, emptied...) {
				if got, err := os.ReadFile(path); err != nil || string(got) != "an old entry" {
					t.Errorf("%s holds %q: %v", path, got, err)
				}
			}
		})
	}
}

func TestConsoleRequired(t *testing.T) {
	b := newBox(t)
	b.up = func(int) bool { return false }
	b.plan()
	op, err := Resume(context.Background(), b.env)
	if op.Phase != ConsoleRequired || err == nil || !strings.Contains(err.Error(), "CONSOLE_REQUIRED") {
		t.Fatalf("phase %s: %v", op.Phase, err)
	}
	if got := b.accounts(); !slices.Equal(got, []string{"admin"}) {
		t.Fatalf("accounts = %v", got)
	}
	if p, _, _ := generation.List(generation.Dir(b.env.StateDir)); p.Confirmed != nil {
		t.Fatalf("a generation was confirmed: %+v", p)
	}
	if !b.ran("nft -f") {
		t.Fatalf("deny-all not loaded: %q", b.commands)
	}
	if _, err := os.Stat(journalPath(b.env.Dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal left: %v", err)
	}
}

// A box that never ran Andaru's network, here with pointers as v0.5.0-a.1 writes them, has no network to bring up.
func TestNeverAppliedAppliesNothing(t *testing.T) {
	b := newBox(t)
	write(t, filepath.Join(generation.Dir(b.env.StateDir), "pointers.json"), `{"confirmed":null,"lastKnownGood":null,"pending":null,"live":null,"takeover":false}`)
	b.plan()
	op, err := Resume(context.Background(), b.env)
	if err != nil || op.Phase != Up || len(b.applied) != 0 {
		t.Fatalf("phase %s, applied %v: %v", op.Phase, b.applied, err)
	}
}

// The fresh audit store's first events name who started the reset, when, and from where, and that it completed.
func TestFreshAuditNamesStarter(t *testing.T) {
	b := newBox(t)
	by := Starter{Actor: authz.Actor{Kind: authz.ActorAccount, ID: "6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"}, Source: "192.0.2.10"}
	op, err := Plan(context.Background(), b.env, testHashes(t), config.ManagementDHCP{}, false, false, by)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Resume(context.Background(), b.env); err != nil {
		t.Fatal(err)
	}
	audits, err := audit.Open(context.Background(), b.env.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	events, err := audits.ListEvents(context.Background(), 0, 10)
	if err != nil || len(events) < 2 {
		t.Fatalf("events %v: %v", events, err)
	}
	started, completed := events[0], events[1]
	if started.Action != audit.ActionFactoryResetStarted || started.Actor != by.Actor || started.Source != by.Source ||
		!started.At.Equal(time.UnixMilli(op.Started.UnixMilli())) {
		t.Fatalf("first event %+v, want the start by %+v at %v", started, by, op.Started)
	}
	if completed.Action != audit.ActionRecoveryCompleted {
		t.Fatalf("second event %+v", completed)
	}
}

// The engine leaves a web reset's request in the state tree; the helper takes it once.
func TestRequestTakenOnce(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root-owned files")
	}
	dir := t.TempDir()
	want := Request{Admin: identity.AdminHashes{Verifier: []byte("$argon2id$v=19$x"), Console: []byte("$6$rounds=500000$x$y")}, StartedBy: Starter{Actor: authz.Actor{Kind: authz.ActorAccount, ID: "6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"}, Source: "192.0.2.10"}}
	if err := WriteRequest(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := TakeRequest(dir)
	if err != nil || string(got.Admin.Verifier) != string(want.Admin.Verifier) || string(got.Admin.Console) != string(want.Admin.Console) || got.StartedBy != want.StartedBy {
		t.Fatalf("request %+v: %v", got, err)
	}
	if _, err = TakeRequest(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a request taken twice: %v", err)
	}
}

func TestReboot(t *testing.T) {
	b := newBox(t)
	if _, err := Plan(context.Background(), b.env, testHashes(t), config.ManagementDHCP{}, true, true, Console); err != nil {
		t.Fatal(err)
	}
	if _, err := Resume(context.Background(), b.env); err != nil {
		t.Fatal(err)
	}
	if !b.ran("systemctl reboot") {
		t.Fatalf("no reboot: %q", b.commands)
	}
}

func TestPlanRefuses(t *testing.T) {
	cases := map[string]func(b *box){
		"unusable tree": func(b *box) { os.RemoveAll(filepath.Join(b.env.StateDir, "configuration")) },
		"pending apply": func(b *box) {
			write(b.t, filepath.Join(generation.Dir(b.env.StateDir), "pointers.json"), `{"confirmed":null,"lastKnownGood":null,"pending":1,"live":null,"takeover":true}`)
		},
		"running realize unit": func(b *box) {
			b.realizing = "andaru-realize-activate-2.service loaded activating start Andaru activation\n"
		},
		"queued realize job": func(b *box) {
			b.queued = "42 andaru-realize-activate-2.service start waiting\n"
		},
		"existing journal": func(b *box) { b.plan() },
	}
	for _, state := range []string{"activating", "awaiting_confirmation", "rolling_back"} {
		cases[state] = func(b *box) {
			write(b.t, filepath.Join(generation.Dir(b.env.StateDir), "2", "state.json"), `{"state":"`+state+`","previous":null}`)
		}
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			breakIt(b)
			before, _ := os.ReadFile(journalPath(b.env.Dir))
			_, err := Plan(context.Background(), b.env, testHashes(t), config.ManagementDHCP{}, false, false, Console)
			if err == nil {
				t.Fatal("planned")
			}
			// Only a tree with no state is not a reason to retry later.
			if errors.Is(err, ErrBusy) == (name == "unusable tree") {
				t.Fatalf("busy = %v: %v", errors.Is(err, ErrBusy), err)
			}
			after, _ := os.ReadFile(journalPath(b.env.Dir))
			if string(before) != string(after) || b.ran("systemctl stop") {
				t.Fatalf("the refusal changed something: %q", b.commands)
			}
		})
	}
}

// A realizer that runs when the units stop finishes its work: the reset waits for it and never stops it. The path and
// timer units stop before it is waited for, and andaru-web only after it finished: a prefix sync starts a failed one.
func TestStopDrainsRealizer(t *testing.T) {
	b := newBox(t)
	b.active = map[string]bool{"andaru-prefixes.service": true}
	probes := 0
	b.show = func(unit string) {
		if unit == "andaru-prefixes.service" && probes == 0 {
			if !b.ran("systemctl stop andaru-prefixes.path") || !b.ran("systemctl stop andaru-prefixes.timer") || b.ran("systemctl stop andaru-web.service") {
				t.Errorf("waited for the prefix sync after %q", b.commands)
			}
		}
		if unit == "andaru-prefixes.service" {
			if probes++; probes >= 3 {
				b.mu.Lock()
				b.active[unit] = false
				b.mu.Unlock()
			}
		}
	}
	b.plan()
	if _, err := Resume(context.Background(), b.env); err != nil {
		t.Fatal(err)
	}
	if probes < 3 {
		t.Fatal("the reset went on before the realizer finished")
	}
	if b.ran("systemctl stop andaru-prefixes.service") {
		t.Fatalf("stopped the realizer: %q", b.commands)
	}
}

// A planned reset that still finds an apply pending once it has waited for it gives up and touches nothing.
func TestResumeRechecksAtPlanned(t *testing.T) {
	b := newBox(t)
	b.plan()
	write(t, filepath.Join(generation.Dir(b.env.StateDir), "pointers.json"), `{"confirmed":null,"lastKnownGood":null,"pending":1,"live":null,"takeover":true}`)
	// The bubble's clock passes the wait at once: the apply stays pending whatever the wait.
	synctest.Test(t, func(t *testing.T) {
		if _, err := Resume(context.Background(), b.env); err == nil {
			t.Fatal("resumed over a pending apply")
		}
	})
	if b.ran("systemctl stop") {
		t.Fatalf("stopped units: %q", b.commands)
	}
	if active, _, _ := Active(b.env.Dir); active {
		t.Fatal("the refused reset left its journal")
	}
	if !kept.LiveTreeUsable(b.env.StateDir) {
		t.Fatal("the refused reset touched the tree")
	}
}

// Work that started after the plan, such as a status job the engine ran, is waited for, not a reason to give up.
func TestResumeWaitsForWorkAfterPlan(t *testing.T) {
	b := newBox(t)
	b.plan()
	b.realizing = "andaru-realize-wg-status-1.service loaded active running WireGuard status\n"
	b.onList = func() { b.realizing = "" } // runs under b.mu: the job ends once the reset has seen it
	op, err := Resume(context.Background(), b.env)
	if err != nil || op.Phase != Up {
		t.Fatalf("phase %s: %v", op.Phase, err)
	}
}

func TestAbortOnlyAtPlanned(t *testing.T) {
	b := newBox(t)
	b.plan()
	if err := Abort(b.env); err != nil {
		t.Fatal(err)
	}
	if active, _, _ := Active(b.env.Dir); active {
		t.Fatal("journal left after abort")
	}
	op := b.plan()
	op.Phase = Stopped
	if err := writeJournal(b.env.Dir, op); err != nil {
		t.Fatal(err)
	}
	if err := Abort(b.env); err == nil {
		t.Fatal("aborted a reset that had stopped Andaru")
	}
}

// A journal whose admin hashes the store would refuse is refused before a resume wipes anything (#538): the reset
// could never give admin its password.
func TestResumeRefusesBrokenAdminHashesBeforeTheWipe(t *testing.T) {
	b := newBox(t)
	op := b.plan()
	op.Phase = TornDown
	op.Admin.Console = []byte("$6$rounds=5000$broken")
	if err := writeJournal(b.env.Dir, op); err != nil {
		t.Fatal(err)
	}
	if _, err := Resume(context.Background(), b.env); !errors.Is(err, errInvalidAdmin) {
		t.Fatalf("resumed a reset with a broken console hash: %v", err)
	}
	if _, err := os.Stat(filepath.Join(b.env.StateDir, "addons", "plugin", "settings.json")); err != nil {
		t.Fatalf("the old state was wiped: %v", err)
	}
}

// A planned reset whose admin hashes are broken can still be aborted.
func TestAbortDropsAPlannedResetWithBrokenAdminHashes(t *testing.T) {
	b := newBox(t)
	op := b.plan()
	op.Admin.Console = []byte("$6$rounds=5000$broken")
	if err := writeJournal(b.env.Dir, op); err != nil {
		t.Fatal(err)
	}
	if err := Abort(b.env); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(journalPath(b.env.Dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the journal stayed: %v", err)
	}
}

func TestMarkerRequired(t *testing.T) {
	cases := map[string]func(b *box){
		"missing mount": func(b *box) { os.RemoveAll(b.env.StateDir) },
		"other reset":   func(b *box) { write(b.t, filepath.Join(b.env.StateDir, MarkerName), "another") },
		"symlink": func(b *box) {
			os.Remove(filepath.Join(b.env.StateDir, MarkerName))
			os.Symlink(journalPath(b.env.Dir), filepath.Join(b.env.StateDir, MarkerName))
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			b.plan()
			breakIt(b)
			if _, err := Resume(context.Background(), b.env); err == nil {
				t.Fatal("resumed on the wrong tree")
			}
			if b.ran("systemctl stop") {
				t.Fatalf("stopped units: %q", b.commands)
			}
			if name == "missing mount" {
				if _, err := os.Stat(b.env.StateDir); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("the missing tree was created")
				}
			}
		})
	}
}

func TestMarkerOrder(t *testing.T) {
	b := newBox(t)
	b.env.failAt = func(step string) error {
		if step == "plan:journal" {
			return errors.New("crash")
		}
		return nil
	}
	if _, err := Plan(context.Background(), b.env, testHashes(t), config.ManagementDHCP{}, false, false, Console); err == nil {
		t.Fatal("no crash")
	}
	if active, _, _ := Active(b.env.Dir); active {
		t.Fatal("journal written before the marker synced")
	}
	b.env.failAt = func(step string) error {
		if step == "drop:marker" {
			return errors.New("crash")
		}
		return nil
	}
	b.plan()
	if err := Abort(b.env); err == nil {
		t.Fatal("no crash")
	}
	if active, _, _ := Active(b.env.Dir); active {
		t.Fatal("journal left behind its marker")
	}
	b.env.failAt = nil
	op := b.plan()
	if err := checkMarker(b.env.StateDir, op.ID); err != nil {
		t.Fatalf("the next plan did not replace the stale marker: %v", err)
	}
}

// TestResumeAtEveryStep crashes once at each step, then resumes, and expects call 8's outcome.
func TestResumeAtEveryStep(t *testing.T) {
	steps := []string{string(Stopped), string(TornDown), "wipe:entry", string(Wiped), "fresh:audit", string(Fresh),
		string(ApplyingLastLAN), string(Up), "finish:drop"}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			b := newBox(t)
			b.plan()
			crashed := false
			b.env.failAt = func(s string) error {
				if s == step && !crashed {
					crashed = true
					return errors.New("crash at " + s)
				}
				return nil
			}
			if _, err := Resume(context.Background(), b.env); err == nil || !crashed {
				t.Fatalf("no crash at %s: %v", step, err)
			}
			if _, err := Resume(context.Background(), b.env); err != nil {
				t.Fatalf("resume: %v", err)
			}
			b.wantDone()
		})
	}
}

func TestWipeKeepsMountPoint(t *testing.T) {
	b := newBox(t)
	op := b.plan()
	// The ACME orders' runtime state goes with the rest: registered accounts and errors of a box being reset.
	if err := os.MkdirAll(filepath.Join(b.env.StateDir, "acme"), 0o700); err != nil || os.WriteFile(filepath.Join(b.env.StateDir, "acme", "state.json"), []byte(`{}`), 0o600) != nil {
		t.Fatal("seed the ACME state")
	}
	before, _ := os.Stat(b.env.StateDir)
	if err := wipe(b.env.StateDir, MarkerName, nil); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(b.env.StateDir)
	if err != nil || after.Mode() != before.Mode() {
		t.Fatalf("state directory %v: %v", after, err)
	}
	names, _ := os.ReadDir(b.env.StateDir)
	if len(names) != 1 || names[0].Name() != MarkerName {
		t.Fatalf("left %v", names)
	}
	if err := checkMarker(b.env.StateDir, op.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(b.outside, "recovery", "state.json")); err != nil {
		t.Fatalf("the symlink's target went: %v", err)
	}
}

func itoa(n int) string { data, _ := json.Marshal(n); return string(data) }

// A last-LAN apply whose confirm never happens is rolled back before the console is required.
func TestUnconfirmedLastLANRollsBack(t *testing.T) {
	b := newBox(t)
	b.pending = func(n int) bool { return n == 1 }
	b.plan()
	op, err := Resume(context.Background(), b.env)
	if op.Phase != ConsoleRequired || err == nil || len(b.applied) != 1 {
		t.Fatalf("phase %s, applied %v: %v", op.Phase, b.applied, err)
	}
	p, _, _ := generation.List(generation.Dir(b.env.StateDir))
	if p.Pending != nil {
		t.Fatalf("the unconfirmed last LAN is still pending: %+v", p)
	}
}

func TestAbortRefusedWhileRunning(t *testing.T) {
	b := newBox(t)
	b.plan()
	fence, err := lockFile(filepath.Join(b.env.Dir, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer fence.Close()
	if err := Abort(b.env); err == nil {
		t.Fatal("aborted a running reset")
	}
	if active, _, _ := Active(b.env.Dir); !active {
		t.Fatal("the journal went")
	}
}

func TestOnlyActiveUnitsStart(t *testing.T) {
	b := newBox(t)
	b.inactive = []string{"andaru-web.service"}
	b.plan()
	if _, err := Resume(context.Background(), b.env); err != nil {
		t.Fatal(err)
	}
	if b.ran("systemctl start andaru-web.service") || !b.ran("systemctl start andaru-engine.service") {
		t.Fatalf("units = %q", b.commands)
	}
}

func TestAbortRefusedOnceStopping(t *testing.T) {
	b := newBox(t)
	b.plan()
	b.fail = "systemctl stop andaru-leases.path"
	if _, err := Resume(context.Background(), b.env); err == nil {
		t.Fatal("no failure")
	}
	if err := Abort(b.env); err == nil {
		t.Fatal("aborted a reset that had stopped the web service")
	}
}

// The units that ran are sampled once: a retry after a stop failed restarts them, not what was left running.
func TestUnitSampleSurvivesRetry(t *testing.T) {
	b := newBox(t)
	b.plan()
	b.fail = "systemctl stop andaru-leases.path"
	if _, err := Resume(context.Background(), b.env); err == nil {
		t.Fatal("no failure")
	}
	b.inactive = []string{"andaru-web.service"} // stopped by the attempt that failed
	if _, err := Resume(context.Background(), b.env); err != nil {
		t.Fatal(err)
	}
	if !b.ran("systemctl start andaru-web.service") {
		t.Fatalf("web stayed down: %q", b.commands)
	}
}

func TestApplyPendingWhileStoppingDropsReset(t *testing.T) {
	b := newBox(t)
	b.plan()
	b.onStop = func() {
		write(b.t, filepath.Join(generation.Dir(b.env.StateDir), "pointers.json"), `{"confirmed":null,"lastKnownGood":null,"pending":1,"live":null,"takeover":true}`)
	}
	if _, err := Resume(context.Background(), b.env); err == nil {
		t.Fatal("wiped over an apply that went pending")
	}
	if active, _, _ := Active(b.env.Dir); active {
		t.Fatal("the journal stayed")
	}
	if !kept.LiveTreeUsable(b.env.StateDir) || !b.ran("systemctl start andaru-web.service") {
		t.Fatalf("tree touched or units left stopped: %q", b.commands)
	}
}

func TestLostConfirmAnswerStillUp(t *testing.T) {
	b := newBox(t)
	b.applyErr = func(n int) bool { return n == 1 }
	b.plan()
	op, err := Resume(context.Background(), b.env)
	if err != nil || op.Phase != Up || len(b.applied) != 1 {
		t.Fatalf("phase %s, applied %v: %v", op.Phase, b.applied, err)
	}
	b.wantDone()
}

func TestResumeNeedsDenyAll(t *testing.T) {
	b := newBox(t)
	b.plan()
	b.env.failAt = func(s string) error {
		if s == "fresh:audit" {
			return errors.New("crash")
		}
		return nil
	}
	if _, err := Resume(context.Background(), b.env); err == nil {
		t.Fatal("no crash")
	}
	b.env.failAt = nil
	b.fail = "nft -f"
	if _, err := Resume(context.Background(), b.env); err == nil {
		t.Fatal("resumed without deny-all")
	}
	if _, phase, _ := Active(b.env.Dir); phase != Wiped {
		t.Fatalf("phase %s", phase)
	}
	if _, err := Resume(context.Background(), b.env); err != nil {
		t.Fatal(err)
	}
}

func TestPendingWhileStoppingKeepsJournalUntilUnitsRun(t *testing.T) {
	b := newBox(t)
	b.plan()
	b.onStop = func() {
		write(b.t, filepath.Join(generation.Dir(b.env.StateDir), "pointers.json"), `{"confirmed":null,"lastKnownGood":null,"pending":1,"live":null,"takeover":true}`)
		b.fail = "systemctl start andaru-web.service"
	}
	if _, err := Resume(context.Background(), b.env); err == nil {
		t.Fatal("no failure")
	}
	if active, _, _ := Active(b.env.Dir); !active {
		t.Fatal("the journal went while the web service stayed stopped")
	}
	op, _ := Journal(b.env.Dir)
	if op.Fenced() {
		t.Fatal("a given-up reset still fences the engine")
	}
	// The retry only restarts the units; it never goes on with the reset.
	if _, err := Resume(context.Background(), b.env); err == nil {
		t.Fatal("the retry went on with the reset")
	}
	if active, _, _ := Active(b.env.Dir); active || !kept.LiveTreeUsable(b.env.StateDir) {
		t.Fatal("the retry did not end the given-up reset, or touched the tree")
	}
}

// Ownership that cannot be read gives the reset up before teardown, so it never fences the host for good.
func TestUnreadableOwnershipReleases(t *testing.T) {
	b := newBox(t)
	b.plan()
	write(t, filepath.Join(generation.Dir(b.env.StateDir), "baseline", "manifest.json"), "{")
	if _, err := Resume(context.Background(), b.env); err == nil {
		t.Fatal("went on without ownership")
	}
	if active, _, _ := Active(b.env.Dir); active {
		t.Fatal("the journal stayed, fencing the host")
	}
	if !kept.LiveTreeUsable(b.env.StateDir) || !b.ran("systemctl start andaru-engine.service") {
		t.Fatalf("tree touched or engine left stopped: %q", b.commands)
	}
}
