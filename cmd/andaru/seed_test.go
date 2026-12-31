package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/engine"
)

// realSetConsolePassword is setConsolePassword as the box runs it; tests give it only what it refuses.
var realSetConsolePassword = setConsolePassword

// No test may move a seed staged on the host running it, nor change its admin's password.
func init() {
	stagedSeed = "/nonexistent/andaru-install/install-seed.json"
	setConsolePassword = func(context.Context, []byte) error { return errors.New("no console password in tests") }
}

// The helper itself refuses anything but a console hash before it runs chpasswd: the boot path's seed reaches it.
func TestSetConsolePasswordRefusesWhatIsNoHash(t *testing.T) {
	for _, bad := range []string{"", "violet-lemur-2026", "$6$short", "root:x"} {
		if err := realSetConsolePassword(context.Background(), []byte(bad)); err == nil || !strings.Contains(err.Error(), "not a console password hash") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// installerFixture is the installer's fixture (image/iso/testdata/management.json), here: the integration binaries run
// without the tree.
var installerFixture = []byte(`{"version":1,"management":{"mac":"52:54:00:aa:bb:01","address":"192.168.1.1/24"},"dhcp":{"enabled":true,"first":"192.168.1.100","last":"192.168.1.199"},` +
	`"adminPasswordHash":"$argon2id$v=19$m=65536,t=3,p=1$fgKoxi0znklwPs3MOg7xMQ$ivchNjfh9HjMrBaRY2xhfn48o24Z/6K5PGXp8jZXZa0",` +
	`"adminConsoleHash":"$6$rounds=500000$qTzkW4jn36Xn2mkG$xI3oXgqsi0A6Culc2zf/DhK4pxs9KqSfuedg/V2fTxxp0W0gjkyvr843kLHTA1guzbLmx97aUkXSBH9sZreb2/"}`)

// consolePasswords records the hashes setConsolePassword is given until the test ends.
func consolePasswords(t *testing.T) *[]string {
	t.Helper()
	var got []string
	old := setConsolePassword
	setConsolePassword = func(_ context.Context, hash []byte) error {
		got = append(got, string(hash))
		return nil
	}
	t.Cleanup(func() { setConsolePassword = old })
	return &got
}

// The seed's console hash goes to the console's admin before the move, and only on a move (#535).
func TestBootGivesTheConsoleItsPassword(t *testing.T) {
	fixture := installerFixture
	seed, refused := config.ReadInstallSeed(fixture)
	if refused != nil {
		t.Fatal(refused)
	}
	got := consolePasswords(t)
	seedBench(t, string(fixture))
	stateDir := filepath.Join(t.TempDir(), "andaru")
	realizeWith(t, stateDir, "boot")
	if !slices.Equal(*got, []string{seed.AdminConsoleHash}) {
		t.Fatalf("console passwords %q", *got)
	}
	// A console that took the password leaves no change pending for the engine.
	if _, err := os.Lstat(filepath.Join(stateDir, engine.ConsolePendingName)); !os.IsNotExist(err) {
		t.Fatalf("a console that took the password left its change pending: %v", err)
	}
	// A stale staged copy beside a moved seed is discarded, its password with it.
	seedBench(t, string(fixture))
	realizeWith(t, stateDir, "boot")
	// One the engine will refuse gives none.
	seedBench(t, `{"version": 1}`)
	realizeWith(t, filepath.Join(t.TempDir(), "andaru"), "boot")
	if len(*got) != 1 {
		t.Fatalf("console passwords %q", *got)
	}
}

type bootsFirst struct {
	fakeVerbs
	boot func()
}

func (b *bootsFirst) Boot(context.Context) error { b.boot(); return errors.New("nothing usable") }

// The network comes first: a disk that hangs the move must not keep the ports open to the factory network. A boot that
// fails moves the seed all the same.
func TestBootMovesTheSeedAfterTheNetwork(t *testing.T) {
	consolePasswords(t)
	staged := seedBench(t, string(installerFixture))
	stateDir := filepath.Join(t.TempDir(), "andaru")
	verbs := &bootsFirst{boot: func() {
		if _, err := os.Lstat(staged); err != nil {
			t.Errorf("the seed was moved before the network's files were placed: %v", err)
		}
	}}
	realizeCommand(t.Context(), []string{"--state-dir", stateDir, "boot"}, nil, io.Discard, func(string, string) (realizeVerbs, error) { return verbs, nil })
	if _, err := os.Stat(filepath.Join(stateDir, "install-seed.json")); err != nil {
		t.Errorf("the seed was not moved: %v", err)
	}
}

// A console write that fails at first boot leaves the change pending, before the seed's move, so the engine's start
// gives the console the seed's hash once it has imported the administrator (#637).
func TestBootLeavesAFailedConsolePasswordPending(t *testing.T) {
	staged := seedBench(t, string(installerFixture))
	old := setConsolePassword
	setConsolePassword = func(context.Context, []byte) error { return errors.New("chpasswd failed") }
	t.Cleanup(func() { setConsolePassword = old })
	stateDir := filepath.Join(t.TempDir(), "andaru")
	realizeWith(t, stateDir, "boot")
	if _, err := os.Stat(filepath.Join(stateDir, engine.ConsolePendingName)); err != nil {
		t.Fatalf("the failed console write is not pending: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "install-seed.json")); err != nil {
		t.Fatalf("the seed was not moved: %v", err)
	}
	if _, err := os.Lstat(staged); !os.IsNotExist(err) {
		t.Fatalf("the staged copy stayed: %v", err)
	}
}

// andaru realize console-password takes one hash of the console form on standard input, and nothing else.
func TestConsolePasswordVerb(t *testing.T) {
	const hash = "$6$rounds=500000$qTzkW4jn36Xn2mkG$xI3oXgqsi0A6Culc2zf/DhK4pxs9KqSfuedg/V2fTxxp0W0gjkyvr843kLHTA1guzbLmx97aUkXSBH9sZreb2/"
	got := consolePasswords(t)
	for _, c := range []struct {
		stdin string
		code  int
	}{
		{hash + "\n", 0},
		{hash, 0},
		{"", 2},
		{"violet-lemur-2026\n", 2},
		{hash + "\nadmin2:" + hash + "\n", 2},
		{"root:" + hash + "\n", 2},
	} {
		var stderr bytes.Buffer
		if code := consolePasswordVerb(context.Background(), strings.NewReader(c.stdin), &stderr); code != c.code {
			t.Errorf("%q: exit %d, want %d: %s", c.stdin, code, c.code, stderr.String())
		}
	}
	if !slices.Equal(*got, []string{hash, hash}) {
		t.Fatalf("console passwords %q", *got)
	}
}

// seedBench stages a seed where the installer leaves it and returns the staged path.
func seedBench(t *testing.T, body string) string {
	t.Helper()
	staged := filepath.Join(t.TempDir(), "install-seed.json")
	if err := os.WriteFile(staged, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	old := stagedSeed
	stagedSeed = staged
	t.Cleanup(func() { stagedSeed = old })
	return staged
}

func realizeWith(t *testing.T, stateDir, verb string) (string, []string) {
	t.Helper()
	verbs := &fakeVerbs{}
	var stderr bytes.Buffer
	if code := realizeCommand(context.Background(), []string{"--state-dir", stateDir, verb}, nil, &stderr, func(string, string) (realizeVerbs, error) { return verbs, nil }); code != 0 {
		t.Fatalf("%s exited %d: %s", verb, code, stderr.String())
	}
	return stderr.String(), verbs.calls
}

func TestBootMovesTheSeed(t *testing.T) {
	for name, fresh := range map[string]bool{"fresh": true, "existing": false} {
		t.Run(name, func(t *testing.T) {
			staged := seedBench(t, `{"version": 1}`)
			stateDir := filepath.Join(t.TempDir(), "andaru")
			if !fresh {
				if err := os.Mkdir(stateDir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			target := filepath.Join(stateDir, "install-seed.json")
			if !fresh {
				// Left by a power cut mid-move.
				if err := os.WriteFile(target+".andaru-tmp", []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stderr, calls := realizeWith(t, stateDir, "boot")
			body, err := os.ReadFile(target)
			if err != nil || string(body) != `{"version": 1}` || stderr != "" || !slices.Equal(calls, []string{"boot"}) {
				t.Fatalf("seed %q %v, stderr %q, calls %v", body, err, stderr, calls)
			}
			file, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			dir, err := os.Stat(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if file.Mode().Perm() != 0o600 || dir.Mode().Perm() != 0o700 {
				t.Fatalf("seed %v, state directory %v", file.Mode(), dir.Mode())
			}
			if _, err := os.Lstat(staged); !os.IsNotExist(err) {
				t.Fatalf("the staged copy stayed: %v", err)
			}
			if _, err := os.Lstat(target + ".andaru-tmp"); !os.IsNotExist(err) {
				t.Fatalf("the temporary file stayed: %v", err)
			}
		})
	}
}

func TestBootWithNoSeedIsQuiet(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "andaru")
	if stderr, calls := realizeWith(t, stateDir, "boot"); stderr != "" || !slices.Equal(calls, []string{"boot"}) {
		t.Fatalf("stderr %q, calls %v", stderr, calls)
	}
	if _, err := os.Lstat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("a boot with no seed created the state directory: %v", err)
	}
}

func TestBootDiscardsAStaleStagedSeed(t *testing.T) {
	staged := seedBench(t, `{"version": 1, "stale": true}`)
	stateDir := t.TempDir()
	target := filepath.Join(stateDir, "install-seed.json")
	if err := os.WriteFile(target, []byte(`{"version": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr, _ := realizeWith(t, stateDir, "boot")
	if body, _ := os.ReadFile(target); string(body) != `{"version": 1}` || stderr != "" {
		t.Fatalf("the target changed to %q, stderr %q", body, stderr)
	}
	if _, err := os.Lstat(staged); !os.IsNotExist(err) {
		t.Fatalf("the stale staged copy stayed: %v", err)
	}
}

func TestBootSurvivesAFailedSeedMove(t *testing.T) {
	staged := seedBench(t, `{"version": 1}`)
	// A state directory under a file cannot be created.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stderr, calls := realizeWith(t, filepath.Join(blocker, "andaru"), "boot")
	if !strings.Contains(stderr, "install seed not moved") || !slices.Equal(calls, []string{"boot"}) {
		t.Fatalf("stderr %q, calls %v", stderr, calls)
	}
	if body, err := os.ReadFile(staged); err != nil || string(body) != `{"version": 1}` {
		t.Fatalf("the staged copy was lost: %q %v", body, err)
	}
}

func TestOnlyBootMovesTheSeed(t *testing.T) {
	staged := seedBench(t, `{"version": 1}`)
	realizeWith(t, t.TempDir(), "leases")
	if _, err := os.Lstat(staged); err != nil {
		t.Fatalf("leases moved the seed: %v", err)
	}
}
