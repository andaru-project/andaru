package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/reset"
)

const resetTestPassword = "unique-reset-password-41"

type resetBench struct {
	mu       sync.Mutex
	commands []string
	env      reset.Env
}

func (b *resetBench) ran(prefix string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.ContainsFunc(b.commands, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

// newResetBench points the reset at a temporary tree with a fake systemd.
func newResetBench(t *testing.T) *resetBench {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the reset requires root")
	}
	base := t.TempDir()
	b := &resetBench{}
	oldDir, oldState, oldSeam := resetDir, resetStateDir, resetEnvSeam
	resetDir, resetStateDir = filepath.Join(base, "andaru-reset"), filepath.Join(base, "andaru")
	if err := os.MkdirAll(filepath.Join(resetStateDir, "configuration"), 0o700); err != nil {
		t.Fatal(err)
	}
	b.env = reset.Env{StateDir: resetStateDir, Dir: resetDir, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.commands = append(b.commands, filepath.Base(name)+" "+strings.Join(args, " "))
		return nil, nil
	}}
	resetEnvSeam = func(string) reset.Env { return b.env }
	t.Cleanup(func() { resetDir, resetStateDir, resetEnvSeam = oldDir, oldState, oldSeam })
	return b
}

func (b *resetBench) plan(t *testing.T, phase reset.Phase, live bool) {
	t.Helper()
	hashes, err := identity.HashAdminPassword(context.Background(), []byte(resetTestPassword))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reset.Plan(context.Background(), b.env, hashes, config.ManagementDHCP{}, false, false, reset.Console); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(resetDir, "operation.json")
	data, _ := os.ReadFile(path)
	var op map[string]any
	json.Unmarshal(data, &op)
	op["phase"] = phase
	op["ownership"] = map[string]any{"live": live}
	op["ownershipKnown"] = phase != reset.Planned
	data, _ = json.Marshal(op)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// An Env without a LogRoot deletes no log; the production one has it.
func TestProductionResetDeletesLogs(t *testing.T) {
	if root := productionResetEnv("").LogRoot; root != "/" {
		t.Errorf("logs are deleted under %q", root)
	}
}

func TestResetUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"run", "--yes"}, {"go"}, {"run", "now"}} {
		var stderr bytes.Buffer
		if code := runFactoryReset(context.Background(), "/run/x.sock", args, &bytes.Buffer{}, &stderr); code != 2 {
			t.Fatalf("%q: code %d %s", args, code, stderr.String())
		}
	}
}

// A reset asked for in the web UI is planned from the engine's request, with who asked, and its unit started; a
// second one is refused as busy, and a missing request starts nothing.
func TestFactoryResetPlanVerb(t *testing.T) {
	b := newResetBench(t)
	hashes, err := identity.HashAdminPassword(context.Background(), []byte(resetTestPassword))
	if err != nil {
		t.Fatal(err)
	}
	by := reset.Starter{Actor: authz.Actor{Kind: authz.ActorAccount, ID: "6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"}, Source: "192.0.2.10"}
	plan := func() (int, string) {
		var stderr bytes.Buffer
		code := realizeCommand(context.Background(), []string{"--state-dir", resetStateDir, "factory-reset-plan"}, nil, &stderr, nil)
		return code, stderr.String()
	}
	if code, stderr := plan(); code != 1 || b.ran("systemctl start") {
		t.Fatalf("no request: code %d %s", code, stderr)
	}
	dhcp := config.ManagementDHCP{Enabled: true, First: "192.168.1.100", Last: "192.168.1.199"}
	if err = reset.WriteRequest(resetStateDir, reset.Request{Admin: hashes, DHCP: dhcp, StartedBy: by}); err != nil {
		t.Fatal(err)
	}
	if code, stderr := plan(); code != 0 || !b.ran("systemctl start --no-block andaru-factory-reset.service") {
		t.Fatalf("code %d %s, commands %q", code, stderr, b.commands)
	}
	op, err := reset.Journal(resetDir)
	if err != nil || op.StartedBy != by || string(op.Admin.Verifier) != string(hashes.Verifier) || string(op.Admin.Console) != string(hashes.Console) || op.DHCP != dhcp || op.Backup || op.Reboot {
		t.Fatalf("journal %+v: %v", op, err)
	}
	if _, err = os.Stat(filepath.Join(resetStateDir, reset.RequestName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("request left: %v", err)
	}
	if err = reset.WriteRequest(resetStateDir, reset.Request{Admin: hashes, StartedBy: by}); err != nil {
		t.Fatal(err)
	}
	if code, stderr := plan(); code != reset.ExitBusy {
		t.Fatalf("a second reset: code %d %s", code, stderr)
	}
}

// A plan whose unit does not start is dropped, so the web UI can ask again; a request for another state tree than
// the one the reset wipes is refused.
func TestFactoryResetPlanVerbDropsWhatDidNotStart(t *testing.T) {
	b := newResetBench(t)
	hashes, err := identity.HashAdminPassword(context.Background(), []byte(resetTestPassword))
	if err != nil {
		t.Fatal(err)
	}
	run := b.env.Run
	b.env.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "start" {
			return nil, errors.New("injected: start failed")
		}
		return run(ctx, name, args...)
	}
	for _, dir := range []string{resetStateDir, t.TempDir()} {
		if err = reset.WriteRequest(dir, reset.Request{Admin: hashes, StartedBy: reset.Console}); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		if code := realizeCommand(context.Background(), []string{"--state-dir", dir, "factory-reset-plan"}, nil, &stderr, nil); code != 1 {
			t.Fatalf("%s: code %d %s", dir, code, stderr.String())
		}
		if active, _, err := reset.Active(resetDir); active || err != nil {
			t.Fatalf("%s: a reset that did not start stayed planned: %v", dir, err)
		}
	}
}

func TestFenceDuringReset(t *testing.T) {
	b := newResetBench(t)
	b.plan(t, reset.TornDown, true)
	for _, verb := range []string{"leases", "prefixes", "aliases", "addons-release-hold", "activate 3", "confirm 3", "rollback 3 timer", "upnp-ready"} {
		verbs := &fakeVerbs{}
		var stderr bytes.Buffer
		// The alias fill and add-on hold release fail, so the engine keeps owing them; miniupnpd stays stopped.
		want := map[bool]int{false: 0, true: 1}[verb == "aliases" || verb == "addons-release-hold" || verb == "upnp-ready"]
		if code := realizeCommand(context.Background(), strings.Fields(verb), nil, &stderr, func(string, string) (realizeVerbs, error) { return verbs, nil }); code != want || len(verbs.calls) != 0 {
			t.Fatalf("%s ran during the wipe: code %d calls %v", verb, code, verbs.calls)
		}
	}
	verbs := &fakeVerbs{}
	realizeCommand(context.Background(), []string{"boot"}, nil, &bytes.Buffer{}, func(string, string) (realizeVerbs, error) { return verbs, nil })
	if !slices.Equal(verbs.calls, []string{"fence true"}) {
		t.Fatalf("boot during the wipe: %v", verbs.calls)
	}
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"engine", "--socket", filepath.Join(t.TempDir(), "e.sock"), "--state-dir", resetStateDir}, nil, &bytes.Buffer{}, &stderr); code != 0 || !strings.Contains(stderr.String(), "factory reset is in progress") {
		t.Fatalf("engine during the wipe: code %d: %s", code, stderr.String())
	}
}

func TestFenceOpensOnFreshState(t *testing.T) {
	b := newResetBench(t)
	b.plan(t, reset.ApplyingLastLAN, true)
	verbs := &fakeVerbs{}
	realizeCommand(context.Background(), []string{"boot"}, nil, &bytes.Buffer{}, func(string, string) (realizeVerbs, error) { return verbs, nil })
	realizeCommand(context.Background(), []string{"leases"}, nil, &bytes.Buffer{}, func(string, string) (realizeVerbs, error) { return verbs, nil })
	if !slices.Equal(verbs.calls, []string{"boot", "leases"}) {
		t.Fatalf("calls on the fresh state: %v", verbs.calls)
	}
}

// answer types each line at its prompt on the test terminal and returns the CLI's exit code.
func answer(t *testing.T, args []string, lines ...[2]string) (int, string) {
	t.Helper()
	master, _, restore := withBackupPTY(t)
	defer restore()
	code := make(chan int, 1)
	var stdout, stderr bytes.Buffer
	go func() { code <- runFactoryReset(context.Background(), "/run/none.sock", args, &stdout, &stderr) }()
	var transcript bytes.Buffer
	for _, l := range lines {
		awaitBackupPromptOrExit(t, master, l[0], &transcript, code)
		master.Write([]byte(l[1] + "\n"))
	}
	select {
	case c := <-code:
		return c, stdout.String() + stderr.String()
	case <-time.After(10 * time.Second):
		t.Fatal("the CLI did not finish")
		return 0, ""
	}
}

func TestResetPrompts(t *testing.T) {
	b := newResetBench(t)
	code, out := answer(t, []string{"run"},
		[2]string{"New password for admin", resetTestPassword}, [2]string{"Repeat the new password", resetTestPassword},
		[2]string{"portable backup", ""}, [2]string{"Reboot", "n"}, [2]string{"FACTORY RESET", "FACTORY RESET"})
	if code != 0 {
		t.Fatalf("code %d: %s", code, out)
	}
	if active, phase, _ := reset.Active(resetDir); !active || phase != reset.Planned {
		t.Fatalf("journal: %v %s", active, phase)
	}
	if !b.ran("systemctl start --no-block andaru-factory-reset.service") || b.ran("systemctl stop") {
		t.Fatalf("commands: %q", b.commands)
	}
	data, _ := os.ReadFile(filepath.Join(resetDir, "operation.json"))
	var op reset.Operation
	json.Unmarshal(data, &op)
	if op.Reboot || op.Backup {
		t.Fatalf("operation = %+v", op)
	}
	// The journal holds the password's hash, never the password.
	if bytes.Contains(data, []byte(resetTestPassword)) || !strings.HasPrefix(string(op.Admin.Verifier), "$argon2id$") || !identity.ValidConsoleHash(op.Admin.Console) {
		t.Fatalf("journal: %s", data)
	}
}

func TestResetCancelled(t *testing.T) {
	password := [][2]string{{"New password for admin", resetTestPassword}, {"Repeat the new password", resetTestPassword}}
	cases := map[string][][2]string{
		"wrong phrase": append(password, [][2]string{{"portable backup", ""}, {"Reboot", ""}, {"FACTORY RESET", "factory reset"}}...),
		// A refused password cancels the reset before its backup is written.
		"passwords differ":   {{"New password for admin", resetTestPassword}, {"Repeat the new password", "another-password-2026"}},
		"password refused":   {{"New password for admin", "admin-2026-box"}, {"Repeat the new password", "admin-2026-box"}},
		"backup in the tree": append(password, [2]string{"portable backup", "/var/lib/andaru-kept/backup.zip"}),
		"bad answer":         append(password, [][2]string{{"portable backup", ""}, {"Reboot", "maybe"}}...),
	}
	for name, lines := range cases {
		t.Run(name, func(t *testing.T) {
			b := newResetBench(t)
			if code, out := answer(t, []string{"run"}, lines...); code == 0 {
				t.Fatalf("not cancelled: %s", out)
			}
			if active, _, _ := reset.Active(resetDir); active || b.ran("systemctl") {
				t.Fatalf("the cancelled reset left work: %q", b.commands)
			}
		})
	}
}

// A host whose network Andaru never ran still gets a filter: on the image its factory network runs behind it.
func TestFenceFiltersAHostAndaruNeverRan(t *testing.T) {
	b := newResetBench(t)
	b.plan(t, reset.Wiped, false)
	verbs := &fakeVerbs{}
	realizeCommand(context.Background(), []string{"boot"}, nil, &bytes.Buffer{}, func(string, string) (realizeVerbs, error) { return verbs, nil })
	if !slices.Equal(verbs.calls, []string{"fence false"}) {
		t.Fatalf("boot during the wipe of a host Andaru never ran: %v", verbs.calls)
	}
}

// A planned reset has stopped nothing: an apply's timer and the engine still run.
func TestPlannedResetFencesNothing(t *testing.T) {
	b := newResetBench(t)
	b.plan(t, reset.Planned, true)
	verbs := &fakeVerbs{}
	realizeCommand(context.Background(), []string{"rollback", "3", "timer"}, nil, &bytes.Buffer{}, func(string, string) (realizeVerbs, error) { return verbs, nil })
	if !slices.Equal(verbs.calls, []string{"rollback 3 timer"}) {
		t.Fatalf("calls %v", verbs.calls)
	}
}

// Once the reset journals that it begins stopping Andaru, nothing may start the engine or an apply behind it.
func TestStoppingResetFences(t *testing.T) {
	b := newResetBench(t)
	b.plan(t, reset.Planned, true)
	path := filepath.Join(resetDir, "operation.json")
	data, _ := os.ReadFile(path)
	var op map[string]any
	json.Unmarshal(data, &op)
	op["stopping"] = true
	data, _ = json.Marshal(op)
	os.WriteFile(path, data, 0o600)
	verbs := &fakeVerbs{}
	realizeCommand(context.Background(), []string{"activate", "3"}, nil, &bytes.Buffer{}, func(string, string) (realizeVerbs, error) { return verbs, nil })
	if len(verbs.calls) != 0 {
		t.Fatalf("an apply ran behind a stopping reset: %v", verbs.calls)
	}
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"engine", "--socket", filepath.Join(t.TempDir(), "e.sock"), "--state-dir", resetStateDir}, nil, &bytes.Buffer{}, &stderr); code != 0 || !strings.Contains(stderr.String(), "factory reset is in progress") {
		t.Fatalf("engine behind a stopping reset: code %d: %s", code, stderr.String())
	}
}

// A reset that began stopping but has not read ownership yet cannot say Andaru never ran the network: boot shuts it.
func TestUnknownOwnershipDeniesAll(t *testing.T) {
	b := newResetBench(t)
	b.plan(t, reset.Planned, false)
	path := filepath.Join(resetDir, "operation.json")
	data, _ := os.ReadFile(path)
	var op map[string]any
	json.Unmarshal(data, &op)
	op["stopping"] = true
	data, _ = json.Marshal(op)
	os.WriteFile(path, data, 0o600)
	verbs := &fakeVerbs{}
	realizeCommand(context.Background(), []string{"boot"}, nil, &bytes.Buffer{}, func(string, string) (realizeVerbs, error) { return verbs, nil })
	if !slices.Equal(verbs.calls, []string{"fence true"}) {
		t.Fatalf("boot with unknown ownership: %v", verbs.calls)
	}
}

// The console reset's DHCP answer: empty takes the range offered, off turns the server off, and a range is checked
// against the kept copy (#541).
func TestChooseResetDHCP(t *testing.T) {
	const lnk, seg, zon = "lnk_00000001-0000-4000-8000-000000000001", "seg_00000001-0000-4000-8000-000000000001", "zon_00000001-0000-4000-8000-000000000001"
	closure, err := config.LANClosure([]byte(`{"schemaVersion":4,"management":{"segment":"` + seg + `"},
		"links":[{"id":"` + lnk + `","name":"lan0","kind":"ethernet","permanentMac":"52:54:00:aa:bb:01","mtu":1500,"enabled":true}],
		"segments":[{"id":"` + seg + `","name":"Management LAN","link":"` + lnk + `","zone":"` + zon + `","addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24"]},"ipv6":{"mode":"none"}}}],
		"zones":[{"id":"` + zon + `","name":"LAN"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	offered, err := config.KeptDHCP(closure)
	if want := (config.ManagementDHCP{Enabled: true, First: "192.168.1.100", Last: "192.168.1.199"}); err != nil || offered != want {
		t.Fatalf("offered %+v, %v", offered, err)
	}
	for answer, want := range map[string]config.ManagementDHCP{
		"":                            offered,
		" off ":                       {},
		"OFF":                         {},
		"192.168.1.20 - 192.168.1.50": {Enabled: true, First: "192.168.1.20", Last: "192.168.1.50"},
	} {
		if got, err := chooseResetDHCP(closure, offered, answer); err != nil || got != want {
			t.Errorf("%q: %+v, %v", answer, got, err)
		}
	}
	for answer, want := range map[string]string{
		"192.168.1.20":              "first-last",
		"10.0.0.20-10.0.0.50":       "subnet",
		"192.168.1.1-192.168.1.50":  "own addresses",
		"192.168.1.50-192.168.1.20": "comes after",
	} {
		if _, err := chooseResetDHCP(closure, offered, answer); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", answer, err)
		}
	}
}

// An apply that moves the web interface's addresses restarts the engine, which answers activating and then goes away:
// the apply is waited for until it awaits confirmation, and confirmed, though the confirmation's answer is lost (#684).
// One that ends any other way is a failure, with its reason, and is not confirmed.
func TestEngineApplyOutlastsTheEnginesRestart(t *testing.T) {
	old := applyPoll
	applyPoll = time.Millisecond
	t.Cleanup(func() { applyPoll = old })
	reply := func(state string) string {
		return `{"id":"3","savedVersion":"7","state":"` + state + `","createdAt":"2026-12-19T12:00:00Z","confirmTimeoutSeconds":120,"files":[]}`
	}
	const down, failed = "", `"state":"failed","reason":{"message":"The network was not verified in time.","key":"generation.reason.failed"}`
	for _, row := range []struct {
		name  string
		apply string
		// gets are the answers to the reads of the apply, the last one repeated; down is a connection cut.
		gets     []string
		confirms []string
		up       bool
		err      string
		asked    int
	}{
		{"no restart", reply("awaiting_confirmation"), []string{reply("awaiting_confirmation")}, []string{reply("confirmed")}, true, "", 1},
		{"restart", reply("activating"), []string{reply("activating"), down, down, reply("activating"), reply("awaiting_confirmation")},
			[]string{reply("confirmed")}, true, "", 1},
		{"the old engine cut while confirming", reply("activating"), []string{reply("awaiting_confirmation"), down, reply("awaiting_confirmation")},
			[]string{down, reply("confirmed")}, true, "", 2},
		{"the confirmation's answer lost", reply("activating"), []string{reply("awaiting_confirmation"), reply("confirmed")}, []string{down}, true, "", 1},
		{"failed at once", strings.Replace(reply("failed"), `"state":"failed"`, failed, 1), []string{reply("failed")}, nil, false, "not verified in time", 0},
		{"failed after the restart", reply("activating"), []string{down, strings.Replace(reply("failed"), `"state":"failed"`, failed, 1)}, nil, false, "not verified in time", 0},
		{"rolled back", reply("activating"), []string{reply("activating"), reply("rolled_back")}, nil, false, "rolled_back", 0},
		{"rolled back after a lost confirmation", reply("activating"), []string{reply("awaiting_confirmation"), reply("rolled_back")}, []string{down}, false,
			"is rolled_back; confirm: response unavailable", 1},
		{"the apply's own answer lost", down, nil, nil, false, "outcome may be unknown", 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			gets, confirms, asked := row.gets, row.confirms, 0
			answer := func(w http.ResponseWriter, body string) {
				if body == down {
					panic(http.ErrAbortHandler) // cuts the connection
				}
				_, _ = io.WriteString(w, body)
			}
			socket := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /api/v1/versions":
					answer(w, `{"state":"saved","items":[]}`)
				case "POST /api/v1/applies":
					answer(w, row.apply)
				case "GET /api/v1/applies/3":
					next := gets[0]
					if len(gets) > 1 {
						gets = gets[1:]
					}
					answer(w, next)
				case "POST /api/v1/applies/3/confirmation":
					asked++
					next := confirms[0]
					if len(confirms) > 1 {
						confirms = confirms[1:]
					}
					answer(w, next)
				default:
					t.Errorf("asked %s %s", r.Method, r.URL.Path)
				}
			}))
			up, err := engineApply(t.Context(), socket, "7")
			if up != row.up || (err == nil) != (row.err == "") || err != nil && !strings.Contains(err.Error(), row.err) || asked != row.asked {
				t.Fatalf("up %v, error %v, confirmed %d times", up, err, asked)
			}
		})
	}
}

// A reset told to stop while it waits for its apply returns, unconfirmed, long before the wait's own limit.
func TestEngineApplyEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	socket := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/versions":
			_, _ = io.WriteString(w, `{"state":"saved","items":[]}`)
		case r.Method == http.MethodGet:
			cancel()
			fallthrough
		default:
			_, _ = io.WriteString(w, `{"id":"3","savedVersion":"7","state":"activating","files":[]}`)
		}
	}))
	ended := make(chan error, 1)
	go func() {
		up, err := engineApply(ctx, socket, "7")
		if up {
			err = nil
		}
		ended <- err
	}()
	select {
	case err := <-ended:
		if err == nil || !strings.Contains(err.Error(), "apply 3 did not end") {
			t.Fatalf("error %v", err)
		}
	case <-time.After(30 * time.Second): // only ends a wait that goes on
		t.Fatal("still waiting after its context ended")
	}
}

// An apply that never ends is given up, unconfirmed, with what to look at.
func TestEngineApplyGivesUp(t *testing.T) {
	oldPoll, oldLimit := applyPoll, applyLimit
	applyPoll, applyLimit = time.Millisecond, 0
	t.Cleanup(func() { applyPoll, applyLimit = oldPoll, oldLimit })
	socket := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/versions" {
			_, _ = io.WriteString(w, `{"state":"saved","items":[]}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"3","savedVersion":"7","state":"activating","files":[]}`)
	}))
	if up, err := engineApply(t.Context(), socket, "7"); up || err == nil || !strings.Contains(err.Error(), "andaru ctl applies get 3") {
		t.Fatalf("up %v, error %v", up, err)
	}
}
