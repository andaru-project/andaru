// SPDX-License-Identifier: AGPL-3.0-or-later
package poller

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/events"
	"github.com/andaru-project/andaru/internal/netplane/model"
	"github.com/andaru-project/andaru/internal/netplane/store"
)

type mockDriver struct {
	kind  string
	calls atomic.Int32
	fn    func(ctx context.Context, cfg driver.TargetConfig, call int32) (*driver.Snapshot, error)
}

func (m *mockDriver) Kind() string                             { return m.kind }
func (m *mockDriver) ValidateConfig(driver.TargetConfig) error { return nil }
func (m *mockDriver) Poll(ctx context.Context, cfg driver.TargetConfig) (*driver.Snapshot, error) {
	n := m.calls.Add(1)
	return m.fn(ctx, cfg, n)
}

// A target that fails or takes long holds up no other, and one that is disabled is left alone.
func TestTargetsArePolledIndependently(t *testing.T) {
	synctest.Test(t, testTargetsArePolledIndependently)
}

func testTargetsArePolledIndependently(t *testing.T) {
	ctx := context.Background()
	st := store.New()

	reg := driver.NewRegistry()
	goodDrv := &mockDriver{
		kind: "mock-good",
		fn: func(_ context.Context, cfg driver.TargetConfig, n int32) (*driver.Snapshot, error) {
			return &driver.Snapshot{
				TargetID:    cfg.ID,
				CollectedAt: time.Now().UTC(),
				Devices: []model.Device{{
					ID: "mock:00:11:22:33:44:55", Driver: "mock", TargetID: cfg.ID,
					Name: "LabSwitch", Role: model.RoleSwitch, PrimaryMAC: "00:11:22:33:44:55",
					Online: true, LastSeen: time.Now().UTC(),
				}},
				Links: []model.Link{{
					DeviceID: "mock:00:11:22:33:44:55", IfName: "lan1",
					LinkUp: n%2 == 1, Media: model.Media25GE,
				}},
			}, nil
		},
	}
	badDrv := &mockDriver{
		kind: "mock-bad",
		fn: func(_ context.Context, _ driver.TargetConfig, _ int32) (*driver.Snapshot, error) {
			return nil, errors.New("connection refused")
		},
	}
	_ = reg.Register(goodDrv)
	_ = reg.Register(badDrv)
	_ = reg.Register(&mockDriver{kind: "mock-stuck", fn: func(ctx context.Context, _ driver.TargetConfig, _ int32) (*driver.Snapshot, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}})

	bus := events.NewBus()
	evCh, unsub := bus.Subscribe(32)
	defer unsub()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sched := New(reg, st, bus, logger)

	targets := []driver.TargetConfig{
		{ID: "t-good", Name: "Good", Driver: "mock-good", Enabled: true, PollInterval: 20 * time.Second},
		{ID: "t-bad", Name: "Bad", Driver: "mock-bad", Enabled: true, PollInterval: 20 * time.Second},
		{ID: "t-stuck", Name: "Stuck", Driver: "mock-stuck", Enabled: true, PollInterval: 20 * time.Second},
		{ID: "t-disabled", Name: "Disabled", Driver: "mock-good", Enabled: false, PollInterval: 20 * time.Second},
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var reads sync.WaitGroup
	read := func() {
		reads.Go(func() { sched.PollDue(runCtx, targets) })
		synctest.Wait()
	}
	read()
	time.Sleep(20 * time.Second)
	read()
	gotDown, gotTopology := false, false
	for len(evCh) > 0 {
		ev := <-evCh
		gotDown = gotDown || ev.Type == events.LinkDown && ev.TargetID == "t-good"
		gotTopology = gotTopology || ev.Type == events.TopologyUpdated && ev.TargetID == "t-good"
	}
	if !gotTopology {
		t.Error("no topology.updated event for t-good")
	}
	if !gotDown {
		t.Errorf("no link.down event for t-good after %d polls", goodDrv.calls.Load())
	}
	cancel() // ends the poll that is stuck
	reads.Wait()

	// Verify failure isolation: good target succeeded while bad target recorded errors.
	statuses := sched.Status()
	if statuses["t-good"].ConsecutiveFailures != 0 || statuses["t-good"].LastSuccess.IsZero() {
		t.Fatalf("unexpected good status: %+v", statuses["t-good"])
	}
	if statuses["t-bad"].ConsecutiveFailures == 0 || statuses["t-bad"].LastError == nil || statuses["t-bad"].LastError.Key != pollerPollFailed {
		t.Fatalf("expected error recorded on bad target: %+v", statuses["t-bad"])
	}
	if _, ok := statuses["t-disabled"]; ok {
		t.Fatal("disabled target should not have been polled")
	}
}

func TestPollOnceUnknownDriverAndBackoff(t *testing.T) {
	ctx := context.Background()
	st := store.New()

	sched := New(driver.NewRegistry(), st, nil, nil)
	// A target whose driver is unknown (say, misspelled after a restart) still goes offline.
	if _, err := st.SaveSnapshot(&driver.Snapshot{TargetID: "t1", Devices: []model.Device{{ID: "d1", Online: true}}}); err != nil {
		t.Fatal(err)
	}
	for range offlineAfterFailures {
		if err := sched.PollOnce(ctx, driver.TargetConfig{ID: "t1", Driver: "nonexistent"}); err == nil {
			t.Fatal("expected error for unknown driver")
		}
	}
	if d := st.LoadState().Device("d1"); d == nil || d.Online {
		t.Fatalf("device after unknown-driver failures = %+v, want offline", d)
	}
	if got := backoffDuration(10*time.Second, 0, time.Minute); got != 10*time.Second {
		t.Fatalf("backoff(0) = %v", got)
	}
	if got := backoffDuration(10*time.Second, 3, time.Minute); got != 40*time.Second {
		t.Fatalf("backoff(3) = %v", got)
	}
	if got := backoffDuration(10*time.Second, 10, time.Minute); got != time.Minute {
		t.Fatalf("backoff(10) = %v, want 1m cap", got)
	}
}

// A device may echo the credential it refused; what the API serves and the log keeps must not carry it.
func TestPollErrorHidesTheTargetsSecrets(t *testing.T) {
	for _, apiKey := range []string{"s3cret-api-key", "abc\ndef"} {
		st := store.New()
		reg := driver.NewRegistry()
		_ = reg.Register(&mockDriver{kind: "mock", fn: func(_ context.Context, cfg driver.TargetConfig, _ int32) (*driver.Snapshot, error) {
			return nil, errors.New("HTTP 401:\nunknown key " + cfg.ResolvedSecrets["api_key"] + strings.Repeat(" x", 1<<20))
		}})
		sched := New(reg, st, nil, slog.New(slog.DiscardHandler))
		want := driver.CleanMessage("HTTP 401: unknown key ***" + strings.Repeat(" x", 1<<20))
		err := sched.PollOnce(t.Context(), driver.TargetConfig{ID: "t1", Driver: "mock", ResolvedSecrets: map[string]string{"api_key": apiKey}})
		if err == nil || err.Error() != want {
			t.Fatalf("poll error = %v, want %q", err, want)
		}
		if got := sched.Status()["t1"].LastError.Params["detail"]; got != want {
			t.Fatalf("last error detail = %q, want %q", got, want)
		}
	}
}

// The firewall's own reading fails with the output of a command, which can be long.
func TestRecordedFailureIsCleaned(t *testing.T) {
	sched := New(driver.NewRegistry(), store.New(), nil, slog.New(slog.DiscardHandler))
	text := "ip:\nrefused" + strings.Repeat(" x", 1<<10)
	sched.RecordFailure(driver.TargetConfig{ID: "local"}, errors.New(text))
	if got, want := sched.Status()["local"].LastError.Params["detail"], driver.CleanMessage(text); got != want {
		t.Errorf("detail = %q, want %q", got, want)
	}
}

// A poll of a configuration that is replaced while it runs, or that starts late with the old one, leaves nothing.
func TestSupersededPollIsDropped(t *testing.T) {
	for name, pollErr := range map[string]error{"success": nil, "failure": errors.New("old address")} {
		t.Run(name, func(t *testing.T) {
			st := store.New()
			var sched *Scheduler
			var current uint64
			var polls int32
			reg := driver.NewRegistry()
			_ = reg.Register(&mockDriver{kind: "mock", fn: func(_ context.Context, _ driver.TargetConfig, call int32) (*driver.Snapshot, error) {
				polls = call
				if call == 1 {
					current = sched.Supersede("t1")
				}
				return &driver.Snapshot{Devices: []model.Device{{ID: "d1", Online: true}}}, pollErr
			}})
			sched = New(reg, st, nil, slog.New(slog.DiscardHandler))
			cfg := driver.TargetConfig{ID: "t1", Driver: "mock"}
			for range 2 {
				if err := sched.PollOnce(t.Context(), cfg); !errors.Is(err, ErrSuperseded) {
					t.Fatalf("superseded poll = %v, want ErrSuperseded", err)
				}
				if got, ok := sched.Status()["t1"]; ok {
					t.Fatalf("superseded poll left status %+v", got)
				}
				if d := st.LoadState().Device("d1"); d != nil {
					t.Fatalf("superseded poll stored its device %+v", d)
				}
			}
			if polls != 1 {
				t.Fatalf("a poll that starts with the old configuration read the device (%d polls)", polls)
			}
			cfg.Generation = current
			if err := sched.PollOnce(t.Context(), cfg); (err == nil) != (pollErr == nil) || err != nil && err.Error() != pollErr.Error() {
				t.Fatalf("current poll = %v, want %v", err, pollErr)
			}
			if _, ok := sched.Status()["t1"]; !ok {
				t.Fatal("current poll left no status")
			}
		})
	}
}

func TestFailingTargetGoesOffline(t *testing.T) {
	ctx := context.Background()
	st := store.New()

	drv := &mockDriver{
		kind: "mock",
		fn: func(_ context.Context, cfg driver.TargetConfig, n int32) (*driver.Snapshot, error) {
			if n > 1 {
				return nil, errors.New("dial tcp: connection refused")
			}
			return &driver.Snapshot{
				TargetID: cfg.ID,
				Devices:  []model.Device{{ID: "mock:sw1", Name: "sw1", TargetID: cfg.ID, Online: true}},
			}, nil
		},
	}
	reg := driver.NewRegistry()
	if err := reg.Register(drv); err != nil {
		t.Fatal(err)
	}
	bus := events.NewBus()
	evCh, unsub := bus.Subscribe(16)
	defer unsub()
	sched := New(reg, st, bus, slog.New(slog.NewTextHandler(io.Discard, nil)))
	cfg := driver.TargetConfig{ID: "t1", Driver: "mock", Enabled: true}

	online := func() bool {
		d := st.LoadState().Device("mock:sw1")
		if d == nil {
			t.Fatal("the device is gone")
		}
		return d.Online
	}
	_ = sched.PollOnce(ctx, cfg)
	_ = sched.PollOnce(ctx, cfg) // first failure: still online
	if !online() {
		t.Fatal("device offline after a single failure")
	}
	_ = sched.PollOnce(ctx, cfg)
	if online() {
		t.Fatal("device still online after consecutive failures")
	}
	_ = sched.PollOnce(ctx, cfg) // past the threshold: idempotent, no second event
	if state := st.LoadState(); len(state.Devices) != 1 || state.Devices[0].Online {
		t.Fatalf("state devices = %+v", state.Devices)
	}
	offline, updated := 0, 0
	for done := false; !done; {
		select {
		case ev := <-evCh:
			switch ev.Type {
			case events.DeviceOffline:
				offline++
			case events.TopologyUpdated:
				updated++
				if nodes := ev.Summary.Params["nodes"]; nodes != 1 {
					t.Errorf("topology.updated tells of %v nodes, want 1", nodes)
				}
			}
		default:
			done = true
		}
	}
	if offline != 1 {
		t.Fatalf("device.offline events = %d, want 1", offline)
	}
	if updated != 2 { // when it was read, and when it went offline
		t.Errorf("topology.updated events = %d, want 2", updated)
	}
}

// Nor is it a success: a driver can answer with what it read before the cancellation, which may lack parts.
func TestCancelledPollIsNotAFailure(t *testing.T) {
	for name, answer := range map[string]func(context.Context) (*driver.Snapshot, error){
		"nothing read": func(ctx context.Context) (*driver.Snapshot, error) { return nil, ctx.Err() },
		"partly read": func(context.Context) (*driver.Snapshot, error) {
			return &driver.Snapshot{Devices: []model.Device{{ID: "d"}}}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			st := store.New()
			reg := driver.NewRegistry()
			_ = reg.Register(&mockDriver{kind: "mock", fn: func(c context.Context, _ driver.TargetConfig, _ int32) (*driver.Snapshot, error) {
				cancel()
				return answer(c)
			}})
			sched := New(reg, st, nil, slog.New(slog.DiscardHandler))
			err := sched.PollOnce(ctx, driver.TargetConfig{ID: "t1", Driver: "mock", Enabled: true})
			if status, known := sched.Status()["t1"]; !errors.Is(err, context.Canceled) || known || len(st.LoadState().Devices) != 0 {
				t.Fatalf("err %v, status %+v, state %+v", err, status, st.LoadState())
			}
		})
	}
}

// An answer that cannot be kept is a failure like any other: what is shown from before it does not stay online.
func TestAnswerThatCannotBeKeptIsAFailure(t *testing.T) {
	st := store.New()
	reg := driver.NewRegistry()
	_ = reg.Register(&mockDriver{kind: "mock", fn: func(_ context.Context, _ driver.TargetConfig, n int32) (*driver.Snapshot, error) {
		snap := &driver.Snapshot{Devices: []model.Device{{ID: "d", Online: true}}}
		if n > 1 {
			nan := math.NaN()
			snap.Links = []model.Link{{DeviceID: "d", IfName: "p1", SFP: &model.SfpDom{Present: true, TempC: &nan}}}
		}
		return snap, nil
	}})
	sched := New(reg, st, nil, slog.New(slog.DiscardHandler))
	cfg := driver.TargetConfig{ID: "t1", Driver: "mock", Enabled: true}
	for n, online := range []bool{true, true, false} {
		err := sched.PollOnce(t.Context(), cfg)
		status := sched.Status()["t1"]
		if (err != nil) != (n > 0) || status.ConsecutiveFailures != n || (status.LastError != nil) != (n > 0) || st.LoadState().Device("d").Online != online {
			t.Errorf("poll %d: err %v, status %+v, online %v", n+1, err, status, !online)
		}
	}
}

// The topology is solved once for each change of the state, not at each read.
func TestTopologyIsSolvedOnceForEachChange(t *testing.T) {
	st := store.New()
	sched := New(driver.NewRegistry(), st, nil, slog.New(slog.DiscardHandler))
	ingest := func(target string) {
		if err := sched.IngestSnapshot(&driver.Snapshot{TargetID: target, Devices: []model.Device{{ID: target, Online: true}}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	offline := func() {
		if _, _, err := st.MarkTargetOffline("a", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
	}
	last, _ := sched.Topology()
	for i, step := range []struct {
		change func()
		nodes  int
	}{{func() { ingest("a") }, 1}, {func() { ingest("b") }, 2}, {offline, 2}, {func() { st.DeleteTargets("a", "b") }, 0}} {
		step.change()
		state, graph := sched.Topology()
		if state == last || len(graph.Nodes) != step.nodes {
			t.Errorf("change %d is not in the topology: %d nodes, want %d", i, len(graph.Nodes), step.nodes)
		}
		if again, _ := sched.Topology(); again != state {
			t.Errorf("solved again without a change after %d", i)
		}
		last = state
	}
}

type slowDriver struct{ mockDriver }

func (*slowDriver) MinPollInterval() time.Duration { return 30 * time.Second }

func TestPollIntervalHonoursDriverFloor(t *testing.T) {
	reg := driver.NewRegistry()
	_ = reg.Register(&slowDriver{mockDriver{kind: "slow"}})
	_ = reg.Register(&mockDriver{kind: "fast"})
	s := New(reg, nil, nil, nil)
	for _, tc := range []struct {
		drv  string
		cfg  time.Duration
		want time.Duration
	}{
		{"slow", 10 * time.Second, 30 * time.Second},
		{"slow", time.Minute, time.Minute},
		{"fast", 0, 15 * time.Second},
	} {
		if got := s.pollInterval(driver.TargetConfig{Driver: tc.drv, PollInterval: tc.cfg}); got != tc.want {
			t.Errorf("%s/%v: got %v, want %v", tc.drv, tc.cfg, got, tc.want)
		}
	}
}

func TestBackoffNeverBelowBase(t *testing.T) {
	if got := backoffDuration(3*time.Minute, 1, 2*time.Minute); got != 3*time.Minute {
		t.Fatalf("backoff(base 3m, cap 2m) = %v, want 3m", got)
	}
}

func TestUnavailableSectionWarnsOnce(t *testing.T) {
	ctx := context.Background()
	st := store.New()
	reg := driver.NewRegistry()
	_ = reg.Register(&mockDriver{kind: "mock", fn: func(_ context.Context, cfg driver.TargetConfig, _ int32) (*driver.Snapshot, error) {
		return &driver.Snapshot{TargetID: cfg.ID, Unavailable: []driver.Section{driver.SectionClients}}, nil
	}})
	var buf bytes.Buffer
	sched := New(reg, st, nil, slog.New(slog.NewTextHandler(&buf, nil)))
	cfg := driver.TargetConfig{ID: "t1", Driver: "mock", Enabled: true}
	for i := 0; i < 3; i++ {
		if err := sched.PollOnce(ctx, cfg); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(buf.String(), "stopped refreshing"); n != 1 {
		t.Fatalf("warnings = %d, want 1:\n%s", n, buf.String())
	}
}

func TestCarriedSectionDropWarns(t *testing.T) {
	ctx := context.Background()
	st := store.New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	reg := driver.NewRegistry()
	_ = reg.Register(&mockDriver{kind: "mock", fn: func(_ context.Context, cfg driver.TargetConfig, n int32) (*driver.Snapshot, error) {
		snap := &driver.Snapshot{TargetID: cfg.ID, CollectedAt: t0.Add(time.Duration(n-1) * 10 * time.Minute)}
		if n == 1 {
			snap.Clients = []model.Client{{MAC: "aa:aa:aa:aa:aa:01"}}
		} else {
			snap.Unavailable = []driver.Section{driver.SectionClients}
		}
		return snap, nil
	}})
	var buf bytes.Buffer
	sched := New(reg, st, nil, slog.New(slog.NewTextHandler(&buf, nil)))
	cfg := driver.TargetConfig{ID: "t1", Driver: "mock", Enabled: true}
	for i := 0; i < 4; i++ { // fresh, carried (+10m), carried (+20m within 15m? no: chain expires), ...
		if err := sched.PollOnce(ctx, cfg); err != nil {
			t.Fatal(err)
		}
	}
	out := buf.String()
	if strings.Count(out, "stopped refreshing") != 1 || !strings.Contains(out, "keeping_last_data=true") || strings.Count(out, "dropped its last data") != 1 {
		t.Fatalf("log:\n%s", out)
	}
}

// A part counts as missing after two readings in a row without it, if one before them had it.
func TestMissingParts(t *testing.T) {
	const fdb, vpns = driver.SectionFDB, driver.SectionVPNs
	none := []driver.Section{}
	steps := []struct {
		what        string
		unavailable []driver.Section
		err         error
		want        []driver.Section
	}{
		{"no answer at first", nil, errors.New("timeout"), none},
		{"first reading, never had VPNs", []driver.Section{vpns}, nil, none},
		{"one without the table", []driver.Section{vpns, fdb}, nil, none},
		{"no answer in between", nil, errors.New("timeout"), none},
		{"two without the table", []driver.Section{vpns, fdb}, nil, []driver.Section{fdb}},
		{"three", []driver.Section{vpns, fdb}, nil, []driver.Section{fdb}},
		{"read again", []driver.Section{vpns}, nil, none},
		{"one after that", []driver.Section{vpns, fdb}, nil, none},
		{"VPNs are read for once", nil, nil, none},
		{"one without VPNs", []driver.Section{vpns}, nil, none},
		{"two without VPNs", []driver.Section{vpns, fdb}, nil, []driver.Section{vpns}},
		{"both", []driver.Section{vpns, fdb}, nil, []driver.Section{fdb, vpns}},
	}
	reg := driver.NewRegistry()
	_ = reg.Register(&mockDriver{kind: "mock", fn: func(_ context.Context, cfg driver.TargetConfig, n int32) (*driver.Snapshot, error) {
		step := steps[min(int(n), len(steps))-1]
		if step.err != nil {
			return nil, step.err
		}
		return &driver.Snapshot{TargetID: cfg.ID, Unavailable: step.unavailable}, nil
	}})
	sched := New(reg, store.New(), nil, slog.New(slog.DiscardHandler))
	cfg := driver.TargetConfig{ID: "t1", Driver: "mock", Enabled: true}
	for _, step := range steps {
		_ = sched.PollOnce(t.Context(), cfg)
		if got := sched.Status()["t1"].MissingParts(); !slices.Equal(got, step.want) {
			t.Errorf("%s: missing %v, want %v", step.what, got, step.want)
		}
	}
	// A changed target starts anew: what it lacks may be what it does not offer now.
	cfg.Generation = sched.Supersede("t1")
	for range 3 {
		if err := sched.PollOnce(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		if got := sched.Status()["t1"].MissingParts(); len(got) != 0 {
			t.Errorf("after a change: missing %v", got)
		}
	}
}

// A snapshot that is handed in counts as a reading too.
func TestIngestCountsMissingParts(t *testing.T) {
	sched := New(driver.NewRegistry(), store.New(), nil, slog.New(slog.DiscardHandler))
	for n, unavailable := range [][]driver.Section{nil, {driver.SectionZones}, {driver.SectionZones}} {
		if err := sched.IngestSnapshot(&driver.Snapshot{TargetID: "local", Unavailable: unavailable}, nil); err != nil {
			t.Fatal(err)
		}
		if got := sched.Status()["local"].MissingParts(); (len(got) == 1) != (n == 2) {
			t.Errorf("after snapshot %d: missing %v", n+1, got)
		}
	}
}
