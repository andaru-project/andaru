package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/update"
)

type stubUpdateRunner struct {
	run func(ctx context.Context, verb string) error
}

func (s stubUpdateRunner) RunVerb(ctx context.Context, verb string) error {
	if s.run != nil {
		return s.run(ctx, verb)
	}
	return nil
}

func TestSystemdUpdateRunnerArgsAvoidUnitClash(t *testing.T) {
	var calls [][]string
	r := systemdUpdateRunner{
		stateDir: "/var/lib/andaru/engine",
		exec: func(_ context.Context, name string, args ...string) error {
			calls = append(calls, append([]string{name}, args...))
			return nil
		},
	}

	if err := r.RunVerb(context.Background(), "update-check"); err != nil {
		t.Fatalf("RunVerb check: %v", err)
	}
	if err := r.RunVerb(context.Background(), "update-stage"); err != nil {
		t.Fatalf("RunVerb stage: %v", err)
	}
	if err := r.RunVerb(context.Background(), "update-reboot"); err != nil {
		t.Fatalf("RunVerb reboot: %v", err)
	}

	if !slices.Contains(calls[0], "--unit=andaru-update-run-check") || !slices.Contains(calls[0], "--wait") {
		t.Fatalf("check must use non-clashing transient unit with --wait, got %v", calls[0])
	}
	if slices.Contains(calls[0], "--unit=andaru-update-check") {
		t.Fatalf("check unit clashes with packaged andaru-update-check.service: %v", calls[0])
	}
	if !slices.Contains(calls[1], "--unit=andaru-update-run-stage") || !slices.Contains(calls[1], "RuntimeMaxSec=900") {
		t.Fatalf("stage args unexpected: %v", calls[1])
	}
	if !slices.Contains(calls[2], "--unit=andaru-update-run-reboot") || !slices.Contains(calls[2], "--wait") {
		t.Fatalf("reboot must pass --wait so lock/idle refusals are reported synchronously, got %v", calls[2])
	}
}

func TestUpdateAPILifecycleAndAuthz(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	stageDone := make(chan struct{})
	var lastVerb string
	runner := stubUpdateRunner{run: func(_ context.Context, verb string) error {
		lastVerb = verb
		switch verb {
		case "update-check":
			return update.WriteStatus(dir, update.Status{
				Supported: true,
				State:     update.StateAvailable,
				Booted:    &update.Deployment{Image: "ghcr.io/andaru-project/andaru:stable", Version: "0.5.0-a.4", Digest: "sha256:1111"},
				Available: &update.Deployment{Image: "ghcr.io/andaru-project/andaru:stable", Version: "0.5.0-a.5", Digest: "sha256:2222"},
				CheckedAt: &now,
			})
		case "update-stage":
			err := update.WriteStatus(dir, update.Status{
				Supported:    true,
				State:        update.StateStaged,
				Booted:       &update.Deployment{Version: "0.5.0-a.4", Digest: "sha256:1111"},
				Staged:       &update.Deployment{Version: "0.5.0-a.5", Digest: "sha256:2222"},
				CheckedAt:    &now,
				RebootNeeded: true,
			})
			close(stageDone)
			return err
		case "update-rollback":
			return update.WriteStatus(dir, update.Status{
				Supported:      true,
				State:          update.StateStaged,
				Booted:         &update.Deployment{Version: "0.5.0-a.4", Digest: "sha256:1111"},
				Rollback:       &update.Deployment{Version: "0.5.0-a.3", Digest: "sha256:0000"},
				RollbackQueued: true,
				RebootNeeded:   true,
			})
		}
		return nil
	}}

	uapi := newUpdateAPI(t.TempDir(), dir, runner).(*updateAPI)
	h := newHandlerWithServices(
		func(context.Context) ([]host.LinkStatus, error) { return nil, nil },
		http.NotFoundHandler(),
		nil, nil, nil,
		uapi,
	)

	// Uncached GET returns unchecked cleanly.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/system/update"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET initial update status: %d %s", rec.Code, rec.Body.String())
	}
	var st update.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !st.Supported || st.State != update.StateUnchecked {
		t.Fatalf("expected initial unchecked, got %+v", st)
	}

	// POST /check updates cached status.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/check"))
	if rec.Code != http.StatusOK || lastVerb != "update-check" {
		t.Fatalf("POST check: %d verb=%q body=%s", rec.Code, lastVerb, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st.State != update.StateAvailable {
		t.Fatalf("expected available after check, err=%v st=%+v", err, st)
	}

	// POST /stage starts asynchronously (202 Accepted) and persists staged state.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/stage"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST stage: %d body=%s", rec.Code, rec.Body.String())
	}
	<-stageDone
	// Wait for the goroutine to clear busyOp; the deadline only reports one that never does.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/system/update"))
		_ = json.Unmarshal(rec.Body.Bytes(), &st)
		if st.State == update.StateStaged {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st.State != update.StateStaged || !st.RebootNeeded {
		t.Fatalf("expected staged after async stage, got %+v", st)
	}

	// Post-reboot reconciliation clears rebootNeeded when buildVersion matches staged version.
	prevVersion := buildVersion
	buildVersion = "0.5.0-a.5"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/system/update"))
	buildVersion = prevVersion
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.State != update.StateUpToDate || st.RebootNeeded || st.Booted == nil || st.Booted.Version != "0.5.0-a.5" || st.Rollback == nil || st.Rollback.Version != "0.5.0-a.4" {
		t.Fatalf("expected reconciled up_to_date with previous booted as rollback, got %+v", st)
	}

	// POST /rollback queues rollback.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/rollback"))
	if rec.Code != http.StatusOK || lastVerb != "update-rollback" {
		t.Fatalf("POST rollback: %d verb=%q body=%s", rec.Code, lastVerb, rec.Body.String())
	}

	// POST /reboot returns 202 Accepted and locks out duplicate reboots.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/reboot"))
	if rec.Code != http.StatusAccepted || lastVerb != "update-reboot" {
		t.Fatalf("POST reboot: %d verb=%q body=%s", rec.Code, lastVerb, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/reboot"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate reboot, got %d %s", rec.Code, rec.Body.String())
	}

	// Pending apply refuses stage and reboot with 409 SYSTEM_BUSY before calling runner.
	called := false
	busyAPI := &updateAPI{
		updateDir: dir,
		runner:    stubUpdateRunner{run: func(context.Context, string) error { called = true; return nil }},
		checkIdle: func(string) error { return errors.New("apply pending") },
	}
	for _, p := range []string{"/api/v1/system/update/stage", "/api/v1/system/update/rollback", "/api/v1/system/update/reboot"} {
		rec = httptest.NewRecorder()
		busyAPI.ServeHTTP(rec, rootRequest(http.MethodPost, p))
		if rec.Code != http.StatusConflict {
			t.Fatalf("POST %s when busy: got %d, want 409", p, rec.Code)
		}
	}
	if called {
		t.Fatal("runner must not be invoked when checkIdle fails")
	}

	// Verify OpenAPI + route capability table stays consistent and covers all 5 update endpoints.
	if err := validateRouteCapabilities(openAPIDocument, engineRoutes); err != nil {
		t.Fatalf("validateRouteCapabilities: %v", err)
	}
	wantCaps := map[string]authz.Capability{
		"GET /api/v1/system/update":           authz.StatusRead,
		"POST /api/v1/system/update/check":    authz.ConfigurationApply,
		"POST /api/v1/system/update/stage":    authz.ConfigurationApply,
		"POST /api/v1/system/update/rollback": authz.ConfigurationApply,
		"POST /api/v1/system/update/reboot":   authz.ConfigurationApply,
	}
	for _, rc := range engineRoutes {
		key := rc.Method + " " + rc.Path
		if want, ok := wantCaps[key]; ok {
			if rc.Capability != want {
				t.Fatalf("%s capability: got %q, want %q", key, rc.Capability, want)
			}
			delete(wantCaps, key)
		}
	}
	if len(wantCaps) > 0 {
		t.Fatalf("missing capability declarations: %v", wantCaps)
	}
}

func TestUpdateAPIRebootCooldownAndBusyError(t *testing.T) {
	dir := t.TempDir()
	cur := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	var nextErr error
	uapi := &updateAPI{
		updateDir: dir,
		runner:    stubUpdateRunner{run: func(context.Context, string) error { return nextErr }},
		now:       func() time.Time { return cur },
	}

	// Lock refusal (update.ErrLocked) inside the reboot unit clears busyOp and maps to 409 UPDATE_IN_PROGRESS.
	nextErr = fmt.Errorf("%w: /usr/bin/systemd-run: exit status %d", update.ErrLocked, update.ExitLocked)
	rec := httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/reboot"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("reboot lock refusal: got %d, want 409 (%s)", rec.Code, rec.Body.String())
	}
	var errBody struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil || errBody.Error.Code != "UPDATE_IN_PROGRESS" {
		t.Fatalf("reboot lock refusal code: got %q, want UPDATE_IN_PROGRESS (%s)", errBody.Error.Code, rec.Body.String())
	}

	// Retry succeeds once idle, then blocks duplicate reboot during cooldown.
	nextErr = nil
	rec = httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/reboot"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("reboot retry: got %d, want 202 (%s)", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/reboot"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate reboot during cooldown: got %d, want 409", rec.Code)
	}

	// After rebootCooldown elapses (e.g. reboot cancelled), engine is no longer wedged.
	cur = cur.Add(rebootCooldown + time.Second)
	rec = httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/reboot"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("reboot after cooldown: got %d, want 202 (%s)", rec.Code, rec.Body.String())
	}
}

func TestReconcileBootedStatusRollbackAndSameVersionRebuild(t *testing.T) {
	prev := buildVersion
	defer func() { buildVersion = prev }()

	// Same-version rebuild (new digest, same version string) must NOT clear rebootNeeded before reboot.
	buildVersion = "0.5.0-a.4"
	rebuild := reconcileBootedStatus(update.Status{
		Supported:    true,
		State:        update.StateStaged,
		Booted:       &update.Deployment{Version: "0.5.0-a.4", Digest: "sha256:old"},
		Staged:       &update.Deployment{Version: "0.5.0-a.4", Digest: "sha256:new"},
		RebootNeeded: true,
	})
	if !rebuild.RebootNeeded || rebuild.State != update.StateStaged {
		t.Fatalf("same-version rebuild must keep rebootNeeded, got %+v", rebuild)
	}

	// Queued rollback reconciles once booted into the rollback version.
	buildVersion = "0.5.0-a.3"
	for offered, want := range map[string]string{"sha256:2": update.StateUpToDate, "sha256:3": update.StateAvailable} {
		st := reconcileBootedStatus(update.Status{State: update.StateStaged, RebootNeeded: true, RollbackQueued: true, Booted: &update.Deployment{Version: "older"},
			Rollback: &update.Deployment{Version: buildVersion, Digest: "sha256:2"}, Available: &update.Deployment{Version: "x", Digest: offered}})
		if st.State != want || (st.Available != nil) != (want == update.StateAvailable) {
			t.Errorf("%s on offer after a rollback into sha256:2: %+v", offered, st)
		}
	}
	rolledBack := reconcileBootedStatus(update.Status{
		Supported:      true,
		State:          update.StateStaged,
		Booted:         &update.Deployment{Version: "0.5.0-a.4", Digest: "sha256:new"},
		Rollback:       &update.Deployment{Version: "0.5.0-a.3", Digest: "sha256:old"},
		RollbackQueued: true,
		RebootNeeded:   true,
	})
	if rolledBack.RebootNeeded || rolledBack.RollbackQueued || rolledBack.State != update.StateUpToDate ||
		rolledBack.Booted == nil || rolledBack.Booted.Version != "0.5.0-a.3" ||
		rolledBack.Rollback == nil || rolledBack.Rollback.Version != "0.5.0-a.4" {
		t.Fatalf("expected reconciled rollback status preserving previous booted as rollback, got %+v", rolledBack)
	}
}

func TestUpdateAPIClearsStaleStageErrorAfterNewerCheck(t *testing.T) {
	dir := t.TempDir()
	errTime := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	uapi := &updateAPI{
		updateDir: dir,
		runner:    stubUpdateRunner{},
		now:       func() time.Time { return errTime },
		lastErr:   msg.Wrap(updateFailed, errors.New("registry timeout")),
		lastErrAt: errTime,
	}

	// Older check still surfaces the in-memory stage error.
	older := errTime.Add(-time.Minute)
	if err := update.WriteStatus(dir, update.Status{Supported: true, State: update.StateAvailable, CheckedAt: &older}); err != nil {
		t.Fatalf("WriteStatus older: %v", err)
	}
	rec := httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/system/update"))
	var st update.Status
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.State != update.StateError || st.Error == nil || st.Error.Key != updateFailed || st.Error.Params["detail"] != "registry timeout" {
		t.Fatalf("expected stage error with older check, got %+v", st)
	}

	// Newer successful timer check clears the stale in-memory error.
	newer := errTime.Add(time.Minute)
	if err := update.WriteStatus(dir, update.Status{Supported: true, State: update.StateAvailable, CheckedAt: &newer}); err != nil {
		t.Fatalf("WriteStatus newer: %v", err)
	}
	rec = httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/system/update"))
	st = update.Status{}
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.State != update.StateAvailable || st.Error != nil {
		t.Fatalf("expected stale stage error cleared by newer check, got %+v", st)
	}
}

// The box's own timed check holds the update lock without the engine knowing: staging is refused, not accepted to fail.
func TestUpdateAPIStageRefusedWhileTimedCheckRuns(t *testing.T) {
	dir := t.TempDir()
	lockHeld := make(chan bool, 1)
	uapi := newUpdateAPI(t.TempDir(), dir, stubUpdateRunner{run: func(context.Context, string) error {
		lockHeld <- update.Running(dir)
		return nil
	}})
	uapi.(*updateAPI).lastErr = msg.New(updateSystemBusy)
	stage := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		uapi.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/stage"))
		return rec
	}

	var during *httptest.ResponseRecorder
	check := update.Manager{Dir: dir, Run: func(context.Context, string, ...string) ([]byte, error) {
		if during == nil {
			during = stage()
		}
		return []byte(`{}`), nil
	}}
	if _, err := check.Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if during == nil {
		t.Fatal("the check ran no command, so nothing was staged during it")
	}
	if during.Code != http.StatusConflict || !strings.Contains(during.Body.String(), "UPDATE_IN_PROGRESS") {
		t.Fatalf("stage during the check: got %d %s, want 409 UPDATE_IN_PROGRESS", during.Code, during.Body.String())
	}

	if e := uapi.(*updateAPI).lastErr; e == nil || e.Key != updateSystemBusy {
		t.Fatal("a refused stage must keep the error of the one before it")
	}

	// The refusal leaves nothing behind: once the check is over, the same request stages, with the lock free for its verb.
	if rec := stage(); rec.Code != http.StatusAccepted {
		t.Fatalf("stage after the check: got %d %s, want 202", rec.Code, rec.Body.String())
	}
	if <-lockHeld {
		t.Fatal("the engine must not hold the update lock when the stage verb runs")
	}
}

func TestUpdateAPIStageProgressLifecycle(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

	if err := update.WriteStatus(dir, update.Status{
		Supported: true,
		State:     update.StateAvailable,
		Booted:    &update.Deployment{Version: "0.5.0-a.4", Digest: "sha256:1111"},
		Available: &update.Deployment{Version: "0.5.0-a.5", Digest: "sha256:2222"},
		Download:  &update.DownloadEstimate{DownloadBytes: 50_000_000, DownloadLayers: 10, TotalLayers: 320},
	}); err != nil {
		t.Fatalf("WriteStatus: %v", err)
	}
	// Plant a stale progress file from an older crashed run to prove handleStatus ignores it without clobbering disk.
	staleAt := now.Add(-time.Hour)
	if err := update.WriteProgress(dir, update.Progress{Phase: "importing", StartedAt: staleAt, UpdatedAt: staleAt}); err != nil {
		t.Fatalf("WriteProgress stale: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	uapi := &updateAPI{
		updateDir: dir,
		now:       func() time.Time { return now },
		runner: stubUpdateRunner{run: func(_ context.Context, verb string) error {
			if verb != "update-stage" {
				return nil
			}
			close(started)
			<-release
			update.ClearProgress(dir)
			return update.WriteStatus(dir, update.Status{
				Supported:    true,
				State:        update.StateStaged,
				Booted:       &update.Deployment{Version: "0.5.0-a.4", Digest: "sha256:1111"},
				Staged:       &update.Deployment{Version: "0.5.0-a.5", Digest: "sha256:2222"},
				RebootNeeded: true,
			})
		}},
	}

	rec := httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodPost, "/api/v1/system/update/stage"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST stage: %d %s", rec.Code, rec.Body.String())
	}
	var initial update.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &initial); err != nil {
		t.Fatalf("decode 202: %v", err)
	}
	if initial.State != update.StateStaging || initial.Progress == nil || initial.Progress.Phase != "starting" {
		t.Fatalf("expected immediate starting progress on 202, got %+v", initial)
	}

	<-started
	// Before the worker writes fresh progress.json, GET ignores the stale file and serves synthetic starting progress.
	rec = httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/system/update"))
	var st update.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode starting GET: %v", err)
	}
	if st.Progress == nil || st.Progress.Phase != "starting" {
		t.Fatalf("expected starting progress before worker writes, got %+v", st.Progress)
	}

	// Worker writes live pulling progress -> GET exposes it immediately.
	if err := update.WriteProgress(dir, update.Progress{
		Phase:       "pulling",
		Bytes:       25_000_000,
		BytesTotal:  50_000_000,
		Steps:       5,
		StepsTotal:  10,
		StepsCached: 310,
		StartedAt:   now,
		UpdatedAt:   now.Add(2 * time.Second),
	}); err != nil {
		t.Fatalf("WriteProgress pulling: %v", err)
	}
	rec = httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/system/update"))
	st = update.Status{}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode pulling GET: %v", err)
	}
	if st.State != update.StateStaging || st.Progress == nil || st.Progress.Phase != "pulling" || st.Progress.Bytes != 25_000_000 || st.Progress.StepsCached != 310 {
		t.Fatalf("expected live pulling progress, got %+v", st)
	}

	// If the worker cleans up progress.json right before exiting, GET retains the last observed progress
	// instead of flashing backwards to "starting".
	update.ClearProgress(dir)
	rec = httptest.NewRecorder()
	uapi.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/system/update"))
	st = update.Status{}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode pre-exit GET: %v", err)
	}
	if st.Progress == nil || st.Progress.Phase != "pulling" || st.Progress.Bytes != 25_000_000 {
		t.Fatalf("expected last observed pulling progress rather than flash-back to starting, got %+v", st.Progress)
	}

	close(release)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		rec = httptest.NewRecorder()
		uapi.ServeHTTP(rec, rootRequest(http.MethodGet, "/api/v1/system/update"))
		st = update.Status{}
		_ = json.Unmarshal(rec.Body.Bytes(), &st)
		if st.State == update.StateStaged {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st.State != update.StateStaged || st.Progress != nil {
		t.Fatalf("expected staged with nil progress after completion, got %+v", st)
	}
	if p, err := update.ReadProgress(dir); err != nil || p != nil {
		t.Fatalf("expected progress.json removed on disk after completion, got p=%+v err=%v", p, err)
	}
}

// A refusal crosses systemd-run as the verb's exit status and is answered with 409; another failure with 502. The test
// runs /bin/sh in systemd-run's place: that systemd-run --wait exits with the unit's status rests on its man page
// (EXIT STATUS), not on this test.
func TestUpdateRunnerRefusal(t *testing.T) {
	for code, want := range map[int]string{update.ExitLocked: "UPDATE_IN_PROGRESS", update.ExitBusy: "SYSTEM_BUSY", 1: "UPDATE_FAILED"} {
		err := runUpdateCommand(t.Context(), "/bin/sh", "-c", fmt.Sprintf("echo refused; exit %d", code))
		if status, got, _ := runnerError(err); got != want || (status == http.StatusConflict) != (code != 1) {
			t.Errorf("exit %d: %d %s (%v), want %s", code, status, got, err, want)
		}
	}
}
