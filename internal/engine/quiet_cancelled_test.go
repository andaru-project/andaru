package engine

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/redact"
)

// journal sends the default logger's records, through redact's handler and at info level as the engine logs them,
// to what it returns, until the test ends.
func journal(t *testing.T) *strings.Builder {
	t.Helper()
	var out strings.Builder
	previous, writer, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(redact.Handler(slog.NewTextHandler(&out, nil))))
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(writer) // which SetDefault redirected, and does not give back
		log.SetFlags(flags)
	})
	return &out
}

// left is r as serveHTTP serves it to a client that has gone: the engine runs and the request's context is cancelled.
func left(r *http.Request) *http.Request {
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), daemonKey{}, context.Background()))
	cancel()
	return r.WithContext(ctx)
}

// Rule counters a client left before they were read: the helper killed with the request is no error.
func TestRuleCountersOfAClientThatLeft(t *testing.T) {
	logged := journal(t)
	killed := exitOf(t, "kill -KILL $$")
	a := &ruleCountersAPI{stateDir: t.TempDir(), read: func(ctx context.Context, _ string) error {
		return helperError(ctx, "/usr/bin/systemd-run", killed, nil) // as runHelper reports what its context killed
	}}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, left(withActor(httptest.NewRequest(http.MethodGet, ruleCountersPath, nil), authz.StatusRead)))
	if w.Code != clientClosedRequest || logged.Len() != 0 {
		t.Fatalf("status %d, logged %q", w.Code, logged.String())
	}
	// A client still waiting is told, and the failure logged.
	w = httptest.NewRecorder()
	a.ServeHTTP(w, withActor(httptest.NewRequest(http.MethodGet, ruleCountersPath, nil), authz.StatusRead))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(logged.String(), `level=ERROR msg="rule counters unavailable"`) {
		t.Fatalf("status %d, logged %q", w.Code, logged.String())
	}
}

// The applies list of a client that left: the saved head's read it interrupted is no storage failure.
func TestAppliesListOfAClientThatLeft(t *testing.T) {
	logged := journal(t)
	interrupted := true
	h := &appliesHandler{dir: t.TempDir(), realization: func(ctx context.Context, _ *config.Version) (config.RealizationInput, error) {
		if interrupted { // as the store's fault for a read its caller cancelled unwraps to why
			return config.RealizationInput{}, errors.Join(&config.Fault{Code: "STORE_UNAVAILABLE"}, context.Cause(ctx))
		}
		return config.RealizationInput{}, &config.Fault{Code: "STORE_UNAVAILABLE"}
	}}
	h.list(httptest.NewRecorder(), left(rootRequest(http.MethodGet, "/api/v1/applies")))
	if logged.Len() != 0 {
		t.Fatalf("logged %q", logged.String())
	}
	// Storage failing is a failure, whether or not the client stayed.
	interrupted = false
	for _, r := range []*http.Request{left(rootRequest(http.MethodGet, "/api/v1/applies")), rootRequest(http.MethodGet, "/api/v1/applies")} {
		logged.Reset()
		h.list(httptest.NewRecorder(), r)
		if !strings.Contains(logged.String(), `level=WARN msg="compare the saved head with the live generation"`) {
			t.Fatalf("logged %q", logged.String())
		}
	}
}

// An apply goes on after its client left, so its failures are failures still.
func TestApplyFailureAfterItsClientLeft(t *testing.T) {
	logged := journal(t)
	b := newApplyBench(t)
	b.armErr = errors.New("systemd-run refused the timer")
	r := httptest.NewRequest(http.MethodPost, "/api/v1/applies", strings.NewReader(applyBody))
	b.h.ServeHTTP(httptest.NewRecorder(), r.WithContext(left(rootRequest(http.MethodPost, "/api/v1/applies")).Context()))
	if !strings.Contains(logged.String(), `level=ERROR msg="arm rollback timer"`) {
		t.Fatalf("logged %q", logged.String())
	}
}

// A helper systemd terminated, as it does every process of the engine's unit when it stops the engine, ended with the
// engine's stop, a cancellation; one that failed on its own did not.
func TestHelperEndedByTheEnginesStop(t *testing.T) {
	err := runHelper(t.Context(), "/bin/sh", "-c", "kill -TERM $$")
	if !errors.Is(err, errEngineStopping) || !errors.Is(err, context.Canceled) {
		t.Fatalf("terminated: %v", err)
	}
	// The update runner's too, which also reads the helper's exit code.
	if err = runUpdateCommand(t.Context(), "/bin/sh", "-c", "kill -TERM $$"); !errors.Is(err, errEngineStopping) {
		t.Fatalf("update helper terminated: %v", err)
	}
	// A helper its context killed failed because the context ended: a cancellation when it was cancelled for no
	// failure, but neither when the engine ended it for one nor when its deadline passed.
	killed := exitOf(t, "kill -KILL $$")
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	failed, fail := context.WithCancelCause(t.Context())
	fail(errors.New("storage failed"))
	expired, stop := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer stop()
	if err = helperError(cancelled, "helper", killed, nil); !errors.Is(err, context.Canceled) || !errors.Is(err, killed) {
		t.Fatalf("cancelled: %v", err)
	}
	for _, ctx := range []context.Context{t.Context(), failed, expired} {
		if err = helperError(ctx, "helper", killed, nil); errors.Is(err, context.Canceled) {
			t.Fatalf("%v: %v", context.Cause(ctx), err)
		}
	}
	// One that exited with a status of its own failed on its own, whatever became of its context.
	if err = helperError(cancelled, "helper", exitOf(t, "exit 1"), nil); errors.Is(err, context.Canceled) {
		t.Fatalf("exited 1: %v", err)
	}
	// A helper never started: exec reports ctx.Err(), a cancellation whatever ended ctx.
	if err = runHelper(failed, "/bin/sh", "-c", "exit 0"); errors.Is(err, context.Canceled) {
		t.Fatalf("not started after a failure: %v", err)
	}
	if err = runHelper(cancelled, "/bin/sh", "-c", "exit 0"); !errors.Is(err, context.Canceled) {
		t.Fatalf("not started after a cancel: %v", err)
	}
	for _, script := range []string{"exit 1", "kill -KILL $$"} {
		if err = runHelper(t.Context(), "/bin/sh", "-c", script); err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf("%s: %v", script, err)
		}
	}
}

// exitOf is how a shell running script ends: an *exec.ExitError.
func exitOf(t *testing.T, script string) error {
	t.Helper()
	err := exec.Command("/bin/sh", "-c", script).Run()
	if _, ok := errors.AsType[*exec.ExitError](err); !ok {
		t.Fatalf("%s: %v", script, err)
	}
	return err
}
