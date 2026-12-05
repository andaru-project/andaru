package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/redact"
)

// journal sends the default logger's records, through redact's handler and at info level as the engine logs them,
// to what it returns, until the test ends.
func journal(t *testing.T) *strings.Builder {
	t.Helper()
	var out strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(redact.Handler(slog.NewTextHandler(&out, nil))))
	t.Cleanup(func() { slog.SetDefault(previous) })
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
	a := &ruleCountersAPI{stateDir: t.TempDir(), read: func(context.Context, string) error {
		return errors.New("/usr/bin/systemd-run: signal: killed: ")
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
	h := &appliesHandler{dir: t.TempDir(), realization: func(context.Context, *config.Version) (config.RealizationInput, error) {
		return config.RealizationInput{}, &config.Fault{Code: "STORE_UNAVAILABLE"}
	}}
	h.list(httptest.NewRecorder(), left(rootRequest(http.MethodGet, "/api/v1/applies")))
	if logged.Len() != 0 {
		t.Fatalf("logged %q", logged.String())
	}
	h.list(httptest.NewRecorder(), rootRequest(http.MethodGet, "/api/v1/applies"))
	if !strings.Contains(logged.String(), `level=WARN msg="compare the saved head with the live generation"`) {
		t.Fatalf("logged %q", logged.String())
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
	for _, script := range []string{"exit 1", "kill -KILL $$"} {
		if err = runHelper(t.Context(), "/bin/sh", "-c", script); err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf("%s: %v", script, err)
		}
	}
}
