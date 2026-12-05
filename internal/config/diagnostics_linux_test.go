package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
)

type hostileError struct {
	msg   string
	cause error
}

func (h hostileError) Error() string { return h.msg }
func (h hostileError) Unwrap() error { return h.cause }

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

func TestDiagnosticLogsOnlySafeCauseFields(t *testing.T) {
	const sentinel = "SENTINEL-password-hunter2-/secret/path"
	buf := captureLog(t)
	f := diagnostic(context.Background(), "load-config-scan", fmt.Errorf("wrap %s: %w", sentinel, hostileError{sentinel, errors.Join(sqlite3.FULL, syscall.ENOSPC)}))
	if f.Code != "STORE_UNAVAILABLE" {
		t.Fatalf("fault = %q", f.Code)
	}
	out := buf.String()
	if strings.Contains(out, sentinel) || strings.Contains(out, "hunter2") {
		t.Fatalf("raw error leaked: %s", out)
	}
	for _, want := range []string{"stage=load-config-scan", "sqlite_code=13", "errno=28"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
}

func TestDiagnosticClassifiesContextAndNilCause(t *testing.T) {
	buf := captureLog(t)
	diagnostic(context.Background(), "read-config-connect", fmt.Errorf("SENTINEL: %w", context.DeadlineExceeded))
	diagnostic(context.Background(), "load-config-hash", nil)
	out := buf.String()
	if strings.Contains(out, "SENTINEL") {
		t.Fatalf("raw error leaked: %s", out)
	}
	for _, want := range []string{"stage=read-config-connect", "context=deadline", "stage=load-config-hash"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
}

// A read interrupted because its caller cancelled is logged at debug level, not as storage failing; one interrupted by
// its deadline, or failing otherwise, still is.
func TestDiagnosticCancelledIsNotAFailure(t *testing.T) {
	buf := captureLog(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	// Its fault says why, so the caller's logs can tell it from storage failing.
	if f := diagnostic(cancelled, "load-config-scan", sqlite3.INTERRUPT); !errors.Is(f, context.Canceled) || f.Code != "STORE_UNAVAILABLE" {
		t.Fatalf("cancelled read's fault %#v", f)
	}
	if out := buf.String(); !strings.Contains(out, "level=DEBUG") || strings.Contains(out, "level=ERROR") || !strings.Contains(out, "sqlite_code=9") {
		t.Fatalf("cancelled read logged %s", out)
	}
	// Not an interruption: a failure, whatever became of the caller.
	buf.Reset()
	if f := diagnostic(cancelled, "load-config-schema", errors.New("invalid character")); errors.Is(f, context.Canceled) {
		t.Fatal("a failure after a cancel is a cancellation")
	}
	diagnostic(cancelled, "load-config-hash", nil)
	if out := buf.String(); strings.Count(out, "level=ERROR") != 2 {
		t.Fatalf("failures after a cancel logged %s", out)
	}
	// Interrupted because a failure ended the context: a failure too.
	buf.Reset()
	failed, fail := context.WithCancelCause(context.Background())
	fail(errors.New("listener stopped"))
	if f := diagnostic(failed, "load-config-scan", sqlite3.INTERRUPT); errors.Is(f, context.Canceled) || !strings.Contains(buf.String(), "level=ERROR") {
		t.Fatalf("read a failure interrupted: %#v, logged %s", f, buf.String())
	}
	buf.Reset()
	expired, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()
	if f := diagnostic(expired, "load-config-scan", sqlite3.INTERRUPT); errors.Is(f, context.Canceled) {
		t.Fatal("an expired read is a cancellation")
	}
	if out := buf.String(); !strings.Contains(out, "level=ERROR") {
		t.Fatalf("expired read logged %s", out)
	}
}
