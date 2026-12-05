package config

import (
	"context"
	"errors"
	"log/slog"
	"syscall"

	"github.com/ncruces/go-sqlite3"
)

// diagnostic journals why storage is unavailable without ever logging cause.Error(),
// which may embed paths, SQL text or configuration/secret values. stage MUST be a
// trusted literal; cause is reduced to a numeric SQLite code, errno and context class.
// A cause met after ctx was cancelled, such as SQLITE_INTERRUPT when a client abandons its request, is the caller
// giving up, not storage failing: it is logged at debug level only.
func diagnostic(ctx context.Context, stage string, cause error) *Fault {
	attrs := []any{"stage", stage}
	// The driver returns a *sqlite3.Error, or a bare code when SQLite gives no message: As takes both.
	var code sqlite3.ExtendedErrorCode
	if errors.As(cause, &code) {
		attrs = append(attrs, "sqlite_code", int(code))
	}
	var errno syscall.Errno
	if errors.As(cause, &errno) {
		attrs = append(attrs, "errno", int(errno))
	}
	switch {
	case errors.Is(cause, context.DeadlineExceeded):
		attrs = append(attrs, "context", "deadline")
	case errors.Is(cause, context.Canceled):
		attrs = append(attrs, "context", "canceled")
	}
	if cause != nil && errors.Is(ctx.Err(), context.Canceled) {
		slog.Debug("configuration storage read cancelled", attrs...)
	} else {
		slog.Error("configuration storage unavailable", attrs...)
	}
	return unavailable()
}
