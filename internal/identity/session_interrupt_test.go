package identity

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/ncruces/go-sqlite3"
)

// A statement or lock wait the context ended is a cancellation; the same errors under a live context, or a storage
// error under an ended one, are not.
func TestInterruptedNamesOnlyAnEndedContext(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		ctx  context.Context
		err  error
		want bool
	}{
		{ended, sqlite3.INTERRUPT, true},
		{ended, sqlite3.BUSY, true},
		{ended, sql.ErrTxDone, true},
		{context.Background(), sqlite3.INTERRUPT, false},
		{context.Background(), sqlite3.BUSY, false},
		{context.Background(), sql.ErrTxDone, false},
		{ended, sqlite3.IOERR, false},
		{ended, errors.New("other"), false},
	} {
		if got := interrupted(c.ctx, c.err); got != c.want {
			t.Errorf("interrupted(%v, %v) = %v", c.ctx.Err(), c.err, got)
		}
	}
}
