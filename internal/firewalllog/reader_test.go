package firewalllog

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// warnings hands on each record: here, that the journal does not take entries.
type warnings chan string

func (w warnings) Enabled(context.Context, slog.Level) bool { return true }
func (w warnings) Handle(_ context.Context, r slog.Record) error {
	w <- r.Message
	return nil
}
func (w warnings) WithAttrs([]slog.Attr) slog.Handler { return w }
func (w warnings) WithGroup(string) slog.Handler      { return w }

// An entry waits for a journal that is not there yet, and for one that comes back with a new socket. However many tries
// it takes, one warning says so.
func TestJournalWaits(t *testing.T) {
	warned := make(warnings, 10)
	var listener *net.UnixConn
	waits := 0
	j := journal{path: filepath.Join(t.TempDir(), "socket"), log: slog.New(warned)}
	j.wait = func() {
		waits++
		switch waits {
		case 1, 2: // still no journal
		case 3:
			var err error
			if listener, err = net.ListenUnixgram("unixgram", &net.UnixAddr{Name: j.path, Net: "unixgram"}); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("the journal is there, and the entry still waits")
		}
	}
	for _, entry := range []string{"MESSAGE=first\n", "MESSAGE=second\n"} {
		waits = 0
		j.write([]byte(entry))
		b := make([]byte, 100)
		n, err := listener.Read(b)
		if err != nil || string(b[:n]) != entry {
			t.Errorf("got %q, %v, want %q", b[:n], err, entry)
		}
		if waits != 3 || len(warned) != 1 {
			t.Errorf("%d waits gave %d warnings, want 3 and 1", waits, len(warned))
		}
		for len(warned) > 0 {
			<-warned
		}
		listener.Close()
		os.Remove(j.path)
	}
}
