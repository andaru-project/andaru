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

// An entry waits for a journal that is not there yet, and for one that comes back with a new socket.
func TestJournalWaits(t *testing.T) {
	waits := make(warnings, 10)
	j := journal{path: filepath.Join(t.TempDir(), "socket"), log: slog.New(waits)}
	for _, entry := range []string{"MESSAGE=first\n", "MESSAGE=second\n"} {
		done := make(chan struct{})
		go func() {
			j.write([]byte(entry))
			close(done)
		}()
		<-waits
		listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: j.path, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 100)
		n, err := listener.Read(b)
		if err != nil || string(b[:n]) != entry {
			t.Errorf("got %q, %v, want %q", b[:n], err, entry)
		}
		<-done
		if len(waits) != 0 {
			t.Error("one wait was logged more than once")
		}
		listener.Close()
		os.Remove(j.path)
	}
}
