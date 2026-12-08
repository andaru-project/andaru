package addonscript

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/secret"
)

// serve answers each connection on dir/sockets/name.sock with reply(request).
func serve(t *testing.T, dir, name string, reply func(string) string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "sockets"), 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(dir, "sockets", name+".sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			req, _ := io.ReadAll(c)
			_, _ = io.WriteString(c, reply(string(req)))
			c.Close()
		}
	}()
}

func TestAct(t *testing.T) {
	dir := t.TempDir()
	serve(t, dir, "admin", func(req string) string {
		if req == "set ssl cert x\n" {
			return "Success!\n"
		}
		return "Unknown command\n"
	})
	var did []string
	h := Host{
		Dial:    func(_ context.Context, _, name string) (net.Conn, error) { return dialSocket(dir, name) },
		Signal:  func(_ context.Context, slug, sig string) error { did = append(did, "signal "+slug+" "+sig); return nil },
		Restart: func(_ context.Context, slug string) error { did = append(did, "restart "+slug); return nil },
		Log:     func(slug, msg string) error { did = append(did, "log "+slug+" "+msg); return nil },
	}
	ok := []Action{{Action: "socket", Name: "admin", Data: "set ssl cert x\n"}, {Action: "expect", Contains: "Success"},
		{Action: "signal", Name: "HUP"}, {Action: "restart"}, {Action: "log", Message: "swapped"}}
	if err := h.Act(t.Context(), "proxy", []string{"admin"}, ok); err != nil {
		t.Fatal(err)
	}
	if want := []string{"signal proxy HUP", "restart proxy", "log proxy swapped"}; !reflect.DeepEqual(did, want) {
		t.Fatalf("did %v", did)
	}
	for _, tc := range []struct {
		actions []Action
		want    string
	}{
		{[]Action{{Action: "socket", Name: "admin", Data: "bogus\n"}, {Action: "expect", Contains: "Success"}, {Action: "restart"}}, `action 2 (expect): the reply of 16 bytes does not contain "Success"`},
		{[]Action{{Action: "socket", Name: "master", Data: "reload\n"}}, `socket "master" is not declared`},
		{[]Action{{Action: "signal", Name: "KILL"}}, `signal "KILL" is not one of`},
		{[]Action{{Action: "exec"}}, `unknown action "exec"`},
	} {
		did = nil
		err := h.Act(t.Context(), "proxy", []string{"admin"}, tc.actions)
		// No error repeats the reply, which may hold a credential too short for the scrub.
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "Unknown command") || len(did) > 0 {
			t.Errorf("%v: got %v, did %v; want %q", tc.actions, err, did, tc.want)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	did = nil
	if err := h.Act(ctx, "proxy", nil, []Action{{Action: "log", Message: "late"}}); !errors.Is(err, context.Canceled) || len(did) > 0 {
		t.Fatalf("after its deadline: %v, did %v", err, did)
	}
	h.Restart = func(context.Context, string) error { return errors.New("boom") }
	if err := h.Act(t.Context(), "proxy", nil, []Action{{Action: "restart"}}); err == nil || err.Error() != "action 1 (restart): boom" {
		t.Fatalf("got %v", err)
	}
}

// The add-on's user owns its runtime directory: a symlink there, or anything but a socket, is never followed or
// connected to.
func TestDialSocketRefuses(t *testing.T) {
	outside := t.TempDir()
	serve(t, outside, "admin", func(string) string { return "outside\n" })

	linkedDir := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "sockets"), filepath.Join(linkedDir, "sockets")); err != nil {
		t.Fatal(err)
	}
	linkedSocket := t.TempDir()
	if err := os.MkdirAll(filepath.Join(linkedSocket, "sockets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "sockets", "admin.sock"), filepath.Join(linkedSocket, "sockets", "admin.sock")); err != nil {
		t.Fatal(err)
	}
	regular := t.TempDir()
	if err := os.MkdirAll(filepath.Join(regular, "sockets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(regular, "sockets", "admin.sock"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"linked directory": linkedDir, "linked socket": linkedSocket, "regular file": regular, "missing": t.TempDir()} {
		if c, err := dialSocket(dir, "admin"); err == nil {
			c.Close()
			t.Errorf("%s: connected", name)
		}
	}
	c, err := dialSocket(outside, "admin")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestJournalEntry(t *testing.T) {
	got := journalEntry(map[string]string{"MESSAGE": "two\nlines", "PRIORITY": "6"})
	r := bufio.NewReader(strings.NewReader(string(got)))
	if line, _ := r.ReadString('\n'); line != "MESSAGE\n" {
		t.Fatalf("got %q", got)
	}
	var n uint64
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil || n != 9 {
		t.Fatalf("length %d, %v", n, err)
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != "two\nlines\nPRIORITY=6\n" {
		t.Fatalf("got %q", rest)
	}
}

func TestLogEntryCut(t *testing.T) {
	if entry := string(logEntry("proxy", strings.Repeat("\x80", maxLogMessage+10))); !strings.Contains(entry, "\x80…") || len(entry) > maxLogMessage+200 {
		t.Fatalf("invalid UTF-8 cut to %d bytes", len(entry))
	}
	entry := string(logEntry("proxy", strings.Repeat("é", maxLogMessage)))
	if !strings.Contains(entry, "OBJECT_SYSTEMD_UNIT=andaru-addon-proxy.service\n") || len(entry) > maxLogMessage+200 || !utf8.ValidString(entry[:strings.Index(entry, "…")]) {
		t.Fatalf("entry of %d bytes", len(entry))
	}
}

// A script's log line is scrubbed of the secrets the process knows before it reaches the journal.
func TestLogEntryScrubbed(t *testing.T) {
	defer redact.Learn(nil)
	redact.Learn([]secret.SecretValue{"hunter2!x"})
	if entry := string(logEntry("proxy", "login with hunter2!x")); !strings.Contains(entry, "MESSAGE=login with ***\n") {
		t.Fatalf("entry %q", entry)
	}
}
