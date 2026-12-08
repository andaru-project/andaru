package addonscript

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/redact"
)

const (
	// maxReply bounds what Andaru reads back from an add-on's socket.
	maxReply = 1 << 20
	// socketTimeout bounds one socket action, from connecting to the end of the reply.
	socketTimeout = 10 * time.Second
	// maxLogMessage keeps a log entry within one journal datagram.
	maxLogMessage = 64 << 10
)

// Signals a handler may send to the container's main process.
var Signals = []string{"HUP", "INT", "QUIT", "TERM", "USR1", "USR2", "WINCH"}

// Host carries out actions on an add-on's own runtime. Nil fields act on the real one.
type Host struct {
	// Dial connects to the add-on's socket name.
	Dial func(ctx context.Context, slug, name string) (net.Conn, error)
	// Signal sends signal to the container's main process.
	Signal func(ctx context.Context, slug, signal string) error
	// Restart restarts the add-on's service.
	Restart func(ctx context.Context, slug string) error
	// Log writes message to the add-on's log.
	Log func(slug, message string) error
}

// Act carries out a handler's actions in order, on slug's add-on, which declares sockets. The first that fails ends
// them, and its error says which it was.
func (h Host) Act(ctx context.Context, slug string, sockets []string, actions []Action) error {
	if h.Dial == nil {
		h.Dial = func(_ context.Context, slug, name string) (net.Conn, error) {
			return dialSocket(addon.RuntimeDir(slug), name)
		}
	}
	if h.Signal == nil {
		h.Signal = signalAddon
	}
	if h.Restart == nil {
		h.Restart = restartAddon
	}
	if h.Log == nil {
		h.Log = logAddon
	}
	var reply string
	for i, a := range actions {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("action %d (%s): %w", i+1, a.Action, err)
		}
		var err error
		switch a.Action {
		case "socket":
			if !slices.Contains(sockets, a.Name) {
				err = fmt.Errorf("socket %q is not declared in the manifest", a.Name)
				break
			}
			reply, err = h.send(ctx, slug, a.Name, a.Data)
		case "expect":
			if !strings.Contains(reply, a.Contains) {
				// The reply's length only: a reply may hold a credential too short for the scrub to find (#499).
				err = fmt.Errorf("the reply of %d bytes does not contain %q", len(reply), a.Contains)
			}
		case "signal":
			if !slices.Contains(Signals, a.Name) {
				err = fmt.Errorf("signal %q is not one of %s", a.Name, strings.Join(Signals, ", "))
				break
			}
			err = h.Signal(ctx, slug, a.Name)
		case "restart":
			err = h.Restart(ctx, slug)
		case "log":
			err = h.Log(slug, a.Message)
		default:
			err = fmt.Errorf("unknown action %q", a.Action)
		}
		if err != nil {
			return fmt.Errorf("action %d (%s): %w", i+1, a.Action, err)
		}
	}
	return nil
}

// send writes data to the socket, ends its side of the connection, and reads the reply to its end.
func (h Host) send(ctx context.Context, slug, name, data string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, socketTimeout)
	defer cancel()
	conn, err := h.Dial(ctx, slug, name)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if _, err := io.WriteString(conn, data); err != nil {
		return "", err
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	reply, err := io.ReadAll(io.LimitReader(conn, maxReply+1))
	if err != nil {
		return "", err
	}
	if len(reply) > maxReply {
		return "", fmt.Errorf("the reply exceeds %d bytes", maxReply)
	}
	return string(reply), nil
}

// dialSocket connects to runtimeDir/sockets/<name>.sock. The add-on's user owns that directory, so the path is resolved
// without following a symlink, and only a socket is connected to, through the descriptor that resolved it.
func dialSocket(runtimeDir, name string) (net.Conn, error) {
	dir, err := unix.Open(runtimeDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socket %s: %w", name, err)
	}
	defer unix.Close(dir)
	fd, err := unix.Openat2(dir, "sockets/"+name+".sock", &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("socket %s: %w", name, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("socket %s: %w", name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, fmt.Errorf("socket %s: not a socket", name)
	}
	return net.Dial("unix", fmt.Sprintf("/proc/self/fd/%d", fd))
}

// signalAddon has Podman, as the add-on's user, signal the container's main process.
func signalAddon(ctx context.Context, slug, signal string) error {
	user := addon.UserName(slug)
	name, argv := addon.PodmanArgv(slug, user, "kill", "--signal="+signal, user)
	if out, err := exec.CommandContext(ctx, name, argv...).CombinedOutput(); err != nil {
		return fmt.Errorf("podman kill: %w: %s", err, excerpt(string(out)))
	}
	return nil
}

// restartAddon restarts the add-on if it runs: one stopped by hand, or by safe mode, stays stopped.
func restartAddon(ctx context.Context, slug string) error {
	if out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "try-restart", addon.UserName(slug)+".service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl try-restart: %w: %s", err, excerpt(string(out)))
	}
	return nil
}

// logAddon writes message to the journal as about the add-on's service, where its log shows it (journalctl -u matches
// OBJECT_SYSTEMD_UNIT from root).
func logAddon(slug, message string) error {
	conn, err := net.Dial("unixgram", "/run/systemd/journal/socket")
	if err != nil {
		return err
	}
	defer conn.Close()
	// journald may stop draining its socket; a handler holding the generations lock must not wait on it.
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write(logEntry(slug, message))
	return err
}

// logEntry is message's journal entry, scrubbed of the secrets the process knows (redact.Known) and cut on a character
// boundary to fit one datagram.
func logEntry(slug, message string) []byte {
	message = redact.Text(message, redact.Known())
	if len(message) > maxLogMessage {
		cut := maxLogMessage
		for cut > maxLogMessage-utf8.UTFMax && !utf8.RuneStart(message[cut]) {
			cut--
		}
		message = message[:cut] + "…"
	}
	return journalEntry(map[string]string{
		"MESSAGE":             message,
		"PRIORITY":            "6",
		"SYSLOG_IDENTIFIER":   "andaru-addon-script",
		"OBJECT_SYSTEMD_UNIT": addon.UserName(slug) + ".service",
	})
}

// journalEntry is journald's native protocol: each field as KEY=value, or with its length when the value holds a newline.
func journalEntry(fields map[string]string) []byte {
	var b bytes.Buffer
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		v := fields[k]
		if !strings.Contains(v, "\n") {
			fmt.Fprintf(&b, "%s=%s\n", k, v)
			continue
		}
		b.WriteString(k + "\n")
		_ = binary.Write(&b, binary.LittleEndian, uint64(len(v)))
		b.WriteString(v + "\n")
	}
	return b.Bytes()
}

func excerpt(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "") + "…" // a split character would hide what the cut left of a secret from notify.Scrub
	}
	return fmt.Sprintf("%q", s)
}
