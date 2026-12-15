package relay

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// pipes is a listener whose connections are in memory, so that a synctest bubble's clock runs the limits.
type pipes struct {
	accept chan net.Conn
	closed chan struct{}
}

func (p *pipes) Accept() (net.Conn, error) {
	select {
	case c := <-p.accept:
		return c, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}
func (p *pipes) Close() error   { close(p.closed); return nil }
func (p *pipes) Addr() net.Addr { return &net.UnixAddr{Name: "relay", Net: "unix"} }

// bubble serves the relay on pipes inside a synctest bubble. Each provider it dials arrives on the returned channel;
// stop ends the context it serves under.
func bubble(t *testing.T) (l *pipes, dialed chan net.Conn, stop func()) {
	ctx, cancel := context.WithCancel(t.Context())
	l, dialed = &pipes{make(chan net.Conn), make(chan struct{})}, make(chan net.Conn, 2*maxTunnels)
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, l, func(context.Context, string, string) (net.Conn, error) {
			near, far := net.Pipe()
			dialed <- far
			return near, nil
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return l, dialed, cancel
}

// connect sends a CONNECT on c and reads the relay's answer.
func connect(t *testing.T, c net.Conn) *http.Response {
	t.Helper()
	if _, err := io.WriteString(c, "CONNECT idp.example:443 HTTP/1.1\r\nHost: idp.example:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestTunnelsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, dialed, _ := bubble(t)
		engine := make([]net.Conn, maxTunnels)
		for i := range engine {
			var relay net.Conn
			engine[i], relay = net.Pipe()
			l.accept <- relay
			if resp := connect(t, engine[i]); resp.StatusCode != http.StatusOK {
				t.Fatalf("tunnel %d: %s", i, resp.Status)
			}
		}
		waiting, relay := net.Pipe()
		accepted := make(chan struct{})
		go func() { l.accept <- relay; close(accepted) }()
		synctest.Wait()
		select {
		case <-accepted:
			t.Fatal("a tunnel over the limit was accepted")
		default:
		}
		// The end of one tunnel, at either side, makes room for the next.
		(<-dialed).Close()
		<-accepted
		if resp := connect(t, waiting); resp.StatusCode != http.StatusOK {
			t.Fatal(resp.Status)
		}
	})
}

func TestTunnelEndsWithItsLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, dialed, _ := bubble(t)
		engine, relay := net.Pipe()
		l.accept <- relay
		connect(t, engine)
		provider := <-dialed
		start := time.Now()
		for _, c := range []net.Conn{engine, provider} {
			if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("read of an expired tunnel: %v", err)
			}
		}
		if got := time.Since(start); got != tunnelLife { // the bubble's clock
			t.Fatalf("the tunnel lived %s, want %s", got, tunnelLife)
		}
	})
}

func TestTunnelEndsWithTheService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, dialed, stop := bubble(t)
		engine, relay := net.Pipe()
		l.accept <- relay
		connect(t, engine)
		provider := <-dialed
		start := time.Now()
		stop()
		for _, c := range []net.Conn{engine, provider} {
			if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("read of a tunnel after the service's stop: %v", err)
			}
		}
		// The bubble's clock stands still unless something waits for a limit, such as tunnelLife.
		if waited := time.Since(start); waited != 0 {
			t.Fatalf("the tunnel outlived the service by %s", waited)
		}
	})
}

func TestSilentConnectionIsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, _, _ := bubble(t)
		engine, relay := net.Pipe()
		l.accept <- relay
		if _, err := engine.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("read of a silent connection: %v", err)
		}
	})
}

// listen serves the relay on a Unix socket to the user uid.
func listen(t *testing.T, uid uint32) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "relay") // a Unix socket path must stay short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "relay.sock")
	l, err := bind(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, peerListener{l, uid}, (&net.Dialer{}).DialContext) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the socket stays after a stop: %v", err)
		}
	})
	return socket
}

func dial(t *testing.T, socket string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestAnotherUserIsRefused(t *testing.T) {
	c := dial(t, listen(t, uint32(os.Getuid())+1))
	// The relay closes without an answer; the write may already fail.
	_, _ = io.WriteString(c, "CONNECT idp.example:443 HTTP/1.1\r\nHost: idp.example:443\r\n\r\n")
	if got, _ := io.ReadAll(c); len(got) != 0 {
		t.Fatalf("a peer of another user was answered %q", got)
	}
}

// Serve answers root alone: run as root, this proves that it does, and as any other user that it answers no one else.
func TestServeAnswersRootAlone(t *testing.T) {
	t.Chdir(t.TempDir()) // a Unix socket path must stay short
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, "relay.sock") }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var c net.Conn
	// The deadline only ends a wait for a socket that never comes.
	for deadline := time.Now().Add(10 * time.Second); c == nil; time.Sleep(time.Millisecond) {
		var err error
		if c, err = net.Dial("unix", "relay.sock"); err != nil && time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	defer c.Close()
	// Another user's connection is closed without an answer; the write may already fail.
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: idp.example\r\n\r\n")
	got, _ := io.ReadAll(c)
	if os.Getuid() == 0 {
		if !strings.HasPrefix(string(got), "HTTP/1.1 405 ") {
			t.Fatalf("root was answered %q, want a 405", got)
		}
	} else if len(got) != 0 {
		t.Fatalf("user %d was answered %q", os.Getuid(), got)
	}
}

func TestOnlyConnectIsServed(t *testing.T) {
	c := dial(t, listen(t, uint32(os.Getuid())))
	if _, err := io.WriteString(c, "GET http://idp.example/ HTTP/1.1\r\nHost: idp.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET answered %s", resp.Status)
	}
	// The connection ends with its one request.
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatal(err)
	}
}

func TestSocketReplacesAStaleOne(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir) // a Unix socket path must stay short
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: "relay.sock", Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false) // as a killed process leaves it
	stale.Close()
	l, err := bind("relay.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	info, err := os.Lstat("relay.sock")
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v, error %v", info.Mode(), err)
	}
}
