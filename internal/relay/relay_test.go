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

// bubble serves the relay on pipes inside a synctest bubble. Each provider it dials arrives on the returned channel.
func bubble(t *testing.T) (*pipes, chan net.Conn) {
	ctx, cancel := context.WithCancel(t.Context())
	l, dialed, done := &pipes{make(chan net.Conn), make(chan struct{})}, make(chan net.Conn, 2*maxTunnels), make(chan error, 1)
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
	return l, dialed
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
		l, dialed := bubble(t)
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
		l, dialed := bubble(t)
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

func TestSilentConnectionIsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, _ := bubble(t)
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
