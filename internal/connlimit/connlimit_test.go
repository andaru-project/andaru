package connlimit

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const box = "192.0.2.254"

// queue is a listener whose connections are waiting already; it ends when they have all been accepted.
type queue []net.Conn

func (q *queue) Accept() (net.Conn, error) {
	if len(*q) == 0 {
		return nil, net.ErrClosed
	}
	c := (*q)[0]
	*q = (*q)[1:]
	return c, nil
}
func (*queue) Close() error   { return nil }
func (*queue) Addr() net.Addr { return &net.TCPAddr{} }

type fakeConn struct {
	net.Conn
	from   net.Addr
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr { return c.from }
func (*fakeConn) LocalAddr() net.Addr    { return at(box) }
func (c *fakeConn) Close() error         { c.closed = true; return nil }

func at(address string) net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 1))
}

// connect makes n connections from address to a listener of l, and returns those it accepted. The others are closed.
func connect(t *testing.T, l *Limiter, address string, n int) []net.Conn {
	t.Helper()
	var q queue
	var all []*fakeConn
	for range n {
		c := &fakeConn{from: at(address)}
		all, q = append(all, c), append(q, c)
	}
	listener := l.Listener(&q)
	var accepted []net.Conn
	for {
		c, err := listener.Accept()
		if err != nil {
			break
		}
		accepted = append(accepted, c)
	}
	for i, c := range all {
		if c.closed != (i >= len(accepted)) {
			t.Fatalf("%s: connection %d of %d, %d accepted: closed=%v", address, i, n, len(accepted), c.closed)
		}
	}
	return accepted
}

func TestOneClientIsLimited(t *testing.T) {
	l := newLimiter("connections", 3, 100)
	first := connect(t, l, "192.0.2.1", 5)
	for _, step := range []struct {
		address         string
		tried, accepted int
	}{
		{"::ffff:192.0.2.1", 1, 0}, // the same address
		{"192.0.2.2", 1, 1},
		{"2001:db8::1", 5, 3},
		{"2001:db8::ffff:2", 5, 3}, // its neighbour in the /64
		{"2001:db8::3", 1, 0},      // the /64 has the share of two
		{"2001:db8:0:1::1", 1, 1},
	} {
		if n := len(connect(t, l, step.address, step.tried)); n != step.accepted {
			t.Fatalf("%s: %d of %d accepted, want %d", step.address, n, step.tried, step.accepted)
		}
	}
	// A closed connection makes room for one, however often it is closed.
	_ = first[0].Close()
	_ = first[0].Close()
	if n := len(connect(t, l, "192.0.2.1", 2)); n != 1 || len(first) != 3 {
		t.Fatalf("%d at first, %d after one had ended", len(first), n)
	}
}

// With every connection taken, the box still reaches itself, and one that ends makes room for another client.
func TestAllClientsTogetherAreLimited(t *testing.T) {
	l := newLimiter("connections", 3, 8)
	var open []net.Conn
	for i := range 4 {
		open = append(open, connect(t, l, fmt.Sprintf("192.0.2.%d", i+1), 3)...)
	}
	if len(open) != 8 {
		t.Fatalf("%d connections in all", len(open))
	}
	for _, own := range []string{box, "::ffff:" + box, "127.0.0.1", "::1"} {
		if n := len(connect(t, l, own, 9)); n != 9 {
			t.Fatalf("%d of the box's own 9 connections from %s", n, own)
		}
	}
	_ = open[0].Close()
	if n := len(connect(t, l, "198.51.100.1", 2)); n != 1 {
		t.Fatalf("%d connections after one had ended", n)
	}
	for _, c := range open {
		_ = c.Close()
	}
	if len(l.open) != 1 || l.all != 1 {
		t.Fatalf("left after all but one have ended: %d clients, %d connections", len(l.open), l.all)
	}
}

// slowFlush is an answer whose client takes its data only once taken is closed.
type slowFlush struct {
	http.ResponseWriter
	taken chan struct{}
}

func (w slowFlush) Flush() { <-w.taken }

func TestRequestsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, end, taken := newLimiter("requests", 2, 100), make(chan struct{}), make(chan struct{})
		h := l.Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-end
			if r.URL.Path == "/panic" {
				panic("handler")
			}
		}))
		// ask reports whether the request was cut off by now; one that waits or was answered was not.
		ask := func(from, path string) bool {
			r := httptest.NewRequestWithContext(context.WithValue(t.Context(), http.LocalAddrContextKey, at(box)), "GET", path, nil)
			r.RemoteAddr, r.ProtoMajor = at(from).String(), 2
			cut := false
			go func() {
				defer func() { cut = recover() == http.ErrAbortHandler }()
				h.ServeHTTP(slowFlush{httptest.NewRecorder(), taken}, r)
			}()
			synctest.Wait()
			return cut
		}
		for _, step := range []struct {
			from, path string
			cut        bool
		}{{"192.0.2.1", "/", false}, {"192.0.2.1", "/", false}, {"192.0.2.1", "/", true}, {"192.0.2.2", "/panic", false}, {box, "/", false}, {box, "/", false}, {box, "/", false}} {
			if cut := ask(step.from, step.path); cut != step.cut {
				t.Fatalf("%s: cut off: %v, want %v", step.from, cut, step.cut)
			}
		}
		close(end)
		synctest.Wait()
		if l.all != 2 || !ask("192.0.2.1", "/") {
			t.Fatalf("%d counted, want the 2 whose clients have not taken the answer", l.all)
		}
		close(taken)
		synctest.Wait()
		if l.all != 0 || ask("192.0.2.1", "/") {
			t.Fatalf("%d counted after all have ended", l.all)
		}
	})
}

// A flood of refusals is one line a minute.
func TestRefusalsAreLoggedOnceAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		defer slog.SetDefault(slog.Default())
		slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
		l := newLimiter("connections", 1, 10)
		connect(t, l, "192.0.2.1", 50)
		time.Sleep(time.Minute)
		connect(t, l, "192.0.2.1", 50)
		if n := strings.Count(log.String(), "\n"); n != 2 || !strings.Contains(log.String(), "limit_of=192.0.2.1/32 client=192.0.2.1") {
			t.Fatalf("%d lines:\n%s", n, log.String())
		}
	})
}
