package connlimit

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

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
func (c *fakeConn) Close() error         { c.closed = true; return nil }

// connect makes n connections from address to a listener of l, and returns those it accepted. The others are closed.
func connect(t *testing.T, l *Limiter, address string, n int) []net.Conn {
	t.Helper()
	var q queue
	var all []*fakeConn
	for range n {
		c := &fakeConn{from: net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 1))}
		all, q = append(all, c), append(q, c)
	}
	listener := l.Listener(&q)
	var accepted []net.Conn
	for {
		c, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			break
		}
		if err != nil {
			t.Fatal(err)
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
	var l Limiter
	const over = PerClient + 3
	first := connect(t, &l, "192.0.2.1", over)
	if len(first) != PerClient {
		t.Fatalf("%d connections of one client", len(first))
	}
	if n := len(connect(t, &l, "::ffff:192.0.2.1", 1)); n != 0 {
		t.Fatal("the IPv4 address written as IPv6 counts apart")
	}
	if n := len(connect(t, &l, "192.0.2.2", 1)); n != 1 {
		t.Fatal("another client is kept out")
	}
	if n := len(connect(t, &l, "2001:db8::1", over)); n != PerClient {
		t.Fatalf("%d connections of one IPv6 client", n)
	}
	if n := len(connect(t, &l, "2001:db8::ffff:2", 1)); n != 0 {
		t.Fatal("an address of the same /64 counts apart")
	}
	if n := len(connect(t, &l, "2001:db8:0:1::1", 1)); n != 1 {
		t.Fatal("another /64 is kept out")
	}
	// A closed connection makes room for one, however often it is closed.
	_ = first[0].Close()
	_ = first[0].Close()
	if n := len(connect(t, &l, "192.0.2.1", 2)); n != 1 {
		t.Fatalf("%d connections after one had ended", n)
	}
}

func TestAllClientsTogetherAreLimited(t *testing.T) {
	var l Limiter
	var open []net.Conn
	for i := range Total/PerClient + 1 {
		open = append(open, connect(t, &l, fmt.Sprintf("192.0.2.%d", i+1), PerClient)...)
	}
	if len(open) != Total {
		t.Fatalf("%d connections in all", len(open))
	}
	_ = open[0].Close()
	if n := len(connect(t, &l, "198.51.100.1", 2)); n != 1 {
		t.Fatalf("%d connections after one had ended", n)
	}
	for _, c := range open {
		_ = c.Close()
	}
	if len(l.open) != 1 || l.total != 1 {
		t.Fatalf("left after all but one have ended: %d clients, %d connections", len(l.open), l.total)
	}
}
