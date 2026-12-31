// Package connlimit limits how many connections a server that anyone on a network can reach has open: for each client,
// so that no single one keeps the others out, and in all, which bounds the memory they take.
package connlimit

import (
	"net"
	"net/netip"
	"sync"
)

const (
	// PerClient is how many connections one client may have open. Browsers use a few each; a reverse proxy brings
	// those of all its users.
	PerClient = 128
	// Total is how many connections all clients together may have open.
	Total = 1024
)

// Limiter counts the open connections of the listeners it wraps, together. Its zero value is ready.
type Limiter struct {
	mu    sync.Mutex
	total int
	open  map[netip.Prefix]int
}

// Listener is inner with the limits: it closes a connection over them at once, instead of letting others wait for it.
func (l *Limiter) Listener(inner net.Listener) net.Listener { return listener{inner, l} }

type listener struct {
	net.Listener
	limiter *Limiter
}

func (l listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		from := client(c.RemoteAddr())
		if l.limiter.take(from) {
			return &conn{Conn: c, release: sync.OnceFunc(func() { l.limiter.give(from) })}, nil
		}
		_ = c.Close()
	}
}

type conn struct {
	net.Conn
	release func()
}

func (c *conn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

// client is whom a connection counts for: an IPv4 address, or an IPv6 /64, as one device can take any address in it.
func client(a net.Addr) netip.Prefix {
	tcp, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Prefix{}
	}
	address := tcp.AddrPort().Addr().Unmap()
	bits := 32
	if address.Is6() {
		bits = 64
	}
	prefix, _ := address.Prefix(bits)
	return prefix
}

func (l *Limiter) take(from netip.Prefix) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= Total || l.open[from] >= PerClient {
		return false
	}
	if l.open == nil {
		l.open = map[netip.Prefix]int{}
	}
	l.total++
	l.open[from]++
	return true
}

func (l *Limiter) give(from netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.open[from]--; l.open[from] == 0 {
		delete(l.open, from)
	}
}
