// Package connlimit limits what the clients of a server that anyone on a network can reach have open: each address, so
// that no single one keeps the others out, and all of them, which bounds the memory they take. A device with many
// addresses can still take all there is.
package connlimit

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Limiter counts what is open, by client. The box itself is not counted: its health check asks the web interface, and
// a failure of that undoes an update.
type Limiter struct {
	what             string
	perClient, total int

	mu   sync.Mutex
	all  int
	open map[netip.Prefix]int
	told time.Time // when it last logged that it refused
}

// What one client may have open, and all of them together.
const (
	connectionsPerClient, connectionsInAll = 128, 1024
	requestsPerClient, requestsInAll       = 256, 2048
)

// networkShare is how many clients' worth an IPv6 /64 may have open: one device can take any address in it, but its
// neighbours on a LAN are in it too.
const networkShare = 2

// Connections limits connections, for the listeners of a server together. Browsers use a few each; a reverse proxy
// brings those of all its users.
func Connections() *Limiter { return newLimiter("connections", connectionsPerClient, connectionsInAll) }

// Requests limits the requests that are open: one HTTP/2 connection carries many. It counts those that reach the
// handler, not those that net/http answers itself, such as one with an invalid header.
func Requests() *Limiter { return newLimiter("requests", requestsPerClient, requestsInAll) }

func newLimiter(what string, perClient, total int) *Limiter {
	return &Limiter{what: what, perClient: perClient, total: total, open: map[netip.Prefix]int{}}
}

// Listener is inner with the limits: it closes a connection over them at once, instead of letting others wait for it.
func (l *Limiter) Listener(inner net.Listener) net.Listener { return listener{inner, l} }

// Handler is next with the limits: it cuts off a request over them. An answer would wait, uncounted, for a client that
// takes none.
func (l *Limiter) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, _ := netip.ParseAddrPort(r.RemoteAddr)
		local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		release := l.admit(remote.Addr(), address(local))
		if release == nil {
			panic(http.ErrAbortHandler)
		}
		defer release()
		next.ServeHTTP(w, r)
		// Over HTTP/2 the end of an answer else waits for the client after this returns. Over HTTP/1 only its connection does.
		if r.ProtoMajor == 2 {
			_ = http.NewResponseController(w).Flush()
		}
	})
}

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
		if release := l.limiter.admit(address(c.RemoteAddr()), address(c.LocalAddr())); release != nil {
			return &conn{c, release}, nil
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

func address(a net.Addr) netip.Addr {
	if tcp, ok := a.(*net.TCPAddr); ok {
		return tcp.AddrPort().Addr()
	}
	return netip.Addr{}
}

// admit counts one more for the client at remote, until release is called. It returns nil if that is over a limit.
func (l *Limiter) admit(remote, local netip.Addr) (release func()) {
	remote, local = remote.Unmap(), local.Unmap()
	if own := remote.IsValid() && remote == local; own || remote.IsLoopback() {
		return func() {}
	}
	client := netip.PrefixFrom(remote, remote.BitLen())
	limits := map[netip.Prefix]int{client: l.perClient}
	if remote.Is6() {
		network, _ := remote.Prefix(64)
		limits[network] = networkShare * l.perClient
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.all >= l.total {
		l.refused("all clients together", client)
		return nil
	}
	for from, limit := range limits {
		if l.open[from] >= limit {
			l.refused(from.String(), client)
			return nil
		}
	}
	l.all++
	for c := range limits {
		l.open[c]++
	}
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.all--
		for c := range limits {
			if l.open[c]--; l.open[c] == 0 {
				delete(l.open, c)
			}
		}
	})
}

// refused logs that from, an address, its network or all clients, has as much open as it may. The next minute of refusals
// is not logged. l.mu is held.
func (l *Limiter) refused(from string, client netip.Prefix) {
	if now := time.Now(); now.Sub(l.told) >= time.Minute {
		l.told = now
		slog.Warn("too many open "+l.what+": one was refused; the next minute of refusals is not logged", "limit_of", from, "client", client.Addr())
	}
}
