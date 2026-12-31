// Package connlimit limits what the clients of a server that anyone on a network can reach have open: each client, so
// that no single one keeps the others out, and all of them, which bounds the memory they take.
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
	perClient, total int // an IPv6 /64 gets networkShare times perClient

	mu   sync.Mutex
	all  int
	open map[netip.Prefix]int
	told time.Time // when it last logged that it refused
}

// networkShare is how many clients' worth an IPv6 /64 may have open: one device can take any address in it, but its
// neighbours on a LAN are in it too.
const networkShare = 4

// Connections limits connections, for the listeners of a server together. Browsers use a few each; a reverse proxy
// brings those of all its users.
func Connections() *Limiter { return newLimiter("connections", 128, 1024) }

// Requests limits the requests being answered: one HTTP/2 connection carries many. A browser may ask for 250 at once.
func Requests() *Limiter { return newLimiter("requests", 256, 2048) }

func newLimiter(what string, perClient, total int) *Limiter {
	return &Limiter{what: what, perClient: perClient, total: total, open: map[netip.Prefix]int{}}
}

// Listener is inner with the limits: it closes a connection over them at once, instead of letting others wait for it.
func (l *Limiter) Listener(inner net.Listener) net.Listener { return listener{inner, l} }

// Handler is next with the limits: refuse answers a request over them.
func (l *Limiter) Handler(next http.Handler, refuse http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, _ := netip.ParseAddrPort(r.RemoteAddr)
		local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		release := l.admit(remote.Addr(), address(local))
		if release == nil {
			refuse(w, r)
			return
		}
		defer release()
		next.ServeHTTP(w, r)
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
	if remote.IsLoopback() || remote.IsValid() && remote == local {
		return func() {}
	}
	client := netip.PrefixFrom(remote, remote.BitLen())
	counted := []netip.Prefix{client}
	if remote.Is6() {
		network, _ := remote.Prefix(64)
		counted = append(counted, network)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.all >= l.total || l.open[client] >= l.perClient || l.open[counted[len(counted)-1]] >= networkShare*l.perClient {
		if now := time.Now(); now.Sub(l.told) >= time.Minute {
			l.told = now
			slog.Warn("too many open "+l.what+": one was refused; the next minute of refusals is not logged", "client", client, "of_client", l.open[client], "of_all", l.all)
		}
		return nil
	}
	l.all++
	for _, c := range counted {
		l.open[c]++
	}
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.all--
		for _, c := range counted {
			if l.open[c]--; l.open[c] == 0 {
				delete(l.open, c)
			}
		}
	})
}
