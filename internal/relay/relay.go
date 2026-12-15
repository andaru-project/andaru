// Package relay is how the engine, which has no network, speaks TLS with the OpenID Connect provider: andaru-outbound
// serves HTTP CONNECT on a Unix socket (Serve), and the engine's HTTP client (Client) uses it as its proxy. The TLS
// session is the engine's, so andaru-outbound sees the provider's name and address and no more.
package relay

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/net/netutil"

	"github.com/andaru-project/andaru/internal/bus"
)

// Socket is the relay's socket. tmpfiles.d makes its directory, setgid to root's group, which the engine is in: the
// engine has no capability that would let it in otherwise.
const Socket = "/run/andaru-relay/relay.sock"

const (
	// maxTunnels is how many connections the relay serves at once; the next ones wait to be accepted. The engine lets
	// 8 requests wait for the provider, and fetching its keys may outlive the request that began it.
	maxTunnels = 16
	// tunnelLife is the longest a tunnel lasts, dialing included: the client gives up after requestLimit.
	tunnelLife = 30 * time.Second
	// headerLimit is how long a connection may take to say where it goes.
	headerLimit = 5 * time.Second
)

// Serve relays root's connections from the socket at path until ctx ends.
func Serve(ctx context.Context, path string) error {
	l, err := bind(path)
	if err != nil {
		return err
	}
	// The client's limit, which a name's addresses share, so one that does not answer leaves time for the next.
	return serve(ctx, peerListener{l, 0}, (&net.Dialer{Timeout: requestLimit}).DialContext)
}

// bind listens at path, in place of the socket a killed process left there, for the directory's group.
func bind(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		return nil, errors.Join(err, l.Close())
	}
	return l, nil
}

// peerListener accepts the connections of one user's processes and closes any other.
type peerListener struct {
	net.Listener
	uid uint32
}

func (l peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if uid, err := bus.PeerUID(c); err == nil && uid == l.uid {
			return c, nil
		}
		_ = c.Close()
	}
}

// serve relays the connections l accepts, over the ones dial makes, until ctx ends.
func serve(ctx context.Context, l net.Listener, dial func(ctx context.Context, network, address string) (net.Conn, error)) error {
	server := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { tunnel(w, r, dial) }),
		ReadHeaderTimeout: headerLimit,
		BaseContext:       func(net.Listener) context.Context { return ctx }, // a tunnel ends with the service
	}
	server.SetKeepAlivesEnabled(false) // a connection takes one request, so none stays open between two
	defer context.AfterFunc(ctx, func() { _ = server.Close() })()
	if err := server.Serve(netutil.LimitListener(l, maxTunnels)); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// tunnel answers a CONNECT: it dials the address asked for and copies bytes both ways until either side closes.
func tunnel(w http.ResponseWriter, r *http.Request, dial func(ctx context.Context, network, address string) (net.Conn, error)) {
	if r.Method != http.MethodConnect {
		w.Header().Set("Allow", http.MethodConnect)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), tunnelLife)
	defer cancel()
	provider, err := dial(ctx, "tcp", r.Host)
	if err != nil {
		// The engine learns only that it failed; why is a name or an address, never a secret.
		slog.Warn("OpenID Connect provider not reached", "address", r.Host, "error", err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer provider.Close()
	engine, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		slog.Error("OpenID Connect relay", "error", err)
		return
	}
	defer engine.Close()
	// Closing both ends the copies, whichever of them still waits.
	defer context.AfterFunc(ctx, func() { _ = engine.Close(); _ = provider.Close() })()
	if _, err := io.WriteString(engine, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
		return
	}
	go func() {
		defer cancel()
		_, _ = io.Copy(provider, buffered)
	}()
	_, _ = io.Copy(engine, provider)
}
