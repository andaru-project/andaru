package engine

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// A request that is refused before its body has arrived is answered at once, so it does not hold the connection that
// andaru-web gave it.
func TestARefusalDoesNotWaitForTheBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		listener := make(oneConn, 1)
		listener <- server
		ctx, cancel := context.WithCancel(t.Context())
		served := make(chan error, 1)
		go func() { served <- serveHTTP(ctx, listener, &webAPI{}, nil) }()
		defer func() { _ = client.Close(); cancel(); <-served }()
		if _, err := io.WriteString(client, "POST /api/v1/session HTTP/1.1\r\nHost: box\r\nContent-Length: 100000\r\n\r\nstart"); err != nil {
			t.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(time.Minute))
		response, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil || response.StatusCode != http.StatusForbidden { // no verified peer
			t.Fatalf("%v, %v", response, err)
		}
		if !response.Close { // else andaru-web keeps it, and a later request goes out on it as it closes
			t.Error("the answer does not say that the connection ends")
		}
	})
}

type oneConn chan net.Conn

func (l oneConn) Accept() (net.Conn, error) {
	if c, ok := <-l; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (l oneConn) Close() error { close(l); return nil }
func (oneConn) Addr() net.Addr { return &net.UnixAddr{} }
