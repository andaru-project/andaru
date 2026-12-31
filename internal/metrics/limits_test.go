package metrics

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// pipes is a listener whose connections the test makes, in memory.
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
func (p *pipes) Addr() net.Addr { return &net.TCPAddr{} }

// inBubble runs handler as andaru-metrics does, on pipes inside a synctest bubble.
func inBubble(t *testing.T, handler http.HandlerFunc) (*pipes, *http.Server) {
	l, server, done := &pipes{make(chan net.Conn), make(chan struct{})}, newServer(handler), make(chan struct{})
	go func() { _ = serveOn(server, l, nil); close(done) }()
	t.Cleanup(func() { _ = server.Shutdown(context.Background()); <-done }) // by then the clients have left
	return l, server
}

// ask connects and sends text.
func (p *pipes) ask(t *testing.T, text string) (net.Conn, *bufio.Reader) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	p.accept <- server
	if _, err := io.WriteString(client, text); err != nil {
		t.Fatal(err)
	}
	return client, bufio.NewReader(client)
}

const request = "GET / HTTP/1.1\r\nHost: x\r\n"

// gone fails if the server has not closed the connection within ten minutes of the bubble's clock.
func gone(t *testing.T, c net.Conn, from io.Reader) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Minute))
	if _, err := io.Copy(io.Discard, from); err != nil {
		t.Fatalf("the connection is still open: %v", err)
	}
}

// A client that never sends the body it announced loses its connection.
func TestARequestWithoutItsBodyEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, _ := inBubble(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "unauthorized", http.StatusUnauthorized) })
		c, from := l.ask(t, request+"Content-Length: 1000\r\n\r\n")
		gone(t, c, from)
	})
}

// A client without the credential loses its connection at once, so it holds no slot by asking again and again, nor by
// never sending the body it announced, nor by OPTIONS *, which net/http answers itself by default.
func TestARefusedClientLosesItsConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := Handler(Config{Auth: Auth{Method: "bearer", Digest: digest("tok")}}, "", addonStub{}, quiet)
		l, _ := inBubble(t, h.ServeHTTP)
		for _, text := range []string{
			request + "\r\n",
			request + "Content-Length: 1000\r\n\r\n",
			"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
		} {
			c, from := l.ask(t, text)
			response, err := http.ReadResponse(from, nil)
			if err != nil || response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%+v, %v", response, err)
			}
			_ = c.SetReadDeadline(time.Now().Add(time.Second)) // the server lingers half a second before it closes
			if _, err := io.Copy(io.Discard, from); err != nil {
				t.Fatalf("after %q the connection is still open: %v", text, err)
			}
		}
	})
}

// A client that never reads its answer loses its connection, which ends the scrape behind it.
func TestAnAnswerNobodyReadsEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ended := make(chan struct{})
		l, _ := inBubble(t, func(w http.ResponseWriter, _ *http.Request) {
			defer close(ended)
			for {
				if _, err := io.WriteString(w, strings.Repeat("x", 1<<10)); err != nil {
					return
				}
			}
		})
		l.ask(t, request+"\r\n")
		select {
		case <-ended:
		case <-time.After(10 * time.Minute):
			t.Fatal("the answer still waits for its reader")
		}
	})
}

// A scrape of an exporter that stops in the middle of its answer ends, though its client stays.
func TestAStalledScrapeEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, _ := inBubble(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "start")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done() // as the proxy waits for the exporter
		})
		c, from := l.ask(t, request+"\r\n")
		gone(t, c, from)
	})
}

// The limits leave the slowest scrape its time: the engine names the metric, the exporter takes the connection, ends
// the TLS handshake, and begins its answer, each at the end of its own limit.
func TestASlowScrapeIsAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, _ := inBubble(t, func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(EngineWait + 2*connectLimit + proxyTransport().ResponseHeaderTimeout):
				_, _ = io.WriteString(w, "slow")
			case <-r.Context().Done():
			}
		})
		_, from := l.ask(t, request+"\r\n")
		response, err := http.ReadResponse(from, nil)
		if err != nil {
			t.Fatal(err)
		}
		if body, err := io.ReadAll(response.Body); err != nil || string(body) != "slow" {
			t.Fatalf("%q, %v", body, err)
		}
	})
}

// A header much larger than a scraper's is refused.
func TestALargeHeaderIsRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, _ := inBubble(t, func(http.ResponseWriter, *http.Request) {})
		client, server := net.Pipe()
		defer client.Close()
		l.accept <- server
		go func() { _, _ = io.WriteString(client, request+"X: "+strings.Repeat("x", 40<<10)+"\r\n\r\n") }() // cut short by the answer
		response, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil || response.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("%v, %v", response, err)
		}
	})
}

// A listener serves so many connections at once; the next one waits for the end of another.
func TestConnectionsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, _ := inBubble(t, func(http.ResponseWriter, *http.Request) {})
		var first net.Conn
		for range maxConnections {
			c, from := l.ask(t, request+"\r\n")
			if _, err := http.ReadResponse(from, nil); err != nil {
				t.Fatal(err)
			}
			if first == nil {
				first = c
			}
		}
		client, server := net.Pipe()
		defer client.Close()
		accepted := make(chan struct{})
		go func() { l.accept <- server; close(accepted) }()
		synctest.Wait()
		select {
		case <-accepted:
			t.Fatal("a connection over the limit was accepted")
		default:
		}
		_ = first.Close()
		synctest.Wait() // the clock stands still, so no idle connection ends instead
		select {
		case <-accepted:
		default:
			t.Fatal("the end of a connection let no other in")
		}
	})
}

// A stop answers what it still can, and ends a connection that does not.
func TestStopEndsWhatStaysOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		asked := make(chan struct{})
		l, server := inBubble(t, func(w http.ResponseWriter, r *http.Request) {
			close(asked)
			time.Sleep(time.Second)
			_, _ = io.WriteString(w, "last")
		})
		_, from := l.ask(t, request+"\r\n")
		<-asked
		held, rest := l.ask(t, "GET /")
		stopped := make(chan struct{})
		go func() { stop(server, quiet); close(stopped) }()
		response, err := http.ReadResponse(from, nil)
		if err != nil {
			t.Fatal(err)
		}
		if body, err := io.ReadAll(response.Body); err != nil || string(body) != "last" {
			t.Fatalf("%q, %v", body, err)
		}
		<-stopped
		_ = held.SetReadDeadline(time.Now()) // closed by now, not later
		if _, err := io.Copy(io.Discard, rest); err != nil {
			t.Fatalf("open after the stop: %v", err)
		}
	})
}
