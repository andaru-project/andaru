package relay

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// provider is a TLS server on loopback, and its certificate as a private CA's.
func provider(t *testing.T, h http.HandlerFunc) (url, ca string) {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // the handshakes the client refuses
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

func TestClientReachesAProviderThroughTheRelay(t *testing.T) {
	url, ca := provider(t, func(w http.ResponseWriter, r *http.Request) {
		if !r.Close {
			t.Error("the client keeps its tunnel open after the answer")
		}
		_, _ = io.Copy(w, r.Body)
	})
	client := Client(listen(t, uint32(os.Getuid())), ca)
	resp, err := client.Post(url, "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got, err := io.ReadAll(resp.Body); err != nil || string(got) != "hello" {
		t.Fatalf("got %q, error %v", got, err)
	}
}

func TestClientRefusesAWrongCertificate(t *testing.T) {
	url, _ := provider(t, func(http.ResponseWriter, *http.Request) { t.Error("a request reached the provider") })
	socket := listen(t, uint32(os.Getuid()))
	for name, ca := range map[string]string{"system roots": "", "a CA that does not parse": "no PEM"} {
		_, err := Client(socket, ca).Get(url)
		if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The right CA, but another name than the certificate's.
	url, ca := provider(t, func(http.ResponseWriter, *http.Request) { t.Error("a request reached the provider") })
	_, err := Client(socket, ca).Get(strings.Replace(url, "127.0.0.1", "localhost", 1))
	if _, ok := errors.AsType[x509.HostnameError](err); !ok {
		t.Errorf("another name: %v", err)
	}
}

func TestClientFollowsNoRedirect(t *testing.T) {
	url, ca := provider(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Error("the redirect was followed")
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	resp, err := Client(listen(t, uint32(os.Getuid())), ca).Get(url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatal(resp.Status)
	}
}

func TestClientLimitsAnAnswer(t *testing.T) {
	size := maxAnswer
	url, ca := provider(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), size))
	})
	client := Client(listen(t, uint32(os.Getuid())), ca)
	read := func() (int, error) {
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		return len(got), err
	}
	if n, err := read(); err != nil || n != maxAnswer {
		t.Fatalf("an answer of the limit: %d bytes, error %v", n, err)
	}
	size++
	if _, err := read(); err == nil {
		t.Fatal("an answer over the limit was read whole")
	}
}

func TestClientLimitsAnAnswersHeader(t *testing.T) {
	url, ca := provider(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Long", strings.Repeat("x", maxAnswerHeader))
	})
	if _, err := Client(listen(t, uint32(os.Getuid())), ca).Get(url); err == nil {
		t.Fatal("a header over the limit was accepted")
	}
}

// A request that is not https would show its secrets to the relay.
func TestClientSendsNothingWithoutTLS(t *testing.T) {
	client := Client("/nonexistent/relay.sock", "")
	if _, err := client.Get("http://idp.example/"); !errors.Is(err, errNotHTTPS) {
		t.Fatal(err)
	}
}

func TestClientReportsARelayThatCannotReachTheProvider(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close() // nothing listens there any more
	if _, err := Client(listen(t, uint32(os.Getuid())), "").Get("https://" + l.Addr().String()); err == nil || !strings.Contains(err.Error(), "Bad Gateway") {
		t.Fatal(err)
	}
}

func TestClientGivesUpOnASilentProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, _, _ := bubble(t)
		client := Client("", "")
		client.Transport.(limited).DialContext = func(context.Context, string, string) (net.Conn, error) {
			engine, relay := net.Pipe()
			l.accept <- relay
			return engine, nil
		}
		start := time.Now()
		_, err := client.Get("https://idp.example/")
		if timeout, ok := errors.AsType[net.Error](err); !ok || !timeout.Timeout() {
			t.Fatal(err)
		}
		if got := time.Since(start); got != requestLimit { // the bubble's clock
			t.Fatalf("gave up after %s, want %s", got, requestLimit)
		}
	})
}
