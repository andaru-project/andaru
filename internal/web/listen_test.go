package web

import (
	"net"
	"os"
	"strconv"
	"testing"
)

// The web interface binds a management address before the interface holds it: at boot, andaru-web starts before
// networkd has put the address on its link.
func TestListenBeforeTheAddressExists(t *testing.T) {
	for _, address := range []string{"192.0.2.77:0", "[2001:db8::77]:0"} {
		if address[0] == '[' {
			if l, err := net.Listen("tcp", "[::1]:0"); err != nil {
				t.Log("no IPv6 here")
				continue
			} else {
				l.Close()
			}
		}
		l, err := (&net.ListenConfig{Control: freeBind}).Listen(t.Context(), "tcp", address)
		if err != nil {
			t.Fatalf("%s: %v", address, err)
		}
		l.Close()
	}
}

// andaru-web tells systemd it is ready once every listener is bound, on a socket path or an abstract one (@), and
// says nothing when a bind fails, so the start fails with it.
func TestListenAllReportsReadinessOnlyOnceBound(t *testing.T) {
	for name, address := range map[string]string{
		"path":     t.TempDir() + "/notify",
		"abstract": "@andaru-web-test-" + strconv.Itoa(os.Getpid()),
	} {
		t.Run(name, func(t *testing.T) {
			socket, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: address, Net: "unixgram"})
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			t.Setenv("NOTIFY_SOCKET", address)
			read := func() string {
				t.Helper()
				buf := make([]byte, 64)
				n, err := socket.Read(buf)
				if err != nil {
					t.Fatal(err)
				}
				return string(buf[:n])
			}

			taken, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer taken.Close()
			if _, err := listenAll(t.Context(), []string{"127.0.0.1:0", taken.Addr().String()}); err == nil {
				t.Fatal("bound an address in use")
			}
			// A marker sent after the failed start: had anything been reported, it would come first.
			marker, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: address, Net: "unixgram"})
			if err != nil {
				t.Fatal(err)
			}
			defer marker.Close()
			if _, err := marker.Write([]byte("marker")); err != nil {
				t.Fatal(err)
			}
			if got := read(); got != "marker" {
				t.Fatalf("reported %q on a failed bind", got)
			}

			listeners, err := listenAll(t.Context(), []string{"127.0.0.1:0", "127.0.0.1:0"})
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range listeners {
				l.Close()
			}
			if got := read(); got != "READY=1" {
				t.Fatalf("reported %q", got)
			}
		})
	}
}

// Without NOTIFY_SOCKET, as outside systemd, nothing is reported and the listeners serve.
func TestListenAllWithoutNotifySocket(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	listeners, err := listenAll(t.Context(), []string{"127.0.0.1:0"})
	if err != nil || len(listeners) != 1 {
		t.Fatalf("%v %v", listeners, err)
	}
	listeners[0].Close()
}
