package web

import (
	"net"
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

// An address named twice, as when a management zone holds the management segment, is listened on once: a second bind
// would fail the service.
func TestListenOnceOnARepeatedAddress(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	probe.Close()
	listeners, err := listen(t.Context(), []string{address, address})
	for _, l := range listeners {
		l.Close()
	}
	if err != nil || len(listeners) != 1 {
		t.Fatalf("listeners = %d, err = %v", len(listeners), err)
	}
}
