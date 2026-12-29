// SPDX-License-Identifier: AGPL-3.0-or-later
package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	npdriver "github.com/andaru-project/andaru/internal/netplane/driver"
	npstore "github.com/andaru-project/andaru/internal/netplane/store"
)

// addressFixture is a box whose WANs are wan0 (public) and pp1 (on a private range), and whose ovpn1 is used as one.
func addressFixture() localHostSource {
	routes := []struct {
		to    string
		route host.Route
	}{
		{"203.0.113.0/24", host.Route{PrefixLength: 24, Interfaces: []string{"wan0"}}},
		{"203.0.113.2/32", host.Route{PrefixLength: 32, Interfaces: []string{"wan0"}, Table: "255"}}, // its own address
		{"192.168.100.0/24", host.Route{PrefixLength: 24, Interfaces: []string{"pp1"}}},
		{"192.168.1.0/24", host.Route{PrefixLength: 24, Interfaces: []string{"lan0"}}},
		{"192.168.1.1/32", host.Route{PrefixLength: 32, Interfaces: []string{"lan0"}, Table: "255"}},
		{"198.51.100.0/28", host.Route{PrefixLength: 28, Interfaces: []string{"dmz0"}}}, // public, on an inner segment
		{"127.0.0.0/8", host.Route{PrefixLength: 32, Interfaces: []string{"lo"}, Table: "255"}},
		{"10.9.0.0/16", host.Route{PrefixLength: 16, Interfaces: []string{"lan0"}}}, // behind an inner router
		{"10.30.0.0/16", host.Route{PrefixLength: 16, Interfaces: []string{"lan0", "wan0"}}},
		{"10.8.0.0/24", host.Route{PrefixLength: 24, Interfaces: []string{"wg0"}}},
		{"10.40.0.0/16", host.Route{PrefixLength: 16, Interfaces: []string{"ovpn1"}}},
		{"10.20.0.0/16", host.Route{PrefixLength: 16, Interfaces: []string{"wan0"}, Table: ipsecRouteTable}},
		{"10.0.0.0/8", host.Route{PrefixLength: 8, Interfaces: []string{"wg0"}}},
		{"100.64.0.9/32", host.Route{PrefixLength: 32, Interfaces: []string{"tailscale0"}, Table: "52"}},
		{"100.100.0.0/16", host.Route{PrefixLength: 0, Interfaces: []string{"wan0"}}}, // the provider's CGNAT
		{"8.0.0.0/8", host.Route{PrefixLength: 0, Interfaces: []string{"wg0"}}},       // a full tunnel
		{"9.0.0.0/8", host.Route{PrefixLength: 1, Interfaces: []string{"wg0"}}},       // one in two halves
		{"fd00:1::/64", host.Route{PrefixLength: 64, Interfaces: []string{"lan0"}}},
		{"2001:db8:1::/64", host.Route{PrefixLength: 64, Interfaces: []string{"lan0"}}},
		{"2001:db8:f::/64", host.Route{PrefixLength: 0, Interfaces: []string{"wan0"}}},
	}
	return localHostSource{
		ReadLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, nil },
		ReadRoute: func(_ context.Context, addr netip.Addr) (host.Route, error) {
			if addr.Zone() != "" {
				return host.Route{PrefixLength: 64, Interfaces: []string{addr.Zone()}}, nil
			}
			best, bits := -1, -1
			for i, r := range routes {
				if p := netip.MustParsePrefix(r.to); p.Contains(addr) && p.Bits() > bits {
					best, bits = i, p.Bits()
				}
			}
			if best < 0 {
				return host.Route{}, errors.New("network is unreachable")
			}
			return routes[best].route, nil
		},
		ReadUplinks: func(context.Context) ([]string, error) { return []string{"wan0", "pp1", "ovpn1"}, nil },
	}
}

// Each class of address, as a connection to it and as an operator saving it.
func TestDeviceAddresses(t *testing.T) {
	d := deviceAddresses{local: addressFixture(), lookup: net.DefaultResolver.LookupNetIP}
	for _, tc := range []struct {
		name, addr string
		dial, save msg.Key // "" is accepted
	}{
		{"inner segment", "192.168.1.20", "", ""},
		{"inner IPv6 segment", "fd00:1::20", "", ""},
		{"public address on an inner segment", "198.51.100.5", "", ""},
		{"global IPv6 on an inner segment", "2001:db8:1::5", "", ""},
		{"IPv4 in IPv6 clothes", "::ffff:192.168.1.20", "", ""},
		{"Andaru's own inner address", "192.168.1.1", "", ""},
		{"loopback", "127.0.0.1", "", ""},
		{"behind an inner router", "10.9.1.1", "", ""},
		{"behind WireGuard", "10.8.0.7", "", ""},
		{"behind a VPN with a wide route", "10.200.0.1", "", ""},
		{"behind policy-based IPsec", "10.20.1.1", "", ""},
		{"a tailnet's CGNAT address", "100.64.0.9", "", ""},
		{"link-local on an inner interface", "fe80::1%lan0", "", ""},
		{"on the WAN's own subnet", "203.0.113.9", fleetAddressUplink, fleetAddressUplink},
		{"the WAN's own address", "203.0.113.2", fleetAddressUplink, fleetAddressUplink},
		{"a private address on a WAN", "192.168.100.1", fleetAddressUplink, fleetAddressUplink},
		{"one path of two on a WAN", "10.30.0.1", fleetAddressUplink, fleetAddressUplink},
		{"behind an OpenVPN client used as an uplink", "10.40.0.1", fleetAddressUplink, fleetAddressUplink},
		{"the provider's CGNAT", "100.100.1.1", fleetAddressUplink, fleetAddressUplink},
		{"the IPv6 internet", "2001:db8:f::1", fleetAddressUplink, fleetAddressUplink},
		{"IPv4 in IPv6 clothes on the WAN", "::ffff:203.0.113.9", fleetAddressUplink, fleetAddressUplink},
		{"link-local on the WAN", "fe80::1%wan0", fleetAddressUplink, fleetAddressUplink},
		{"a full tunnel's default route", "8.8.8.8", fleetAddressDefaultRoute, fleetAddressDefaultRoute},
		{"a default route in halves", "9.9.9.9", fleetAddressDefaultRoute, fleetAddressDefaultRoute},
		// A link that is down must not keep the operator from saving; no connection is made until it is up.
		{"no route", "172.16.0.1", fleetAddressUnchecked, ""},
	} {
		if got := refusal(d.dialControl("tcp", net.JoinHostPort(tc.addr, "443"), nil)); got != tc.dial {
			t.Errorf("%s: connecting to %s = %q, want %q", tc.name, tc.addr, got, tc.dial)
		}
		var got msg.Key
		if why := d.refuseEndpoint(t.Context(), "https://"+net.JoinHostPort(strings.Replace(tc.addr, "%", "%25", 1), "8443")+"/api"); why != nil {
			got = why.Key
		}
		if got != tc.save {
			t.Errorf("%s: saving %s = %q, want %q", tc.name, tc.addr, got, tc.save)
		}
	}
	if got := refusal(d.dialControl("unix", "/run/andaru/engine.sock", nil)); got != fleetUnixSocketForbidden {
		t.Errorf("a Unix socket = %q", got)
	}
	if got := refusal(d.dialControl("unix", "192.168.1.20:443", nil)); got != fleetUnixSocketForbidden {
		t.Errorf("a Unix socket = %q", got)
	}
	// Without the routes or the uplinks nothing can be told, so nothing is connected to.
	noUplinks := addressFixture()
	noUplinks.ReadUplinks = func(context.Context) ([]string, error) { return nil, errors.New("no live filter") }
	for _, local := range []localHostSource{{}, noUplinks} {
		if got := refusal(deviceAddresses{local: local}.dialControl("udp", "192.168.1.20:161", nil)); got != fleetAddressUnchecked {
			t.Errorf("an unreadable box = %q", got)
		}
	}
}

// refusal is the key of the message err carries, "" for no error at all.
func refusal(err error) msg.Key {
	if err == nil {
		return ""
	}
	if m, ok := errors.AsType[*msg.Error](err); ok {
		return m.Key
	}
	return "an error without a message"
}

func TestEndpointHost(t *testing.T) {
	for endpoint, want := range map[string]string{
		"https://fw.example:8443/x": "fw.example", "https://[fd00::1]": "fd00::1", "192.0.2.1": "192.0.2.1", "192.0.2.1:161": "192.0.2.1",
		"switch.example": "switch.example", "switch:161": "switch", "fd00::1": "fd00::1", "[fd00::1]:161": "fd00::1", "[fd00::1]": "fd00::1",
	} {
		if got := endpointHost(endpoint); got != want {
			t.Errorf("%s: %q, want %q", endpoint, got, want)
		}
	}
}

// A name is refused at a save only when every address it resolves to is; connections judge each address by itself.
func TestSavingANameWithSeveralAddresses(t *testing.T) {
	lan, wan := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("203.0.113.9")
	for _, tc := range []struct {
		addrs []netip.Addr
		err   error
		want  bool
	}{{[]netip.Addr{wan, lan}, nil, false}, {[]netip.Addr{wan, wan}, nil, true}, {nil, errors.New("no such host"), false}} {
		d := deviceAddresses{local: addressFixture(), lookup: func(context.Context, string, string) ([]netip.Addr, error) { return tc.addrs, tc.err }}
		if got := d.refuseEndpoint(t.Context(), "https://fw.example"); (got != nil) != tc.want {
			t.Errorf("%v, %v: %v, want refused %v", tc.addrs, tc.err, got, tc.want)
		}
	}
}

func openAddressFleet(t *testing.T, dir string) (fleet *fleetService, save func(body string) *httptest.ResponseRecorder) {
	t.Helper()
	fleet, err := openFleetService(t.Context(), dir, netplaneService(t), addressFixture(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fleet.Close() })
	return fleet, func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		fleet.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, fleetAPIPrefix+"/targets", strings.NewReader(body)))
		return rec
	}
}

// Intended (#743): a device's credentials follow it to a new address, and are not asked for again. What protects them
// is where that address may be.
func TestCredentialsFollowADeviceToItsNewAddress(t *testing.T) {
	fleet, save := openAddressFleet(t, t.TempDir())
	if rec := save(`{"id":"sw","driver":"snmp","endpoint":"192.168.1.20","enabled":false,"secrets":{"community":"kept"}}`); rec.Code != http.StatusOK {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	if rec := save(`{"id":"sw","driver":"snmp","endpoint":"10.9.1.1","enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("move: %d %s", rec.Code, rec.Body)
	}
	if got := fleet.targets["sw"]; got.Endpoint != "10.9.1.1" || got.ResolvedSecrets["community"] != "kept" || fleet.secrets.Get("sw")["community"] != "kept" {
		t.Fatalf("after the move: %s with %v", got.Endpoint, got.ResolvedSecrets)
	}
	rec := save(`{"id":"sw","driver":"snmp","endpoint":"203.0.113.9","enabled":false}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"key":"api.fleet.addressUplink"`) || !strings.Contains(rec.Body.String(), "wan0") {
		t.Fatalf("move to the WAN: %d %s", rec.Code, rec.Body)
	}
	if got := fleet.targets["sw"].Endpoint; got != "10.9.1.1" {
		t.Fatalf("the refused address was saved: %s", got)
	}
}

// A target saved before the rule opens, says at its poll why it is not read, and can still be edited and turned off.
func TestSavedTargetOnTheWANIsReportedNotRead(t *testing.T) {
	dir := t.TempDir()
	st, err := npstore.Open(t.Context(), filepath.Join(dir, "netplane.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTarget(t.Context(), npdriver.TargetConfig{ID: "old", Driver: "pfsense", Endpoint: "https://203.0.113.9", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	secrets, err := openFleetSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := secrets.Set("old", map[string]string{"api_key": "k"}); err != nil {
		t.Fatal(err)
	}
	fleet, save := openAddressFleet(t, dir)
	if err := fleet.poller.PollOnce(t.Context(), fleet.targets["old"]); err == nil {
		t.Fatal("polled an address on the WAN")
	}
	if got := fleet.poller.Status()["old"].LastError; got.Key != fleetAddressUplink || got.Params["address"] != "203.0.113.9" || got.Params["interface"] != "wan0" {
		t.Fatalf("the status says %v", got)
	}
	if rec := save(`{"id":"old","name":"Old","driver":"pfsense","endpoint":"https://203.0.113.9","enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("turn off: %d %s", rec.Code, rec.Body)
	}
}

// A name that resolves to an inner address when it is saved and to one on the WAN when it is polled: the address of
// the connection is what counts, over TCP and UDP alike.
func TestNameThatMovesToTheWANIsNotConnectedTo(t *testing.T) {
	var answer atomic.Value
	answer.Store("192.168.1.20")
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up := make(chan struct{})
	server := &dns.Server{PacketConn: listener, NotifyStartedFunc: func() { close(up) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(answer.Load().(string))}}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = server.ActivateAndServe() }()
	<-up
	defer func() { _ = server.Shutdown() }()
	defer func(previous *net.Resolver) { net.DefaultResolver = previous }(net.DefaultResolver)
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", listener.LocalAddr().String())
	}}

	fleet, save := openAddressFleet(t, t.TempDir())
	// Turned off, so that only this test polls them.
	for _, body := range []string{
		`{"id":"http","driver":"pfsense","endpoint":"https://device.example.","enabled":false,"secrets":{"api_key":"k"}}`,
		`{"id":"snmp","driver":"snmp","endpoint":"device.example.","enabled":false,"secrets":{"community":"c"}}`,
	} {
		if rec := save(body); rec.Code != http.StatusOK {
			t.Fatalf("save while the name is inside: %d %s", rec.Code, rec.Body)
		}
	}
	answer.Store("203.0.113.9")
	for _, id := range []string{"http", "snmp"} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		err := fleet.poller.PollOnce(ctx, fleet.targets[id])
		cancel()
		if refusal(err) != fleetAddressUplink || !strings.Contains(err.Error(), "203.0.113.9") {
			t.Errorf("%s: %v", id, err)
		}
	}
	if rec := save(`{"id":"late","driver":"snmp","endpoint":"device.example.","secrets":{"community":"c"}}`); rec.Code != http.StatusBadRequest {
		t.Errorf("save once the name is on the WAN: %d %s", rec.Code, rec.Body)
	}
}
