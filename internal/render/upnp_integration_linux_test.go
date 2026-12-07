//go:build integration

package render

import (
	"os"
	"strings"
	"testing"
	"time"
)

// miniupnpd's table beside Andaru's in a real kernel: a mapping miniupnpd adds is forwarded by Andaru's filter, a
// port nobody mapped is not, a mapping restricted to a remote host admits only it, a static forward keeps its port
// against a mapping for it, and a forward without an associated rule gains none from the mapping accept.
func TestUPnPInNamespace(t *testing.T) {
	l := newLab(t)
	in := change(t, fixture(t, "upnp"), func(d map[string]any) {
		segments := d["segments"].([]any)
		segments[1].(map[string]any)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "static", "addresses": []any{"10.2.0.1/24"}}
		nat := d["nat"].(map[string]any)
		forwards := nat["portForwards"].([]any)
		web := forwards[0].(map[string]any)
		web["target"] = map[string]any{"address": "10.2.0.2"}
		bare := map[string]any{"id": "pfw_00000009-0000-4000-8000-000000000009", "name": "no-rule", "enabled": true,
			"ingressZones": []any{"zon_00000001-0000-4000-8000-000000000001"}, "protocol": "tcp", "from": []any{},
			"to": map[string]any{"self": true}, "ports": "3000", "target": map[string]any{"address": "10.2.0.2"}, "filterRule": "none"}
		nat["portForwards"] = []any{web, bare}
	})
	l.load(in)
	// The image's table for miniupnpd; CI runs the test binary away from the source tree and names the file.
	table := os.Getenv("ANDARU_TEST_UPNP_NFT")
	if table == "" {
		table = "../../packaging/miniupnpd/upnp.nft"
	}
	l.must(l.fw, "nft", "-f", table)
	// What miniupnpd adds for a mapping (it matches the protocol byte raw): a DNAT rule with no source and a filter rule
	// with the remote host a client named. One for the static forward's port, which Andaru's NAT chain takes first, and
	// two restricted to a remote host, the WAN host's and another.
	for _, m := range []struct{ eport, iport, rhost string }{{"4000", "5000", ""}, {"8080", "4000", ""}, {"4002", "5002", "10.1.0.9"}, {"4003", "5003", "10.1.0.2"}} {
		l.must(l.fw, "nft", "add", "rule", "inet", "miniupnpd", "prerouting_upnp", `iif "ens18" meta l4proto tcp th dport `+m.eport+` counter dnat ip to 10.2.0.2:`+m.iport)
		from := ""
		if m.rhost != "" {
			from = "ip saddr " + m.rhost + " "
		}
		l.must(l.fw, "nft", "add", "rule", "inet", "miniupnpd", "forward", `iif "ens18" `+from+`ip daddr 10.2.0.2 meta l4proto tcp th dport `+m.iport+` counter accept`)
	}
	// The server records a peer after the client connects, so its file is polled.
	peer := func(path string) string {
		var seen []byte
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && strings.TrimSpace(string(seen)) == ""; time.Sleep(20 * time.Millisecond) {
			seen, _ = os.ReadFile(path)
		}
		return strings.TrimSpace(string(seen))
	}
	l.listen(l.lan, 5002)
	l.listen(l.lan, 5003)
	if l.connects(l.wan, "10.1.0.1", 4002) {
		t.Error("a mapping restricted to another remote host connected")
	}
	if !l.connects(l.wan, "10.1.0.1", 4003) {
		t.Error("a mapping restricted to this remote host did not connect")
	}
	mapped := l.listen(l.lan, 5000)
	web := l.listen(l.lan, 80)
	l.listen(l.lan, 3000)
	l.listen(l.lan, 5001)
	if !l.connects(l.wan, "10.1.0.1", 4000) {
		t.Fatal("the mapping did not connect")
	}
	// A translation without miniupnpd's accept for it, as a removed mapping's stale DNAT would leave, is not admitted.
	l.must(l.fw, "nft", "add", "rule", "inet", "miniupnpd", "prerouting_upnp", `iif "ens18" meta l4proto tcp th dport 4001 counter dnat ip to 10.2.0.2:5001`)
	if l.connects(l.wan, "10.1.0.1", 4001) {
		t.Error("a port nobody mapped connected")
	}
	if l.connects(l.wan, "10.2.0.2", 5000) {
		t.Error("the LAN host was reachable directly")
	}
	if !l.connects(l.wan, "10.1.0.1", 8080) {
		t.Fatal("the static forward did not connect")
	}
	if got := peer(web); got != "10.1.0.2" {
		t.Errorf("the static forward's target saw %q; the mapping for its port took it", got)
	}
	if got := peer(mapped); got != "10.1.0.2" {
		t.Errorf("the mapped port saw %q, want only the mapped connection", got)
	}
	// A mapping names no destination: traffic to a host the firewall routes, on the mapped port, stays its own, even
	// with a rule admitting it.
	l.must(l.lan, "ip", "addr", "add", "10.2.0.3/24", "dev", "l0")
	routed := l.listen(l.lan, 4000)
	if l.connects(l.wan, "10.2.0.3", 4000) {
		t.Error("a connection to a routed host on a mapped port was admitted without a rule")
	}
	l.must(l.fw, "nft", "insert", "rule", "inet", "andaru", "forward", "ip", "daddr", "10.2.0.3", "accept")
	if !l.connects(l.wan, "10.2.0.3", 4000) {
		t.Error("the routed host was not reached")
	}
	if got := peer(routed); got != "10.1.0.2" {
		t.Errorf("the routed host saw %q; its traffic went to the mapping", got)
	}
	// The forward is there, translating its port; only its missing rule keeps it out.
	if out, err := l.run(l.fw, "nft", "list", "table", "inet", "andaru"); err != nil || !strings.Contains(out, "tcp dport 3000 dnat ip to 10.2.0.2 ") {
		t.Fatalf("the forward without a rule was not rendered: %v\n%s", err, out)
	}
	if l.connects(l.wan, "10.1.0.1", 3000) {
		t.Error("a forward without an associated rule was admitted by the mapping accept")
	}
	// Andaru's next generation replaces its own table and leaves miniupnpd's.
	l.load(in)
	if !l.connects(l.wan, "10.1.0.1", 4000) {
		t.Error("the mapping did not survive Andaru reloading its table")
	}
}
