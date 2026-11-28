//go:build integration

package render

import (
	"os"
	"strings"
	"testing"
	"time"
)

// miniupnpd's table beside Andaru's in a real kernel: a mapping miniupnpd adds is forwarded by Andaru's filter, a
// port nobody mapped is not, a static forward keeps its port against a mapping for it, and a forward without an
// associated rule gains none from the mapping accept.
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
	// What miniupnpd adds for a mapping (it matches the protocol byte raw), and one for the static forward's port, which Andaru's NAT chain takes first.
	for _, rule := range []string{
		`iif "ens18" meta l4proto tcp th dport 4000 counter dnat ip to 10.2.0.2:5000`,
		`iif "ens18" meta l4proto tcp th dport 8080 counter dnat ip to 10.2.0.2:4000`,
	} {
		l.must(l.fw, "nft", "add", "rule", "inet", "miniupnpd", "prerouting_upnp", rule)
	}
	mapped := l.listen(l.lan, 5000)
	web := l.listen(l.lan, 80)
	l.listen(l.lan, 3000)
	l.listen(l.lan, 4001)
	if !l.connects(l.wan, "10.1.0.1", 4000) {
		t.Fatal("the mapping did not connect")
	}
	if l.connects(l.wan, "10.1.0.1", 4001) {
		t.Error("a port nobody mapped connected")
	}
	if l.connects(l.wan, "10.2.0.2", 5000) {
		t.Error("the LAN host was reachable directly")
	}
	if !l.connects(l.wan, "10.1.0.1", 8080) {
		t.Fatal("the static forward did not connect")
	}
	var seen []byte
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && strings.TrimSpace(string(seen)) == ""; time.Sleep(20 * time.Millisecond) {
		seen, _ = os.ReadFile(web)
	}
	if strings.TrimSpace(string(seen)) != "10.1.0.2" {
		t.Errorf("the static forward's target saw %q; the mapping for its port took it", seen)
	}
	if got, _ := os.ReadFile(mapped); strings.Count(string(got), "\n") != 1 {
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
	if got, _ := os.ReadFile(routed); strings.TrimSpace(string(got)) != "10.1.0.2" {
		t.Errorf("the routed host saw %q; its traffic went to the mapping", got)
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
