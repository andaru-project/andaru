package render

import (
	"strings"
	"testing"
)

// A policy-based IPsec packet belongs to its connection's zone, whatever interface it arrives on: the input chain
// tags it before any management accept, and the accepts by interface (the management segment's, the management
// zone's) pass only untagged packets. So a tunnel of another zone that arrives on ens19 (management) or on a
// management zone's interface is not managed; the management zone's own tunnel is, by its reqid.
func TestManagementAcceptsLeaveOtherZonesTunnelsAlone(t *testing.T) {
	var script string
	for _, f := range render(t, fixture(t, "filter-management-zones-ipsec")).Files {
		if f.Path == nftPath {
			script = f.Real()
		}
	}
	chain := script[strings.Index(script, "chain input {"):]
	chain = chain[:strings.Index(chain, "\t}\n")]
	tag := strings.Index(chain, "meta ipsec exists ipsec in reqid 1084142763 meta mark set meta mark | 0x10000000")
	if tag < 0 {
		t.Fatalf("no tag in\n%s", chain)
	}
	var accepts int
	for _, line := range strings.Split(chain, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "tcp dport { 22, 8443 } accept") {
			continue
		}
		accepts++
		if strings.Index(chain, line) < tag {
			t.Fatalf("management accept before the tag: %s", line)
		}
		if strings.Contains(line, "iifname") && !strings.HasPrefix(line, "meta mark & 0x10000000 == 0 ") {
			t.Fatalf("management accept by interface takes tunnels of other zones: %s", line)
		}
	}
	if accepts != 3 {
		t.Fatalf("%d management accepts in\n%s", accepts, chain)
	}
}

// A policy-based IPsec connection of the management segment's zone (hq) is managed from, by its reqid and under the
// allowed sources, as the segment is; one of another zone (branch) is not.
func TestManagementSegmentZoneTunnelManaged(t *testing.T) {
	var script string
	for _, f := range render(t, fixture(t, "filter-management-ipsec")).Files {
		if f.Path == nftPath {
			script = f.Real()
		}
	}
	chain := script[strings.Index(script, "chain input {"):]
	chain = chain[:strings.Index(chain, "\t}\n")]
	if !strings.Contains(chain, "\t\tmeta ipsec exists ipsec in reqid 750420286 ip saddr @mgmt_4 tcp dport { 22, 8443 } accept\n") {
		t.Fatalf("the management zone's tunnel is not managed from:\n%s", chain)
	}
	if strings.Contains(chain, "reqid 1084142763 ip saddr @mgmt_4") || strings.Contains(chain, "reqid 1084142763 tcp dport { 22, 8443 }") {
		t.Fatalf("another zone's tunnel is managed from:\n%s", chain)
	}
}
