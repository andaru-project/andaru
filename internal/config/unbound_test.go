package config

import (
	"encoding/json"
	"slices"
	"testing"
)

const (
	guestSeg  = "seg_00000000-0000-4000-8000-000000000009"
	guestZone = "zon_00000000-0000-4000-8000-000000000009"
)

// unboundFixture is the policy fixture with a guest segment this node has not bound, in a zone of its own, which
// DHCP, DHCPv6, DNS, UPnP, two virtual addresses, DDNS and a rule name.
func unboundFixture(t *testing.T) map[string]any {
	t.Helper()
	d := policyFixture(t)
	lan := item(segmentsOf(d), 1)["id"].(string)
	v6(d, 1)["mode"], v6(d, 1)["addresses"] = "static", []any{"2001:db8:1::1/64"} // a proxy NDP entry's segment and the other's host segment
	d["zones"] = append(d["zones"].([]any), map[string]any{"id": guestZone, "name": "guest"})
	d["segments"] = append(segmentsOf(d), map[string]any{"id": guestSeg, "name": "guest", "zone": guestZone})
	d["dhcp"] = []any{map[string]any{"id": dhpLAN, "name": "guest", "segment": guestSeg,
		"ranges": []any{map[string]any{"first": "10.9.0.100", "last": "10.9.0.199"}}}}
	d["dhcp6"] = []any{map[string]any{"id": dh6LAN, "name": "guest6", "segment": guestSeg,
		"ranges": []any{map[string]any{"first": "fd00:9::1000", "last": "fd00:9::1fff"}}}}
	d["dns"] = map[string]any{"mode": "recursive", "segments": []any{lan, guestSeg}}
	d["upnp"] = map[string]any{"enabled": true, "externalSegment": wanSeg, "listenSegments": []any{lan, guestSeg}, "upnp": true, "natpmp": true,
		"acl": []any{map[string]any{"action": "allow", "address": "192.0.2.0/24", "ports": "1024-65535"}}}
	d["virtualAddresses"] = []any{
		map[string]any{"id": vipP, "name": "printer", "kind": "proxyArp", "segment": guestSeg, "address": "10.9.0.50"},
		map[string]any{"id": vipQ, "name": "camera", "kind": "proxyNdp", "segment": guestSeg, "hostSegment": lan, "address": "2001:db8:9::50"},
		map[string]any{"id": vipA, "name": "doorbell", "kind": "proxyNdp", "segment": lan, "hostSegment": guestSeg, "address": "2001:db8:1::51"},
	}
	d["ddns"] = []any{ddnsEntryMap(map[string]any{
		"ipv4": map[string]any{"publish": true, "source": "interface", "segment": guestSeg},
		"ipv6": map[string]any{"publish": true, "source": "host", "segment": guestSeg, "interfaceId": "::10"},
	})}
	d["rules"] = append(d["rules"].([]any), map[string]any{"id": "rul_00000000-0000-4000-8000-000000000009", "name": "guest out",
		"enabled": true, "action": "accept", "from": side([]any{guestZone}), "to": side(nil), "ports": []any{}, "log": false})
	return d
}

func TestUnboundSegmentValidates(t *testing.T) {
	got := accepted(t, unboundFixture(t))
	i := slices.IndexFunc(got.Segments, func(s segment) bool { return s.ID == guestSeg })
	if i < 0 || got.Segments[i].Link != "" {
		t.Fatalf("segments %+v", got.Segments)
	}
	// Written back, it stays without a link or addressing.
	raw, err := json.Marshal(got.Segments[i])
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if _, ok := back["link"]; ok {
		t.Fatalf("written %s", raw)
	}
	if _, ok := back["addressing"]; ok {
		t.Fatalf("written %s", raw)
	}
}

func TestUnboundUPnPExternal(t *testing.T) {
	d := unboundFixture(t)
	u := d["upnp"].(map[string]any)
	u["externalSegment"], u["listenSegments"] = guestSeg, []any{item(segmentsOf(d), 1)["id"]}
	accepted(t, d)
}

func TestUnboundSegmentShape(t *testing.T) {
	d := unboundFixture(t)
	item(segmentsOf(d), 2)["addressing"] = map[string]any{"ipv4": map[string]any{"mode": "none"}, "ipv6": map[string]any{"mode": "none"}}
	refusedAt(t, d, "/segments/2")
	d = unboundFixture(t)
	delete(item(segmentsOf(d), 1), "addressing")
	refusedAt(t, d, "/segments/1")
}

func TestUnboundManagementRefused(t *testing.T) {
	d := unboundFixture(t)
	d["management"].(map[string]any)["segment"] = guestSeg
	refusedWith(t, d, "/management/segment", "bound")
	d = unboundFixture(t)
	d["management"].(map[string]any)["recoverySegments"] = []any{guestSeg}
	refusedWith(t, d, "/management/recoverySegments/0", "bound")
}

// What does not need the segment's subnet is checked as on any segment, so a node never saves what the node that binds
// the segment must refuse.
func TestUnboundSegmentKeepsOtherChecks(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(d map[string]any)
		path string
	}{
		"short DHCP lease": {func(d map[string]any) { item(d["dhcp"].([]any), 0)["leaseTime"] = 5 }, "/dhcp/0/leaseTime"},
		"two DHCP entries": {func(d map[string]any) {
			d["dhcp"] = append(d["dhcp"].([]any), map[string]any{"id": "dhp_00000009-0000-4000-8000-000000000009", "name": "guest2", "segment": guestSeg, "ranges": []any{map[string]any{"first": "10.9.0.200", "last": "10.9.0.210"}}})
		}, "/dhcp/1/segment"},
		"reversed DHCPv6 range": {func(d map[string]any) {
			item(d["dhcp6"].([]any), 0)["ranges"] = []any{map[string]any{"first": "fd00:9::9", "last": "fd00:9::1"}}
		}, "/dhcp6/0/ranges/0"},
		"proxy ARP twice": {func(d map[string]any) {
			d["virtualAddresses"] = append(d["virtualAddresses"].([]any), map[string]any{"id": vipB, "name": "printer2", "kind": "proxyArp", "segment": guestSeg, "address": "10.9.0.50"})
		}, "/virtualAddresses/3/address"},
	} {
		t.Run(name, func(t *testing.T) {
			d := unboundFixture(t)
			tc.edit(d)
			refusedAt(t, d, tc.path)
		})
	}
}

// A DHCPv6 entry on an unbound segment keeps the form it has where the segment is bound, delegated as well as static.
func TestUnboundSegmentKeepsDelegatedDHCPv6(t *testing.T) {
	d := delegatedFixture(t, nil)
	lan := item(segmentsOf(d), 1)
	delete(lan, "link")
	delete(lan, "addressing")
	got := accepted(t, d)
	if pd := got.DHCP6[0].PrefixDelegation; pd == nil || pd.SubnetID != "8" || got.DHCP6[0].StaticLeases[0].PrefixID != "1" {
		t.Fatalf("decoded %+v", got.DHCP6)
	}
}

// In the delegated form, what this node can judge without the binding node's request is still checked.
func TestUnboundSegmentChecksDelegatedDHCPv6(t *testing.T) {
	const p = "/dhcp6/0"
	lease := func(fields map[string]any) []any {
		l := map[string]any{"duid": "00:01:00:01:aa:bb:cc:dd:ee:ff", "address": "::10", "prefixId": "1"}
		for k, v := range fields {
			l[k] = v
		}
		return []any{l}
	}
	for name, tc := range map[string]struct {
		fields map[string]any
		path   string
	}{
		"delegated length short":   {map[string]any{"prefixDelegation": map[string]any{"subnetId": "8", "length": 60, "delegatedLength": 56}}, p + "/prefixDelegation/delegatedLength"},
		"excluded prefix":          {map[string]any{"prefixDelegation": map[string]any{"subnetId": "8", "length": 60, "delegatedLength": 64, "excludedPrefix": "fd00::/72"}}, p + "/prefixDelegation/excludedPrefix"},
		"literal pool, prefix ID":  {map[string]any{"prefixDelegation": map[string]any{"prefix": "fd00:5::/56", "delegatedLength": 64}}, p + "/prefixDelegation/prefix"},
		"prefix ID without a pool": {map[string]any{"prefixDelegation": nil}, p + "/staticLeases/0/prefixId"},
		"prefix ID out of range":   {map[string]any{"staticLeases": lease(map[string]any{"prefixId": "ff"})}, p + "/staticLeases/0/prefixId"},
		"suffix range, full lease": {map[string]any{"staticLeases": lease(map[string]any{"address": "fd00:1::10"})}, p + "/staticLeases/0/address"},
	} {
		t.Run(name, func(t *testing.T) {
			d := delegatedFixture(t, tc.fields)
			lan := item(segmentsOf(d), 1)
			delete(lan, "link")
			delete(lan, "addressing")
			refusedAt(t, d, tc.path)
		})
	}
}
