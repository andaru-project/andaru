package config

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	pfwA     = "pfw_00000001-0000-4000-8000-000000000001"
	pfwB     = "pfw_00000002-0000-4000-8000-000000000002"
	otoA     = "oto_00000001-0000-4000-8000-000000000001"
	otoB     = "oto_00000002-0000-4000-8000-000000000002"
	natPeer  = "adr_00000001-0000-4000-8000-000000000001"
	natOther = "adr_00000002-0000-4000-8000-000000000002"
)

// natFixture is the network fixture with two address objects; the WAN zone is item 0, the LAN segment
// holds 192.0.2.7/24.
func natFixture(t *testing.T) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	d["aliases"] = map[string]any{"addresses": []any{
		map[string]any{"id": natPeer, "name": "peer", "kind": "host", "address": "198.51.100.7"},
		map[string]any{"id": natOther, "name": "other", "kind": "host", "address": "198.51.100.8"},
	}, "ports": []any{}}
	return d
}

func wanZone(d map[string]any) string { return item(d["zones"].([]any), 0)["id"].(string) }

func forward(d map[string]any, fields map[string]any) map[string]any {
	f := map[string]any{"id": pfwA, "name": "web", "enabled": true, "ingressZones": []any{wanZone(d)}, "protocol": "tcp",
		"from": []any{}, "to": map[string]any{"self": true}, "ports": "8080", "target": map[string]any{"address": "192.0.2.10"}, "targetPort": 80}
	for k, v := range fields {
		if v == nil {
			delete(f, k)
		} else {
			f[k] = v
		}
	}
	return f
}

func setNAT(d map[string]any, list string, entries ...any) {
	nat, ok := d["nat"].(map[string]any)
	if !ok {
		nat = map[string]any{"outbound": map[string]any{"mode": "none"}}
		d["nat"] = nat
	}
	nat[list] = entries
}

func refusedAt(t *testing.T, d map[string]any, path string) {
	t.Helper()
	_, e := decodeMap(t, d)
	ve, _ := e.(validationError)
	if !slices.ContainsFunc(ve, func(f FieldError) bool { return f.Path == path }) {
		t.Fatalf("error %v; fields %+v; want %s", e, ve, path)
	}
}

func accepted(t *testing.T, d map[string]any) declaration {
	t.Helper()
	got, e := decodeMap(t, d)
	if e != nil {
		t.Fatalf("refused: %v %+v", e, []FieldError(func() validationError { v, _ := e.(validationError); return v }()))
	}
	return got
}

func TestPortForwardValidation(t *testing.T) {
	const p = "/nat/portForwards/0"
	for name, entries := range map[string][]func(map[string]any) map[string]any{
		"self to a host": {func(d map[string]any) map[string]any { return forward(d, nil) }},
		"address to": {func(d map[string]any) map[string]any {
			return forward(d, map[string]any{"to": map[string]any{"address": natOther}})
		}},
		"exclusion": {func(d map[string]any) map[string]any {
			return forward(d, map[string]any{"noRedirect": true, "target": nil, "targetPort": nil, "from": []any{natPeer}})
		}},
		"to the firewall": {func(d map[string]any) map[string]any {
			return forward(d, map[string]any{"target": map[string]any{"self": true}, "targetPort": 22})
		}},
		"empty negated source": {func(d map[string]any) map[string]any { return forward(d, map[string]any{"fromNegated": true}) }},
		"negated sources at the cap": {func(d map[string]any) map[string]any {
			return forward(d, map[string]any{"from": slices.Repeat([]any{natPeer}, maxLeftOut), "fromNegated": true})
		}},
		"negated self": {func(d map[string]any) map[string]any { return forward(d, map[string]any{"toNegated": true}) }},
		"negated address": {func(d map[string]any) map[string]any {
			return forward(d, map[string]any{"to": map[string]any{"address": natOther}, "toNegated": true})
		}},
		// Not to the firewall and to the firewall are disjoint, so the same ports do not overlap.
		"forwards differing only in negation": {
			func(d map[string]any) map[string]any { return forward(d, nil) },
			func(d map[string]any) map[string]any {
				return forward(d, map[string]any{"id": pfwB, "name": "web2", "toNegated": true})
			},
		},
		"forwards differing only in source": {
			func(d map[string]any) map[string]any { return forward(d, map[string]any{"from": []any{natPeer}}) },
			func(d map[string]any) map[string]any {
				return forward(d, map[string]any{"id": pfwB, "name": "web2", "from": []any{natOther}})
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := natFixture(t)
			var list []any
			for _, e := range entries {
				list = append(list, e(d))
			}
			setNAT(d, "portForwards", list...)
			got := accepted(t, d)
			if f := got.NAT.PortForwards; len(f) != len(entries) || f[0].FilterRule != map[bool]string{false: "auto", true: ""}[f[0].NoRedirect] {
				t.Fatalf("decoded %+v", got.NAT.PortForwards)
			}
		})
	}
	for name, tc := range map[string]struct {
		fields map[string]any
		path   string
	}{
		"no zone":            {map[string]any{"ingressZones": []any{}}, p + "/ingressZones"},
		"unknown zone":       {map[string]any{"ingressZones": []any{"zon_00000009-0000-4000-8000-000000000009"}}, p + "/ingressZones/0"},
		"port zero":          {map[string]any{"ports": "0"}, p + "/ports"},
		"port too high":      {map[string]any{"ports": "70000"}, p + "/ports"},
		"backwards range":    {map[string]any{"ports": "9-8"}, p + "/ports"},
		"shifted past 65535": {map[string]any{"ports": "1000-1009", "targetPort": 65530}, p + "/targetPort"},
		"loopback target":    {map[string]any{"target": map[string]any{"address": "127.0.0.1"}}, p + "/target/address"},
		"IPv6 target":        {map[string]any{"target": map[string]any{"address": "2001:db8::1"}}, p + "/target/address"},
		"no target":          {map[string]any{"target": nil}, p + "/target"},
		"exclusion target":   {map[string]any{"noRedirect": true}, p + "/target"},
		"unknown from":       {map[string]any{"from": []any{"adr_00000009-0000-4000-8000-000000000009"}}, p + "/from/0"},
		"unknown to":         {map[string]any{"to": map[string]any{"address": "adr_00000009-0000-4000-8000-000000000009"}}, p + "/to/address"},
		"negated reflection": {map[string]any{"toNegated": true, "reflection": true}, p + "/reflection"},
		"negated too many":   {map[string]any{"from": slices.Repeat([]any{natPeer}, maxLeftOut+1), "fromNegated": true}, p + "/from"},
	} {
		t.Run(name, func(t *testing.T) {
			d := natFixture(t)
			setNAT(d, "portForwards", forward(d, tc.fields))
			refusedAt(t, d, tc.path)
		})
	}
	t.Run("overlap", func(t *testing.T) {
		d := natFixture(t)
		setNAT(d, "portForwards", forward(d, map[string]any{"ports": "8000-8100"}),
			forward(d, map[string]any{"id": pfwB, "name": "web2", "ports": "8080", "target": map[string]any{"address": "192.0.2.11"}}))
		refusedAt(t, d, "/nat/portForwards/1/ports")
	})
}

func mapping(d map[string]any, fields map[string]any) map[string]any {
	o := map[string]any{"id": otoA, "name": "server", "enabled": true, "zone": wanZone(d), "external": "203.0.113.20", "internal": "192.0.2.30", "destination": []any{}}
	for k, v := range fields {
		if v == nil {
			delete(o, k)
		} else {
			o[k] = v
		}
	}
	return o
}

func TestOneToOneValidation(t *testing.T) {
	const p = "/nat/oneToOne/0"
	d := natFixture(t)
	setNAT(d, "oneToOne", mapping(d, nil), mapping(d, map[string]any{"id": otoB, "name": "block", "external": "203.0.113.32/28", "internal": "192.0.2.32/28", "destination": []any{natPeer}}))
	accepted(t, d)
	for name, tc := range map[string]struct {
		fields map[string]any
		path   string
	}{
		"lengths differ":          {map[string]any{"external": "203.0.113.16/28", "internal": "192.0.2.16/29"}, p + "/internal"},
		"IPv6 external":           {map[string]any{"external": "2001:db8::20"}, p + "/external"},
		"external holds own":      {map[string]any{"external": "192.0.2.7"}, p + "/external"},
		"internal holds own":      {map[string]any{"internal": "192.0.2.0/24", "external": "203.0.113.0/24"}, p + "/internal"},
		"host bits in prefix":     {map[string]any{"external": "203.0.113.17/28", "internal": "192.0.2.16/28"}, p + "/external"},
		"exclusion with external": {map[string]any{"noBinat": true}, p + "/external"},
		"unknown zone":            {map[string]any{"zone": "zon_00000009-0000-4000-8000-000000000009"}, p + "/zone"},
		"unknown destination":     {map[string]any{"destination": []any{"adr_00000009-0000-4000-8000-000000000009"}}, p + "/destination/0"},
		"negated nothing":         {map[string]any{"destinationNegated": true}, p + "/destinationNegated"},
		"negated too many":        {map[string]any{"destination": slices.Repeat([]any{natPeer}, maxLeftOut+1), "destinationNegated": true}, p + "/destination"},
		"negated exclusion":       {map[string]any{"noBinat": true, "external": nil, "destinationNegated": true}, p + "/destination"},
	} {
		t.Run(name, func(t *testing.T) {
			d := natFixture(t)
			setNAT(d, "oneToOne", mapping(d, tc.fields))
			refusedAt(t, d, tc.path)
		})
	}
	t.Run("overlapping externals", func(t *testing.T) {
		d := natFixture(t)
		setNAT(d, "oneToOne", mapping(d, map[string]any{"external": "203.0.113.16/28", "internal": "192.0.2.16/28"}),
			mapping(d, map[string]any{"id": otoB, "name": "two", "external": "203.0.113.20", "internal": "192.0.2.99"}))
		refusedAt(t, d, "/nat/oneToOne/1/external")
	})
	// An extra address on the WAN is pfSense's IP alias for 1:1: the firewall holds it so ARP is answered.
	t.Run("extra WAN address", func(t *testing.T) {
		d := natFixture(t)
		lan := v4(d, 1)
		lan["addresses"] = []any{"192.0.2.7/24", "192.0.2.8/24"}
		setNAT(d, "oneToOne", mapping(d, map[string]any{"external": "192.0.2.8", "internal": "198.18.0.30"}))
		accepted(t, d)
	})
	t.Run("negated destination", func(t *testing.T) {
		d := natFixture(t)
		setNAT(d, "oneToOne", mapping(d, map[string]any{"destination": []any{natPeer, natOther}, "destinationNegated": true}))
		if !accepted(t, d).NAT.OneToOne[0].DestinationNegated {
			t.Fatal("destinationNegated lost")
		}
	})
	t.Run("exclusion", func(t *testing.T) {
		d := natFixture(t)
		setNAT(d, "oneToOne", mapping(d, map[string]any{"id": otoB, "name": "skip", "noBinat": true, "external": nil, "internal": "192.0.2.31"}),
			mapping(d, map[string]any{"external": "203.0.113.16/28", "internal": "192.0.2.16/28"}))
		accepted(t, d)
	})
}

// A 1:1 entry on a management zone, or a reflected one, takes no management address: its destination NAT runs
// before the anti-lockout rule. Elsewhere a segment's extra address is pfSense's IP alias for 1:1.
func TestOneToOneTakesManagementAddress(t *testing.T) {
	const external = "/nat/oneToOne/0/external"
	const dmzZone, tunnelZone = "zon_00000000-0000-4000-8000-000000000009", "zon_00000000-0000-4000-8000-00000000000a"
	for name, tc := range map[string]struct {
		fields map[string]any         // zone absent: the LAN (management) zone
		setup  func(d map[string]any) // more settings
		key    msg.Key                // empty: accepted
	}{
		"secondary address": {fields: map[string]any{"external": "192.0.2.8"}, key: natRangeHoldsManagement},
		"range over it":     {fields: map[string]any{"external": "192.0.2.8/31", "internal": "198.18.0.30/31"}, key: natRangeHoldsManagement},
		"primary address":   {fields: map[string]any{"external": "192.0.2.7"}, key: natRangeHoldsGateway},
		"primary by its place, not its text": {fields: map[string]any{"external": "192.0.2.8"}, key: natRangeHoldsGateway,
			setup: func(d map[string]any) { v4(d, 1)["addresses"] = []any{"192.0.2.8/24", "192.0.2.7/24"} }},
		"secondary by its place, not its text": {fields: map[string]any{"external": "192.0.2.7"}, key: natRangeHoldsManagement,
			setup: func(d map[string]any) { v4(d, 1)["addresses"] = []any{"192.0.2.8/24", "192.0.2.7/24"} }},
		"reflected":           {fields: map[string]any{"external": "192.0.2.8", "zone": "wan", "reflection": true}, key: natRangeHoldsManagement},
		"not management zone": {fields: map[string]any{"external": "192.0.2.8", "zone": "wan"}},
		// An apply refuses it: a saved configuration has to load.
		"the masquerade's address": {fields: map[string]any{"external": "198.51.100.5", "zone": "wan"},
			setup: func(d map[string]any) {
				withDMZ(d)
				v4(d, 2)["addresses"], v4(d, 2)["gateway"] = []any{"10.0.1.19/16", "198.51.100.5/24"}, "198.51.100.1"
			}},
		"disabled":             {fields: map[string]any{"external": "192.0.2.8", "enabled": false}},
		"misses every address": {fields: map[string]any{"external": "192.0.2.10"}},
		"recovery segment": {fields: map[string]any{"external": "198.51.100.2", "zone": dmzZone}, key: natRangeHoldsManagement,
			setup: func(d map[string]any) {
				d["zones"] = append(d["zones"].([]any), map[string]any{"id": dmzZone, "name": "dmz"})
				dmz := withDMZ(d)
				item(segmentsOf(d), 2)["zone"] = dmzZone
				v4(d, 2)["addresses"] = []any{"198.51.100.1/24", "198.51.100.2/24"}
				d["management"].(map[string]any)["recoverySegments"] = []any{dmz}
			}},
		// A management zone holds no segment: an add-on's or a VPN's interface.
		"management zones": {fields: map[string]any{"external": "192.0.2.8", "zone": tunnelZone}, key: natRangeHoldsManagement,
			setup: func(d map[string]any) {
				d["zones"] = append(d["zones"].([]any), map[string]any{"id": tunnelZone, "name": "tunnel"})
				d["management"].(map[string]any)["zones"] = []any{tunnelZone}
			}},
		"WireGuard address": {fields: map[string]any{"external": "10.200.0.1", "zone": tunnelZone}, key: natRangeHoldsManagement,
			setup: func(d map[string]any) {
				d["zones"] = append(d["zones"].([]any), map[string]any{"id": tunnelZone, "name": "tunnel"})
				d["management"].(map[string]any)["zones"] = []any{tunnelZone}
				d["vpn"] = map[string]any{"wireguard": []any{wgIface(map[string]any{"zone": tunnelZone})}}
			}},
		"disabled WireGuard": {fields: map[string]any{"external": "10.200.0.1", "zone": tunnelZone},
			setup: func(d map[string]any) {
				d["zones"] = append(d["zones"].([]any), map[string]any{"id": tunnelZone, "name": "tunnel"})
				d["management"].(map[string]any)["zones"] = []any{tunnelZone}
				d["vpn"] = map[string]any{"wireguard": []any{wgIface(map[string]any{"zone": tunnelZone, "enabled": false})}}
			}},
	} {
		t.Run(name, func(t *testing.T) {
			d := withSSH(natFixture(t), false, 22)
			v4(d, 1)["addresses"] = []any{"192.0.2.7/24", "192.0.2.8/24"}
			if tc.setup != nil {
				tc.setup(d)
			}
			fields := map[string]any{"zone": lanZone, "internal": "198.18.0.30"}
			maps.Copy(fields, tc.fields)
			if fields["zone"] == "wan" {
				fields["zone"] = wanZone(d)
			}
			setNAT(d, "oneToOne", mapping(d, fields))
			if tc.key == "" {
				accepted(t, d)
				return
			}
			_, e := decodeMap(t, d)
			ve, _ := e.(validationError)
			if !slices.ContainsFunc(ve, func(f FieldError) bool { return f.Path == external && f.Key == string(tc.key) }) {
				t.Fatalf("error %v; fields %+v; want %s at %s", e, []FieldError(ve), tc.key, external)
			}
		})
	}
}

// A zone or address a NAT entry names cannot go while it does.
func TestNATReferencesBlockDeletion(t *testing.T) {
	d := natFixture(t)
	setNAT(d, "portForwards", forward(d, map[string]any{"from": []any{natPeer}}))
	d["aliases"].(map[string]any)["addresses"] = d["aliases"].(map[string]any)["addresses"].([]any)[1:]
	refusedAt(t, d, "/nat/portForwards/0/from/0")
	d = natFixture(t)
	setNAT(d, "oneToOne", mapping(d, nil))
	d["zones"] = d["zones"].([]any)[1:]
	refusedAt(t, d, "/nat/oneToOne/0/zone")
}

// Shifted ranges render one map entry per port; the whole configuration has a budget.
func TestShiftedRangeBudget(t *testing.T) {
	d := natFixture(t)
	setNAT(d, "portForwards", forward(d, map[string]any{"ports": "1-40000", "targetPort": 2}),
		forward(d, map[string]any{"id": pfwB, "name": "web2", "from": []any{natPeer}, "ports": "1-40000", "targetPort": 2}))
	refusedAt(t, d, "/nat/portForwards/1/targetPort")
	d = natFixture(t)
	setNAT(d, "portForwards", forward(d, map[string]any{"ports": "1-40000", "targetPort": 2}))
	accepted(t, d)
}

// An exclusion is matched only on its internal hosts; conditions it cannot honour are refused.
func TestOneToOneExclusionConditions(t *testing.T) {
	for field, value := range map[string]any{"destination": []any{natPeer}, "reflection": true} {
		d := natFixture(t)
		setNAT(d, "oneToOne", mapping(d, map[string]any{"noBinat": true, "external": nil, "internal": "192.0.2.31", field: value}))
		refusedAt(t, d, "/nat/oneToOne/0/"+field)
	}
}

// Validation runs on every read, so it takes many forwards. How fast is not checked here: a test's elapsed time says
// how loaded the machine was, not whether the code is quadratic.
func TestManyForwardsValidate(t *testing.T) {
	d := natFixture(t)
	var list []any
	for i := 0; i < 5000; i++ {
		list = append(list, forward(d, map[string]any{"id": fmt.Sprintf("pfw_%08x-0000-4000-8000-000000000001", i+1), "name": fmt.Sprint("f", i), "ports": fmt.Sprint(i + 1)}))
	}
	setNAT(d, "portForwards", list...)
	accepted(t, d)
}

// Reflection renders the shifted map again for internal clients, so it counts against the budget too.
func TestShiftedRangeBudgetCountsReflection(t *testing.T) {
	d := natFixture(t)
	setNAT(d, "portForwards", forward(d, map[string]any{"ports": "1-40000", "targetPort": 2, "reflection": true}))
	refusedAt(t, d, "/nat/portForwards/0/targetPort")
	d = natFixture(t)
	setNAT(d, "portForwards", forward(d, map[string]any{"ports": "1-32768", "targetPort": 2, "reflection": true}))
	accepted(t, d)
}

// A group naming itself is refused by the policy validator; the NAT validator must still return, not recurse forever.
func TestNATSurvivesASelfReferencingGroup(t *testing.T) {
	d := natFixture(t)
	addresses := d["aliases"].(map[string]any)["addresses"].([]any)
	addresses[0] = map[string]any{"id": natPeer, "name": "peer", "kind": "group", "members": []any{natPeer}}
	setNAT(d, "portForwards", forward(d, map[string]any{"from": []any{natPeer}}))
	done := make(chan error, 1)
	go func() { _, e := decodeMap(t, d); done <- e }()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("a self-referencing group was accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("validation did not return")
	}
}

// NAT port forwards and 1:1 entries accept inline literal addresses matching their family and detect canonical overlaps.
func TestNATInlineAddressLiterals(t *testing.T) {
	d := natFixture(t)
	setNAT(d, "portForwards",
		forward(d, map[string]any{
			"from": []any{"198.51.100.1", "198.51.100.0/24", "198.51.100.10-198.51.100.20"},
			"to":   map[string]any{"address": "203.0.113.5"},
		}),
		forward(d, map[string]any{
			"id":     "pfw_00000002-0000-4000-8000-000000000002",
			"name":   "v6",
			"family": "ipv6",
			"from":   []any{"2001:0db8::0001"},
			"to":     map[string]any{"address": "2001:db8::/64"},
			"target": map[string]any{"self": true},
		}),
	)
	setNAT(d, "oneToOne", map[string]any{
		"id":          "oto_00000001-0000-4000-8000-000000000001",
		"name":        "srv",
		"enabled":     true,
		"zone":        item(d["zones"].([]any), 0)["id"],
		"external":    "203.0.113.50",
		"internal":    "192.0.2.50",
		"destination": []any{"198.51.100.1", "198.51.100.0/24"},
	})
	got, err := decodeMap(t, d)
	if err != nil {
		t.Fatalf("valid NAT literals refused: %v", err)
	}
	if got.NAT.PortForwards[1].From[0] != "2001:db8::1" {
		t.Fatalf("IPv6 literal not canonicalized: %v", got.NAT.PortForwards[1].From)
	}

	// IPv6 literal in IPv4 port forward or 1:1 NAT is refused.
	d = natFixture(t)
	setNAT(d, "portForwards", forward(d, map[string]any{"from": []any{"2001:db8::1"}}))
	refusedAt(t, d, "/nat/portForwards/0/from/0")

	d = natFixture(t)
	setNAT(d, "portForwards", forward(d, map[string]any{"to": map[string]any{"address": "2001:db8::1"}}))
	refusedAt(t, d, "/nat/portForwards/0/to/address")

	d = natFixture(t)
	setNAT(d, "oneToOne", map[string]any{
		"id": "oto_00000001-0000-4000-8000-000000000001", "name": "srv", "enabled": true,
		"zone": item(d["zones"].([]any), 0)["id"], "external": "203.0.113.50", "internal": "192.0.2.50",
		"destination": []any{"2001:db8::1"},
	})
	refusedAt(t, d, "/nat/oneToOne/0/destination/0")

	d = natFixture(t)
	setNAT(d, "portForwards", forward(d, map[string]any{
		"family": "ipv6",
		"from":   []any{"10.0.0.1"},
		"target": map[string]any{"self": true},
	}))
	refusedAt(t, d, "/nat/portForwards/0/from/0")

	// Canonical IPv6 overlap detection catches differently-spelled and duplicate identical literals.
	d = natFixture(t)
	setNAT(d, "portForwards",
		forward(d, map[string]any{"id": "pfw_00000001-0000-4000-8000-000000000001", "name": "a", "family": "ipv6", "from": []any{"2001:0db8::0001", "2001:db8::1"}, "target": map[string]any{"self": true}}),
		forward(d, map[string]any{"id": "pfw_00000002-0000-4000-8000-000000000002", "name": "b", "family": "ipv6", "from": []any{"2001:db8::1"}, "target": map[string]any{"self": true}}),
	)
	refusedAt(t, d, "/nat/portForwards/1/ports")
}

// A TCP forward on a management zone whose destination can be the firewall is refused when its ports take SSH's
// (while SSH is on) or the web interface's: destination NAT would divert them before the anti-lockout rule.
func TestPortForwardTakesManagementPort(t *testing.T) {
	const ports, sshPort = "/nat/portForwards/0/ports", "/management/ssh/port"
	to := func(address string) map[string]any { return map[string]any{"address": address} }
	for name, tc := range map[string]struct {
		ssh     bool
		fields  map[string]any         // ingressZones nil: the WAN zone
		setup   func(d map[string]any) // more settings
		refused []string               // empty: accepted
	}{
		"SSH's port":            {ssh: true, fields: map[string]any{"ports": "2222"}, refused: []string{ports, sshPort}},
		"SSH's port, SSH off":   {fields: map[string]any{"ports": "2222"}},
		"web interface":         {fields: map[string]any{"ports": "8443"}, refused: []string{ports}},
		"range over SSH's port": {ssh: true, fields: map[string]any{"ports": "2000-3000"}, refused: []string{ports, sshPort}},
		"range over 8443":       {fields: map[string]any{"ports": "8000-9000"}, refused: []string{ports}},
		"range over both":       {ssh: true, fields: map[string]any{"ports": "2000-9000"}, refused: []string{ports, sshPort}},
		"TCP and UDP":           {fields: map[string]any{"ports": "8443", "protocol": "tcp-udp"}, refused: []string{ports}},
		"UDP only":              {ssh: true, fields: map[string]any{"ports": "2222", "protocol": "udp"}},
		"disabled":              {ssh: true, fields: map[string]any{"ports": "2222", "enabled": false}},
		"exclusion":             {fields: map[string]any{"ports": "8443", "noRedirect": true, "target": nil, "targetPort": nil}},
		"not management zone":   {ssh: true, fields: map[string]any{"ports": "2222", "ingressZones": nil}},
		"firewall's address":    {fields: map[string]any{"ports": "8443", "to": to("192.0.2.7")}, refused: []string{ports}},
		"a network":             {fields: map[string]any{"ports": "8443", "to": to("192.0.2.0/24")}, refused: []string{ports}},
		"a range":               {fields: map[string]any{"ports": "8443", "to": to("192.0.2.8-192.0.2.20")}, refused: []string{ports}},
		"an alias":              {fields: map[string]any{"ports": "8443", "to": to(natPeer)}, refused: []string{ports}},
		"negated address":       {fields: map[string]any{"ports": "8443", "to": to("192.0.2.10"), "toNegated": true}, refused: []string{ports}},
		// fib's local is the incoming interface's: the firewall's other addresses are not it.
		"not this firewall": {fields: map[string]any{"ports": "8443", "toNegated": true}, refused: []string{ports}},
		"IPv6 address": {ssh: true, fields: map[string]any{"ports": "2222", "family": "ipv6", "to": to("fe80::1"), "target": map[string]any{"self": true}},
			refused: []string{ports, sshPort}},
		"another host": {ssh: true, fields: map[string]any{"ports": "2222", "to": to("192.0.2.10")}},
		"held virtual address": {fields: map[string]any{"ports": "8443", "to": to("172.16.53.53")}, refused: []string{ports},
			setup: func(d map[string]any) {
				d["virtualAddresses"] = []any{map[string]any{"id": vipA, "name": "vip", "address": "172.16.53.53"}}
			}},
		"WireGuard address": {ssh: true, fields: map[string]any{"ports": "2222", "to": to("10.200.0.1")}, refused: []string{ports, sshPort},
			setup: func(d map[string]any) { d["vpn"] = map[string]any{"wireguard": []any{wgIface(nil)}} }},
		"recovery segment": {ssh: true, fields: map[string]any{"ports": "2222", "ingressZones": []any{"zon_00000000-0000-4000-8000-000000000009"}},
			refused: []string{ports, sshPort}, setup: func(d map[string]any) {
				d["zones"] = append(d["zones"].([]any), map[string]any{"id": "zon_00000000-0000-4000-8000-000000000009", "name": "dmz"})
				dmz := withDMZ(d)
				item(segmentsOf(d), 2)["zone"] = "zon_00000000-0000-4000-8000-000000000009"
				d["management"].(map[string]any)["recoverySegments"] = []any{dmz}
			}},
		// A management zone holds no segment: an add-on's or a VPN's interface.
		"management zones": {fields: map[string]any{"ports": "8443", "to": to("203.0.113.1"), "ingressZones": []any{"zon_00000000-0000-4000-8000-00000000000a"}}, refused: []string{ports},
			setup: func(d map[string]any) {
				d["zones"] = append(d["zones"].([]any), map[string]any{"id": "zon_00000000-0000-4000-8000-00000000000a", "name": "tunnel"})
				d["management"].(map[string]any)["zones"] = []any{"zon_00000000-0000-4000-8000-00000000000a"}
			}},
		"reflected":        {fields: map[string]any{"ports": "8443", "to": to("192.0.2.0/24"), "ingressZones": nil, "reflection": true}, refused: []string{ports}},
		"reflected alias":  {fields: map[string]any{"ports": "8443", "to": to(natPeer), "ingressZones": nil, "reflection": true}, refused: []string{ports}},
		"reflected public": {fields: map[string]any{"ports": "8443", "to": to("203.0.113.0/24"), "ingressZones": nil, "reflection": true}},
		"reflected DMZ address": {fields: map[string]any{"ports": "8443", "to": to("198.51.100.1"), "ingressZones": nil, "reflection": true},
			setup: func(d map[string]any) { withDMZ(d) }},
		"reflected self":     {fields: map[string]any{"ports": "8443", "ingressZones": nil, "reflection": true}},
		"reflected range":    {ssh: true, fields: map[string]any{"ports": "2222", "to": to("192.0.2.1-192.0.2.9"), "ingressZones": nil, "reflection": true}, refused: []string{ports, sshPort}},
		"reflected other IP": {fields: map[string]any{"ports": "8443", "to": to("192.0.2.8"), "ingressZones": nil, "reflection": true}},
	} {
		t.Run(name, func(t *testing.T) {
			d := withSSH(natFixture(t), tc.ssh, 2222)
			if tc.setup != nil {
				tc.setup(d)
			}
			fields := map[string]any{"ingressZones": []any{lanZone}}
			maps.Copy(fields, tc.fields)
			if fields["ingressZones"] == nil {
				fields["ingressZones"] = []any{wanZone(d)}
			}
			setNAT(d, "portForwards", forward(d, fields))
			if len(tc.refused) == 0 {
				accepted(t, d)
			}
			for _, path := range tc.refused {
				refusedAt(t, d, path)
			}
			if slices.Contains(tc.refused, sshPort) {
				refusedWith(t, d, sshPort, `Port forward "web" takes this port from SSH`)
				refusedWith(t, d, ports, "is taken by SSH")
			} else if len(tc.refused) > 0 {
				refusedWith(t, d, ports, "is taken by the web interface")
			}
		})
	}
}
