package config

import (
	"slices"
	"testing"
)

// upnpFixture adds a UPnP service to the network fixture: the PPPoE WAN is external, the static LAN listens.
func upnpFixture(t *testing.T, fields map[string]any) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	u := map[string]any{
		"enabled": true, "externalSegment": wanSeg, "listenSegments": []any{lanSeg}, "upnp": true, "natpmp": true,
		"acl": []any{map[string]any{"action": "allow", "address": "192.0.2.0/24", "ports": "1024-65535"}},
	}
	for k, v := range fields {
		if v == nil {
			delete(u, k)
		} else {
			u[k] = v
		}
	}
	d["upnp"] = u
	return d
}

func TestUPnPCanonicalForm(t *testing.T) {
	got := accepted(t, upnpFixture(t, nil))
	u := got.UPnP
	if u == nil || u.SecureMode == nil || !*u.SecureMode {
		t.Fatalf("defaults: %+v", u)
	}
	got = accepted(t, upnpFixture(t, map[string]any{"secureMode": false, "externalAddress": "81.2.69.2", "downloadKbps": 4294967, "uploadKbps": 20000}))
	if *got.UPnP.SecureMode || got.UPnP.ExternalAddress != "81.2.69.2" {
		t.Fatalf("kept: %+v", got.UPnP)
	}
	if got = accepted(t, upnpFixture(t, map[string]any{"externalStun": true})); !got.UPnP.ExternalSTUN {
		t.Fatalf("kept: %+v", got.UPnP)
	}
	// Disabled, nothing needs to be ready yet but references must hold.
	accepted(t, upnpFixture(t, map[string]any{"enabled": false, "listenSegments": []any{}, "acl": nil, "upnp": false, "natpmp": false}))
}

func TestUPnPValidation(t *testing.T) {
	const p = "/upnp"
	for name, c := range map[string]struct {
		fields map[string]any
		path   string
	}{
		"external missing":       {map[string]any{"externalSegment": "seg_00000000-0000-4000-8000-0000000000ff"}, p + "/externalSegment"},
		"external not an uplink": {map[string]any{"externalSegment": lanSeg, "listenSegments": []any{}}, p + "/externalSegment"},
		"listen is external":     {map[string]any{"listenSegments": []any{lanSeg, wanSeg}}, p + "/listenSegments/1"},
		"listen twice":           {map[string]any{"listenSegments": []any{lanSeg, lanSeg}}, p + "/listenSegments/1"},
		"listen missing":         {map[string]any{"listenSegments": []any{"seg_00000000-0000-4000-8000-0000000000ff"}}, p + "/listenSegments/0"},
		"no listen":              {map[string]any{"listenSegments": []any{}}, p + "/listenSegments"},
		"no protocol":            {map[string]any{"upnp": false, "natpmp": false}, p + "/upnp"},
		"no allow":               {map[string]any{"acl": []any{map[string]any{"action": "deny", "address": "192.0.2.0/24", "ports": "1-65535"}}}, p + "/acl"},
		"allow elsewhere":        {map[string]any{"acl": []any{map[string]any{"action": "allow", "address": "10.0.0.0/8", "ports": "1-65535"}}}, p + "/acl"},
		"acl host bits":          {map[string]any{"acl": []any{map[string]any{"action": "allow", "address": "192.0.2.1/24", "ports": "1-65535"}}}, p + "/acl/0/address"},
		"acl v6":                 {map[string]any{"acl": []any{map[string]any{"action": "allow", "address": "2001:db8::/64", "ports": "1-65535"}}}, p + "/acl/0/address"},
		"acl ports reversed":     {map[string]any{"acl": []any{map[string]any{"action": "allow", "address": "192.0.2.0/24", "ports": "2000-1000"}}}, p + "/acl/0/ports"},
		"acl port zero":          {map[string]any{"acl": []any{map[string]any{"action": "allow", "address": "192.0.2.0/24", "ports": "0"}}}, p + "/acl/0/ports"},
		"acl port padded":        {map[string]any{"acl": []any{map[string]any{"action": "allow", "address": "192.0.2.0/24", "ports": "080"}}}, p + "/acl/0/ports"},
		"private override":       {map[string]any{"externalAddress": "10.0.0.1"}, p + "/externalAddress"},
		"address and stun":       {map[string]any{"externalAddress": "81.2.69.2", "externalStun": true}, p + "/externalStun"},
		"stun type":              {map[string]any{"externalStun": "yes"}, p + "/externalStun"},
		"cgnat override":         {map[string]any{"externalAddress": "100.64.1.1"}, p + "/externalAddress"},
		// miniupnpd reports the bitrate in bit/s as a UPnP ui4.
		"download over ui4":       {map[string]any{"downloadKbps": 4294968}, p + "/downloadKbps"},
		"upload over ui4":         {map[string]any{"uploadKbps": 4294968}, p + "/uploadKbps"},
		"acl description control": {map[string]any{"acl": []any{map[string]any{"action": "allow", "address": "192.0.2.0/24", "ports": "1-65535", "description": "a\nb"}}}, p + "/acl/0/description"},
	} {
		t.Run(name, func(t *testing.T) { refusedAt(t, upnpFixture(t, c.fields), c.path) })
	}
}

// An uplink with a static private address needs the public address: miniupnpd maps nothing on it.
func TestUPnPPrivateUplink(t *testing.T) {
	d := upnpFixture(t, nil)
	// The LAN becomes the uplink, by a gateway; a second static segment would be needed to listen, so only the
	// external check is asserted.
	v4(d, 1)["gateway"] = "192.0.2.1"
	d["upnp"].(map[string]any)["externalSegment"] = lanSeg
	refusedWith(t, d, "/upnp/externalSegment", "private")
	for field, value := range map[string]any{"externalAddress": "81.2.69.2", "externalStun": true} {
		d["upnp"].(map[string]any)[field] = value
		if _, e := decodeMap(t, d); e == nil {
			t.Fatal("the LAN cannot listen once it is the uplink")
		} else if ve, _ := e.(validationError); len(ve) == 0 || ve[0].Path == "/upnp/externalSegment" {
			t.Fatalf("%s satisfies the external check: %+v", field, ve)
		}
		delete(d["upnp"].(map[string]any), field)
	}
}

// A disabled service renders nothing: a topology change that would refuse an enabled one never blocks other saves.
func TestUPnPDisabledKeepsOnlyReferences(t *testing.T) {
	accepted(t, upnpFixture(t, map[string]any{"enabled": false, "externalSegment": lanSeg, "listenSegments": []any{wanSeg}}))
	refusedAt(t, upnpFixture(t, map[string]any{"enabled": false, "listenSegments": []any{"seg_00000000-0000-4000-8000-0000000000ff"}}), "/upnp/listenSegments/0")
	refusedAt(t, upnpFixture(t, map[string]any{"enabled": false, "acl": []any{map[string]any{"action": "allow", "address": "bad", "ports": "1"}}}), "/upnp/acl/0/address")
}

// miniupnpd takes one IPv4 address of a listen interface, which Andaru does not choose: every address must be one
// it serves, in one network that is not public.
func TestUPnPListenAddresses(t *testing.T) {
	for name, addresses := range map[string][]any{
		"two networks": {"192.0.2.1/24", "198.51.100.1/24"},
		"public":       {"192.0.2.1/24", "81.2.69.1/24"},
	} {
		d := upnpFixture(t, nil)
		v4(d, 1)["addresses"] = addresses
		t.Run(name, func(t *testing.T) { refusedAt(t, d, "/upnp/listenSegments/0") })
	}
	d := upnpFixture(t, nil)
	v4(d, 1)["addresses"] = []any{"192.0.2.1/24", "192.0.2.2/24"}
	accepted(t, d)
}

// One public address is enough: miniupnpd needs a public external address, not only public ones.
func TestUPnPUplinkWithAPublicAddress(t *testing.T) {
	d := upnpFixture(t, nil)
	v4(d, 1)["gateway"] = "192.0.2.1"
	v4(d, 1)["addresses"] = []any{"192.0.2.7/24", "81.2.69.2/29"}
	d["upnp"].(map[string]any)["externalSegment"] = lanSeg
	_, e := decodeMap(t, d)
	if ve, _ := e.(validationError); slices.ContainsFunc(ve, func(f FieldError) bool { return f.Path == "/upnp/externalSegment" }) {
		t.Fatalf("refused an uplink holding a public address: %+v", ve)
	}
}

func TestUPnPListenNeedsStaticIPv4(t *testing.T) {
	d := upnpFixture(t, nil)
	v4(d, 1)["mode"] = "none"
	delete(v4(d, 1), "addresses")
	refusedWith(t, d, "/upnp/listenSegments/0", "static IPv4")
}

// A PPPoE session that takes no IPv4 is no IPv4 uplink: miniupnpd would have no external address.
func TestUPnPPPPoEWithoutIPv4(t *testing.T) {
	d := upnpFixture(t, nil)
	v4(d, 0)["mode"] = "none"
	refusedAt(t, d, "/upnp/externalSegment")
}

// The public address set for UPnP cannot be one an enabled 1:1 entry on the uplink's zone maps: its destination NAT
// runs ahead of miniupnpd's, so a mapping offered on it would never see its traffic (#595).
func TestUPnPExternalAddressMappedOneToOne(t *testing.T) {
	entry := func(d map[string]any, zone string, enabled bool) map[string]any {
		setNAT(d, "oneToOne", map[string]any{"id": otoA, "name": "map", "enabled": enabled, "zone": zone, "external": "81.2.69.0/29", "internal": "192.0.2.48/29", "destination": []any{}})
		return d
	}
	d := upnpFixture(t, map[string]any{"externalAddress": "81.2.69.2"})
	refusedWith(t, entry(d, wanZone(d), true), "/upnp/externalAddress", "1:1")
	d = upnpFixture(t, map[string]any{"externalAddress": "81.2.69.2"})
	accepted(t, entry(d, wanZone(d), false))
	accepted(t, entry(upnpFixture(t, map[string]any{"externalAddress": "81.2.69.2"}), lanZone, true))
	d = upnpFixture(t, map[string]any{"externalAddress": "81.2.69.9"})
	accepted(t, entry(d, wanZone(d), true))
	// A disabled service never blocks other saves.
	d = upnpFixture(t, map[string]any{"externalAddress": "81.2.69.2", "enabled": false})
	accepted(t, entry(d, wanZone(d), true))
}

// A static uplink whose every public address 1:1 NAT maps leaves miniupnpd no address to offer (#595).
func TestUPnPUplinkPublicAddressesMappedOneToOne(t *testing.T) {
	d := upnpFixture(t, nil)
	v4(d, 1)["gateway"] = "192.0.2.1"
	v4(d, 1)["addresses"] = []any{"192.0.2.7/24", "81.2.69.2/29"}
	d["upnp"].(map[string]any)["externalSegment"] = lanSeg
	setNAT(d, "oneToOne", map[string]any{"id": otoA, "name": "map", "enabled": true, "zone": lanZone, "external": "81.2.69.2", "internal": "10.9.9.2", "destination": []any{}})
	refusedWith(t, d, "/upnp/externalSegment", "1:1")
	v4(d, 1)["addresses"] = []any{"192.0.2.7/24", "81.2.69.2/29", "81.2.69.3/29"}
	_, e := decodeMap(t, d)
	if ve, _ := e.(validationError); slices.ContainsFunc(ve, func(f FieldError) bool { return f.Path == "/upnp/externalSegment" }) {
		t.Fatalf("refused an uplink with an unmapped public address: %+v", ve)
	}
}
