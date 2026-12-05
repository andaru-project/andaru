package render

import (
	"strings"
	"testing"
)

// An unbound segment, one shared through settings sync that this node has not bound to a link, is left out with
// everything that needs it, and named once in a warning.
func TestUnboundSegmentLeftOut(t *testing.T) {
	const guest, guestZone, guestRule = "seg_00000009-0000-4000-8000-000000000009", "zon_00000009-0000-4000-8000-000000000009", "rul_00000009-0000-4000-8000-000000000009"
	in := change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
		d["zones"] = append(d["zones"].([]any), map[string]any{"id": guestZone, "name": "guest"})
		d["segments"] = append(d["segments"].([]any), map[string]any{"id": guest, "name": "guest", "zone": guestZone})
		d["dhcp"] = []any{map[string]any{"id": "dhp_00000009-0000-4000-8000-000000000009", "name": "guest", "segment": guest,
			"ranges": []any{map[string]any{"first": "10.9.0.100", "last": "10.9.0.199"}}}}
		d["dns"] = map[string]any{"mode": "recursive", "segments": []any{guest}}
		d["virtualAddresses"] = []any{map[string]any{"id": "vip_00000009-0000-4000-8000-000000000009", "name": "printer", "kind": "proxyArp", "segment": guest, "address": "10.9.0.50"},
			map[string]any{"id": "vip_00000008-0000-4000-8000-000000000008", "name": "camera", "kind": "proxyNdp", "segment": "seg_00000001-0000-4000-8000-000000000001", "hostSegment": guest, "address": "2001:db8:9::50"}}
		d["upnp"] = map[string]any{"enabled": true, "externalSegment": "seg_00000001-0000-4000-8000-000000000001", "listenSegments": []any{guest}, "upnp": true, "natpmp": true,
			"acl": []any{map[string]any{"action": "allow", "address": "10.9.0.0/24", "ports": "1024-65535"}}}
		d["rules"] = append(d["rules"].([]any), map[string]any{"id": guestRule, "name": "guest out", "enabled": true, "action": "accept",
			"from": map[string]any{"zones": []any{guestZone}, "addresses": []any{}}, "to": map[string]any{"zones": []any{}, "addresses": []any{}}, "ports": []any{}, "log": false})
	})
	result := render(t, in)
	var mentions []string
	for _, f := range result.Findings {
		if strings.HasPrefix(f.Path, "/segments/2") {
			mentions = append(mentions, f.Severity+" "+f.Code+" "+f.Path)
		}
	}
	if len(mentions) != 1 || mentions[0] != "warning SEGMENT_UNBOUND /segments/2" {
		t.Fatalf("findings %v", mentions)
	}
	if !result.Realizable {
		t.Fatalf("not realizable: %+v", result.Findings)
	}
	for _, f := range result.Files {
		for _, s := range []string{"10.9.0.", "2001:db8:9:", guestRule} {
			if strings.Contains(f.Real(), s) {
				t.Errorf("%s renders %s", f.Path, s)
			}
		}
	}
}
