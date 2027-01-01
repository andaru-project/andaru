package traffic_test

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/traffic"
)

const client = "192.168.1.50"

// says are the changes in short, each with what it is about.
func says(changes []traffic.Change) (out []string) {
	for _, c := range changes {
		text := string(c.Layer) + " " + string(c.Code) + " " + string(c.Action) + " " + c.Entry + c.Feature
		if c.Feed != nil {
			text += " " + string(c.Feed.Collection) + "/" + c.Feed.ID
		}
		for _, ref := range []*traffic.ObjectRef{c.Group, c.Policy, c.Above} {
			if ref != nil {
				text += " " + ref.ID
			}
		}
		for _, p := range c.Policies {
			text += " for " + p.Name
		}
		out = append(out, text)
	}
	return out
}

// denying is a configuration whose group denies what goes out to its feed, and with an empty group for exceptions.
func denying(place string) map[string]any {
	feed := []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}}
	return pfbConfig(place, []any{
		map[string]any{"id": "ipl_bad", "name": "BadIPs", "enabled": true, "family": "ipv4", "action": "deny", "outbound": map[string]any{}, "entries": feed},
		map[string]any{"id": "ipl_free", "name": "Free", "enabled": true, "family": "ipv4", "action": "exempt", "entries": []any{}},
	})
}

func TestChangesOfRules(t *testing.T) {
	to := func(destination string, port int) traffic.Request {
		return traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: client, Destination: destination, DstPort: &port}
	}
	live := to("198.51.100.7", 443)
	live.Mode = traffic.ModeLive
	incoming := traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.9", Destination: "203.0.113.2", DstPort: intPtr(9999)}
	forwarded := incoming
	forwarded.DstPort = intPtr(8443)
	for name, test := range map[string]struct {
		req  traffic.Request
		want []string
	}{
		"blocked by a rule":                   {to("198.51.100.7", 443), []string{"rules add_rule accept " + client + " rul_block_tcp_https"}},
		"blocked by no rule":                  {to("1.1.1.1", 80), []string{"rules add_rule accept " + client}},
		"allowed by a rule":                   {to("1.1.1.1", 443), []string{"rules add_rule drop " + client + " rul_lan_out"}},
		"to the firewall, blocked by no rule": {to("192.168.1.1", 9999), nil},
		"incoming on WAN":                     {incoming, nil},
		"forwarded on WAN":                    {forwarded, nil},
		"a fixed rule decides, before any":    {to("192.168.1.1", 22), nil},
		"the live configuration":              {live, nil},
	} {
		if got := says(sim(t, baseConfig(), test.req).Changes); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

func TestChangesOfIPLists(t *testing.T) {
	bad := netip.MustParseAddr("1.1.1.1")
	listed := map[netip.Addr]pfblockerng.ListedAddress{bad: {Address: bad, Sets: []pfblockerng.ListedSet{{Table: "pfB_BadIPs_v4", State: pfblockerng.SetHeld, Entry: "1.1.1.1/32"}}}}
	exempt := pfblockerng.Change{Layer: pfblockerng.ChangeIP, Code: pfblockerng.ChangeAdd, Action: pfblockerng.ChangeExempt, Group: "Free", Entry: "1.1.1.1"}
	remove := pfblockerng.Change{Layer: pfblockerng.ChangeIP, Code: pfblockerng.ChangeRemove, List: "fed_1", Group: "BadIPs", Entry: "1.1.1.0/24"}
	deny := pfblockerng.Change{Layer: pfblockerng.ChangeIP, Code: pfblockerng.ChangeAdd, Action: pfblockerng.ChangeDeny, List: "fed_1", Group: "BadIPs", Entry: "8.8.8.8"}
	differs := denying("listsFirst")
	differs["pfblockerng"].(map[string]any)["ipLists"].([]any)[1].(map[string]any)["name"] = "Other"
	for name, test := range map[string]struct {
		place       string
		destination string
		port        int
		core        *fakeCore
		live        map[string]any
		want        []string
	}{
		"blocked by a feed":         {"listsFirst", "1.1.1.1", 443, &fakeCore{listed: listed, changes: []pfblockerng.Change{exempt}}, nil, []string{"ip add_entry exempt 1.1.1.1 ipl_free"}},
		"blocked by a Custom List":  {"listsFirst", "1.1.1.1", 443, &fakeCore{listed: listed, changes: []pfblockerng.Change{remove}}, nil, []string{"ip remove_entry  1.1.1.0/24 pfblockerng.ipFeeds/fed_1 ipl_bad"}},
		"a rule would block it too": {"listsFirst", "1.1.1.1", 80, &fakeCore{listed: listed, changes: []pfblockerng.Change{exempt}}, nil, nil},
		"allowed":                   {"listsFirst", "8.8.8.8", 443, &fakeCore{changes: []pfblockerng.Change{deny}}, nil, []string{"rules add_rule drop " + client + " rul_lan_out", "ip add_entry deny 8.8.8.8 pfblockerng.ipFeeds/fed_1 ipl_bad"}},
		"allowed by a rule that comes before the lists": {"ownFirst", "8.8.8.8", 443, &fakeCore{changes: []pfblockerng.Change{deny}}, nil, []string{"rules add_rule drop " + client + " rul_lan_out"}},
		"Core does not say":                             {"listsFirst", "1.1.1.1", 443, &fakeCore{listed: listed, changesErr: errors.New("down")}, nil, nil},
		"Core has other settings":                       {"listsFirst", "1.1.1.1", 443, &fakeCore{listed: listed, changes: []pfblockerng.Change{exempt}}, differs, nil},
	} {
		cfg := denying(test.place)
		live := test.live
		if live == nil {
			live = cfg
		}
		got := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: client, Destination: test.destination, DstPort: &test.port},
			func(in *traffic.Input) {
				in.Core, in.LiveDeclaration = test.core, mustJSON(t, live)
				if test.live == nil {
					in.ComparePfbSets = unchanged("pfB_BadIPs_v4")
				}
			})
		if !slices.Equal(says(got.Changes), test.want) {
			t.Errorf("%s (%s): %q, want %q", name, got.VerdictCode, says(got.Changes), test.want)
		}
	}
}

func TestExemptAdviceKeepsUnknownCombinedDeny(t *testing.T) {
	cfg := denying("listsFirst")
	pfb := cfg["pfblockerng"].(map[string]any)
	pfb["ipSettings"].(map[string]any)["combined"] = []string{"deny"}
	pfb["ipLists"] = append(pfb["ipLists"].([]any), map[string]any{
		"id": "ipl_typed", "name": "Typed", "enabled": true, "family": "ipv4", "action": "alias", "contents": "deny",
		"entries": []any{map[string]any{"kind": "feed", "ref": "fed_typed", "enabled": true}},
	})
	pfb["ipFeeds"] = append(pfb["ipFeeds"].([]any), map[string]any{
		"id": "fed_typed", "name": "My addresses", "kind": "custom", "family": "ipv4", "text": "1.1.1.1",
	})
	cfg["rules"] = append([]any{map[string]any{
		"id": "rul_combined", "name": "Block listed destinations", "enabled": true, "action": "drop",
		"to": map[string]any{"addresses": []string{"combined:deny"}},
	}}, cfg["rules"].([]any)...)
	address := netip.MustParseAddr("1.1.1.1")
	const group, combined = "pfB_BadIPs_v4", "pfB_Deny_Aggregated_v4"
	core := &fakeCore{
		listed: map[netip.Addr]pfblockerng.ListedAddress{address: {Sets: []pfblockerng.ListedSet{
			{Table: group, State: pfblockerng.SetHeld}, {Table: "pfB_Typed_v4", State: pfblockerng.SetHeld}, {Table: combined, State: pfblockerng.SetHeld},
		}}},
		changes: []pfblockerng.Change{{Layer: pfblockerng.ChangeIP, Code: pfblockerng.ChangeAdd, Action: pfblockerng.ChangeExempt, Group: "Free", Entry: address.String()}},
	}
	got := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: client, Destination: address.String(), DstPort: intPtr(443)}, func(in *traffic.Input) {
		in.Core, in.LiveDeclaration = core, in.Declaration
		in.ComparePfbSets = unchanged(group, combined)
	})
	if got.DecidedBy == nil || got.DecidedBy.ID != "ipl_bad" || len(got.Changes) != 0 {
		t.Fatalf("typed membership in combined Deny should prevent Exempt advice: %+v, advice %v", got.DecidedBy, says(got.Changes))
	}
}

func TestExemptAdviceKeepsNarrowedDeny(t *testing.T) {
	cfg := denying("listsFirst")
	pfb := cfg["pfblockerng"].(map[string]any)
	pfb["ipLists"] = append(pfb["ipLists"].([]any), map[string]any{
		"id": "ipl_typed", "name": "Typed", "enabled": true, "family": "ipv4", "action": "deny",
		"outbound": map[string]any{"ports": []string{"tcp/443"}},
		"entries":  []any{map[string]any{"kind": "feed", "ref": "fed_typed", "enabled": true}},
	})
	pfb["ipFeeds"] = append(pfb["ipFeeds"].([]any), map[string]any{
		"id": "fed_typed", "name": "My addresses", "kind": "custom", "family": "ipv4", "text": "1.1.1.1",
	})
	address := netip.MustParseAddr("1.1.1.1")
	const group, typed = "pfB_BadIPs_v4", "pfB_Typed_v4"
	core := &fakeCore{
		listed: map[netip.Addr]pfblockerng.ListedAddress{address: {Sets: []pfblockerng.ListedSet{
			{Table: group, State: pfblockerng.SetHeld}, {Table: typed, State: pfblockerng.SetHeld},
		}}},
		changes: []pfblockerng.Change{{Layer: pfblockerng.ChangeIP, Code: pfblockerng.ChangeAdd, Action: pfblockerng.ChangeExempt, Group: "Free", Entry: address.String()}},
	}
	got := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: client, Destination: address.String(), DstPort: intPtr(443)}, func(in *traffic.Input) {
		in.Core, in.LiveDeclaration = core, in.Declaration
		in.ComparePfbSets = unchanged(group, typed)
	})
	if got.DecidedBy == nil || got.DecidedBy.ID != "ipl_bad" || len(got.Changes) != 0 {
		t.Fatalf("typed membership in a narrowed Deny group should prevent Exempt advice: %+v, advice %v", got.DecidedBy, says(got.Changes))
	}
}

func TestChangesOfDomains(t *testing.T) {
	cfg := denying("listsFirst")
	cfg["dns"] = map[string]any{"segments": []string{"seg_lan"}}
	section := cfg["pfblockerng"].(map[string]any)
	section["dnsFeeds"] = []any{map[string]any{"id": "fed_2", "name": "Mine", "kind": "custom", "content": "domains", "text": "a.example"}}
	section["dnsLists"] = []any{map[string]any{"id": "dnl_1", "name": "Kids", "enabled": true, "entries": []any{map[string]any{"kind": "feed", "ref": "fed_2", "enabled": true, "action": "permit"}}}}
	section["policies"] = []any{map[string]any{"id": "pol_1", "name": "School", "enabled": true}}
	bad, good, closed := netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("198.51.100.7")
	permit := pfblockerng.Change{Layer: pfblockerng.ChangeDNS, Code: pfblockerng.ChangeAdd, Action: pfblockerng.ChangePermit, List: "fed_2", Group: "Kids", Entry: "ads.example", Policies: []string{"pol_1"}}
	off := pfblockerng.Change{Layer: pfblockerng.ChangeDNS, Code: pfblockerng.ChangeTurnOff, Policy: "pol_1", Feature: "safeSearch", Policies: []string{"pol_1"}}
	exempt := pfblockerng.Change{Layer: pfblockerng.ChangeIP, Code: pfblockerng.ChangeAdd, Action: pfblockerng.ChangeExempt, Entry: "1.1.1.1"}
	const permits, exempts = "dns add_entry permit ads.example pfblockerng.dnsFeeds/fed_2 dnl_1 for School", "ip add_entry exempt 1.1.1.1"
	for name, test := range map[string]struct {
		blocked   bool
		addresses []netip.Addr
		changes   []pfblockerng.Change
		want      []string
	}{
		"blocked":                       {true, []netip.Addr{good}, []pfblockerng.Change{permit}, []string{permits}},
		"blocked, address not told":     {true, nil, []pfblockerng.Change{permit}, []string{permits}},
		"blocked by a setting":          {true, []netip.Addr{good}, []pfblockerng.Change{off}, []string{"dns turn_off  safeSearch pol_1 for School"}},
		"blocked there and by a list":   {true, []netip.Addr{bad}, []pfblockerng.Change{permit, exempt}, []string{permits, exempts}},
		"the list has no change":        {true, []netip.Addr{bad}, []pfblockerng.Change{permit}, nil},
		"the name has no change":        {true, []netip.Addr{bad}, []pfblockerng.Change{exempt}, nil},
		"blocked there and by a rule":   {true, []netip.Addr{closed}, []pfblockerng.Change{permit}, []string{permits, "rules add_rule accept " + client + " rul_block_tcp_https"}},
		"only its address is blocked":   {false, []netip.Addr{bad}, []pfblockerng.Change{exempt}, []string{exempts}},
		"allowed":                       {false, []netip.Addr{good}, []pfblockerng.Change{permit}, []string{permits}},
		"its addresses end differently": {false, []netip.Addr{good, bad}, []pfblockerng.Change{exempt}, nil},
	} {
		core := &fakeCore{
			listed:     map[netip.Addr]pfblockerng.ListedAddress{bad: {Address: bad, Sets: []pfblockerng.ListedSet{{Table: "pfB_BadIPs_v4", State: pfblockerng.SetHeld}}}},
			changesErr: errors.New("a domain's are in its answer"),
			dnsResult:  pfblockerng.DNSSimulateResult{Target: "ads.example", Qtype: "A", Blocked: test.blocked, Addresses: test.addresses, AddressesKnown: true, Changes: test.changes},
		}
		port := 443
		got := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: client, Destination: "ads.example", DstPort: &port, ResolveUpstream: true},
			func(in *traffic.Input) {
				in.Core, in.LiveDeclaration = core, mustJSON(t, cfg)
				in.ComparePfbSets = unchanged("pfB_BadIPs_v4")
			})
		if !reflect.DeepEqual(says(got.Changes), test.want) {
			t.Errorf("%s (%s): %q, want %q", name, got.VerdictCode, says(got.Changes), test.want)
		}
	}
	live := mustJSON(t, cfg)
	delete(cfg, "dns")
	core := &fakeCore{dnsResult: pfblockerng.DNSSimulateResult{Blocked: true, Changes: []pfblockerng.Change{permit}}}
	got := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: client, Destination: "ads.example", DstPort: intPtr(443)}, func(in *traffic.Input) {
		in.Core, in.LiveDeclaration = core, live
	})
	if len(got.Changes) != 0 {
		t.Fatalf("off in the saved DNS configuration: %v", got.Changes)
	}
}
