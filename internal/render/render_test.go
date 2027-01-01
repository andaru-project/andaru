package render

import (
	"crypto/x509"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/secret"
)

//go:embed testdata
var testdata embed.FS

var update = flag.Bool("update", false, "rewrite golden files")

var allFacts = host.RealizerFacts{PPPDaemon: true, PPPoEPlugin: true, PPPDevice: true, ResolvedInCharge: true, NftTool: true, KeaTool: true, Kea6Tool: true, UnboundTool: true, MiniupnpdTool: true, KeaHooks: "/usr/lib64/kea/hooks"}

type observed struct{ Name, Kind, MAC string }

func links(rows ...observed) []host.LinkStatus {
	out := make([]host.LinkStatus, len(rows))
	for i, row := range rows {
		out[i] = host.LinkStatus{IfIndex: i + 2, Name: row.Name, LinkType: "ether", Kind: row.Kind, LinkAddress: row.MAC, PermanentAddress: row.MAC}
	}
	return out
}

func fixture(t *testing.T, name string) Input {
	t.Helper()
	declaration, err := testdata.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := testdata.ReadFile("testdata/" + name + ".links.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []observed
	if err = json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	return Input{Declaration: declaration, Links: links(rows...), Facts: allFacts, Secrets: map[string]secret.SecretValue{"WAN_PASSWORD": "kpn", "WG0_KEY": "ERERERERERERERERERERERERERERERERERERERERERE=", "WG1_KEY": "EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI=", "WG2_KEY": "ExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExM=", "WG0_LAPTOP_PSK": "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ=",
		"IPSEC_SITE_A_PSK": "site-a \"secret\" }", "IPSEC_ALICE": "alice-pw", "IPSEC_BOB": "bob-pw",
		"OVPN_HQ": "hq-pw", "pki_tck_1": "-----BEGIN OpenVPN tls-crypt-v2 server key-----\nVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENL\nVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVENL\nVENLVENLVENLVENLVENLVENLVENLVENLVENLVENLVEM=\n-----END OpenVPN tls-crypt-v2 server key-----\n"},
		CertificateKeys: map[string]secret.SecretValue{"crt_00000001-0000-4000-8000-000000000001": "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----\n"}}
}

func render(t *testing.T, in Input) Result {
	t.Helper()
	result, err := Network(in)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// golden is everything a reviewer must read: real file bodies, resolutions and findings.
func golden(result Result) string {
	var b strings.Builder
	for _, f := range result.Files {
		owner := ""
		if f.Owner != "" {
			owner = " owner=" + f.Owner
		}
		fmt.Fprintf(&b, "### %s %s%s secret=%v sources=%s\n", f.Path, f.Mode, owner, f.Secret, strings.Join(f.Sources, ","))
		if f.Path == pfblockerng.SettingsFile { // long, and internal/pfblockerng has it in a golden file of its own
			continue
		}
		fmt.Fprintf(&b, "%s\n", f.Real())
		if f.Secret {
			fmt.Fprintf(&b, "### %s (as shown)\n%s\n", f.Path, f.Content)
		}
	}
	for _, r := range result.Resolved {
		fmt.Fprintf(&b, "### resolved %s -> %s\n", r.Link, r.Interface)
	}
	for _, f := range result.Findings {
		fmt.Fprintf(&b, "### %s %s %q %s\n", f.Severity, f.Code, f.Path, f.Message)
	}
	fmt.Fprintf(&b, "### realizable=%v\n", result.Realizable)
	return b.String()
}

func TestNetworkGolden(t *testing.T) {
	names, err := fs.Glob(testdata, "testdata/*.links.json")
	if err != nil || len(names) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, path := range names {
		name := strings.TrimSuffix(filepath.Base(path), ".links.json")
		t.Run(name, func(t *testing.T) {
			got := golden(render(t, fixture(t, name)))
			file := filepath.Join("testdata", name+".golden")
			if *update {
				if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := testdata.ReadFile("testdata/" + name + ".golden")
			if err != nil || got != string(want) {
				t.Fatalf("golden mismatch (%v); run go test -update and review the diff.\n%s", err, got)
			}
		})
	}
}

func change(t *testing.T, in Input, edit func(d map[string]any)) Input {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(in.Declaration, &d); err != nil {
		t.Fatal(err)
	}
	edit(d)
	in.Declaration, _ = json.Marshal(d)
	return in
}
func item(d map[string]any, collection string, i int) map[string]any {
	return d[collection].([]any)[i].(map[string]any)
}

func TestNetworkIsDeterministic(t *testing.T) {
	for _, name := range []string{"ethernet-uplink", "bridge", "bond"} {
		in := fixture(t, name)
		bodies := func(r Result) (out []string) {
			for _, f := range r.Files {
				out = append(out, f.Path+"\n"+f.Real())
			}
			for _, f := range r.Findings {
				out = append(out, f.Severity+f.Code+f.Message)
			}
			slices.Sort(out)
			return
		}
		first := render(t, in)
		again, _ := json.Marshal(render(t, in))
		if once, _ := json.Marshal(first); string(once) != string(again) {
			t.Fatal("same input rendered differently")
		}
		for range 20 {
			shuffled := change(t, in, func(d map[string]any) {
				for _, key := range []string{"links", "segments", "zones"} {
					list := d[key].([]any)
					rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
				}
			})
			if got := bodies(render(t, shuffled)); !slices.Equal(got, bodies(first)) {
				t.Fatalf("%s: declaration order changed the output", name)
			}
		}
	}
}

func TestResolveIgnoresVirtualLinksSharingTheMAC(t *testing.T) {
	in := fixture(t, "ethernet-uplink")
	in.Links = append(in.Links, links(observed{"vl6", "vlan", "52:54:00:aa:bb:01"}, observed{"br0", "bridge", "52:54:00:aa:bb:01"})...)
	result := render(t, in)
	if len(result.Findings) != 0 || result.Resolved[0].Interface != "ens18" {
		t.Fatalf("a VLAN and bridge inheriting the NIC's MAC confused resolution: %+v %+v", result.Findings, result.Resolved)
	}
}

func hasFinding(r Result, severity, code, path string) bool {
	return slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Severity == severity && f.Code == code && f.Path == path })
}
func hasFile(r Result, suffix string) bool {
	return slices.ContainsFunc(r.Files, func(f File) bool { return strings.HasSuffix(f.Path, suffix) })
}

func TestFindings(t *testing.T) {
	base := fixture(t, "bridge")
	cases := []struct {
		name, severity, code, path string
		in                         func() Input
	}{
		{"missing NIC", "error", "HARDWARE_MISSING", "/links/0/permanentMac", func() Input { in := base; in.Links = in.Links[1:]; return in }},
		{"two NICs with one MAC", "error", "HARDWARE_AMBIGUOUS", "/links/0/permanentMac", func() Input {
			in := base
			in.Links = append(slices.Clone(in.Links), links(observed{"ens20", "", "52:54:00:aa:bb:01"})...)
			return in
		}},
		{"foreign interface holds the derived name", "error", "NAME_COLLISION", "/links/3", func() Input {
			in := base
			in.Links = append(slices.Clone(in.Links), links(observed{"br000000040000", "dummy", "02:00:00:00:00:09"})...)
			return in
		}},
		{"foreign file", "error", "FOREIGN_CONFIGURATION", "", func() Input {
			in := base
			in.Facts.ForeignFiles = []string{"/run/systemd/network/10-netplan-eth0.network"}
			return in
		}},
		{"VLAN on a missing NIC", "warning", "DEPENDENCY_UNAVAILABLE", "/links/2/parent", func() Input { in := base; in.Links = in.Links[:1]; return in }},
		{"bridge member missing", "warning", "DEPENDENCY_UNAVAILABLE", "/links/3/members/0", func() Input { in := base; in.Links = in.Links[1:]; return in }},
		{"segment on a disabled link", "warning", "DEPENDENCY_UNAVAILABLE", "/segments/0/link", func() Input { return fixture(t, "disabled") }},
		{"delegation from an unavailable uplink", "warning", "DEPENDENCY_UNAVAILABLE", "/segments/1/addressing/ipv6/from", func() Input {
			in := fixture(t, "ethernet-uplink")
			in.Links = in.Links[1:]
			return in
		}},
		{"RA on a /56", "warning", "RA_PREFIX_UNSUPPORTED", "/segments/0/addressing/ipv6/ra", func() Input {
			return change(t, base, func(d map[string]any) {
				item(d, "segments", 0)["addressing"].(map[string]any)["ipv6"].(map[string]any)["addresses"] = []any{"2001:db8::1/56"}
			})
		}},
		{"RA on an uplink", "warning", "RA_PREFIX_UNSUPPORTED", "/segments/0/addressing/ipv6/ra", func() Input {
			return change(t, fixture(t, "bond"), func(d map[string]any) {
				item(d, "segments", 0)["addressing"].(map[string]any)["ipv6"].(map[string]any)["ra"] = map[string]any{"enabled": true, "managed": false, "otherInfo": false}
			})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := render(t, tc.in())
			if !hasFinding(result, tc.severity, tc.code, tc.path) || (tc.severity == "error" && result.Realizable) {
				t.Fatalf("want %s %s at %q; realizable=%v findings=%+v", tc.severity, tc.code, tc.path, result.Realizable, result.Findings)
			}
		})
	}
	own := base
	own.Links = append(slices.Clone(own.Links), links(observed{"br000000040000", "bridge", "02:00:00:00:00:09"})...)
	if result := render(t, own); len(result.Findings) != 0 {
		t.Fatalf("Andaru's own bridge from an earlier apply was treated as a collision: %+v", result.Findings)
	}
}

func TestMissingMemberKeepsMaster(t *testing.T) {
	in := fixture(t, "bond")
	in.Links = in.Links[:1]
	result := render(t, in)
	if !hasFile(result, "bo000000030000.netdev") || !hasFile(result, "ens18.network") || hasFile(result, "ens19.network") {
		t.Fatalf("one dead member took the bond down: %s", golden(result))
	}
	if !hasFinding(result, "warning", "DEPENDENCY_UNAVAILABLE", "/links/2/members/1") {
		t.Fatalf("missing member not reported: %+v", result.Findings)
	}
}

func TestUnrelatedLinksRenderWhenOneNICIsMissing(t *testing.T) {
	in := fixture(t, "ethernet-uplink")
	in.Links = in.Links[:1]
	result := render(t, in)
	if !hasFile(result, "ens18.network") || result.Realizable {
		t.Fatalf("WAN must still render while the LAN NIC is missing: %s", golden(result))
	}
}

func TestUserTextNeverRendered(t *testing.T) {
	in := change(t, fixture(t, "bridge"), func(d map[string]any) {
		for _, key := range []string{"links", "segments", "zones"} {
			for i := range d[key].([]any) {
				item(d, key, i)["name"] = fmt.Sprintf("X]\n[Network]\nDHCP=yes %d", i)
				item(d, key, i)["description"] = "X]\n[Network]\nDHCP=yes"
			}
		}
	})
	for _, f := range render(t, in).Files {
		if strings.Contains(f.Real(), "X]") || strings.Contains(f.Path, "X]") {
			t.Fatalf("user text reached %s", f.Path)
		}
	}
}

func TestEmptyDeclaration(t *testing.T) {
	result := render(t, Input{Declaration: []byte(`{"schemaVersion":1,"links":[],"segments":[],"zones":[]}`)})
	body, _ := json.Marshal(result)
	// Only the catch-all: every generation keeps unclassified links down.
	if string(body) != `{"realizable":true,"resolved":[],"files":[{"path":"/run/systemd/network/51-andaru-unclassified.network","mode":"0644","secret":false,"content":"[Match]\nName=en*\n\n[Link]\nActivationPolicy=down\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\nIPv6AcceptRA=no\n","sources":[]}],"findings":[]}` {
		t.Fatalf("empty declaration: %s", body)
	}
	if _, err := Network(Input{Declaration: []byte(`{`)}); err == nil {
		t.Fatal("undecodable declaration rendered")
	}
}

func TestUpstreamOffersIgnoredOnSLAAC(t *testing.T) {
	// A router advertisement with the managed flag starts DHCPv6 even on a SLAAC segment.
	network := fileEnding(t, render(t, fixture(t, "bond")), "bo000000030000.network").Content
	if !strings.Contains(network, "[DHCPv6]\nUseDNS=yes\nUseNTP=no\nUseHostname=no\nUseDomains=no\n") || strings.Contains(network, "WithoutRA") {
		t.Fatalf("SLAAC uplink would adopt provider NTP/hostname through RA-triggered DHCPv6:\n%s", network)
	}
}

func TestHostKeepsOfferedDNS(t *testing.T) {
	for _, f := range render(t, fixture(t, "ethernet-uplink")).Files {
		if strings.Contains(f.Content, "UseDNS=no") {
			t.Fatalf("%s would leave the host without a resolver:\n%s", f.Path, f.Content)
		}
		for _, name := range []string{"DHCPv4", "DHCPv6", "IPv6AcceptRA"} {
			_, body, found := strings.Cut(f.Content, "["+name+"]\n")
			if !found {
				continue
			}
			body, _, _ = strings.Cut(body, "\n[")
			if !strings.Contains(body, "UseDNS=yes\n") || !strings.Contains(body, "UseDomains=no") {
				t.Fatalf("%s [%s] must keep offered DNS and ignore domains:\n%s", f.Path, name, body)
			}
			if name != "IPv6AcceptRA" && (!strings.Contains(body, "UseNTP=no") || !strings.Contains(body, "UseHostname=no")) {
				t.Fatalf("%s [%s] adopts NTP or hostname:\n%s", f.Path, name, body)
			}
		}
	}
}

func TestOutputOrderIsCanonical(t *testing.T) {
	in := change(t, fixture(t, "pppoe-1492"), func(d map[string]any) {
		slices.Reverse(d["links"].([]any))
		v := item(d, "segments", 1)["addressing"].(map[string]any)
		v["ipv4"] = map[string]any{"mode": "static", "addresses": []any{"192.0.2.9/24", "192.0.2.1/24"}}
		v["ipv6"] = map[string]any{"mode": "static", "addresses": []any{"2001:db8:0:9::1/64", "2001:db8:0:1::1/64"}, "ra": map[string]any{"enabled": true, "managed": false, "otherInfo": false}}
	})
	in.Links = append(in.Links, links(observed{"ens19", "", "52:54:00:aa:bb:02"})...)
	in.Facts.ForeignFiles = []string{"/etc/systemd/network/b.network", "/etc/systemd/network/a.network"}
	in = change(t, in, func(d map[string]any) {
		d["links"] = append(d["links"].([]any),
			map[string]any{"id": "lnk_00000009-0000-4000-8000-000000000009", "name": "gone", "kind": "ethernet", "mtu": 1500, "enabled": true, "permanentMac": "52:54:00:aa:bb:99"},
			map[string]any{"id": "lnk_00000000-0000-4000-8000-000000000000", "name": "spare", "kind": "ethernet", "mtu": 1500, "enabled": true, "permanentMac": "52:54:00:aa:bb:02"})
	})
	result := render(t, in)
	parent := fileEnding(t, result, "ens18.network").Content
	bridge := fileEnding(t, result, "br000000050000.network").Content
	for content, ordered := range map[string][]string{
		parent: {"VLAN=vlc31dd781eea4", "VLAN=vlc4829344dc28"},
		// A segment's addresses keep the order given, the first being the primary one.
		bridge: {"Address=192.0.2.9/24", "Address=192.0.2.1/24", "Address=2001:db8:0:9::1/64", "Address=2001:db8:0:1::1/64", "Prefix=2001:db8:0:1::/64", "Prefix=2001:db8:0:9::/64"},
	} {
		last := -1
		for _, line := range ordered {
			at := strings.Index(content, line+"\n")
			if at <= last {
				t.Fatalf("%q out of order in:\n%s", line, content)
			}
			last = at
		}
	}
	if len(result.Resolved) != 2 || result.Resolved[0].Interface != "ens19" || result.Resolved[1].Interface != "ens18" {
		t.Fatalf("resolutions not ordered by link ID: %+v", result.Resolved)
	}
	if len(result.Findings) != 3 || result.Findings[0].Message >= result.Findings[1].Message || result.Findings[1].Path != "" || result.Findings[2].Code != "HARDWARE_MISSING" {
		t.Fatalf("findings not ordered by path, code, message: %+v", result.Findings)
	}
}

func TestDeclaredLinksDerivingOneNameCollide(t *testing.T) {
	in := change(t, fixture(t, "bridge"), func(d map[string]any) {
		d["links"] = append(d["links"].([]any), map[string]any{"id": "lnk_00000004-0000-4000-9000-000000000009", "name": "twin", "kind": "bridge", "mtu": 1500, "enabled": true, "members": []any{}})
	})
	result := render(t, in)
	if !hasFinding(result, "error", "NAME_COLLISION", "/links/3") || !hasFinding(result, "error", "NAME_COLLISION", "/links/4") || hasFile(result, "br000000040000.netdev") {
		t.Fatalf("two links deriving br000000040000 must both be refused: %s", golden(result))
	}
}

// Nothing changes an existing VLAN device's tag or parent, so a VLAN with another tag, parent or parent port is
// another device, and so is what is stacked on it (#614). Anything else about it keeps the device. web/src/zones.test.ts
// holds the same names.
func TestAVLANsNameFollowsItsTagAndParent(t *testing.T) {
	const port, other, bridge = "lnk_11111111-1111-4111-8111-111111111111", "lnk_55555555-5555-4555-8555-555555555555", "lnk_33333333-3333-4333-8333-333333333333"
	const a, b, inner = "lnk_22222222-2222-4222-8222-222222222222", "lnk_44444444-4444-4444-8444-444444444444", "lnk_66666666-6666-4666-8666-666666666666"
	names := func(edit func(map[string]*NamedLink)) map[string]string {
		links := map[string]*NamedLink{}
		var out []NamedLink
		for _, l := range []NamedLink{{ID: port, Kind: "ethernet", PermanentMAC: "52:54:00:AA:BB:01"}, {ID: other, Kind: "ethernet", PermanentMAC: "52:54:00:aa:bb:02"}, {ID: bridge, Kind: "bridge"},
			{ID: a, Kind: "vlan", Parent: port, VLANID: new(10)}, {ID: b, Kind: "vlan", Parent: port, VLANID: new(20)}, {ID: inner, Kind: "vlan", Parent: a, VLANID: new(30)}} {
			links[l.ID] = &l
		}
		edit(links)
		for _, l := range links {
			out = append(out, *l)
		}
		return KernelNames(out)
	}
	base := names(func(map[string]*NamedLink) {})
	if want := map[string]string{a: "vl98d497fa57f3", b: "vl54084b672103", inner: "vl71f3215f2463", bridge: "br333333333333"}; !maps.Equal(base, want) {
		t.Fatalf("names %v, want %v", base, want)
	}
	for name, c := range map[string]struct {
		edit    func(map[string]*NamedLink)
		changed []string
	}{
		"tag":                          {func(l map[string]*NamedLink) { l[a].VLANID = new(11) }, []string{a, inner}},
		"parent":                       {func(l map[string]*NamedLink) { l[a].Parent = other }, []string{a, inner}},
		"parent of another kind":       {func(l map[string]*NamedLink) { l[a].Parent = bridge }, []string{a, inner}},
		"another card behind the port": {func(l map[string]*NamedLink) { l[port].PermanentMAC = "52:54:00:aa:bb:03" }, []string{a, b, inner}},
		"swapped tags":                 {func(l map[string]*NamedLink) { l[a].VLANID, l[b].VLANID = l[b].VLANID, l[a].VLANID }, []string{a, b, inner}},
		"the MAC's case":               {func(l map[string]*NamedLink) { l[port].PermanentMAC = "52:54:00:aa:bb:01" }, nil},
	} {
		got := names(c.edit)
		seen := map[string]bool{}
		for id, was := range base {
			if changed := got[id] != was; changed != slices.Contains(c.changed, id) {
				t.Errorf("%s: %s was %s, is %s", name, id, was, got[id])
			}
			// Every device is new at once: none may take a name that one being replaced still holds.
			for old, was := range base {
				if old != id && got[id] == was {
					t.Errorf("%s: %s takes %s's name %s", name, id, old, was)
				}
			}
			if seen[got[id]] || len(got[id]) != 14 {
				t.Errorf("%s: name %q", name, got[id])
			}
			seen[got[id]] = true
		}
	}
}

// A fleet device's configuration is not validated here: VLANs that are each other's parent must not recurse for ever.
func TestACycleOfVLANParentsEnds(t *testing.T) {
	names := KernelNames([]NamedLink{{ID: "lnk_a", Kind: "vlan", Parent: "lnk_b"}, {ID: "lnk_b", Kind: "vlan", Parent: "lnk_a"}, {ID: "lnk_c", Kind: "vlan", Parent: "lnk_c"}})
	if len(names) != 3 {
		t.Fatalf("names %v", names)
	}
}

func TestLinkLocalAddressIsNotAnnounced(t *testing.T) {
	in := change(t, fixture(t, "bridge"), func(d map[string]any) {
		item(d, "segments", 0)["addressing"].(map[string]any)["ipv6"].(map[string]any)["addresses"] = []any{"fe80::1/64", "2001:db8:0:1::1/64"}
	})
	network := fileEnding(t, render(t, in), "br000000040000.network").Content
	if strings.Contains(network, "fe80::/64") || !strings.Contains(network, "Prefix=2001:db8:0:1::/64") || !strings.Contains(network, "Address=fe80::1/64") {
		t.Fatalf("a link-local prefix must not be advertised:\n%s", network)
	}
}

func TestDeclaredDNSReplacesOffered(t *testing.T) {
	result := render(t, fixture(t, "dhcp-dns"))
	declaring, other := fileEnding(t, result, "ens18.network").Content, fileEnding(t, result, "ens19.network").Content
	if !strings.Contains(declaring, "\nDNS=192.0.2.53\n") || strings.Contains(declaring, "\nDomains=") || strings.Contains(declaring, "UseDNS=yes") || strings.Count(declaring, "UseDNS=no") != 3 {
		t.Fatalf("declared servers must replace offered ones in every section:\n%s", declaring)
	}
	// A second uplink keeps contributing what its DHCP server offers.
	if strings.Contains(other, "DNS=192") || !strings.Contains(other, "UseDNS=yes") || strings.Contains(other, "UseDNS=no") {
		t.Fatalf("a segment without declared DNS changed:\n%s", other)
	}
}

func TestDNSOrderIsDeclared(t *testing.T) {
	network := fileEnding(t, render(t, fixture(t, "static-dns")), "ens18.network").Content
	want := "Address=192.0.2.10/24\nGateway=192.0.2.1\nDNS=192.0.2.53\nDNS=2001:db8::53\nDomains=b.example a.example\n"
	if !strings.Contains(network, want) {
		t.Fatalf("want, in this order:\n%s\ngot:\n%s", want, network)
	}
}

func TestDNSOnUnrealisableLink(t *testing.T) {
	in := fixture(t, "static-dns")
	in.Links = nil
	for _, f := range render(t, in).Files {
		if strings.Contains(f.Content, "DNS=") {
			t.Fatalf("%s names DNS servers for an interface that does not exist:\n%s", f.Path, f.Content)
		}
	}
}

func TestDNSNotAppliedFinding(t *testing.T) {
	in := fixture(t, "static-dns")
	in.Facts.ResolvedInCharge = false
	result := render(t, in)
	want := Finding{Severity: "warning", Code: "DNS_NOT_APPLIED", Path: "/segments/0/addressing/dns", Message: "This firewall's /etc/resolv.conf is not managed by systemd-resolved, so these servers are saved but not used.", Key: "render.segments.dnsNotApplied"}
	if !reflect.DeepEqual(result.Findings, []Finding{want}) || !result.Realizable {
		t.Fatalf("findings = %+v, realizable = %v", result.Findings, result.Realizable)
	}
	if got := render(t, fixture(t, "static-dns")).Findings; len(got) != 0 {
		t.Fatalf("resolved is in charge, yet: %+v", got)
	}
	in = fixture(t, "ethernet-uplink")
	in.Facts.ResolvedInCharge = false
	for _, f := range render(t, in).Findings {
		if f.Code == "DNS_NOT_APPLIED" {
			t.Fatal("a configuration that declares no DNS was warned about it")
		}
	}
}

func TestServiceToolsMissing(t *testing.T) {
	in := fixture(t, "services-recursive")
	in.Facts.KeaTool, in.Facts.UnboundTool = false, false
	got := render(t, in)
	paths := map[string]bool{}
	for _, f := range got.Findings {
		if f.Code == "TOOL_MISSING" {
			paths[f.Path] = true
		}
	}
	if !paths["/dhcp"] || !paths["/dns"] || got.Realizable {
		t.Fatalf("findings %+v", got.Findings)
	}
}

// A segment the DNS service does not serve, with no servers listed, hands out none and says so.
func TestDHCPWithoutDNS(t *testing.T) {
	in := fixture(t, "services-recursive")
	var d map[string]any
	_ = json.Unmarshal(in.Declaration, &d)
	delete(d, "dns")
	in.Declaration, _ = json.Marshal(d)
	got := render(t, in)
	if !slices.ContainsFunc(got.Findings, func(f Finding) bool { return f.Code == "DHCP_WITHOUT_DNS" && f.Path == "/dhcp/0/dnsServers" }) {
		t.Fatalf("findings %+v", got.Findings)
	}
	for _, f := range got.Files {
		if strings.Contains(f.Content, "domain-name-servers") || f.Path == unboundPath || f.Path == resolvedPath {
			t.Fatalf("%s rendered without the DNS service", f.Path)
		}
	}
}

// DNS is served on a segment's first address that is not link-local, which DHCP hands out, to the clients of both networks. A
// segment with link-local addresses only is refused.
func TestDNSAvoidsLinkLocal(t *testing.T) {
	const linkLocal, other = "169.254.7.1/24", "192.168.40.1/24"
	for name, c := range map[string]struct {
		addresses []any
		forward   bool
		on        string
		refused   bool
	}{
		"beside another":             {[]any{linkLocal, other}, false, "192.168.40.1", false},
		"beside another, forwarding": {[]any{linkLocal, other}, true, "192.168.40.1", false},
		"alone":                      {[]any{linkLocal}, false, "169.254.7.1", true},
		"alone, forwarding":          {[]any{linkLocal}, true, "169.254.7.1", true},
	} {
		t.Run(name, func(t *testing.T) {
			got := render(t, change(t, fixture(t, "services-recursive"), func(d map[string]any) {
				item(d, "segments", 1)["addressing"].(map[string]any)["ipv4"].(map[string]any)["addresses"] = c.addresses
				delete(item(d, "dhcp", 0), "ranges")
				if c.forward {
					forwards(d)
				}
			}))
			platform := []byte(fileContent(t, got, pfblockerng.PlatformFile))
			listen, err := pfblockerng.ListenAddresses(platform)
			if err != nil || !slices.Equal(listen, []netip.Addr{netip.MustParseAddr(c.on)}) {
				t.Errorf("listens on %v, %v", listen, err)
			}
			if s, err := pfblockerng.ReadFile([]byte(fileContent(t, got, pfblockerng.SettingsFile))); err != nil || !s.ServesDNS {
				t.Errorf("pfB-DNS is not on: %+v %v", s, err)
			}
			for _, address := range c.addresses {
				if network := netip.MustParsePrefix(address.(string)).Masked().String(); !strings.Contains(string(platform), network) {
					t.Errorf("clients of %s may not ask", network)
				}
			}
			if kea := strings.Join(strings.Fields(fileContent(t, got, keaPath)), " "); !strings.Contains(kea, `"data": "`+c.on+`", "name": "domain-name-servers"`) {
				t.Errorf("DHCP does not hand out %s: %s", c.on, kea)
			}
			i := slices.IndexFunc(got.Findings, func(f Finding) bool { return f.Severity == "error" })
			if (i >= 0) != c.refused || i >= 0 && (got.Findings[i].Path != "/dns/segments/0" || !strings.Contains(got.Findings[i].Message, "segment lan,")) {
				t.Errorf("findings %+v", got.Findings)
			}
		})
	}
}

// The address served instead of a link-local one is no upstream of the DNS service that has it.
func TestDNSUpstreamIsNotItself(t *testing.T) {
	for _, c := range []struct {
		protocol, upstream string
		refused            bool
	}{
		{"do53", "192.168.40.1", true},
		{"do53", "192.168.40.1:53", true},
		{"do53", "192.168.40.1:5353", false},
		{"do53", "192.168.40.2", false},
		{"dot", "192.168.40.1", false}, // on port 853, where pfB-DNS does not listen
		{"dot", "192.168.40.1:53", true},
		{"doh", "192.168.40.1", false},
		{"doq", "192.168.40.1", false},
	} {
		got := render(t, change(t, fixture(t, "services-recursive"), func(d map[string]any) {
			item(d, "segments", 1)["addressing"].(map[string]any)["ipv4"].(map[string]any)["addresses"] = []any{"169.254.7.1/24", "192.168.40.1/24"}
			delete(item(d, "dhcp", 0), "ranges")
			forwards(d)
			d["dns"].(map[string]any)["upstreams"] = []any{map[string]any{"address": "192.0.2.53", "protocol": c.protocol, "tlsName": "dns.example"}, map[string]any{"address": c.upstream, "protocol": c.protocol, "tlsName": "dns.example"}}
		}))
		i := slices.IndexFunc(got.Findings, func(f Finding) bool { return f.Severity == "error" })
		if (i >= 0) != c.refused || i >= 0 && got.Findings[i].Path != "/dns/upstreams/1/address" {
			t.Errorf("%s %s: %+v", c.protocol, c.upstream, got.Findings)
		}
	}
}

// Without systemd-resolved in charge the host does not use the DNS service, though the LAN does.
func TestDNSServiceNotUsedByTheHost(t *testing.T) {
	in := fixture(t, "services-recursive")
	in.Facts.ResolvedInCharge = false
	got := render(t, in)
	if !slices.ContainsFunc(got.Findings, func(f Finding) bool { return f.Code == "DNS_NOT_APPLIED" && f.Path == "/dns" }) || !got.Realizable {
		t.Fatalf("findings %+v", got.Findings)
	}
}

// Two segments whose IDs hash alike still get distinct Kea subnet IDs.
func TestSubnetIDsStayDistinct(t *testing.T) {
	a, b := "seg_1681ba3f-6834-46cf-ab68-f2709e115554", "seg_dbdfc312-6c0d-4cb5-b245-ee0545ab1415"
	if subnetID(a, nil) != subnetID(b, nil) {
		t.Skip("the pair no longer collides")
	}
	used := map[uint32]bool{subnetID(a, nil): true}
	if subnetID(b, used) == subnetID(a, nil) {
		t.Fatal("colliding segments share a subnet ID")
	}
}

// A static lease's name is published only by a DNS service that serves its segment.
func TestStaticLeaseNameNeedsTheDNSService(t *testing.T) {
	in := fixture(t, "services-static-leases")
	if got := fileContent(t, render(t, in), pfblockerng.PlatformFile); !strings.Contains(got, `"hostname": "nas"`) {
		t.Fatalf("served segment's name missing:\n%s", got)
	}
	var d map[string]any
	_ = json.Unmarshal(in.Declaration, &d)
	d["dns"].(map[string]any)["segments"] = []any{}
	in.Declaration, _ = json.Marshal(d)
	if got := fileContent(t, render(t, in), pfblockerng.PlatformFile); strings.Contains(got, `"hostname": "nas"`) {
		t.Fatalf("a segment the DNS service does not serve published a name:\n%s", got)
	}
}

// networkFile is the rendered .network body for an interface name.
func networkFile(t *testing.T, result Result, name string) string {
	t.Helper()
	for _, f := range result.Files {
		if f.Path == "/run/systemd/network/50-andaru-"+name+".network" {
			return f.Content
		}
	}
	t.Fatalf("no .network for %s: %s", name, golden(result))
	return ""
}

func lines(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, "\n"+w+"\n") {
			t.Fatalf("missing %q in:\n%s", w, body)
		}
	}
}

func TestIPv6LANRendering(t *testing.T) {
	result := render(t, fixture(t, "ipv6-lan"))
	wan := networkFile(t, result, "ens18")
	lines(t, wan, "UseAddress=no", "WithoutRA=solicit", "SendRelease=no", "PrefixDelegationHint=::/56", "DUIDType=3", "DUIDRawData=00:01:52:54:00:aa:bb:01", "DHCPv6Client=always")
	lan := networkFile(t, result, "ens19")
	lines(t, lan, "Address=fd00:a5d:1::1/64", "UplinkInterface=ens18", "SubnetId=0x0", "Assign=yes", "Announce=yes", "IPv6SendRA=yes", "RouterPreference=high", "RouterLifetimeSec=1800", "Managed=no", "OtherInformation=no", "Prefix=fd00:a5d:1::/64")
	if strings.Contains(lan, "LifetimeSec=86400") {
		t.Fatalf("the upstream lease sets delegated lifetimes:\n%s", lan)
	}
	lab := networkFile(t, result, "ens20")
	lines(t, lab, "RouterLifetimeSec=0", "[IPv6PREF64Prefix]", "Prefix=64:ff9b::/96")
	if strings.Contains(lab, "[IPv6Prefix]") {
		t.Fatalf("router mode announced a prefix:\n%s", lab)
	}
}

func TestRouterModeDoesNotAnnounceTheDelegatedPrefix(t *testing.T) {
	in := change(t, fixture(t, "ipv6-lan"), func(d map[string]any) {
		item(d, "segments", 1)["addressing"].(map[string]any)["ipv6"].(map[string]any)["ra"] = map[string]any{"mode": "router"}
	})
	lan := networkFile(t, render(t, in), "ens19")
	lines(t, lan, "Announce=no", "IPv6SendRA=yes")
	if strings.Contains(lan, "[IPv6Prefix]") {
		t.Fatalf("router mode announced the stable prefix:\n%s", lan)
	}
}

func TestAdvertisementFlags(t *testing.T) {
	for mode, want := range map[string][]string{
		"managed":   {"Managed=yes", "OtherInformation=no", "AddressAutoconfiguration=no"},
		"assisted":  {"Managed=yes", "OtherInformation=yes"},
		"stateless": {"Managed=no", "OtherInformation=yes"},
	} {
		in := change(t, fixture(t, "ipv6-lan"), func(d map[string]any) {
			item(d, "segments", 2)["addressing"].(map[string]any)["ipv6"].(map[string]any)["ra"] = map[string]any{"mode": mode}
		})
		lab := networkFile(t, render(t, in), "ens20")
		lines(t, lab, want...)
		if mode != "managed" && strings.Contains(lab, "AddressAutoconfiguration=no") {
			t.Fatalf("%s turned autoconfiguration off:\n%s", mode, lab)
		}
	}
}

func TestStaticPrefixLifetimes(t *testing.T) {
	ra := func(v map[string]any) Input {
		return change(t, fixture(t, "ipv6-lan"), func(d map[string]any) {
			item(d, "segments", 2)["addressing"].(map[string]any)["ipv6"].(map[string]any)["ra"] = v
		})
	}
	lines(t, networkFile(t, render(t, ra(map[string]any{"mode": "unmanaged"})), "ens20"), "ValidLifetimeSec=86400", "PreferredLifetimeSec=14400")
	lines(t, networkFile(t, render(t, ra(map[string]any{"mode": "unmanaged", "validLifetime": 600, "preferredLifetime": 300})), "ens20"), "ValidLifetimeSec=600", "PreferredLifetimeSec=300")
}

func TestWithoutRAOnPPPRendersOnce(t *testing.T) {
	in := change(t, fixture(t, "pppoe-1492"), func(d map[string]any) {
		for _, s := range d["segments"].([]any) {
			if v6 := s.(map[string]any)["addressing"].(map[string]any)["ipv6"].(map[string]any); v6["mode"] == "dhcp6" {
				v6["withoutRA"] = true
			}
		}
	})
	if n := strings.Count(golden(render(t, in)), "WithoutRA=solicit"); n != 1 {
		t.Fatalf("WithoutRA rendered %d times", n)
	}
}

func TestLegacyAdvertisementRenders(t *testing.T) {
	in := change(t, fixture(t, "ipv6-lan"), func(d map[string]any) {
		item(d, "segments", 2)["addressing"].(map[string]any)["ipv6"].(map[string]any)["ra"] = map[string]any{"enabled": true, "managed": false, "otherInfo": false}
	})
	lines(t, networkFile(t, render(t, in), "ens20"), "Managed=no", "OtherInformation=no", "Prefix=fd00:a5d:2::/64", "ValidLifetimeSec=86400")
}

func fileContent(t *testing.T, result Result, path string) string {
	t.Helper()
	for _, f := range result.Files {
		if f.Path == path {
			return f.Content
		}
	}
	t.Fatalf("no %s: %s", path, golden(result))
	return ""
}

// platform is what the platform document says of DNS.
type platform struct {
	Interfaces struct {
		Interfaces map[string]struct{ Addresses []string }
	}
	System struct {
		DomainLocal bool
		Servers     []pfblockerng.Upstream
	}
	ACLs struct {
		OpenListeners []string
		Rows          []struct{ Netblock string }
	}
}

func readPlatform(t *testing.T, result Result) platform {
	t.Helper()
	var d struct{ DNS platform }
	if err := json.Unmarshal([]byte(fileContent(t, result, pfblockerng.PlatformFile)), &d); err != nil {
		t.Fatal(err)
	}
	return d.DNS
}

// forwards has a declaration's DNS service forward.
func forwards(d map[string]any) {
	dns := d["dns"].(map[string]any)
	dns["mode"], dns["upstreams"] = "forward", []any{map[string]any{"address": "9.9.9.9", "protocol": "do53"}}
}

func TestDNSOverIPv6(t *testing.T) {
	result := render(t, fixture(t, "ipv6-lan"))
	if got := readPlatform(t, result).Interfaces.Interfaces["all"].Addresses; !slices.Contains(got, "fd00:a5d:1::1") || !slices.Contains(got, "fd00:a5d:2::1") {
		t.Errorf("DNS answers on %q", got)
	}
	lines(t, networkFile(t, result, "ens19"), "EmitDNS=yes", "DNS=fd00:a5d:1::1", "EmitDomains=yes", "Domains=home.arpa example.org")
}

func TestAdvertisedDNSOverride(t *testing.T) {
	ra := func(dns map[string]any) string {
		return networkFile(t, render(t, change(t, fixture(t, "ipv6-lan"), func(d map[string]any) {
			item(d, "segments", 1)["addressing"].(map[string]any)["ipv6"].(map[string]any)["ra"] = map[string]any{"mode": "unmanaged", "dns": dns}
		})), "ens19")
	}
	lines(t, ra(map[string]any{"servers": []any{}}), "EmitDNS=no", "EmitDomains=no")
	lines(t, ra(map[string]any{"servers": []any{"2001:db8::53"}, "searchDomains": []any{"example.net"}}), "DNS=2001:db8::53", "Domains=example.net")
}

func TestDelegatedWithoutStableAddressWarns(t *testing.T) {
	result := render(t, change(t, fixture(t, "ipv6-lan"), func(d map[string]any) {
		delete(item(d, "segments", 1)["addressing"].(map[string]any)["ipv6"].(map[string]any), "addresses")
	}))
	lan := networkFile(t, result, "ens19")
	lines(t, lan, "EmitDNS=no")
	if !slices.ContainsFunc(result.Findings, func(f Finding) bool {
		return f.Code == "RA_DNS_UNAVAILABLE" && f.Severity == "warning" && f.Path == "/segments/1/addressing/ipv6/addresses"
	}) {
		t.Fatalf("findings %+v", result.Findings)
	}
}

func TestMulticastListenerRule(t *testing.T) {
	lines(t, golden(render(t, fixture(t, "filter-two-zones"))), "\t\tip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept")
}

// A DHCPv6 WAN solicits even when the upstream advertisement asks only for information, or no prefix comes.
func TestDHCPv6WANSolicitsWithoutTheManagedFlag(t *testing.T) {
	in := change(t, fixture(t, "ipv6-lan"), func(d map[string]any) {
		delete(item(d, "segments", 0)["addressing"].(map[string]any)["ipv6"].(map[string]any), "withoutRA")
	})
	wan := networkFile(t, render(t, in), "ens18")
	lines(t, wan, "UseAddress=no", "DHCPv6Client=always")
	if strings.Contains(wan, "WithoutRA=") {
		t.Fatalf("withoutRA not declared:\n%s", wan)
	}
}

// A static IPv6 prefix is known, so the DNS service answers only it, as for IPv4; only a delegated one is open.
func TestStaticIPv6DNSAnswersItsSubnet(t *testing.T) {
	acls := readPlatform(t, render(t, fixture(t, "ipv6-lan"))).ACLs
	if got := acls.OpenListeners; !slices.Equal(got, []string{"fd00:a5d:1::1"}) {
		t.Errorf("pfB-DNS answers everyone on %q", got)
	}
	if !slices.ContainsFunc(acls.Rows, func(r struct{ Netblock string }) bool { return r.Netblock == "fd00:a5d:2::/64" }) {
		t.Errorf("the static subnet may not ask: %+v", acls.Rows)
	}
}

// Every static subnet is advertised, so clients numbered from any of them reach the advertised DNS server.
func TestStaticIPv6DNSAnswersEverySubnet(t *testing.T) {
	in := change(t, fixture(t, "ipv6-lan"), func(d map[string]any) {
		item(d, "segments", 2)["addressing"].(map[string]any)["ipv6"].(map[string]any)["addresses"] = []any{"fd00:a5d:2::1/64", "fd00:a5d:3::1/64"}
	})
	contains(t, fileContent(t, render(t, in), pfblockerng.PlatformFile), "fd00:a5d:2::/64", "fd00:a5d:3::/64")
}

// An upstream is written with its port, without which Core takes a server on the box for pfB-DNS itself and leaves it out. The
// domain's unknown names stay on the box, and Unbound is not needed.
func TestDNSForwards(t *testing.T) {
	for name, c := range map[string]struct {
		protocol, tlsName string
		addresses         []string
		transport         string
		want              []pfblockerng.Upstream
	}{
		"plain": {"do53", "", []string{"192.0.2.53", "127.0.2.1:5335", "[::1]:5353", "::ffff:192.0.2.54", "2001:db8::53"}, "normal",
			[]pfblockerng.Upstream{{Address: "192.0.2.53:53"}, {Address: "127.0.2.1:5335"}, {Address: "[::1]:5353"}, {Address: "192.0.2.54:53"}, {Address: "[2001:db8::53]:53"}}},
		"over TLS": {"dot", "dns.example", []string{"192.0.2.53", "[2001:db8::53]:8853"}, "dot",
			[]pfblockerng.Upstream{{Address: "192.0.2.53:853", Host: "dns.example"}, {Address: "[2001:db8::53]:8853", Host: "dns.example"}}},
		"over HTTPS": {"doh", "dns.example", []string{"192.0.2.53", "[2001:db8::53]:8443"}, "doh",
			[]pfblockerng.Upstream{{Address: "192.0.2.53:443", Host: "dns.example"}, {Address: "[2001:db8::53]:8443", Host: "dns.example"}}},
		"over QUIC": {"doq", "dns.example", []string{"192.0.2.53", "[2001:db8::53]:8853"}, "doq",
			[]pfblockerng.Upstream{{Address: "192.0.2.53:853", Host: "dns.example"}, {Address: "[2001:db8::53]:8853", Host: "dns.example"}}},
	} {
		t.Run(name, func(t *testing.T) {
			in := change(t, fixture(t, "services-recursive"), func(d map[string]any) {
				upstreams := []any{}
				for _, a := range c.addresses {
					u := map[string]any{"address": a, "protocol": c.protocol}
					if c.tlsName != "" {
						u["tlsName"] = c.tlsName
					}
					upstreams = append(upstreams, u)
				}
				dns := d["dns"].(map[string]any)
				dns["mode"], dns["upstreams"] = "forward", upstreams
			})
			in.Facts.UnboundTool = false
			got := render(t, in)
			if !got.Realizable {
				t.Errorf("findings %+v", got.Findings)
			}
			if hasFile(got, unboundPath) {
				t.Error("Unbound is on")
			}
			if system := readPlatform(t, got).System; !slices.Equal(system.Servers, c.want) || !system.DomainLocal {
				t.Errorf("%+v", system)
			}
			contains(t, fileContent(t, got, pfblockerng.SettingsFile), `"mode": "standalone"`, `"transport": "`+c.transport+`"`)
		})
	}
}

// The DNS log is on unless the log settings turn it off.
func TestDNSLog(t *testing.T) {
	for name, c := range map[string]struct {
		logs map[string]any
		want string
	}{
		"not set": {map[string]any{"retentionDays": 7}, `"replyLogging": true`},
		"on":      {map[string]any{"dns": map[string]any{"enabled": true}}, `"replyLogging": true`},
		"off":     {map[string]any{"dns": map[string]any{"enabled": false}}, `"replyLogging": false`},
	} {
		got := render(t, change(t, fixture(t, "services-recursive"), func(d map[string]any) { d["logs"] = c.logs }))
		if !got.Realizable {
			t.Fatalf("%s: %+v", name, got.Findings)
		}
		contains(t, fileContent(t, got, pfblockerng.SettingsFile), c.want)
	}
}

func TestEncryptedDNS(t *testing.T) {
	const id = "crt_00000001-0000-4000-8000-000000000001"
	leaf := testCertificate(t, "dns.example.com", nil, x509.ExtKeyUsageServerAuth)
	input := func(on bool, name string) Input {
		in := change(t, fixture(t, "services-recursive"), func(d map[string]any) {
			d["pki"] = map[string]any{"certificates": []any{map[string]any{"id": id, "name": "dns", "certPEM": string(leaf.CertPEM), "chainPEM": "CHAIN"}}}
			d["dns"].(map[string]any)["encrypted"] = map[string]any{"dot": on, "doh": on, "doq": false, "dohPort": 8443, "name": "dns.example.com", "certificate": name}
		})
		in.CertificateKeys = map[string]secret.SecretValue{id: leaf.KeyPEM}
		return in
	}
	got := render(t, input(true, id))
	if !got.Realizable {
		t.Fatalf("findings %+v", got.Findings)
	}
	contains(t, fileContent(t, got, pfblockerng.SettingsFile), `"dot": true`, `"doh": true`, `"doq": false`, `"dohPort": "8443"`, `"dnsName": "dns.example.com"`)
	f := metricsFile(t, got, pfblockerng.DNSCertificateFile)
	if f.Real() != string(leaf.CertPEM)+"CHAIN\n"+string(leaf.KeyPEM) || f.Mode != "0640" || f.Owner != "root:pfb-core" {
		t.Errorf("%s %s %s", f.Mode, f.Owner, f.Real())
	}
	if !f.Secret || f.Content != string(leaf.CertPEM)+"CHAIN\n"+redacted+"\n" {
		t.Errorf("the preview shows %s", f.Content)
	}

	off := render(t, input(false, id))
	if !off.Realizable || hasFile(off, pfblockerng.DNSCertificateFile) {
		t.Errorf("off: %+v", off.Findings)
	}
	contains(t, fileContent(t, off, pfblockerng.SettingsFile), `"dot": false`, `"dnsName": ""`)

	keyless := input(true, id)
	keyless.CertificateKeys = nil
	for code, in := range map[string]Input{"CERTIFICATE_UNAVAILABLE": input(true, "crt_gone"), "SECRET_UNAVAILABLE": keyless} {
		if r := render(t, in); r.Realizable || !slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Code == code }) {
			t.Errorf("%s: %+v", code, r.Findings)
		}
	}
}

func TestObliviousDNSForwardingRendersEveryPair(t *testing.T) {
	in := change(t, fixture(t, "services-recursive"), func(d map[string]any) {
		dns := d["dns"].(map[string]any)
		dns["mode"] = "forward"
		dns["upstreams"] = []any{
			map[string]any{"protocol": "odoh", "tlsName": "target.example", "relay": "https://first.example/proxy"},
			map[string]any{"protocol": "odoh", "tlsName": "target.example", "relay": "https://second.example/proxy"},
		}
	})
	in.Facts.UnboundTool = false
	got := render(t, in)
	if !got.Realizable {
		t.Fatalf("findings %+v", got.Findings)
	}
	if hasFile(got, unboundPath) {
		t.Error("Unbound is on")
	}
	platform := fileContent(t, got, pfblockerng.PlatformFile)
	contains(t, platform, "\"host\": \"target.example\"", "\"relay\": \"https://first.example/proxy\"", "\"relay\": \"https://second.example/proxy\"")
	if servers := readPlatform(t, got).System.Servers; len(servers) != 2 || servers[0].Address != "" || servers[1].Address != "" {
		t.Fatalf("system servers: %+v", servers)
	}
	contains(t, fileContent(t, got, pfblockerng.SettingsFile), "\"mode\": \"standalone\"", "\"transport\": \"odoh\"")
}
