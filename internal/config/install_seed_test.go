//go:build !integration

// The root suite runs this package's test binary outside the source tree, where the fixtures are not.
package config

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The installer's seed fixtures (docs/dev/install-seed.md): each port's addressing is Andaru's own configuration
// object, and passes the validator's checks of each answer on its own. Slice 3's reader adds the checks across answers.
func TestInstallSeedFixturesAddressing(t *testing.T) {
	c, err := newSchemaCompiler(map[string][]byte{schemaURI: SchemaBundle})
	if err != nil {
		t.Fatal(err)
	}
	addressing, err := c.Compile(schemaURI + "#/$defs/addressing")
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("../../image/iso/testdata/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no seed fixtures: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		seed := v.(map[string]any)
		if seed["version"] != json.Number("1") {
			t.Errorf("%s: version is %#v, not the number 1", f, seed["version"])
		}
		for _, port := range []string{"management", "wan"} {
			raw, present := seed[port]
			if !present && port == "wan" {
				continue
			}
			p, ok := raw.(map[string]any)
			if !ok {
				t.Errorf("%s: %s is not an object", f, port)
				continue
			}
			if err := addressing.Validate(p["addressing"]); err != nil {
				t.Errorf("%s: %s addressing: %v", f, port, err)
				continue
			}
			checkSeedAnswers(t, f+": "+port, p["addressing"].(map[string]any))
			checkSeedPPPoE(t, f+": "+port, p)
		}
	}
}

// checkSeedAnswers runs the validator's own checks of a single address, gateway, DUID or DNS list. The doc's other
// rules (one address, the RA rules, the subnetId bound) are the installer's, held by its specs.
func checkSeedAnswers(t *testing.T, where string, a map[string]any) {
	t.Helper()
	for _, family := range []string{"ipv4", "ipv6"} {
		fam := a[family].(map[string]any)
		for _, raw := range asStrings(fam["addresses"]) {
			p, err := netip.ParsePrefix(raw)
			if err != nil || (family == "ipv4") != p.Addr().Is4() || p.Addr().Is4In6() || p.Addr().Zone() != "" || !validLocal(p) {
				t.Errorf("%s: %s address %q is refused by the validator", where, family, raw)
			}
		}
		if raw, ok := fam["gateway"].(string); ok {
			g, err := netip.ParseAddr(raw)
			if err != nil || (family == "ipv4") != g.Is4() || g.Is4In6() || g.Zone() != "" || !validUnicast(g) {
				t.Errorf("%s: %s gateway %q is refused by the validator", where, family, raw)
			}
		}
		if raw, ok := fam["duid"].(string); ok && !validDUID(raw) {
			t.Errorf("%s: duid %q is refused by the validator", where, raw)
		}
	}
	if d, ok := a["dns"].(map[string]any); ok {
		validateDNSList(where+" dns", &dns{Servers: asStrings(d["servers"]), SearchDomains: asStrings(d["searchDomains"])}, func(path string, m *msg.Error) { t.Errorf("%s: %s", path, m.Error()) })
	}
}

// checkSeedPPPoE holds a port's pppoe object to what the PPPoE renderer dials with: present exactly when IPv4 is ppp,
// as the validator pairs the mode with the link kind, and each credential 1 to 255 bytes of UTF-8 with no control
// character (render.credentialLimit, pppd's word rules).
func checkSeedPPPoE(t *testing.T, where string, port map[string]any) {
	t.Helper()
	ppp := port["addressing"].(map[string]any)["ipv4"].(map[string]any)["mode"] == "ppp"
	raw, present := port["pppoe"]
	if present != ppp {
		t.Errorf("%s: pppoe present is %v, IPv4 ppp is %v", where, present, ppp)
		return
	}
	if !present {
		return
	}
	o, _ := raw.(map[string]any)
	user, _ := o["username"].(string)
	password, _ := o["password"].(string)
	ok := func(s string) bool {
		return s != "" && len(s) <= 255 && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
	}
	if len(o) != 2 || !ok(user) || !ok(password) {
		t.Errorf("%s: pppoe %v is not a username and a password of 1 to 255 bytes with no control character", where, o)
	}
}

func asStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, s := range list {
		out = append(out, s.(string))
	}
	return out
}

// Every fixture reads, and becomes a first configuration the store saves.
func TestReadInstallSeedFixtures(t *testing.T) {
	files, err := filepath.Glob("../../image/iso/testdata/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no seed fixtures: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		seed, refused := ReadInstallSeed(raw)
		if refused != nil {
			t.Errorf("%s: %v", f, refused)
			continue
		}
		body, err := seed.Batch()
		var changes Changes
		if err == nil {
			changes, err = DecodeChanges(body)
		}
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		state := initialState()
		p, err := prepareChanges(&state, changes, "1", fixedTime)
		if err != nil {
			raw, _ := json.Marshal(err)
			t.Errorf("%s: not saved: %v %s", f, err, raw)
			continue
		}
		d := p.State.Config
		if d.Management == nil || len(d.Segments) == 0 {
			t.Errorf("%s: no management: %+v", f, d)
		}
		if strings.Contains(f, "static-wan") && (d.DNS == nil || d.DNS.Mode != "forward" || len(d.DNS.Upstreams) != 2 || slices.ContainsFunc(d.Segments, func(s segment) bool { return s.Addressing.DNS != nil })) {
			t.Errorf("%s: the static WAN's servers are not the DNS service's upstreams: %+v", f, d.DNS)
		}
		if strings.Contains(f, "pppoe") {
			if i := slices.IndexFunc(d.Links, func(l link) bool { return l.Kind == "pppoe" }); i < 0 || d.Links[i].MTU != 1492 {
				t.Errorf("%s: PPPoE link %+v", f, d.Links)
			}
			if got := p.State.Secrets.Scopes["core"]["PPPOE_WAN_PASSWORD"].Value; got != `TEST_ONLY "x" \ #` {
				t.Errorf("%s: secret %q", f, got)
			}
		}
	}
}

// The checks across answers refuse what the installer would not write, and take what it would at their bounds.
func TestReadInstallSeedRefuses(t *testing.T) {
	base, err := os.ReadFile("../../image/iso/testdata/static-management-serving.json")
	if err != nil {
		t.Fatal(err)
	}
	delegated, err := os.ReadFile("../../image/iso/testdata/delegated-management.json")
	if err != nil {
		t.Fatal(err)
	}
	staticWAN, err := os.ReadFile("../../image/iso/testdata/static-wan.json")
	if err != nil {
		t.Fatal(err)
	}
	edit := func(raw []byte, f func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		out, _ := json.Marshal(m)
		return out
	}
	port := func(m map[string]any, name string) map[string]any { return m[name].(map[string]any) }
	family := func(m map[string]any, name, fam string) map[string]any {
		return port(m, name)["addressing"].(map[string]any)[fam].(map[string]any)
	}
	for _, c := range []struct {
		name string
		raw  []byte
		want msg.Key
	}{
		{"unknown field", edit(base, func(m map[string]any) { m["extra"] = 1 }), installSeedForm},
		{"trailing", append(append([]byte{}, base...), []byte("{}")...), installSeedForm},
		{"version", edit(base, func(m map[string]any) { m["version"] = 2 }), installSeedVersionUnsupported},
		{"mac", edit(base, func(m map[string]any) { port(m, "wan")["mac"] = "52:54:00:AA:BB:02" }), installSeedMACInvalid},
		{"same port", edit(base, func(m map[string]any) { port(m, "wan")["mac"] = "52:54:00:aa:bb:01" }), installSeedMACShared},
		{"schema", edit(base, func(m map[string]any) { family(m, "management", "ipv4")["mode"] = "bogus" }), installSeedAddressing},
		{"unaddressed", edit(base, func(m map[string]any) { family(m, "wan", "ipv4")["mode"] = "none" }), installSeedUnaddressed},
		{"pool", edit(base, func(m map[string]any) {
			port(m, "management")["serve"].(map[string]any)["dhcp"].(map[string]any)["end"] = "192.168.2.10"
		}), installSeedPoolOutside},
		{"pool holds the address", edit(base, func(m map[string]any) {
			port(m, "management")["serve"].(map[string]any)["dhcp"].(map[string]any)["start"] = "192.168.1.1"
		}), installSeedPoolHoldsAddress},
		{"pool ends at the broadcast address", edit(base, func(m map[string]any) {
			port(m, "management")["serve"].(map[string]any)["dhcp"].(map[string]any)["end"] = "192.168.1.255"
		}), installSeedPoolOutside},
		{"inverted pool", edit(base, func(m map[string]any) {
			port(m, "management")["serve"].(map[string]any)["dhcp"].(map[string]any)["start"] = "192.168.1.200"
		}), installSeedPoolOutside},
		{"serve on DHCP", edit(base, func(m map[string]any) { port(m, "management")["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "dhcp"} }), installSeedServeNeedsStatic},
		{"gateway", edit(staticWAN, func(m map[string]any) { family(m, "wan", "ipv4")["gateway"] = "198.51.100.1" }), installSeedGatewayOutside},
		{"no gateway", edit(staticWAN, func(m map[string]any) { delete(family(m, "wan", "ipv6"), "gateway") }), installSeedGatewayRequired},
		{"delegated without prefix", edit(delegated, func(m map[string]any) { delete(family(m, "wan", "ipv6"), "requestPrefixLength") }), installSeedDelegatedNeedsWAN},
		{"delegated without WAN", edit(delegated, func(m map[string]any) { delete(m, "wan") }), installSeedDelegatedNeedsWAN},
		{"subnet too large", edit(delegated, func(m map[string]any) { family(m, "management", "ipv6")["subnetId"] = "ffff" }), installSeedSubnetIDTooLarge},
		{"subnet one past the last", edit(delegated, func(m map[string]any) { family(m, "management", "ipv6")["subnetId"] = "100" }), installSeedSubnetIDTooLarge},
		{"last subnet", edit(delegated, func(m map[string]any) { family(m, "management", "ipv6")["subnetId"] = "ff" }), ""},
		{"link-local gateway", edit(staticWAN, func(m map[string]any) { family(m, "wan", "ipv6")["gateway"] = "fe80::1" }), ""},
		{"pppoe without ppp", edit(base, func(m map[string]any) {
			port(m, "wan")["pppoe"] = map[string]any{"username": "u", "password": "p"}
		}), installSeedPPPoEMismatch},
		{"two keys", edit(base, func(m map[string]any) { m["sshKeys"] = append(m["sshKeys"].([]any), m["sshKeys"].([]any)[0]) }), installSeedSSHKey},
		{"key type", edit(base, func(m map[string]any) { m["sshKeys"].([]any)[0].(map[string]any)["type"] = "ssh-rsa" }), installSeedSSHKey},
		{"no keys field", edit(base, func(m map[string]any) { delete(m, "sshKeys") }), installSeedSSHKey},
	} {
		_, refused := ReadInstallSeed(c.raw)
		if c.want == "" && refused != nil || c.want != "" && (refused == nil || refused.Key != c.want) {
			t.Errorf("%s: %v, want %s", c.name, refused, c.want)
		}
	}
}
