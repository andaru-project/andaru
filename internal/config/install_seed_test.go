//go:build !integration

// The root suite runs this package's test binary outside the source tree, where the fixtures are not.
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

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
		if d.Management == nil || len(d.Segments) != 1 || d.Segments[0].Addressing.IPv4.Mode != "static" || d.Segments[0].Addressing.IPv4.Addresses[0] != seed.Management.Address {
			t.Errorf("%s: management is not the static address: %+v", f, d)
		}
		if len(d.Zones) != 2 || !slices.ContainsFunc(d.Zones, func(z zone) bool { return z.Name == "WAN" && z.ID != d.Segments[0].Zone }) || !defaultRulesFrom(d, d.Segments[0].Zone) || d.NAT.Outbound.Mode != "automatic" || !reflect.DeepEqual(d.DNS, defaultDNS(d.Segments[0].ID)) {
			t.Errorf("%s: no defaults: zones %+v, rules %+v, outbound %+v, dns %+v", f, d.Zones, d.Rules, d.NAT.Outbound, d.DNS)
		}
	}
}

// The reader refuses what the installer would not write, and takes what it would at its bounds.
func TestReadInstallSeedRefuses(t *testing.T) {
	seed := func(mac, address string) []byte {
		return []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"` + address + `"}}`)
	}
	const mac = "52:54:00:aa:bb:01"
	for _, c := range []struct {
		name string
		raw  []byte
		want msg.Key
	}{
		{"unknown field", []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},"wan":{}}`), installSeedForm},
		{"trailing", append(seed(mac, "192.168.1.1/24"), "{}"...), installSeedForm},
		{"version", []byte(`{"version":2,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"}}`), installSeedVersionUnsupported},
		{"mac", seed("52:54:00:AA:BB:01", "192.168.1.1/24"), installSeedMACInvalid},
		{"no address", seed(mac, ""), installSeedAddress},
		{"no prefix", seed(mac, "192.168.1.1"), installSeedAddress},
		{"IPv6", seed(mac, "fd00::1/64"), installSeedAddress},
		{"leading zero", seed(mac, "192.168.01.1/24"), installSeedAddress},
		{"network address", seed(mac, "192.168.1.0/24"), installSeedAddress},
		{"broadcast address", seed(mac, "192.168.1.255/24"), installSeedAddress},
		{"loopback", seed(mac, "127.0.0.1/8"), installSeedAddress},
		{"prefix 0", seed(mac, "192.168.1.1/0"), installSeedAddress},
		{"a /31", seed(mac, "10.0.0.0/31"), ""},
		{"a /32", seed(mac, "10.0.0.1/32"), ""},
	} {
		_, refused := ReadInstallSeed(c.raw)
		if c.want == "" && refused != nil || c.want != "" && (refused == nil || refused.Key != c.want) {
			t.Errorf("%s: %v, want %s", c.name, refused, c.want)
		}
	}
}

// defaultRulesFrom reports that d's rules are the default ones from zone: to this firewall and to any network, from
// every address of zone, any port.
func defaultRulesFrom(d declaration, zone string) bool {
	side := func(zones ...string) ruleSide {
		return ruleSide{Zones: append([]string{}, zones...), Addresses: []string{}}
	}
	want := []rule{
		{identity: identity{Name: "Allow LAN to this firewall"}, Enabled: true, Action: "accept", From: side(zone), To: side(firewallZone), Ports: []string{}},
		{identity: identity{Name: "Allow LAN to any network"}, Enabled: true, Action: "accept", From: side(zone), To: side(), Ports: []string{}},
	}
	if len(d.Rules) != len(want) {
		return false
	}
	for i, r := range d.Rules {
		if r.ID == "" {
			return false
		}
		r.ID = ""
		if !reflect.DeepEqual(r, want[i]) {
			return false
		}
	}
	return true
}
