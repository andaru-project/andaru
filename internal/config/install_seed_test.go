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
		if want := seed.DHCP.Enabled; want != (len(d.DHCP) == 1) || want && (d.DHCP[0].Segment != d.Segments[0].ID || d.DHCP[0].Name != "Management LAN" ||
			!reflect.DeepEqual(d.DHCP[0].Ranges, []dhcpRange{{First: seed.DHCP.First, Last: seed.DHCP.Last}})) {
			t.Errorf("%s: dhcp %+v, want %+v", f, d.DHCP, seed.DHCP)
		}
		if len(d.Zones) != 2 || !slices.ContainsFunc(d.Zones, func(z zone) bool { return z.Name == "WAN" && z.ID != d.Segments[0].Zone }) || !defaultRulesFrom(d, d.Segments[0].Zone, "Allow LAN to this firewall", "Allow LAN to any network") || d.NAT.Outbound.Mode != "automatic" || !reflect.DeepEqual(d.DNS, defaultDNS(d.Segments[0].ID)) {
			t.Errorf("%s: no defaults: zones %+v, rules %+v, outbound %+v, dns %+v", f, d.Zones, d.Rules, d.NAT.Outbound, d.DNS)
		}
	}
}

// The reader refuses what the installer would not write, and takes what it would at its bounds.
func TestReadInstallSeedRefuses(t *testing.T) {
	const mac, hash = "52:54:00:aa:bb:01", `"adminPasswordHash":"$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g","adminConsoleHash":"$6$rounds=500000$qTzkW4jn36Xn2mkG$xI3oXgqsi0A6Culc2zf/DhK4pxs9KqSfuedg/V2fTxxp0W0gjkyvr843kLHTA1guzbLmx97aUkXSBH9sZreb2/"`
	seed := func(mac, address string) []byte {
		return []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"` + address + `"},"dhcp":{"enabled":false},` + hash + `}`)
	}
	dhcp := func(choice string) []byte {
		return []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},"dhcp":` + choice + `,` + hash + `}`)
	}
	// A factory reset's seed holds the LAN it kept, whose DHCP range is the seed's, and who asked for the reset.
	closure := string(keptLAN(t))
	with := func(parts string) []byte {
		return []byte(`{"version":1,` + parts + `,"dhcp":{"enabled":false},` + hash + `}`)
	}
	record := func(at, kind, id, rest string) []byte {
		return with(`"lan":` + closure + `,"reset":{"at":"` + at + `","actor":{"kind":"` + kind + `","id":"` + id + `"}` + rest + `}`)
	}
	const at = "2026-12-19T12:00:00Z"
	for _, c := range []struct {
		name string
		raw  []byte
		want msg.Key
	}{
		{"a kept LAN", with(`"lan":` + closure), ""},
		{"a kept LAN with a range in it", []byte(`{"version":1,"lan":` + closure + `,"dhcp":{"enabled":true,"first":"192.0.2.10","last":"192.0.2.20"},` + hash + `}`), ""},
		{"a kept LAN with a range outside it", []byte(`{"version":1,"lan":` + closure + `,"dhcp":{"enabled":true,"first":"10.9.9.1","last":"10.9.9.2"},` + hash + `}`), installSeedLAN},
		{"a kept LAN without its management", with(`"lan":{"kind":"lan-closure"}`), installSeedLAN},
		{"no closure", with(`"lan":{}`), installSeedLAN},
		{"a port and a kept LAN", with(`"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},"lan":` + closure), installSeedLANChoice},
		{"no LAN", []byte(`{"version":1,"dhcp":{"enabled":false},` + hash + `}`), installSeedLANChoice},
		{"a reset", record(at, "system", "root", `,"source":"local","backup":false`), ""},
		{"a reset to a typed port", with(`"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},"reset":{"at":"` + at + `","actor":{"kind":"system","id":"root"},"source":"local","backup":true}`), ""},
		{"an empty reset", with(`"lan":` + closure + `,"reset":{}`), installSeedReset},
		{"a reset without a time", with(`"lan":` + closure + `,"reset":{"actor":{"kind":"system","id":"root"},"source":"local","backup":true}`), installSeedReset},
		{"a reset by nobody", record(at, "system", "", `,"source":"local","backup":false`), installSeedReset},
		{"a reset from nowhere", record(at, "system", "root", `,"backup":false`), installSeedReset},
		{"a reset silent on the backup", record(at, "system", "root", `,"source":"local"`), installSeedReset},
		{"a reset with an unknown field", record(at, "system", "root", `,"source":"local","backup":false,"why":"x"`), installSeedForm},
		{"unknown field", []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},` + hash + `,"wan":{}}`), installSeedForm},
		{"no admin password", []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"}}`), installSeedAdminPassword},
		{"a password, not its hash", []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},"adminPasswordHash":"violet-lemur-2026"}`), installSeedAdminPassword},
		{"no console hash", []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},"adminPasswordHash":"$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"}`), installSeedAdminPassword},
		{"a console password, not its hash", []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},"adminPasswordHash":"$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g","adminConsoleHash":"violet-lemur-2026"}`), installSeedAdminPassword},
		{"a short console hash", []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},"adminPasswordHash":"$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g","adminConsoleHash":"$6$short"}`), installSeedAdminPassword},
		{"trailing", append(seed(mac, "192.168.1.1/24"), "{}"...), installSeedForm},
		{"version", []byte(`{"version":2,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},` + hash + `}`), installSeedVersionUnsupported},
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
		{"dhcp on", dhcp(`{"enabled":true,"first":"192.168.1.100","last":"192.168.1.199"}`), ""},
		{"dhcp off", dhcp(`{"enabled":false}`), ""},
		{"dhcp on without a range", dhcp(`{"enabled":true}`), installSeedDHCP},
		{"dhcp off with a range", dhcp(`{"enabled":false,"first":"192.168.1.100","last":"192.168.1.199"}`), installSeedDHCP},
		{"dhcp IPv6", dhcp(`{"enabled":true,"first":"fd00::100","last":"fd00::199"}`), installSeedDHCP},
		{"dhcp leading zero", dhcp(`{"enabled":true,"first":"192.168.1.100","last":"192.168.1.099"}`), installSeedDHCP},
		{"no dhcp", []byte(`{"version":1,"management":{"mac":"` + mac + `","address":"192.168.1.1/24"},` + hash + `}`), installSeedDHCP},
		{"dhcp null", dhcp(`null`), installSeedDHCP},
		{"dhcp unknown field", dhcp(`{"enabled":false,"lease":3600}`), installSeedForm},
	} {
		_, refused := ReadInstallSeed(c.raw)
		if c.want == "" && refused != nil || c.want != "" && (refused == nil || refused.Key != c.want) {
			t.Errorf("%s: %v, want %s", c.name, refused, c.want)
		}
	}
}

// A seed as a factory reset marshals it reads back, with either kind of LAN.
func TestInstallSeedRoundTrip(t *testing.T) {
	backup := true
	for _, s := range []InstallSeed{{LAN: keptLAN(t)}, {Management: &SeedManagement{MAC: "52:54:00:aa:bb:01", Address: "192.168.1.1/24"}}} {
		s.Version, s.DHCP = 1, &ManagementDHCP{}
		s.AdminPasswordHash = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
		s.AdminConsoleHash = "$6$rounds=500000$qTzkW4jn36Xn2mkG$xI3oXgqsi0A6Culc2zf/DhK4pxs9KqSfuedg/V2fTxxp0W0gjkyvr843kLHTA1guzbLmx97aUkXSBH9sZreb2/"
		s.Reset = &SeedReset{At: fixedTime, Actor: SeedActor{Kind: "system", ID: "root"}, Source: "local", Backup: &backup}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if got, refused := ReadInstallSeed(raw); refused != nil || !reflect.DeepEqual(got, s) {
			t.Errorf("%s: %+v, %v", raw, got, refused)
		}
	}
}
