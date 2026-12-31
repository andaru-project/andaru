package render

import (
	"strings"
	"testing"
)

// The first address of a segment is the primary one, whatever its text: DHCP serves its network, and the DNS service answers on
// it and is handed out, over IPv4 and IPv6.
func TestThePrimaryAddressIsTheFirstGiven(t *testing.T) {
	type pair struct{ v4, v6 string }
	low, high := pair{"10.1.0", "fd00:1::"}, pair{"192.168.7", "fd00:9::"}
	for _, order := range [][2]pair{{low, high}, {high, low}} {
		first, second := order[0], order[1]
		in := change(t, fixture(t, "dhcp6"), func(d map[string]any) {
			d["segments"].([]any)[1].(map[string]any)["addressing"] = map[string]any{
				"ipv4": map[string]any{"mode": "static", "addresses": []any{first.v4 + ".1/24", second.v4 + ".1/24"}},
				// A link-local address is none that a service is found on, so it is passed over.
				"ipv6": map[string]any{"mode": "static", "addresses": []any{"fe80::1/64", first.v6 + "1/64", second.v6 + "1/64"}, "ra": map[string]any{"mode": "managed"}},
			}
			d["dhcp"] = []any{map[string]any{"id": "dhp_00000001-0000-4000-8000-000000000001", "name": "lan", "segment": item(d, "segments", 1)["id"],
				"ranges": []any{map[string]any{"first": first.v4 + ".100", "last": first.v4 + ".199"}}}}
			server := item(d, "dhcp6", 0)
			server["ranges"] = []any{map[string]any{"first": first.v6 + "1000", "last": first.v6 + "1fff"}}
			delete(server, "staticLeases")
			delete(server, "prefixDelegation")
		})
		result := render(t, in)
		for file, want := range map[string][]string{
			"kea-dhcp4.conf": {`"interface": "ens19"`, `"subnet": "` + first.v4 + `.0/24"`, `"data": "` + first.v4 + `.1"`},
			"kea-dhcp6.conf": {`"subnet": "` + first.v6 + `/64"`, `"data": "` + first.v6 + `1"`},
			"lan.network":    {"DNS=" + first.v6 + "1\n", "Address=" + first.v4 + ".1/24\nAddress=" + second.v4 + ".1/24\nAddress=fe80::1/64\nAddress=" + first.v6 + "1/64\nAddress=" + second.v6 + "1/64\n"},
		} {
			content := ""
			for _, f := range result.Files {
				if strings.HasSuffix(f.Path, file) || file == "lan.network" && strings.Contains(f.Content, "IPv6SendRA=yes") {
					content = f.Content
				}
			}
			for _, w := range want {
				if !strings.Contains(content, w) {
					t.Errorf("%s first: %s lacks %s:\n%s", first.v4, file, w, content)
				}
			}
		}
	}
}

// Addresses in the order of their text, as every configuration of schema 4 has them, give the lines they gave when both
// families were sorted together, and any other order is kept within each family.
func TestMergeAddresses(t *testing.T) {
	for want, families := range map[string][2]string{
		"192.0.2.1/24 2001:db8::1/64 203.0.113.1/24 fd00::1/64": {"192.0.2.1/24 203.0.113.1/24", "2001:db8::1/64 fd00::1/64"},
		"192.0.2.9/24 192.0.2.1/24 fd00:9::1/64 fd00:1::1/64":   {"192.0.2.9/24 192.0.2.1/24", "fd00:9::1/64 fd00:1::1/64"},
		"192.0.2.1/24": {"192.0.2.1/24", ""},
		"fd00::1/64":   {"", "fd00::1/64"},
	} {
		if got := strings.Join(mergeAddresses(strings.Fields(families[0]), strings.Fields(families[1])), " "); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

// In recovery the web interface listens on a recovery segment's first address.
func TestStaticAddressIsTheFirstGiven(t *testing.T) {
	var s segment
	s.Addressing.IPv6.Addresses = []string{"fe80::1/64", "fd00:9::1/64", "fd00:1::1/64"}
	if got := staticAddress(s); got != "fd00:9::1" {
		t.Errorf("IPv6 only: %s", got)
	}
	s.Addressing.IPv4.Addresses = []string{"192.0.2.7/24", "10.0.0.1/24"}
	if got := staticAddress(s); got != "192.0.2.7" {
		t.Errorf("both families: %s", got)
	}
}
