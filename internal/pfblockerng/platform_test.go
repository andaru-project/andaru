package pfblockerng

import (
	"encoding/json"
	"maps"
	"reflect"
	"strings"
	"testing"
)

// Each DHCP client's name goes to the leases of its address's family, in place of those before. The static names
// given join the document's own; a client's never does, also when it is the same.
func TestWithLeases(t *testing.T) {
	base := Platform{Listen: [][]string{{"192.0.2.1"}}, Clients: []string{"192.0.2.0/24", "192.0.2.0/24"}, Domain: "lan",
		Static: []Name{{"nas", "lan", "192.0.2.10"}}}.Document()
	got, err := WithLeases(base, []Name{{"nas", "lan", "2001:db8::10"}},
		[]Name{{"phone", "lan", "192.0.2.130"}, {"nas", "lan", "192.0.2.131"}, {"phone", "lan", "2001:db8::130"}})
	if err != nil {
		t.Fatal(err)
	}
	var d document
	if err := json.Unmarshal(got, &d); err != nil {
		t.Fatal(err)
	}
	dhcp := d.DNS.DHCP
	if want := []Name{{"nas", "lan", "192.0.2.10"}, {"nas", "lan", "2001:db8::10"}}; !reflect.DeepEqual(dhcp.Static.Maps, want) {
		t.Errorf("static %+v", dhcp.Static.Maps)
	}
	if want := []lease{{"phone.lan", "192.0.2.130"}, {"nas.lan", "192.0.2.131"}}; !reflect.DeepEqual(dhcp.Leases.V4.Leases, want) {
		t.Errorf("IPv4 %+v", dhcp.Leases.V4.Leases)
	}
	if want := []lease{{"phone.lan", "2001:db8::130"}}; !reflect.DeepEqual(dhcp.Leases.V6.Leases, want) {
		t.Errorf("IPv6 %+v", dhcp.Leases.V6.Leases)
	}
	if n := strings.Count(string(got), `"192.0.2.0/24"`); n != 1 {
		t.Errorf("a network that may ask is there %d times", n)
	}
	if again, err := WithLeases(base, nil, nil); err != nil || string(again) != string(base) {
		t.Errorf("without a name, %v:\n%s", err, again)
	}
	if _, err := WithLeases([]byte("{"), nil, nil); err == nil {
		t.Error("half a document was taken")
	}
}

// The addresses where everyone may ask are named one by one, and a list without one is there and empty.
func TestOpenListeners(t *testing.T) {
	for want, p := range map[string]Platform{
		`["2001:db8::1"]`: {Listen: [][]string{{"192.0.2.1", "2001:db8::1"}}, Open: []string{"2001:db8::1"}, Domain: "lan"},
		`[]`:              {Listen: [][]string{{"192.0.2.1"}}, Domain: "lan"},
	} {
		var d struct {
			DNS struct {
				ACLs struct {
					State         string
					OpenListeners json.RawMessage
				}
			}
		}
		if err := json.Unmarshal(p.Document(), &d); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(strings.Fields(string(d.DNS.ACLs.OpenListeners)), ""); got != want || d.DNS.ACLs.State != "loaded" {
			t.Errorf("%s %s, not %s", d.DNS.ACLs.State, got, want)
		}
	}
}

// The firewall log names a client by the static lease or, without one, the DHCP lease of its address.
func TestPlatformNamesFirewallClients(t *testing.T) {
	base := Platform{Domain: "lan", Static: []Name{{"nas", "lan", "192.0.2.10"}}}.Document()
	leased, err := WithLeases(base, []Name{{"nas", "lan", "2001:DB8:0::10"}}, []Name{{"old-name", "lan", "192.0.2.10"}, {"old-name", "lan", "2001:db8::10"}, {"phone", "lan", "192.0.2.11"}})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		document []byte
		want     map[string]string
	}{
		"a generation's": {base, map[string]string{"192.0.2.10": "nas"}},
		"with leases":    {leased, map[string]string{"192.0.2.10": "nas", "192.0.2.11": "phone", "2001:db8::10": "nas"}},
	} {
		var d struct {
			Firewall struct {
				State   string
				Clients map[string]string
			}
		}
		if err := json.Unmarshal(c.document, &d); err != nil || d.Firewall.State != "loaded" || !maps.Equal(d.Firewall.Clients, c.want) {
			t.Errorf("%s: %v %+v, want %v", name, err, d.Firewall, c.want)
		}
	}
}
