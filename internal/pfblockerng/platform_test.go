package pfblockerng

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Each DHCP client's name goes to the leases of its address's family, in place of those before. The address that a static
// host has in a delegated prefix is a static one: Core would drop it from the leases, as the name is taken.
func TestWithLeases(t *testing.T) {
	base := Platform{Listen: []string{"192.0.2.1"}, Clients: []string{"192.0.2.0/24", "192.0.2.0/24"}, Domain: "lan",
		Static: []Name{{"nas", "lan", "192.0.2.10"}}}.Document()
	got, err := WithLeases(base, []Name{{"phone", "lan", "192.0.2.130"}, {"phone", "lan", "2001:db8::130"}, {"NAS", "lan", "2001:db8::10"}})
	if err != nil {
		t.Fatal(err)
	}
	var d document
	if err := json.Unmarshal(got, &d); err != nil {
		t.Fatal(err)
	}
	dhcp := d.DNS.DHCP
	if want := []Name{{"nas", "lan", "192.0.2.10"}, {"NAS", "lan", "2001:db8::10"}}; !reflect.DeepEqual(dhcp.Static.Maps, want) {
		t.Errorf("static %+v", dhcp.Static.Maps)
	}
	if want := []lease{{"phone.lan", "192.0.2.130"}}; !reflect.DeepEqual(dhcp.Leases.V4.Leases, want) {
		t.Errorf("IPv4 %+v", dhcp.Leases.V4.Leases)
	}
	if want := []lease{{"phone.lan", "2001:db8::130"}}; !reflect.DeepEqual(dhcp.Leases.V6.Leases, want) {
		t.Errorf("IPv6 %+v", dhcp.Leases.V6.Leases)
	}
	if n := strings.Count(string(got), `"192.0.2.0/24"`); n != 1 {
		t.Errorf("a network that may ask is there %d times", n)
	}
	if again, err := WithLeases(base, nil); err != nil || string(again) != string(base) {
		t.Errorf("without a name, %v:\n%s", err, again)
	}
	if _, err := WithLeases([]byte("{"), nil); err == nil {
		t.Error("half a document was taken")
	}
}
