package host

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

// The answers are iproute2 6.15's; the policy-based IPsec one was taken with strongSwan holding the tunnel's policies.
func TestParseRoute(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		want      Route
	}{
		{"default", `[{"dst":"default","gateway":"172.17.0.1","dev":"eth0","flags":[]}]`, Route{0, []string{"eth0"}, ""}},
		{"on link", `[{"dst":"192.168.5.0/24","dev":"lan","protocol":"2","scope":"253","prefsrc":"192.168.5.1","flags":[]}]`, Route{24, []string{"lan"}, ""}},
		{"own address", `[{"type":"2","dst":"192.168.5.1","dev":"lan","table":"255","protocol":"2","scope":"254","prefsrc":"192.168.5.1","flags":[]}]`, Route{32, []string{"lan"}, "255"}},
		{"a tailnet's table", `[{"dst":"100.64.0.9","dev":"tailscale0","table":"52","scope":"253","flags":[]}]`, Route{32, []string{"tailscale0"}, "52"}},
		{"policy-based IPsec", `[{"dst":"10.20.0.0/16","gateway":"172.17.0.1","dev":"eth0","table":"220","protocol":"4","prefsrc":"192.168.5.1","flags":[]}]`, Route{16, []string{"eth0"}, "220"}},
		{"multipath", `[{"dst":"10.10.0.0/16","flags":[],"nexthops":[{"gateway":"192.168.5.2","dev":"lan","weight":1,"flags":[]},{"dev":"ts","weight":1,"flags":[]}]}]`, Route{16, []string{"lan", "ts"}, ""}},
		{"IPv6", `[{"dst":"fd00:5::/64","dev":"lan","protocol":"2","metric":256,"flags":[],"pref":"medium"}]`, Route{64, []string{"lan"}, ""}},
	} {
		if got, err := ParseRoute([]byte(tc.out)); err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}
	for _, bad := range []string{``, `[]`, `[{"dst":"default"}]`, `[{"dst":"lan","dev":"lan"}]`, `[{"dst":"10.0.0.0/8","dev":"a"},{"dst":"default","dev":"b"}]`} {
		if got, err := ParseRoute([]byte(bad)); err == nil {
			t.Errorf("%q reads as %+v", bad, got)
		}
	}
}

func TestRouteArgs(t *testing.T) {
	for addr, want := range map[string][]string{
		"192.0.2.1":    {"-N", "-j", "route", "get", "fibmatch", "192.0.2.1"},
		"fe80::1%eth1": {"-N", "-j", "route", "get", "fibmatch", "fe80::1", "oif", "eth1"},
	} {
		if got := routeArgs(netip.MustParseAddr(addr)); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
}
