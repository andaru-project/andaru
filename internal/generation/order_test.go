package generation

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// After a reload, a link has its IPv4 addresses in the order they came in. An apply gives each subnet the primary address
// its file puts first, and touches nothing else.
func TestTheFirstAddressBecomesThePrimaryOne(t *testing.T) {
	const path = "/run/systemd/network/50-andaru-eth1.network"
	live := func(addresses ...string) string {
		var out []string
		for _, a := range addresses {
			a, secondary := strings.CutPrefix(a, "+") // + marks a secondary one
			ip, bits, _ := strings.Cut(a, "/")
			entry := `{"local":"` + ip + `","prefixlen":` + bits
			if secondary {
				entry += `,"secondary":true`
			}
			out = append(out, entry+"}")
		}
		return `[{"ifname":"eth1","addr_info":[` + strings.Join(out, ",") + `]},{"ifname":"eth9","addr_info":[{"local":"203.0.113.5","prefixlen":24}]}]`
	}
	for name, c := range map[string]struct {
		file string
		live string
		want []string
	}{
		"in order":           {"203.0.113.5/24 203.0.113.9/24", live("203.0.113.5/24", "+203.0.113.9/24"), nil},
		"another one first":  {"203.0.113.9/24 203.0.113.5/24 203.0.113.7/24", live("203.0.113.5/24", "+203.0.113.7/24", "+203.0.113.9/24"), []string{"203.0.113.5/24", "203.0.113.7/24"}},
		"a new one first":    {"203.0.113.3/24 203.0.113.5/24", live("203.0.113.5/24"), []string{"203.0.113.5/24"}},
		"two subnets":        {"192.0.2.1/24 203.0.113.9/24", live("203.0.113.9/24", "192.0.2.1/24"), nil},
		"one of two subnets": {"192.0.2.1/24 203.0.113.9/24 203.0.113.5/24", live("203.0.113.5/24", "192.0.2.1/24", "+203.0.113.9/24"), []string{"203.0.113.5/24"}},
		"a lease beside it":  {"203.0.113.9/24", live("198.51.100.20/24", "203.0.113.9/24"), nil},
		// networkd removes the one the file dropped by itself.
		"the old first is gone from the file": {"203.0.113.9/24 203.0.113.7/24", live("203.0.113.5/24", "+203.0.113.7/24", "+203.0.113.9/24"), []string{"203.0.113.7/24"}},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			r := Realizer{Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
				switch command := filepath.Base(name) + " " + strings.Join(args, " "); command {
				case "networkctl list --json=short":
					return []byte(`{"Interfaces":[{"Name":"eth1","AdministrativeState":"configured","NetworkFile":"` + path + `"},{"Name":"eth9","AdministrativeState":"configured","NetworkFile":"/etc/systemd/network/mine.network"}]}`), nil
				case "ip -j -4 address show":
					return []byte(c.live), nil
				default:
					got = append(got, command)
					return nil, nil
				}
			}}
			file := "[Network]\nAddress=" + strings.ReplaceAll(c.file, " ", "\nAddress=") + "\n"
			r.orderIPv4(t.Context(), []placed{{path: path, data: []byte(file)}})
			var want []string
			for _, a := range c.want {
				want = append(want, "ip -4 address del "+a+" dev eth1")
			}
			if want != nil {
				want = append(want, "networkctl reconfigure eth1") // networkd adds them again, in the file's order
			}
			if !slices.Equal(got, want) {
				t.Fatalf("ran %q, want %q", got, want)
			}
		})
	}
}

// An apply orders the addresses once networkd has read the files.
func TestAnApplyOrdersTheAddresses(t *testing.T) {
	b := newBench(t)
	if err := b.r.Activate(t.Context(), b.gen(map[string]string{"50-andaru-eth0.network": uplinkStatic})); err != nil {
		t.Fatal(err)
	}
	reload, order := -1, -1
	for i, command := range b.net.argv {
		if strings.HasSuffix(command, "networkctl reload") {
			reload = i
		} else if strings.HasSuffix(command, "ip -j -4 address show") {
			order = i
		}
	}
	if reload < 0 || order < reload {
		t.Fatalf("reload at %d, addresses read at %d: %q", reload, order, b.net.argv)
	}
}
