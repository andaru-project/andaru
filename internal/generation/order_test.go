package generation

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// After a reload, a link has its IPv4 addresses in the order they came in. An apply that changes them gives each subnet the
// primary address its file puts first, and touches nothing else.
func TestTheFirstAddressBecomesThePrimaryOne(t *testing.T) {
	const path = "/run/systemd/network/50-andaru-eth1.network"
	live := func(addresses ...string) string {
		var out []string
		for _, a := range addresses {
			a, secondary := strings.CutPrefix(a, "+")    // + marks a secondary one
			a, noBroadcast := strings.CutSuffix(a, " -") // and - one without a broadcast address
			ip, bits, _ := strings.Cut(a, "/")
			entry := `{"local":"` + ip + `","prefixlen":` + bits
			if !noBroadcast {
				entry += `,"broadcast":"203.0.113.255"`
			}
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
		"in order": {"203.0.113.5/24 203.0.113.9/24", live("203.0.113.5/24", "+203.0.113.9/24"), nil},
		"another one first": {"203.0.113.9/24 203.0.113.5/24 203.0.113.7/24", live("203.0.113.7/24", "+203.0.113.5/24", "+203.0.113.9/24"),
			[]string{"del 203.0.113.5/24", "del 203.0.113.7/24", "replace 203.0.113.5/24", "replace 203.0.113.7/24"}},
		// The subnet always has an address, or its routes would go.
		"a new one first": {"203.0.113.3/24 203.0.113.5/24", live("203.0.113.5/24"),
			[]string{"replace 203.0.113.3/24", "del 203.0.113.5/24", "replace 203.0.113.5/24"}},
		"a new one last": {"203.0.113.9/24 203.0.113.5/24 203.0.113.3/24", live("203.0.113.5/24", "+203.0.113.9/24"),
			[]string{"del 203.0.113.5/24", "replace 203.0.113.5/24"}},
		"two subnets": {"192.0.2.1/24 203.0.113.9/24", live("203.0.113.9/24", "192.0.2.1/24"), nil},
		"one of two subnets": {"192.0.2.1/24 203.0.113.9/24 203.0.113.5/24", live("203.0.113.5/24", "192.0.2.1/24", "+203.0.113.9/24"),
			[]string{"del 203.0.113.5/24", "replace 203.0.113.5/24"}},
		// The kernel holds a primary address for each length of prefix.
		"one subnet in another": {"203.0.113.9/24 203.0.113.5/25", live("203.0.113.5/25", "203.0.113.9/24"), nil},
		// As on a WireGuard link, or in a /31.
		"no broadcast address": {"203.0.113.9/24 203.0.113.8/24", live("203.0.113.8/24 -", "+203.0.113.9/24 -"), []string{"del 203.0.113.8/24", "replace 203.0.113.8/24 -"}},
		// networkd has to bring it back.
		"an address that cannot come back": {"203.0.113.9/24 203.0.113.66/24", live("203.0.113.66/24", "+203.0.113.9/24"),
			[]string{"del 203.0.113.66/24", "replace 203.0.113.66/24", "reconfigure"}},
		"a lease beside it": {"203.0.113.9/24", live("198.51.100.20/24", "203.0.113.9/24"), nil},
		// networkd removes the one the file dropped by itself.
		"the old first is gone from the file": {"203.0.113.9/24 203.0.113.7/24", live("203.0.113.5/24", "+203.0.113.7/24", "+203.0.113.9/24"),
			[]string{"del 203.0.113.7/24", "replace 203.0.113.7/24"}},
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
					if strings.Contains(command, "replace 203.0.113.66/24") {
						return nil, errors.New("exit status 2")
					}
					return nil, nil
				}
			}}
			file := "[Network]\nAddress=" + strings.ReplaceAll(c.file, " ", "\nAddress=") + "\n"
			r.orderIPv4(t.Context(), []placed{{path: path, data: []byte(file)}})
			var want []string
			for _, a := range c.want {
				if a == "reconfigure" {
					want = append(want, "networkctl reconfigure eth1")
					continue
				}
				a, noBroadcast := strings.CutSuffix(a, " -")
				if strings.HasPrefix(a, "replace") && !noBroadcast {
					a += " broadcast +"
				}
				want = append(want, "ip -4 address "+a+" dev eth1")
			}
			if !slices.Equal(got, want) {
				t.Fatalf("ran %q, want %q", got, want)
			}
		})
	}
}

// An apply that changes a link's IPv4 addresses, and the rollback of one, orders them once networkd has read the files and
// before a service starts on them. An apply of anything else leaves them: a box whose primary address is not its file's
// first, as a reload left it before, would send from another address for no reason the user gave.
func TestAnApplyOrdersChangedAddresses(t *testing.T) {
	const network = "50-andaru-eth0.network"
	const service = "systemctl restart kea-dhcp4.service"
	swapped := strings.Replace(uplinkStatic, "Address=192.0.2.1/24\n", "Address=192.0.2.9/24\nAddress=192.0.2.1/24\n", 1)
	b := newBench(t)
	b.live(map[string]string{network: uplinkStatic, keaFile: `{"Dhcp4":{}}`})
	// steps are the commands of interest that do ran, in order.
	steps := func(do func() error) string {
		t.Helper()
		b.net.argv = nil
		if err := do(); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, command := range b.net.argv {
			for _, step := range []string{"networkctl reload", "ip -j -4 address show", service} {
				if strings.HasSuffix(command, step) {
					out = append(out, step)
				}
			}
		}
		return strings.Join(out, ", ")
	}
	for _, c := range []struct{ name, file, want string }{
		{"other settings", uplinkStatic + "DNS=192.0.2.53\nAddress=2001:db8::1/64\n", "networkctl reload, " + service},
		{"the addresses", swapped, "networkctl reload, ip -j -4 address show, " + service},
	} {
		id := b.gen(map[string]string{network: c.file, keaFile: `{"Dhcp4":{"valid-lifetime":600}}`})
		if got := steps(func() error { return b.r.Activate(t.Context(), id) }); got != c.want {
			t.Errorf("an apply of %s ran %q, want %q", c.name, got, c.want)
		}
		if got := steps(func() error { return b.r.Rollback(t.Context(), id, "requested") }); got != c.want {
			t.Errorf("the rollback of %s ran %q, want %q", c.name, got, c.want)
		}
	}
}

// A rollback may be the second try of one that placed the files and stopped before it ordered the addresses: the files are
// the target's already, and the addresses are not.
func TestARetriedRollbackOrdersTheAddresses(t *testing.T) {
	const network = "50-andaru-eth0.network"
	b := newBench(t)
	b.live(map[string]string{network: uplinkStatic})
	id := b.gen(map[string]string{network: strings.Replace(uplinkStatic, "Address=", "Address=192.0.2.9/24\nAddress=", 1)})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(b.net.root, netDir, network), uplinkStatic)
	b.net.argv = nil
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(b.net.argv, func(command string) bool { return strings.HasSuffix(command, "ip -j -4 address show") }) {
		t.Fatalf("the addresses were left as they are: %q", b.net.argv)
	}
}
