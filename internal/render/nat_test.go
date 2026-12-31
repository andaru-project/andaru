package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/host"
)

const (
	natWAN     = "zon_00000001_0000_4000_8000_000000000001"
	natBlocked = "adr_00000007_0000_4000_8000_000000000007_4"
	pfwWeb     = "pfw_00000001-0000-4000-8000-000000000001"
	pfwSkip    = "pfw_00000002-0000-4000-8000-000000000002"
	pfwRange   = "pfw_00000003-0000-4000-8000-000000000003"
	pfwSSH     = "pfw_00000004-0000-4000-8000-000000000004"
	pfwOff     = "pfw_00000005-0000-4000-8000-000000000005"
)

// table is the rendered nft script.
func table(t *testing.T, result Result) string {
	t.Helper()
	return fileContent(t, result, nftPath)
}

// chainOf is one chain's body.
func chainOf(t *testing.T, script, name string) string {
	t.Helper()
	start := strings.Index(script, "\tchain "+name+" {\n")
	if start < 0 {
		t.Fatalf("no chain %s in:\n%s", name, script)
	}
	end := strings.Index(script[start:], "\n\t}\n")
	return script[start : start+end+1]
}

// inOrder fails unless every line appears in body, in this order.
func inOrder(t *testing.T, body string, want ...string) {
	t.Helper()
	at := 0
	for _, w := range want {
		i := strings.Index(body[at:], "\t\t"+w+"\n")
		if i < 0 {
			t.Fatalf("missing or out of order %q in:\n%s", w, body)
		}
		at += i + len(w)
	}
}

func TestPortForwardRendering(t *testing.T) {
	script := table(t, render(t, fixture(t, "nat-port-forwards")))
	inOrder(t, chainOf(t, script, "prerouting"),
		"type nat hook prerouting priority dstnat;",
		`iifname @`+natWAN+` meta nfproto ipv4 fib daddr . iif type local tcp dport 8080 log prefix "andaru translate `+pfwWeb+`" group 1 ct mark set ct mark & 0xffff0000 | 0x00000001 dnat ip to 192.0.2.10:80 comment "`+pfwWeb+`"`,
		`iifname @`+natWAN+` ip saddr @`+natBlocked+` meta nfproto ipv4 fib daddr . iif type local tcp dport 1000-1001 accept comment "`+pfwSkip+`"`,
		`iifname @`+natWAN+` meta nfproto ipv4 fib daddr . iif type local tcp dport 1000-1001 ct mark set ct mark & 0xffff0000 | 0x00000003 dnat ip addr . port to tcp dport map { 1000 : 192.0.2.10 . 2000, 1001 : 192.0.2.10 . 2001 } comment "`+pfwRange+`"`,
		`iifname @`+natWAN+` meta nfproto ipv4 fib daddr . iif type local tcp dport 2222 ct mark set ct mark & 0xffff0000 | 0x00000004 redirect to :22 comment "`+pfwSSH+`"`,
	)
	inOrder(t, chainOf(t, script, "forward"),
		"ct state invalid drop",
		`iifname @`+natWAN+` ct mark & 0x0000ffff == 0x00000001 ip daddr 192.0.2.10 tcp dport 80 accept comment "`+pfwWeb+`"`,
		`iifname @`+natWAN+` ct mark & 0x0000ffff == 0x00000003 ip daddr 192.0.2.10 tcp dport 2000-2001 accept comment "`+pfwRange+`"`,
	)
	inOrder(t, chainOf(t, script, "input"),
		"iif lo accept",
		`iifname @`+natWAN+` ct mark & 0x0000ffff == 0x00000004 meta nfproto ipv4 tcp dport 22 accept comment "`+pfwSSH+`"`,
	)
	if strings.Contains(script, pfwOff) {
		t.Fatalf("a disabled forward rendered:\n%s", script)
	}
	if n := strings.Count(script, pfwSkip); n != 1 {
		t.Fatalf("the exclusion rendered %d lines; it has no associated rule", n)
	}
}

// The associated rule comes before the policy, so a later rule cannot shadow the forward.
func TestAssociatedRuleBeforePolicy(t *testing.T) {
	forward := chainOf(t, table(t, render(t, fixture(t, "nat-port-forwards"))), "forward")
	policy := strings.Index(forward, "comment \"rul_")
	if at := strings.Index(forward, pfwWeb); at < 0 || policy < 0 || at > policy {
		t.Fatalf("policy before the associated rule:\n%s", forward)
	}
}

func natChange(t *testing.T, edit func(forwards []any)) Input {
	t.Helper()
	return change(t, fixture(t, "nat-port-forwards"), func(d map[string]any) {
		edit(d["nat"].(map[string]any)["portForwards"].([]any))
	})
}

func TestForwardWithoutFilterRule(t *testing.T) {
	script := table(t, render(t, natChange(t, func(f []any) { f[0].(map[string]any)["filterRule"] = "none" })))
	if !strings.Contains(chainOf(t, script, "prerouting"), pfwWeb) || strings.Contains(chainOf(t, script, "forward"), pfwWeb) {
		t.Fatalf("filterRule none:\n%s", script)
	}
}

// Each translated connection is logged once: not its reflection, and not one a forward leaves alone.
func TestPortForwardLog(t *testing.T) {
	for _, filterRule := range []string{"auto", "none"} {
		body := chainOf(t, table(t, render(t, natChange(t, func(f []any) {
			for _, v := range f {
				pf := v.(map[string]any)
				pf["log"] = true
				if pf["noRedirect"] != true {
					pf["filterRule"], pf["reflection"] = filterRule, true
				}
			}
		}))), "prerouting")
		for id, logged := range map[string]bool{pfwWeb: true, pfwSkip: false, pfwRange: true, pfwSSH: true} {
			ingress, reflected := 0, 0
			for line := range strings.Lines(body) {
				if !strings.HasSuffix(line, ` comment "`+id+"\"\n") {
					continue
				}
				want := 0
				if strings.Contains(line, "iifname @internal") {
					reflected++
				} else if ingress++; logged {
					want = strings.Count(line, `log prefix "andaru translate `+id+`" group 1 `)
					if want != 1 {
						t.Errorf("%s, filterRule %s: not logged: %s", id, filterRule, line)
					}
				}
				if n := strings.Count(line, "log "); n != want {
					t.Errorf("%s, filterRule %s: %d log statements: %s", id, filterRule, n, line)
				}
			}
			if ingress == 0 || reflected == 0 == logged {
				t.Errorf("%s, filterRule %s: %d lines, %d reflected", id, filterRule, ingress, reflected)
			}
		}
	}
}

func TestNATNeedsManagement(t *testing.T) {
	in := change(t, fixture(t, "nat-port-forwards"), func(d map[string]any) {
		delete(d, "management")
		d["nat"].(map[string]any)["outbound"] = map[string]any{"mode": "none"}
		d["rules"] = []any{}
	})
	result := render(t, in)
	if result.Realizable || !strings.Contains(golden(result), "MANAGEMENT_REQUIRED") {
		t.Fatalf("realizable without a filter: %+v", result.Findings)
	}
}

func TestTCPUDPForward(t *testing.T) {
	script := table(t, render(t, natChange(t, func(f []any) {
		f[0].(map[string]any)["protocol"] = "tcp-udp"
		f[0].(map[string]any)["ports"] = "53"
		delete(f[0].(map[string]any), "targetPort")
	})))
	inOrder(t, chainOf(t, script, "prerouting"),
		`iifname @`+natWAN+` meta nfproto ipv4 fib daddr . iif type local meta l4proto { tcp, udp } th dport 53 log prefix "andaru translate `+pfwWeb+`" group 1 ct mark set ct mark & 0xffff0000 | 0x00000001 dnat ip to 192.0.2.10 comment "`+pfwWeb+`"`)
	inOrder(t, chainOf(t, script, "forward"),
		`iifname @`+natWAN+` ct mark & 0x0000ffff == 0x00000001 ip daddr 192.0.2.10 meta l4proto { tcp, udp } th dport 53 accept comment "`+pfwWeb+`"`)
}

func TestAddressTo(t *testing.T) {
	script := table(t, render(t, natChange(t, func(f []any) {
		f[0].(map[string]any)["to"] = map[string]any{"address": "adr_00000007-0000-4000-8000-000000000007"}
	})))
	inOrder(t, chainOf(t, script, "prerouting"),
		`iifname @`+natWAN+` ip daddr @`+natBlocked+` tcp dport 8080 log prefix "andaru translate `+pfwWeb+`" group 1 ct mark set ct mark & 0xffff0000 | 0x00000001 dnat ip to 192.0.2.10:80 comment "`+pfwWeb+`"`)
	inOrder(t, chainOf(t, script, "forward"),
		`iifname @`+natWAN+` ct mark & 0x0000ffff == 0x00000001 ip daddr 192.0.2.10 tcp dport 80 accept comment "`+pfwWeb+`"`)
}

// A negated destination is the complement of the plain one among unicast destinations, for the firewall itself
// and for an address alias. Its internal clients reach a target beside them through the hairpin masquerade.
func TestNegatedTo(t *testing.T) {
	script := table(t, render(t, natChange(t, func(f []any) {
		f[0].(map[string]any)["toNegated"] = true
		f[3].(map[string]any)["to"] = map[string]any{"address": "adr_00000007-0000-4000-8000-000000000007"}
		f[3].(map[string]any)["toNegated"] = true
	})))
	inOrder(t, chainOf(t, script, "prerouting"),
		`iifname @`+natWAN+` meta nfproto ipv4 fib daddr . iif type != local fib daddr type != { broadcast, multicast } tcp dport 8080 log prefix "andaru translate `+pfwWeb+`" group 1 ct mark set ct mark & 0xffff0000 | 0x00000001 dnat ip to 192.0.2.10:80 comment "`+pfwWeb+`"`,
		`iifname @`+natWAN+` ip daddr != @`+natBlocked+` fib daddr type != { broadcast, multicast } tcp dport 2222 ct mark set ct mark & 0xffff0000 | 0x00000004 redirect to :22 comment "`+pfwSSH+`"`)
	inOrder(t, chainOf(t, script, "postrouting"), `oifname "ens19" ct status dnat ip saddr 192.0.2.0/24 masquerade comment "reflection"`)
	// A negated forward to the firewall itself has no reply to bring back.
	local := table(t, render(t, natChange(t, func(f []any) { f[3].(map[string]any)["toNegated"] = true })))
	if strings.Contains(local, `comment "reflection"`) {
		t.Fatalf("hairpin for a local target:\n%s", local)
	}
}

// A target that is one of the firewall's own addresses is local delivery: its rule goes in input.
func TestForwardToAFirewallAddress(t *testing.T) {
	script := table(t, render(t, natChange(t, func(f []any) {
		f[0].(map[string]any)["target"] = map[string]any{"address": "192.0.2.1"}
	})))
	if strings.Contains(chainOf(t, script, "forward"), pfwWeb) || !strings.Contains(chainOf(t, script, "input"), pfwWeb) {
		t.Fatalf("firewall address target:\n%s", script)
	}
}

const (
	otoServer  = "oto_00000002-0000-4000-8000-000000000002"
	otoBlock   = "oto_00000003-0000-4000-8000-000000000003"
	natPartner = "adr_00000007_0000_4000_8000_000000000007_4"
)

func TestOneToOneRendering(t *testing.T) {
	script := table(t, render(t, fixture(t, "nat-one-to-one")))
	inOrder(t, chainOf(t, script, "prerouting"),
		`iifname @`+natWAN+` meta nfproto ipv4 fib daddr . iif type local tcp dport 8080 ct mark set ct mark & 0xffff0000 | 0x00000001 dnat ip to 192.0.2.10:80 comment "`+pfwWeb+`"`,
		`iifname @internal fib daddr type local ip daddr != @internal_4 tcp dport 8080 ct mark set ct mark & 0xffff0000 | 0x00000001 dnat ip to 192.0.2.10:80 comment "`+pfwWeb+`"`,
		`iifname @`+natWAN+` dnat ip to ip daddr map { 10.0.1.29 : 192.0.2.30 } comment "`+otoServer+`"`,
		`iifname @internal dnat ip to ip daddr map { 10.0.1.29 : 192.0.2.30 } comment "`+otoServer+`"`,
		// The exclusion of 192.0.2.31 carves its external counterpart out of the mapping.
		`iifname @`+natWAN+` ip saddr @`+natPartner+` ip daddr != { 203.0.113.31 } dnat ip prefix to ip daddr map { 203.0.113.16/28 : 192.0.2.16/28 } comment "`+otoBlock+`"`,
	)
	inOrder(t, chainOf(t, script, "postrouting"),
		`oifname @`+natWAN+` snat ip to ip saddr map { 192.0.2.30 : 10.0.1.29 } comment "`+otoServer+`"`,
		`oifname @`+natWAN+` ip daddr @`+natPartner+` ip saddr != { 192.0.2.31 } snat ip prefix to ip saddr map { 192.0.2.16/28 : 203.0.113.16/28 } comment "`+otoBlock+`"`,
		`oifname "ens19" ct status dnat ip saddr 192.0.2.0/24 masquerade comment "reflection"`,
		// Excluded and unmapped hosts still leave through the outbound masquerade, after every 1:1 line.
		"fib saddr type != local oifname @uplinks meta nfproto ipv4 masquerade",
	)
	if !strings.Contains(script, `set internal { type ifname; elements = { "ens19" }; }`) || !strings.Contains(script, `set internal_4 { type ipv4_addr; elements = { 192.0.2.1 }; }`) {
		t.Fatalf("reflection sets:\n%s", script)
	}
}

// Without reflection there is no hairpin masquerade and no reflection set.
func TestNoReflectionNoHairpin(t *testing.T) {
	script := table(t, render(t, change(t, fixture(t, "nat-one-to-one"), func(d map[string]any) {
		nat := d["nat"].(map[string]any)
		for _, list := range []string{"portForwards", "oneToOne"} {
			for _, e := range nat[list].([]any) {
				delete(e.(map[string]any), "reflection")
			}
		}
	})))
	if strings.Contains(script, "reflection") || strings.Contains(script, "@internal") {
		t.Fatalf("reflection rendered without being asked for:\n%s", script)
	}
}

func findingAt(result Result, code, path string) bool {
	for _, f := range result.Findings {
		if f.Code == code && f.Path == path {
			return true
		}
	}
	return false
}

func TestProxyARPWarning(t *testing.T) {
	external := func(addr string) Result {
		return render(t, change(t, fixture(t, "nat-one-to-one"), func(d map[string]any) {
			d["nat"].(map[string]any)["oneToOne"].([]any)[1].(map[string]any)["external"] = addr
		}))
	}
	if r := external("10.0.1.50"); !findingAt(r, "PROXY_ARP_REQUIRED", "/nat/oneToOne/1/external") || !r.Realizable {
		t.Fatalf("10.0.1.50: %+v", r.Findings)
	}
	if r := external("10.0.1.29"); findingAt(r, "PROXY_ARP_REQUIRED", "/nat/oneToOne/1/external") {
		t.Fatalf("an address the WAN holds needs no proxy ARP: %+v", r.Findings)
	}
}

// A proxy ARP entry on the uplink answers for the 1:1 externals it covers, and only those.
func TestProxyARPCovers(t *testing.T) {
	r := render(t, fixture(t, "proxy-arp"))
	if findingAt(r, "PROXY_ARP_REQUIRED", "/nat/oneToOne/1/external") || findingAt(r, "PROXY_ARP_REQUIRED", "/nat/oneToOne/2/external") || !findingAt(r, "PROXY_ARP_REQUIRED", "/nat/oneToOne/3/external") {
		t.Fatalf("findings %+v", r.Findings)
	}
	// A /28 that only half-overlaps the /29 entry is not covered.
	r = render(t, change(t, fixture(t, "proxy-arp"), func(d map[string]any) {
		d["nat"].(map[string]any)["oneToOne"].([]any)[2].(map[string]any)["external"] = "10.0.2.0/28"
		d["nat"].(map[string]any)["oneToOne"].([]any)[2].(map[string]any)["internal"] = "192.0.2.16/28"
	}))
	if !findingAt(r, "PROXY_ARP_REQUIRED", "/nat/oneToOne/2/external") {
		t.Fatalf("a half-covered /28: %+v", r.Findings)
	}
	// On another segment, the entry covers nothing.
	r = render(t, change(t, fixture(t, "proxy-arp"), func(d map[string]any) {
		d["virtualAddresses"].([]any)[0].(map[string]any)["segment"] = "seg_00000002-0000-4000-8000-000000000002"
	}))
	if !findingAt(r, "PROXY_ARP_REQUIRED", "/nat/oneToOne/1/external") {
		t.Fatalf("findings %+v", r.Findings)
	}
}

// A WAN address learned by DHCP inside a 1:1 range would hand the firewall's own traffic to the inside host.
func TestOneToOneLearnedAddress(t *testing.T) {
	in := fixture(t, "nat-one-to-one")
	for i := range in.Links {
		if in.Links[i].Name == "ens18" {
			// 10.0.1.29 is the declared extra WAN address the server's 1:1 uses: holding it is the point, not a conflict.
			in.Links[i].Addresses = append(in.Links[i].Addresses, host.AddressStatus{Family: "ipv4", Address: "203.0.113.17", PrefixLength: 28, Scope: "global"},
				host.AddressStatus{Family: "ipv4", Address: "10.0.1.29", PrefixLength: 16, Scope: "global"})
		}
	}
	r := render(t, in)
	if r.Realizable || !findingAt(r, "ONE_TO_ONE_OWN_ADDRESS", "/nat/oneToOne/2/external") || findingAt(r, "ONE_TO_ONE_OWN_ADDRESS", "/nat/oneToOne/1/external") {
		t.Fatalf("findings %+v", r.Findings)
	}
	r = render(t, change(t, in, func(d map[string]any) {
		d["nat"].(map[string]any)["oneToOne"].([]any)[0].(map[string]any)["internal"] = "192.0.2.17"
	}))
	if !r.Realizable || findingAt(r, "ONE_TO_ONE_OWN_ADDRESS", "/nat/oneToOne/2/external") {
		t.Fatalf("an exclusion leaves the address out: findings %+v", r.Findings)
	}
}

// The outbound masquerade leaves from the first address whose subnet holds the gateway, which 1:1 NAT may not take over.
func TestOneToOneMasqueradeAddress(t *testing.T) {
	second := []any{"10.0.1.19/16", "198.51.100.5/24", "198.51.100.6/24"}
	for name, c := range map[string]struct {
		addresses         []any
		gateway, external string
		refused           string // the address that the finding names
		excluded          string // the internal host of the exclusion before the entry
	}{
		"the gateway's subnet is the second": {second, "198.51.100.1", "198.51.100.5", "198.51.100.5", ""},
		"a range that holds it":              {second, "198.51.100.1", "198.51.100.4/30", "198.51.100.5", ""},
		"another address of that subnet":     {second, "198.51.100.1", "198.51.100.6", "", ""},
		"an extra block":                     {[]any{"10.0.1.19/16", "198.51.100.5/29"}, "10.0.0.1", "198.51.100.5", "", ""}, // only traffic to its own hosts leaves from it
		"behind a link-local transit":        {[]any{"169.254.1.2/16", "198.51.100.5/32", "198.51.100.6/32"}, "169.254.1.1", "198.51.100.5", "198.51.100.5", ""},
		"no gateway":                         {[]any{"169.254.1.2/16", "198.51.100.5/24"}, "", "198.51.100.5", "", ""},
		"another one behind it":              {[]any{"169.254.1.2/16", "198.51.100.5/32", "198.51.100.6/32"}, "169.254.1.1", "198.51.100.6", "", ""},
		"a range without it by an exclusion": {second, "198.51.100.1", "198.51.100.4/30", "", "192.0.2.17"},
		"an exclusion beside it":             {second, "198.51.100.1", "198.51.100.4/30", "198.51.100.5", "192.0.2.18"},
		"an excluded entry":                  {second, "198.51.100.1", "198.51.100.5", "", "192.0.2.30"},
	} {
		r := render(t, change(t, fixture(t, "nat-one-to-one"), func(d map[string]any) {
			ipv4 := d["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["ipv4"].(map[string]any)
			ipv4["addresses"], ipv4["gateway"] = c.addresses, c.gateway // "" is none
			entry := d["nat"].(map[string]any)["oneToOne"].([]any)[1].(map[string]any)
			entry["external"] = c.external
			if strings.HasSuffix(c.external, "/30") {
				entry["internal"] = "192.0.2.16/30"
			}
			if c.excluded != "" {
				d["nat"].(map[string]any)["oneToOne"].([]any)[0].(map[string]any)["internal"] = c.excluded
			}
		}))
		var refused []any
		for _, f := range r.Findings {
			if f.Code == "ONE_TO_ONE_OWN_ADDRESS" && f.Path == "/nat/oneToOne/1/external" {
				refused = append(refused, f.Params["address"])
			}
		}
		want := []any{c.refused}
		if c.refused == "" {
			want = nil
		}
		if !slices.Equal(refused, want) || r.Realizable != (c.refused == "") {
			t.Errorf("%s: refused for %v, want %v; findings %+v", name, refused, want, r.Findings)
		}
	}
}

// A range kept on the same ports needs no port change: every port goes to itself, not to the first.
func TestSelfRangeWithoutShift(t *testing.T) {
	script := table(t, render(t, natChange(t, func(f []any) {
		f[3].(map[string]any)["ports"] = "1000-1001"
		f[3].(map[string]any)["targetPort"] = 1000
	})))
	inOrder(t, chainOf(t, script, "prerouting"),
		`iifname @`+natWAN+` meta nfproto ipv4 fib daddr . iif type local tcp dport 1000-1001 ct mark set ct mark & 0xffff0000 | 0x00000004 redirect comment "`+pfwSSH+`"`)
}

// Reflection keeps the forward's source match, as pfSense's reflection rdr does.
func TestReflectionKeepsTheSource(t *testing.T) {
	script := table(t, render(t, change(t, fixture(t, "nat-one-to-one"), func(d map[string]any) {
		d["nat"].(map[string]any)["portForwards"].([]any)[0].(map[string]any)["from"] = []any{"adr_00000007-0000-4000-8000-000000000007"}
	})))
	inOrder(t, chainOf(t, script, "prerouting"),
		`iifname @internal ip saddr @`+natPartner+` fib daddr type local ip daddr != @internal_4 tcp dport 8080 ct mark set ct mark & 0xffff0000 | 0x00000001 dnat ip to 192.0.2.10:80 comment "`+pfwWeb+`"`)
}

// An exclusion carves its hosts out of later entries of its own zone only.
func TestOneToOneExclusionStaysInItsZone(t *testing.T) {
	script := table(t, render(t, change(t, fixture(t, "nat-one-to-one"), func(d map[string]any) {
		d["nat"].(map[string]any)["oneToOne"].([]any)[0].(map[string]any)["zone"] = "zon_00000002-0000-4000-8000-000000000002"
	})))
	if strings.Contains(script, "192.0.2.31") {
		t.Fatalf("an exclusion in the LAN zone carved hosts out of WAN entries:\n%s", script)
	}
}

// A self forward's associated rule must not admit a connection a 1:1 entry translated to the same host and port.
func TestSelfRuleExcludesOneToOneTraffic(t *testing.T) {
	forward := chainOf(t, table(t, render(t, fixture(t, "nat-one-to-one"))), "forward")
	// The forward marks what it translates; its rule admits that mark only, never a 1:1 translation.
	inOrder(t, forward,
		`iifname @`+natWAN+` ct mark & 0x0000ffff == 0x00000001 ip daddr 192.0.2.10 tcp dport 80 accept comment "`+pfwWeb+`"`)
	if strings.Contains(forward, "one_to_one") {
		t.Fatalf("the 1:1 blacklist would drop a forward on an extra WAN address:\n%s", forward)
	}
}

// Two forwards to the same target and port: each rule admits only what its own forward translated.
func TestEachRuleAdmitsItsOwnForward(t *testing.T) {
	script := table(t, render(t, fixture(t, "nat-port-forwards")))
	inOrder(t, chainOf(t, script, "prerouting"),
		`iifname @`+natWAN+` meta nfproto ipv4 fib daddr . iif type local tcp dport 8080 log prefix "andaru translate `+pfwWeb+`" group 1 ct mark set ct mark & 0xffff0000 | 0x00000001 dnat ip to 192.0.2.10:80 comment "`+pfwWeb+`"`,
		`iifname @`+natWAN+` meta nfproto ipv4 fib daddr . iif type local tcp dport 2222 ct mark set ct mark & 0xffff0000 | 0x00000004 redirect to :22 comment "`+pfwSSH+`"`)
	inOrder(t, chainOf(t, script, "input"),
		`iifname @`+natWAN+` ct mark & 0x0000ffff == 0x00000004 meta nfproto ipv4 tcp dport 22 accept comment "`+pfwSSH+`"`)
}

// A 1:1 entry restricted to peers keeps that restriction on its reflection copy.
func TestOneToOneReflectionKeepsDestination(t *testing.T) {
	script := table(t, render(t, change(t, fixture(t, "nat-one-to-one"), func(d map[string]any) {
		d["nat"].(map[string]any)["oneToOne"].([]any)[2].(map[string]any)["reflection"] = true
	})))
	inOrder(t, chainOf(t, script, "prerouting"),
		`iifname @internal ip saddr @`+natPartner+` ip daddr != { 203.0.113.31 } dnat ip prefix to ip daddr map { 203.0.113.16/28 : 192.0.2.16/28 } comment "`+otoBlock+`"`)
}

// A negated 1:1 destination names every left-out peer on one line, both ways and on its reflection copy.
func TestOneToOneNegatedDestination(t *testing.T) {
	const other = "adr_00000008-0000-4000-8000-000000000008"
	script := table(t, render(t, change(t, fixture(t, "nat-one-to-one"), func(d map[string]any) {
		d["aliases"].(map[string]any)["addresses"] = append(d["aliases"].(map[string]any)["addresses"].([]any),
			map[string]any{"id": other, "name": "other", "kind": "host", "address": "198.51.100.8"})
		o := d["nat"].(map[string]any)["oneToOne"].([]any)[2].(map[string]any)
		o["destination"] = append(o["destination"].([]any), other)
		o["destinationNegated"], o["reflection"] = true, true
	})))
	not := `ip saddr != @` + natPartner + ` ip saddr != @adr_00000008_0000_4000_8000_000000000008_4`
	inOrder(t, chainOf(t, script, "prerouting"),
		`iifname @`+natWAN+` `+not+` ip daddr != { 203.0.113.31 } dnat ip prefix to ip daddr map { 203.0.113.16/28 : 192.0.2.16/28 } comment "`+otoBlock+`"`,
		`iifname @internal `+not+` ip daddr != { 203.0.113.31 } dnat ip prefix to ip daddr map { 203.0.113.16/28 : 192.0.2.16/28 } comment "`+otoBlock+`"`)
	inOrder(t, chainOf(t, script, "postrouting"),
		`oifname @`+natWAN+` ip daddr != @`+natPartner+` ip daddr != @adr_00000008_0000_4000_8000_000000000008_4 ip saddr != { 192.0.2.31 } snat ip prefix to ip saddr map { 192.0.2.16/28 : 203.0.113.16/28 } comment "`+otoBlock+`"`)
}

// A target the firewall learned by DHCP is local delivery too: its rule goes in input.
func TestForwardToALearnedFirewallAddress(t *testing.T) {
	in := natChange(t, func(f []any) { f[0].(map[string]any)["target"] = map[string]any{"address": "203.0.113.5"} })
	for i := range in.Links {
		if in.Links[i].Name == "ens18" {
			in.Links[i].Addresses = append(in.Links[i].Addresses, host.AddressStatus{Family: "ipv4", Address: "203.0.113.5", PrefixLength: 24, Scope: "global"})
		}
	}
	script := table(t, render(t, in))
	if strings.Contains(chainOf(t, script, "forward"), pfwWeb) || !strings.Contains(chainOf(t, script, "input"), pfwWeb) {
		t.Fatalf("learned address target:\n%s", script)
	}
}

// A proxy ARP entry is not the firewall's own: reflection may take it.
func TestProxyARPNotOwn(t *testing.T) {
	r := render(t, change(t, fixture(t, "virtual"), func(d map[string]any) {
		d["virtualAddresses"] = append(d["virtualAddresses"].([]any), map[string]any{"id": "vip_00000003-0000-4000-8000-000000000003", "name": "proxied",
			"kind": "proxyArp", "segment": "seg_00000002-0000-4000-8000-000000000002", "address": "192.0.2.50"})
	}))
	if script := table(t, r); !strings.Contains(script, "set virtual_4 { type ipv4_addr; elements = { 172.16.53.53 }; }") {
		t.Fatalf("virtual set:\n%s", script)
	}
}
