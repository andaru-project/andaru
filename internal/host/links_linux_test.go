package host

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain runs controlled child processes without a shell or a fake production mode.
func TestMain(m *testing.M) {
	if i := slices.Index(os.Args, "--inventory-helper"); i >= 0 {
		mode := os.Args[i+1]
		if i+2 < len(os.Args) && os.Args[i+2] != "" {
			if err := os.WriteFile(os.Args[i+2], []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
				os.Exit(91)
			}
		}
		switch mode {
		case "boundary", "oversize":
			n := 4 * 1024 * 1024
			if mode == "oversize" {
				n++
			}
			_, _ = io.WriteString(os.Stdout, "[]"+strings.Repeat(" ", n-2))
			if mode == "oversize" {
				time.Sleep(time.Hour) // until killed
			}
		case "interrupted":
			_, _ = io.WriteString(os.Stdout, "[]")
			_, _ = io.WriteString(os.Stderr, "Dump was interrupted and may be inconsistent.\n")
		case "interrupted-once", "interrupted-once-failing", "terminated-once":
			_, _ = io.WriteString(os.Stdout, "[]")
			if _, err := os.Stat(os.Args[i+2] + ".seen"); err != nil {
				_ = os.WriteFile(os.Args[i+2]+".seen", nil, 0o600)
				warning := "Dump was interrupted and may be inconsistent.\n"
				if mode == "terminated-once" {
					warning = "Dump terminated\n"
				}
				_, _ = io.WriteString(os.Stderr, warning)
				if mode == "interrupted-once-failing" {
					os.Exit(1)
				}
			}
		case "stderr":
			_, _ = io.WriteString(os.Stderr, "stderr-proof:"+strings.Repeat("x", 8192)+":stderr-proof")
			os.Exit(42)
		case "exit":
			_, _ = io.WriteString(os.Stdout, "partial")
			os.Exit(42)
		case "hang":
			_, _ = io.WriteString(os.Stdout, "partial")
			time.Sleep(time.Hour) // until killed
		default:
			os.Exit(92)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestParseLinksPreservesHostAddresses(t *testing.T) {
	data := []byte(`[
	 {"ifindex":2,"ifname":"eth0","link_type":"ether","operstate":"UP","mtu":1500,"flags":["UP","LOWER_UP"],"address":"02:00:00:00:00:02","unused":true,"addr_info":[{"family":"inet","local":"192.0.2.7","prefixlen":24,"scope":"global","valid_life_time":4294967295},{"family":"inet6","local":"2001:db8::7","prefixlen":64,"scope":"global"}]},
	 {"ifindex":1,"ifname":"lo","link_type":"loopback","operstate":"UNKNOWN","mtu":65536,"flags":["LOOPBACK"],"address":"00:00:00:00:00:00","addr_info":[]},
	 {"ifindex":3,"ifname":"veth-test","link_type":"ether","operstate":"DOWN","mtu":1500,"addr_info":[]}
	]`)
	got, err := ParseLinks(data)
	if err != nil || len(got) != 3 {
		t.Fatalf("snapshot: %#v, %v", got, err)
	}
	if got[0].IfIndex != 1 || got[1].IfIndex != 2 || got[2].IfIndex != 3 {
		t.Fatalf("wrong link order: %#v", got)
	}
	if got[0].Name != "lo" || got[0].OperState != "UNKNOWN" || got[0].LinkAddress != "00:00:00:00:00:00" {
		t.Fatalf("invented loopback metadata: %#v", got[0])
	}
	if got[1].Name != "eth0" || got[1].MTU != 1500 || got[1].LinkType != "ether" || got[1].LinkAddress != "02:00:00:00:00:02" || !slices.Equal(got[1].Flags, []string{"UP", "LOWER_UP"}) {
		t.Fatalf("lost link metadata: %#v", got[1])
	}
	byFamily := map[string]AddressStatus{}
	for _, address := range got[1].Addresses {
		byFamily[address.Family] = address
	}
	if len(got[1].Addresses) != 2 || byFamily["ipv4"].Address != "192.0.2.7" || byFamily["ipv4"].PrefixLength != 24 || byFamily["ipv4"].Scope != "global" || byFamily["ipv6"].Address != "2001:db8::7" || byFamily["ipv6"].PrefixLength != 64 {
		t.Fatalf("lost host bits/family/prefix: %#v", got[1].Addresses)
	}
	if got[2].LinkAddress != "" || got[2].Addresses == nil || got[2].Flags == nil || got[0].Addresses == nil {
		t.Fatalf("invented link address or null arrays: %#v", got)
	}
	body, err := json.Marshal(got[2])
	if err != nil || strings.Contains(string(body), "linkAddress") || strings.Contains(string(body), "null") {
		t.Fatalf("unknown/empty data encoded incorrectly: %s, %v", body, err)
	}
}

func validToolLink() map[string]any {
	return map[string]any{
		"ifindex": 2, "ifname": "eth0", "link_type": "ether", "operstate": "UP", "mtu": 1500,
		"flags":     []string{"UP"},
		"addr_info": []any{map[string]any{"family": "inet", "local": "192.0.2.7", "prefixlen": 24, "scope": "global"}},
	}
}

func TestParseLinksRejectsInvalidInventory(t *testing.T) {
	cases := []struct {
		name   string
		change func(map[string]any)
	}{
		{"zero index", func(v map[string]any) { v["ifindex"] = 0 }},
		{"negative index", func(v map[string]any) { v["ifindex"] = -1 }},
		{"wrong index type", func(v map[string]any) { v["ifindex"] = "2" }},
		{"missing name", func(v map[string]any) { delete(v, "ifname") }},
		{"missing type", func(v map[string]any) { delete(v, "link_type") }},
		{"missing state", func(v map[string]any) { delete(v, "operstate") }},
		{"missing mtu", func(v map[string]any) { delete(v, "mtu") }},
		{"negative mtu", func(v map[string]any) { v["mtu"] = -1 }},
		{"bad address", func(v map[string]any) { v["addr_info"].([]any)[0].(map[string]any)["local"] = "not-an-ip" }},
		{"unknown family", func(v map[string]any) { v["addr_info"].([]any)[0].(map[string]any)["family"] = "packet" }},
		{"family mismatch", func(v map[string]any) { v["addr_info"].([]any)[0].(map[string]any)["family"] = "inet6" }},
		{"IPv6 literal in IPv4 family", func(v map[string]any) { v["addr_info"].([]any)[0].(map[string]any)["local"] = "2001:db8::7" }},
		{"negative prefix", func(v map[string]any) { v["addr_info"].([]any)[0].(map[string]any)["prefixlen"] = -1 }},
		{"ipv4 prefix", func(v map[string]any) { v["addr_info"].([]any)[0].(map[string]any)["prefixlen"] = 33 }},
		{"ipv6 prefix", func(v map[string]any) {
			a := v["addr_info"].([]any)[0].(map[string]any)
			a["family"], a["local"], a["prefixlen"] = "inet6", "2001:db8::7", 129
		}},
		{"missing prefix", func(v map[string]any) { delete(v["addr_info"].([]any)[0].(map[string]any), "prefixlen") }},
		{"missing scope", func(v map[string]any) { delete(v["addr_info"].([]any)[0].(map[string]any), "scope") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := validToolLink()
			tc.change(v)
			body, err := json.Marshal([]any{validToolLinkWithIndex(1, "first"), v})
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseLinks(body)
			if err == nil || got != nil {
				t.Fatalf("accepted invalid/partial inventory: %#v, %v", got, err)
			}
		})
	}
	for _, body := range []string{"[", "null", "{}", "[] {}"} {
		if got, err := ParseLinks([]byte(body)); err == nil || got != nil {
			t.Fatalf("accepted malformed inventory %q: %#v, %v", body, got, err)
		}
	}
	body, _ := json.Marshal([]any{validToolLink()})
	body = []byte(strings.Replace(string(body), "eth0", "eth"+string([]byte{0xff}), 1))
	if got, err := ParseLinks(body); err == nil || got != nil {
		t.Fatalf("invalid UTF-8 was silently replaced: %#v, %v", got, err)
	}
	for _, pair := range [][]any{
		{validToolLinkWithIndex(2, "eth0"), validToolLinkWithIndex(2, "other")},
		{validToolLinkWithIndex(2, "eth0"), validToolLinkWithIndex(3, "eth0")},
	} {
		body, _ := json.Marshal(pair)
		if got, err := ParseLinks(body); err == nil || got != nil {
			t.Fatalf("accepted duplicate identity: %#v, %v", got, err)
		}
	}
}

func validToolLinkWithIndex(index int, name string) map[string]any {
	v := validToolLink()
	v["ifindex"], v["ifname"] = index, name
	return v
}

func TestReadCommandBoundsAndCancellation(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("exact stdout boundary", func(t *testing.T) {
		body, err := readCommand(context.Background(), executable, "--inventory-helper", "boundary")
		if err != nil || len(body) != 4*1024*1024 {
			t.Fatalf("exact boundary rejected: bytes=%d err=%v", len(body), err)
		}
		if _, err := ParseLinks(body); err != nil {
			t.Fatalf("boundary JSON corrupted: %v", err)
		}
	})
	t.Run("oversize terminates and reaps child", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pid")
		// The child never ends on its own: readCommand returns before the context's backstop only if it killed it.
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		body, err := readCommand(ctx, executable, "--inventory-helper", "oversize", pidFile)
		if !errors.Is(err, errOutputLimit) || body != nil {
			t.Fatalf("oversize not rejected at the reader: bytes=%d err=%v", len(body), err)
		}
		if ctx.Err() != nil {
			t.Fatal("oversize child survived until its context deadline")
		}
		assertReaped(t, pidFile)
	})
	t.Run("nonzero exit has no partial data", func(t *testing.T) {
		body, err := readCommand(context.Background(), executable, "--inventory-helper", "exit")
		if err == nil || body != nil {
			t.Fatalf("failed command became partial success: %q, %v", body, err)
		}
	})
	t.Run("successful exit with incomplete dump warning", func(t *testing.T) {
		body, err := readCommand(context.Background(), executable, "--inventory-helper", "interrupted")
		if err == nil || body != nil || !strings.Contains(err.Error(), "interrupted") {
			t.Fatalf("incomplete dump became success: %q, %v", body, err)
		}
	})
	// The kernel interrupts a dump only when a change lands during it: the next one is normally whole (#596).
	t.Run("an interrupted dump runs again", func(t *testing.T) {
		for _, mode := range []string{"interrupted-once", "interrupted-once-failing", "terminated-once"} {
			body, err := readCommand(context.Background(), executable, "--inventory-helper", mode, filepath.Join(t.TempDir(), "pid"))
			if err != nil || string(body) != "[]" {
				t.Fatalf("%s: %q, %v", mode, body, err)
			}
		}
	})
	t.Run("stderr retained but bounded", func(t *testing.T) {
		body, err := readCommand(context.Background(), executable, "--inventory-helper", "stderr")
		if err == nil || body != nil || !strings.Contains(err.Error(), "stderr-proof") || len(err.Error()) > 4096+512 {
			t.Fatalf("missing/unbounded diagnostic: body=%q err=%v", body, err)
		}
	})
	t.Run("cancellation kills and reaps child", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pid")
		backstop, stop := context.WithTimeout(context.Background(), time.Minute) // ends the wait for a child that never writes its pid
		defer stop()
		ctx, cancel := context.WithCancel(backstop)
		defer cancel()
		go func() {
			// Cancelled once the child runs: before, readCommand would not start it at all.
			for data, _ := os.ReadFile(pidFile); len(data) == 0 && ctx.Err() == nil; data, _ = os.ReadFile(pidFile) {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		body, err := readCommand(ctx, executable, "--inventory-helper", "hang", pidFile)
		if !errors.Is(err, context.Canceled) || body != nil {
			t.Fatalf("cancelled command became success/wrong error: %q, %v", body, err)
		}
		assertReaped(t, pidFile)
	})
}

func assertReaped(t *testing.T, pidFile string) {
	t.Helper()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid controlled child PID %q: %v", data, err)
	}
	var status syscall.WaitStatus
	got, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
	if !errors.Is(err, syscall.ECHILD) {
		if got == 0 && err == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			_, _ = syscall.Wait4(pid, &status, 0, nil)
		}
		t.Fatal(fmt.Sprintf("child was not reaped: pid=%d wait=%d err=%v", pid, got, err))
	}
}

//go:embed testdata/ip-d-j-address.json
var detailedInventory []byte

func TestParseLinksObservesKindAndPermanentAddress(t *testing.T) {
	got, err := ParseLinks(detailedInventory)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"lo": "", "d0": "dummy", "v6": "vlan", "br0": "bridge"}
	for _, link := range got {
		if link.Kind != want[link.Name] || link.PermanentAddress != link.LinkAddress {
			t.Fatalf("%s: kind=%q permanent=%q address=%q", link.Name, link.Kind, link.PermanentAddress, link.LinkAddress)
		}
	}
	// ip prints permaddr only when it differs from the current address.
	changed, err := ParseLinks([]byte(`[{"ifindex":2,"ifname":"eth1","link_type":"ether","operstate":"UP","mtu":1500,"flags":[],"address":"02:11:22:33:44:55","permaddr":"52:54:00:aa:bb:02","addr_info":[]}]`))
	if err != nil || changed[0].PermanentAddress != "52:54:00:aa:bb:02" || changed[0].LinkAddress != "02:11:22:33:44:55" {
		t.Fatalf("permaddr not preferred: %#v %v", changed, err)
	}
	body, err := json.Marshal(append(got, changed...))
	if err != nil {
		t.Fatal(err)
	}
	// The web UI tells hardware from virtual links by kind, and saves a port by its permanent address.
	for _, served := range []string{`"permanentAddress":"52:54:00:aa:bb:02"`, `"kind":"dummy"`} {
		if !strings.Contains(string(body), served) {
			t.Fatalf("status response lacks %s: %s", served, body)
		}
	}
	for _, leaked := range []string{"Kind", "PermanentAddress", "permaddr"} {
		if strings.Contains(string(body), leaked) {
			t.Fatalf("status response uses an internal name: found %q", leaked)
		}
	}
}

func TestLinkInventoryArgs(t *testing.T) {
	if !slices.Equal(linkInventoryArgs, []string{"-d", "-j", "address", "show"}) {
		t.Fatalf("inventory must request link details: %v", linkInventoryArgs)
	}
}

func TestParseLinksIPv6AddressFlags(t *testing.T) {
	links, err := ParseLinks([]byte(`[{"ifindex":2,"ifname":"eth0","link_type":"ether","mtu":1500,"operstate":"UP","addr_info":[
		{"family":"inet6","local":"2001:db8::1","prefixlen":64,"scope":"global","temporary":true,"deprecated":true,"valid_life_time":600},
		{"family":"inet6","local":"2001:db8::2","prefixlen":64,"scope":"global","tentative":true,"dadfailed":true}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	a := links[0].Addresses
	if !a[0].Temporary || !a[0].Deprecated || a[0].ValidLifetime != 600 || a[0].Tentative || !a[1].Tentative || !a[1].DADFailed || a[1].Temporary {
		t.Fatalf("addresses %+v", a)
	}
}

// An uplink as systemd-networkd configures it: a DHCPv6 IA_NA address (/128, noprefixroute), a SLAAC one (/64,
// noprefixroute and mngtmpaddr) and its temporary address, as `ip -d -j address show` prints them.
func TestParseLinksNetworkdIPv6Addresses(t *testing.T) {
	links, err := ParseLinks([]byte(`[{"ifindex":2,"ifname":"enp1s0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"qdisc":"fq_codel","operstate":"UP","group":"default","txqlen":1000,"link_type":"ether","address":"52:54:00:12:34:56","broadcast":"ff:ff:ff:ff:ff:ff","addr_info":[
		{"family":"inet6","local":"2001:db8:0:1:9c3b:2a1f:77e0:4d12","prefixlen":64,"scope":"global","temporary":true,"dynamic":true,"valid_life_time":86385,"preferred_life_time":14385},
		{"family":"inet6","local":"2001:db8:0:1::1a2b","prefixlen":128,"scope":"global","dynamic":true,"noprefixroute":true,"valid_life_time":7185,"preferred_life_time":3585},
		{"family":"inet6","local":"2001:db8:0:1:5054:ff:fe12:3456","prefixlen":64,"scope":"global","dynamic":true,"mngtmpaddr":true,"noprefixroute":true,"valid_life_time":86385,"preferred_life_time":14385},
		{"family":"inet6","local":"fe80::5054:ff:fe12:3456","prefixlen":64,"scope":"link","protocol":"kernel_ll","valid_life_time":4294967295,"preferred_life_time":4294967295}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	a := links[0].Addresses
	if a[0].ManageTempAddr || a[1].ManageTempAddr || !a[2].ManageTempAddr || a[3].ManageTempAddr || a[1].PrefixLength != 128 {
		t.Fatalf("addresses %+v", a)
	}
}

// Carrierless virtual links stay UNKNOWN in the kernel; up with LOWER_UP they read as UP, physical ports do not.
func TestParseLinksReadsUnknownWithCarrierAsUp(t *testing.T) {
	links, err := ParseLinks([]byte(`[
		{"ifindex":1,"ifname":"lo","link_type":"loopback","mtu":65536,"operstate":"UNKNOWN","flags":["LOOPBACK","UP","LOWER_UP"],"addr_info":[]},
		{"ifindex":4,"ifname":"tailscale0","link_type":"none","mtu":1280,"operstate":"UNKNOWN","flags":["POINTOPOINT","MULTICAST","NOARP","UP","LOWER_UP"],"linkinfo":{"info_kind":"tun"},"addr_info":[]},
		{"ifindex":5,"ifname":"wg0","link_type":"none","mtu":1420,"operstate":"UNKNOWN","flags":["POINTOPOINT","NOARP","UP","LOWER_UP"],"linkinfo":{"info_kind":"wireguard"},"addr_info":[]},
		{"ifindex":6,"ifname":"ppp0","link_type":"ppp","linkinfo":{"info_kind":"ppp"},"mtu":1492,"operstate":"UNKNOWN","flags":["POINTOPOINT","MULTICAST","NOARP","UP","LOWER_UP"],"addr_info":[]},
		{"ifindex":7,"ifname":"d0","link_type":"ether","mtu":1500,"operstate":"UNKNOWN","flags":["BROADCAST","NOARP","UP","LOWER_UP"],"linkinfo":{"info_kind":"dummy"},"addr_info":[]},
		{"ifindex":8,"ifname":"wg1","link_type":"none","mtu":1420,"operstate":"UNKNOWN","flags":["POINTOPOINT","NOARP","UP"],"linkinfo":{"info_kind":"wireguard"},"addr_info":[]},
		{"ifindex":9,"ifname":"tun1","link_type":"none","mtu":1500,"operstate":"DORMANT","flags":["POINTOPOINT","NOARP","UP","LOWER_UP","DORMANT"],"linkinfo":{"info_kind":"tun"},"addr_info":[]},
		{"ifindex":10,"ifname":"eth9","link_type":"ether","mtu":1500,"operstate":"UNKNOWN","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"addr_info":[]},
		{"ifindex":11,"ifname":"eth0","link_type":"ether","mtu":1500,"operstate":"DOWN","flags":["UP"],"addr_info":[]}]`))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"UP", "UP", "UP", "UP", "UP", "UNKNOWN", "DORMANT", "UNKNOWN", "DOWN"} {
		if links[i].OperState != want {
			t.Errorf("%s: operState %q, want %q", links[i].Name, links[i].OperState, want)
		}
	}
}
