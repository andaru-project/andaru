package generation

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

func withUPnP(conf string) map[string]string {
	return map[string]string{"50-andaru-eth0.network": uplinkDHCP, upnpConf: conf}
}

func TestUPnPPath(t *testing.T) {
	if !allowed(upnpConf) || modeFor(upnpConf) != "0644" || allowed("/run/andaru-upnp/other.conf") {
		t.Fatal("miniupnpd.conf is the one UPnP file, 0644")
	}
}

// miniupnpd starts with its file, keeps running (and its mappings) across an apply that leaves the file alone,
// restarts on a changed file and on a rollback to one, and stops when the file goes.
func TestUPnPLifecycle(t *testing.T) {
	b := newBench(t)
	b.live(one)
	first := withUPnP("ext_ifname=eth0\nlistening_ip=eth1\n")
	id := b.gen(first)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if !b.net.upnp || b.net.ran("systemctl restart --no-block andaru-upnp.service") != 1 {
		t.Fatalf("not started: %q", b.net.argv)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	same := withUPnP(first[upnpConf])
	same["50-andaru-eth0.network"] = uplinkStatic
	id2 := b.gen(same)
	if err := b.r.Activate(t.Context(), id2); err != nil {
		t.Fatal(err)
	}
	// Only is-active may name the unit: argv holds this apply's commands alone.
	if slices.ContainsFunc(b.net.argv, func(a string) bool { return strings.Contains(a, upnpUnit) && !strings.Contains(a, "is-active") }) {
		t.Fatalf("an unchanged file touched miniupnpd: %q", b.net.argv)
	}
	if err := b.r.Confirm(t.Context(), id2); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	id3 := b.gen(withUPnP("ext_ifname=eth0\nlistening_ip=eth2\n"))
	if err := b.r.Activate(t.Context(), id3); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl restart --no-block andaru-upnp.service") != 1 {
		t.Fatalf("a changed file did not restart miniupnpd: %q", b.net.argv)
	}
	b.net.argv = nil
	if err := b.timerFires(id3); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl restart --no-block andaru-upnp.service") != 1 {
		t.Fatalf("the rollback did not restart miniupnpd on the file before: %q", b.net.argv)
	}
	b.net.argv = nil
	id4 := b.gen(one)
	if err := b.r.Activate(t.Context(), id4); err != nil {
		t.Fatal(err)
	}
	if b.net.upnp || b.net.ran("systemctl stop andaru-upnp.service") != 1 || b.exists(upnpConf[1:]) {
		t.Fatalf("not stopped: %q", b.net.argv)
	}
}

// A miniupnpd that crashed is started again by the next apply, even with its file unchanged.
func TestUPnPStartsWhenInactive(t *testing.T) {
	b := newBench(t)
	b.live(one)
	files := withUPnP("ext_ifname=eth0\n")
	id := b.gen(files)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.net.upnp = false
	b.net.argv = nil
	again := withUPnP(files[upnpConf])
	again["50-andaru-eth0.network"] = uplinkStatic
	id2 := b.gen(again)
	if err := b.r.Activate(t.Context(), id2); err != nil {
		t.Fatal(err)
	}
	if !b.net.upnp || b.net.ran("systemctl restart --no-block andaru-upnp.service") != 1 {
		t.Fatalf("not restarted: %q", b.net.argv)
	}
}

// Recorded from miniupnpd 2.3.10 with nft 1.1.6: a TCP mapping with a description, a UDP one shifting its port.
const (
	upnpRulesJSON = `{"nftables": [{"metainfo": {"version": "1.1.6", "json_schema_version": 1}}, {"chain": {"family": "inet", "table": "miniupnpd", "name": "prerouting_upnp", "handle": 3}},
{"rule": {"family": "inet", "table": "miniupnpd", "chain": "prerouting_upnp", "handle": 8, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "wan0"}}, {"match": {"op": "==", "left": {"payload": {"base": "nh", "offset": 72, "len": 8}}, "right": 6}}, {"match": {"op": "==", "left": {"payload": {"protocol": "th", "field": "dport"}}, "right": 4000}}, {"counter": {"packets": 3, "bytes": 180}}, {"dnat": {"family": "ip", "addr": "192.168.50.1", "port": 4000}}]}},
{"rule": {"family": "inet", "table": "miniupnpd", "chain": "prerouting_upnp", "handle": 10, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "wan0"}}, {"match": {"op": "==", "left": {"payload": {"base": "nh", "offset": 72, "len": 8}}, "right": 17}}, {"match": {"op": "==", "left": {"payload": {"protocol": "th", "field": "dport"}}, "right": 5001}}, {"counter": {"packets": 0, "bytes": 0}}, {"dnat": {"family": "ip", "addr": "192.168.50.2", "port": 5000}}]}}]}`
	upnpRulesDebug = `inet miniupnpd prerouting_upnp 8
  [ meta load iif => reg 1 ]
  [ nat dnat ip addr_min reg 1 addr_max reg 1 proto_min reg 2 proto_max reg 2 flags 0x3 ]
  userdata = { my game }
inet miniupnpd prerouting_upnp 10 8
  [ meta load iif => reg 1 ]
  userdata = { libminiupnpc }
table inet miniupnpd {
	chain prerouting_upnp {
	}
}
`
)

func TestParseUPnPMappings(t *testing.T) {
	got, err := ParseUPnPMappings([]byte(upnpRulesJSON), []byte(upnpRulesDebug))
	if err != nil {
		t.Fatal(err)
	}
	want := []UPnPMapping{
		{Protocol: "tcp", ExternalPort: 4000, InternalAddress: "192.168.50.1", InternalPort: 4000, Description: "my game", Packets: 3, Bytes: 180},
		{Protocol: "udp", ExternalPort: 5001, InternalAddress: "192.168.50.2", InternalPort: 5000, Description: "libminiupnpc"},
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v", got)
	}
	if got := upnpDescriptions([]byte("inet miniupnpd prerouting_upnp 4\n  userdata = { Caf\\xc3\\xa9 \\x00\\xff }\n")); got[4] != "Café \uFFFD\uFFFD" {
		t.Fatalf("escapes: %q", got[4])
	}
	// A format character (a bidi control) is replaced as a control character is, and a bare header line is no panic.
	if got := upnpDescriptions([]byte("inet miniupnpd prerouting_upnp \ninet miniupnpd prerouting_upnp 5\n  userdata = { a\u200eb }\n")); got[5] != "a\uFFFDb" {
		t.Fatalf("format character: %q", got[5])
	}
	byName := `{"nftables":[{"rule":{"handle":3,"expr":[{"match":{"left":{"meta":{"key":"l4proto"}},"right":"udp"}},{"match":{"left":{"payload":{"protocol":"udp","field":"dport"}},"right":53}},{"dnat":{"addr":"192.168.50.9"}}]}}]}`
	if got, err := ParseUPnPMappings([]byte(byName), nil); err != nil || len(got) != 1 || got[0].Protocol != "udp" || got[0].InternalPort != 53 {
		t.Fatalf("protocol by name: %+v %v", got, err)
	}
	if _, err := ParseUPnPMappings([]byte("not json"), nil); err == nil {
		t.Fatal("garbage parsed")
	}
	if got, err := ParseUPnPMappings([]byte(`{"nftables":[]}`), nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("an empty chain is no mapping: %v %v", got, err)
	}
}

func TestReadUPnPStatusAndClear(t *testing.T) {
	upnpConfFile = filepath.Join(t.TempDir(), "miniupnpd.conf") // none: no wait, whatever the host runs
	t.Cleanup(func() { upnpConfFile = upnpConf })
	active, answers := false, true
	var ran []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		command := name + " " + strings.Join(args, " ")
		ran = append(ran, command)
		switch {
		case strings.HasSuffix(command, "is-active andaru-upnp.service") && !answers:
			return nil, errors.New("Failed to connect to bus")
		case strings.HasSuffix(command, "is-active andaru-upnp.service") && !active:
			return []byte("inactive\n"), errors.New("exit status 3")
		case strings.Contains(command, "nft -j list"):
			return []byte(upnpRulesJSON), nil
		case strings.Contains(command, "--debug=netlink"):
			return []byte(upnpRulesDebug), nil
		}
		return nil, nil
	}
	if s, err := ReadUPnPStatus(t.Context(), run); err != nil || s.ServiceActive || len(s.Mappings) != 0 || len(ran) != 1 {
		t.Fatalf("stopped: %+v %v %q", s, err, ran)
	}
	if err := ClearUPnP(t.Context(), run); err == nil {
		t.Fatal("cleared a stopped miniupnpd")
	}
	// systemd not answering is no stopped miniupnpd: status and clear fail rather than say so.
	answers = false
	if _, err := ReadUPnPStatus(t.Context(), run); err == nil {
		t.Fatal("status without systemd's answer")
	}
	if err := ClearUPnP(t.Context(), run); err == nil || strings.Contains(err.Error(), "not running") {
		t.Fatalf("clear without systemd's answer: %v", err)
	}
	answers = true
	active = true
	if s, err := ReadUPnPStatus(t.Context(), run); err != nil || !s.ServiceActive || len(s.Mappings) != 2 {
		t.Fatalf("running: %+v %v", s, err)
	}
	ran = nil
	// The restart is queued: the start may wait for listen addresses.
	if err := ClearUPnP(t.Context(), run); err != nil || ran[len(ran)-1] != "/usr/bin/systemctl restart --no-block andaru-upnp.service" {
		t.Fatalf("clear: %v %q", err, ran)
	}
}

// english is what miniupnpd waits for in English, each wait a sentence.
func english(waits []*msg.Error) string {
	texts := make([]string, len(waits))
	for i, w := range waits {
		texts[i] = w.Error()
	}
	return strings.Join(texts, " ")
}

func TestUPnPListenWait(t *testing.T) {
	conf := []byte("ext_ifname=ens18\nlistening_ip=ens19\nlistening_ip=ens20\n# ens19 serves 192.0.2.1/24 192.0.2.9/24\n" +
		"# ens20 serves 198.51.100.1/24\nenable_upnp=yes\n# ens21 serves 203.0.113.1/24\n")
	p := netip.MustParsePrefix
	ens19 := []netip.Prefix{p("192.0.2.1/24"), p("192.0.2.9/24")}
	for _, tc := range []struct {
		name string
		have map[string][]netip.Prefix
		want string
	}{
		{"ready, in any order", map[string][]netip.Prefix{"ens18": {p("81.2.69.2/24")}, "ens19": {p("192.0.2.9/24"), p("192.0.2.1/24")}, "ens20": {p("198.51.100.1/24")}}, ""},
		{"no address yet", map[string][]netip.Prefix{"ens18": {p("81.2.69.2/24")}, "ens19": ens19, "ens20": nil},
			"Interface ens20 has no IPv4 address (expected 198.51.100.1/24)."},
		{"old address still there", map[string][]netip.Prefix{"ens18": {p("81.2.69.2/24")}, "ens19": ens19, "ens20": {p("198.51.100.7/24"), p("198.51.100.1/24")}},
			"Interface ens20 has 198.51.100.7/24, 198.51.100.1/24 (expected 198.51.100.1/24)."},
		{"prefix length differs, two wait", map[string][]netip.Prefix{"ens18": {p("81.2.69.2/24")}, "ens19": {p("192.0.2.1/25"), p("192.0.2.9/24")}, "ens20": nil},
			"Interface ens19 has 192.0.2.1/25, 192.0.2.9/24 (expected 192.0.2.1/24, 192.0.2.9/24). Interface ens20 has no IPv4 address (expected 198.51.100.1/24)."},
		{"interface missing", map[string][]netip.Prefix{"ens18": {p("81.2.69.2/24")}, "ens19": ens19},
			"Interface ens20 is missing (expected 198.51.100.1/24)."},
	} {
		got := english(upnpListenWait(conf, func(name string) ([]netip.Prefix, error) {
			if a, ok := tc.have[name]; ok {
				return a, nil
			}
			return nil, errNoInterface
		}))
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	// The uplink needs an address, unless the file names the one to offer.
	none := func(string) ([]netip.Prefix, error) { return nil, nil }
	if got := english(upnpListenWait([]byte("ext_ifname=ens18\nenable_upnp=yes\n"), none)); got != "The uplink ens18 has no IPv4 address." {
		t.Errorf("uplink without an address: got %q", got)
	}
	if got := upnpListenWait([]byte("ext_ifname=ens18\nenable_upnp=yes\next_ip=81.2.69.2\n"), none); got != nil {
		t.Errorf("uplink with a set address: got %q", got)
	}
	have := func(string) ([]netip.Prefix, error) { return nil, errors.New("netlink: busy") }
	if got := english(upnpListenWait([]byte("# br0 serves 10.0.0.1/24\n"), have)); got != "Interface br0's addresses cannot be read (netlink: busy)." {
		t.Errorf("unreadable: got %q", got)
	}
	// A line the parser cannot read keeps miniupnpd stopped, and says so.
	for _, line := range []string{"# br0 serves garbage\n", "# br0 serves 10.0.0.1/24 x\n", "# br0 serves \n"} {
		if got := english(upnpListenWait([]byte(line), func(string) ([]netip.Prefix, error) { return []netip.Prefix{p("10.0.0.1/24")}, nil })); got != "miniupnpd's file names no valid address for interface br0." {
			t.Errorf("%q: got %q", line, got)
		}
	}
	for _, conf := range []string{"# Rendered by Andaru\nenable_upnp=yes\n", "#ens19 serves 192.0.2.1/24\n"} {
		if got := upnpListenWait([]byte(conf), nil); got != nil {
			t.Errorf("%q: got %q", conf, got)
		}
	}
}

// The file, the host's own interfaces and the status: lo always has 127.0.0.1/8.
func TestUPnPListenWaitOnHost(t *testing.T) {
	upnpConfFile = filepath.Join(t.TempDir(), "miniupnpd.conf")
	t.Cleanup(func() { upnpConfFile = upnpConf })
	if wait, err := UPnPListenWait(); wait != nil || err != nil {
		t.Fatalf("no file: %q %v", wait, err)
	}
	write := func(conf string) {
		if err := os.WriteFile(upnpConfFile, []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("listening_ip=lo\n# lo serves 127.0.0.1/8\nenable_upnp=yes\n")
	if wait, err := UPnPListenWait(); wait != nil || err != nil {
		t.Fatalf("lo ready: %q %v", wait, err)
	}
	write("listening_ip=lo\n# lo serves 192.0.2.1/24\n# andaru-none0 serves 192.0.2.2/24\nenable_upnp=yes\n")
	const want = "Interface lo has 127.0.0.1/8 (expected 192.0.2.1/24). Interface andaru-none0 is missing (expected 192.0.2.2/24)."
	if wait, err := UPnPListenWait(); english(wait) != want || err != nil {
		t.Fatalf("lo waiting: %q %v", wait, err)
	}
	active, restartErr := false, errors.New("exit status 1")
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		command := name + " " + strings.Join(args, " ")
		switch {
		case strings.HasSuffix(command, "is-active andaru-upnp.service") && !active:
			return []byte("activating\n"), errors.New("exit status 3")
		case strings.HasSuffix(command, "restart --no-block andaru-upnp.service"):
			return nil, restartErr
		}
		return nil, nil
	}
	if s, err := ReadUPnPStatus(t.Context(), run); err != nil || english(s.Waiting) != want {
		t.Fatalf("stopped status: %+v %v", s, err)
	}
	if wait, err := UPnPWaiting(t.Context(), run); english(wait) != want || err != nil {
		t.Fatalf("stopped: %q %v", wait, err)
	}
	asked := func() (wait []*msg.Error, err error) {
		return UPnPWaiting(t.Context(), func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("systemd was asked")
		})
	}
	if _, err := asked(); err == nil {
		t.Fatal("a wait not checked against systemd")
	}
	active = true
	if wait, err := UPnPWaiting(t.Context(), run); wait != nil || err != nil {
		t.Fatalf("running: %q %v", wait, err)
	}
	write("listening_ip=lo\n# lo serves 127.0.0.1/8\nenable_upnp=yes\n")
	// Nothing waits: systemd is not asked.
	if wait, err := asked(); wait != nil || err != nil {
		t.Fatalf("ready: %q %v", wait, err)
	}
	if err := ClearUPnP(t.Context(), run); err == nil {
		t.Fatal("a failed restart cleared")
	}
}
