package firewalllog

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// ipv4 is an IPv4 packet from 192.0.2.1 to 198.51.100.2 with these flags and fragment offset.
func ipv4(proto byte, fragment uint16, upper ...byte) []byte {
	b := make([]byte, 20)
	b[0], b[6], b[7], b[9] = 0x45, byte(fragment>>8), byte(fragment), proto
	copy(b[12:], netip.MustParseAddr("192.0.2.1").AsSlice())
	copy(b[16:], netip.MustParseAddr("198.51.100.2").AsSlice())
	return append(b, upper...)
}

// ipv6 is an IPv6 packet from 2001:db8::1 to 2001:db8::2.
func ipv6(next byte, rest ...byte) []byte {
	b := make([]byte, 40)
	b[0], b[6] = 0x60, next
	copy(b[8:], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(b[24:], netip.MustParseAddr("2001:db8::2").AsSlice())
	return append(b, rest...)
}

const addresses4 = "ANDARU_SOURCE=192.0.2.1\nANDARU_DESTINATION=198.51.100.2\n"
const addresses6 = "ANDARU_SOURCE=2001:db8::1\nANDARU_DESTINATION=2001:db8::2\n"
const ports = "ANDARU_SOURCE_PORT=40000\nANDARU_DESTINATION_PORT=443\n"

func TestEntry(t *testing.T) {
	p := packet{prefix: "andaru drop rul_1", hook: hookForward, data: ipv4(6, 0x4000, 0x9c, 0x40, 1, 187)}
	want := "MESSAGE=andaru drop rul_1 IN=eth0 OUT=eth1 SRC=192.0.2.1 DST=198.51.100.2 PROTO=TCP SPT=40000 DPT=443\n" +
		"PRIORITY=6\nSYSLOG_IDENTIFIER=andaru-firewall\nANDARU_ACTION=drop\nANDARU_RULE=rul_1\nANDARU_DIRECTION=forward\n" +
		"ANDARU_DEVICE=eth0\nANDARU_DEVICE_OUT=eth1\n" + addresses4 + "ANDARU_PROTOCOL=TCP\n" + ports
	if got := string(entry(p, "eth0", "eth1")); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}

	// Without a packet, devices or a direction, what the rule says is still logged.
	want = "MESSAGE=andaru accept policy:input IN= OUT=\nPRIORITY=6\nSYSLOG_IDENTIFIER=andaru-firewall\nANDARU_ACTION=accept\nANDARU_RULE=policy:input\n"
	if got := string(entry(packet{prefix: "andaru accept policy:input ", hook: hookUnknown}, "", "")); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestEntryDirection(t *testing.T) {
	for hook, want := range map[int]string{0: "ANDARU_DIRECTION=prerouting\n", 1: "ANDARU_DIRECTION=input\n", 2: "ANDARU_DIRECTION=forward\n", 3: "", 255: "", hookUnknown: ""} {
		got := string(entry(packet{prefix: "andaru drop x", hook: hook}, "", ""))
		if want == "" && strings.Contains(got, "ANDARU_DIRECTION") || !strings.Contains(got, want) {
			t.Errorf("hook %d: %s", hook, got)
		}
	}
}

func TestEntryOfAPrefixNotAndarus(t *testing.T) {
	for _, prefix := range []string{"", "andaru", "andaru drop", "pfB block list src 1", "andaru drop rul_1 more", "Andaru drop rul_1", "andarudrop rul_1 x"} {
		if e := entry(packet{prefix: prefix, data: ipv4(6, 0)}, "eth0", ""); e != nil {
			t.Errorf("%q: %s", prefix, e)
		}
	}
	// A line break in a prefix cannot add a field.
	if e := string(entry(packet{prefix: "andaru drop\nMESSAGE=x"}, "", "")); strings.Contains(e, "\nMESSAGE=x\n") {
		t.Errorf("forged field: %s", e)
	}
}

func TestEntryOfAPacket(t *testing.T) {
	udp := []byte{0x9c, 0x40, 1, 187, 0, 8, 0, 0}
	ext := func(next, length byte) []byte { return append([]byte{next, length}, make([]byte, 6)...) }
	join := func(parts ...[]byte) (b []byte) {
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	options := ipv4(17, 0)
	options[0] = 0x46
	shortHeader, longHeader := ipv4(17, 0, udp...), ipv4(17, 0, udp...)
	shortHeader[0], longHeader[0] = 0x44, 0x4f
	for _, c := range []struct {
		name string
		data []byte
		want string
	}{
		{"UDP", ipv4(17, 0, udp...), addresses4 + "ANDARU_PROTOCOL=UDP\n" + ports},
		{"first fragment", ipv4(17, 0x2000, udp...), addresses4 + "ANDARU_PROTOCOL=UDP\n" + ports},
		{"later fragment", ipv4(17, 0x2001, udp...), addresses4 + "ANDARU_PROTOCOL=UDP\n"},
		{"IPv4 options", join(options, []byte{1, 1, 1, 1}, udp), addresses4 + "ANDARU_PROTOCOL=UDP\n" + ports},
		{"header length too short", shortHeader, addresses4 + "ANDARU_PROTOCOL=UDP\n"},
		{"header length past the end", longHeader, addresses4 + "ANDARU_PROTOCOL=UDP\n"},
		{"ports cut", ipv4(6, 0, 0x9c, 0x40, 1), addresses4 + "ANDARU_PROTOCOL=TCP\n"},
		{"ICMP", ipv4(1, 0, 8, 0, 0, 0), addresses4 + "ANDARU_PROTOCOL=ICMP\n"},
		{"unknown protocol", ipv4(253, 0, udp...), addresses4 + "ANDARU_PROTOCOL=253\n"},
		{"IPv4 address cut", ipv4(17, 0)[:19], ""},
		{"IPv6 address cut", ipv6(17)[:39], ""},
		{"no IP", []byte{0x10, 1, 2, 3}, ""},
		{"empty", nil, ""},
		{"IPv6", ipv6(17, udp...), addresses6 + "ANDARU_PROTOCOL=UDP\n" + ports},
		{"ICMPv6", ipv6(58, 128, 0), addresses6 + "ANDARU_PROTOCOL=ICMPv6\n"},
		{"IPv6 extension headers", ipv6(0, join(ext(43, 0), ext(60, 1), make([]byte, 8), ext(51, 0), ext(6, 1), make([]byte, 4), udp)...), addresses6 + "ANDARU_PROTOCOL=TCP\n" + ports},
		{"IPv6 first fragment", ipv6(44, join([]byte{17, 0, 0, 1, 0, 0, 0, 0}, udp)...), addresses6 + "ANDARU_PROTOCOL=UDP\n" + ports},
		{"IPv6 later fragment", ipv6(44, join([]byte{17, 0, 0, 8, 0, 0, 0, 0}, udp)...), addresses6 + "ANDARU_PROTOCOL=UDP\n"},
		{"IPv6 extension header cut", ipv6(0, 17, 0, 0), addresses6 + "ANDARU_PROTOCOL=0\n"},
		{"IPv6 extension header past the end", ipv6(0, ext(17, 200)...), addresses6 + "ANDARU_PROTOCOL=UDP\n"},
	} {
		got := string(entry(packet{prefix: "andaru drop x", hook: hookUnknown, data: c.data}, "", ""))
		if _, fields, _ := strings.Cut(got, "ANDARU_RULE=x\n"); fields != c.want {
			t.Errorf("%s: got\n%s\nwant\n%s", c.name, fields, c.want)
		}
	}
	// Whatever a packet holds and wherever it is cut, it reads without a panic.
	for _, b := range [][]byte{ipv4(17, 0, udp...), ipv6(0, join(ext(44, 0), ext(51, 0), ext(6, 1), udp)...)} {
		for n := range b {
			entry(packet{prefix: "andaru drop x", data: b[:n]}, "", "")
		}
	}
}

func TestLossEntry(t *testing.T) {
	want := "MESSAGE=1234 packets were not logged\nPRIORITY=4\nSYSLOG_IDENTIFIER=andaru-firewall\nANDARU_LOST=1234\n"
	if got := string(lossEntry(1234)); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// A flood asks the kernel for a name once, and an interface that is renamed has its new name soon after.
func TestInterfaceNames(t *testing.T) {
	name, asked := "eth0", 0
	n := interfaceNames{lookup: func(uint32) string { asked++; return name }}
	start := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	if got := n.name(0, start); got != "" || asked != 0 {
		t.Errorf("no interface: %q, asked %d times", got, asked)
	}
	n.name(3, start)
	name = "lan0"
	if got := n.name(3, start.Add(9*time.Second)); got != "eth0" || asked != 1 {
		t.Errorf("within 10 s: %q, asked %d times", got, asked)
	}
	if got := n.name(3, start.Add(10*time.Second)); got != "lan0" || asked != 2 {
		t.Errorf("after 10 s: %q, asked %d times", got, asked)
	}
}
