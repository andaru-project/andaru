package firewalllog

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// identifier is the entries' SYSLOG_IDENTIFIER. The program's own messages have its service's name.
const identifier = "andaru-firewall"

var directions = map[int]string{hookPrerouting: "prerouting", hookInput: "input", hookForward: "forward"}

// protocols are the names the kernel's own log gives; any other protocol is its number there too.
var protocols = map[uint8]string{unix.IPPROTO_ICMP: "ICMP", unix.IPPROTO_TCP: "TCP", unix.IPPROTO_UDP: "UDP",
	unix.IPPROTO_ESP: "ESP", unix.IPPROTO_AH: "AH", unix.IPPROTO_ICMPV6: "ICMPv6"}

// entry is the journal entry of p, in the form of journald's native protocol, with the names of its interfaces. It is nil
// for a packet that no rule of Andaru's logged: their prefix is "andaru <action> <rule ID>".
func entry(p packet, in, out string) []byte {
	// No word holds a line break, so none adds a field.
	words := strings.Fields(p.prefix)
	if len(words) != 3 || words[0] != "andaru" {
		return nil
	}
	// The message has the form of the kernel's log, which programs that read firewall logs know.
	message := fmt.Sprintf("%s IN=%s OUT=%s", strings.Join(words, " "), in, out)
	var fields strings.Builder
	add := func(name, value string) {
		if value != "" {
			fmt.Fprintf(&fields, "ANDARU_%s=%s\n", name, value)
		}
	}
	add("ACTION", words[1])
	add("RULE", words[2])
	add("DIRECTION", directions[p.hook])
	add("DEVICE", in)
	add("DEVICE_OUT", out)
	if source, destination, number, upper := readIP(p.data); source.IsValid() {
		protocol := protocols[number]
		if protocol == "" {
			protocol = strconv.Itoa(int(number))
		}
		add("SOURCE", source.String())
		add("DESTINATION", destination.String())
		add("PROTOCOL", protocol)
		message += fmt.Sprintf(" SRC=%s DST=%s PROTO=%s", source, destination, protocol)
		if (number == unix.IPPROTO_TCP || number == unix.IPPROTO_UDP) && len(upper) >= 4 {
			from, to := strconv.Itoa(int(binary.BigEndian.Uint16(upper))), strconv.Itoa(int(binary.BigEndian.Uint16(upper[2:])))
			add("SOURCE_PORT", from)
			add("DESTINATION_PORT", to)
			message += " SPT=" + from + " DPT=" + to
		}
	}
	return []byte("MESSAGE=" + message + "\nPRIORITY=6\nSYSLOG_IDENTIFIER=" + identifier + "\n" + fields.String())
}

// lossEntry says that this many packets are missing from the log at this place.
func lossEntry(lost uint32) []byte {
	return fmt.Appendf(nil, "MESSAGE=%d packets were not logged\nPRIORITY=4\nSYSLOG_IDENTIFIER=%s\nANDARU_LOST=%d\n", lost, identifier, lost)
}

// readIP reads the packet b, which is what a stranger sent and may be cut anywhere: its addresses, invalid if they are not
// whole, its protocol, and that protocol's header, as far as b shows it. A later fragment shows none.
func readIP(b []byte) (source, destination netip.Addr, protocol uint8, upper []byte) {
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		if header := int(b[0]&15) * 4; header >= 20 && header <= len(b) && binary.BigEndian.Uint16(b[6:])&0x1fff == 0 {
			upper = b[header:]
		}
		return netip.AddrFrom4([4]byte(b[12:])), netip.AddrFrom4([4]byte(b[16:])), b[9], upper
	case len(b) >= 40 && b[0]>>4 == 6:
		protocol, upper = upperProtocol(b[6], b[40:])
		return netip.AddrFrom16([16]byte(b[8:])), netip.AddrFrom16([16]byte(b[24:])), protocol, upper
	}
	return
}

// upperProtocol follows an IPv6 packet's extension headers to the protocol they carry and its header. If the packet shows
// less than 8 bytes of an extension header, the protocol is that header's own number.
func upperProtocol(next uint8, b []byte) (uint8, []byte) {
	for len(b) >= 8 {
		var size int
		switch next {
		case unix.IPPROTO_HOPOPTS, unix.IPPROTO_ROUTING, unix.IPPROTO_DSTOPTS:
			size = (int(b[1]) + 1) * 8
		case unix.IPPROTO_AH:
			size = (int(b[1]) + 2) * 4
		case unix.IPPROTO_FRAGMENT:
			size = 8
			if binary.BigEndian.Uint16(b[2:])&0xfff8 != 0 {
				return b[0], nil // the upper header is in the first fragment
			}
		default:
			return next, b
		}
		next, b = b[0], b[min(len(b), size):]
	}
	return next, b
}

// interfaceNames keeps the interfaces' names for 10 seconds: asking the kernel for each packet would lose most of a flood.
type interfaceNames struct {
	lookup func(index uint32) string
	known  map[uint32]string
	since  time.Time
}

func (n *interfaceNames) name(index uint32, now time.Time) string {
	if index == 0 {
		return ""
	}
	if n.known == nil || now.Sub(n.since) >= 10*time.Second {
		n.known, n.since = map[uint32]string{}, now
	}
	name, ok := n.known[index]
	if !ok {
		name = n.lookup(index)
		n.known[index] = name
	}
	return name
}
