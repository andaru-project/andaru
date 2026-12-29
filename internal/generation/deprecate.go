package generation

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"github.com/andaru-project/andaru/internal/delegation"
)

const (
	// replacedPrefixes are the /64s delegated segments lost, advertised deprecated for deprecationWindow.
	replacedPrefixes  = "/var/lib/andaru/engine/replaced-prefixes.json"
	deprecationWindow = 10 * time.Minute
)

// replaced is a /64 a delegated segment had and no longer has.
type replaced struct {
	Interface string       `json:"interface"`
	Prefix    netip.Prefix `json:"prefix"`
	Seen      time.Time    `json:"seen"`
	Valid     time.Time    `json:"valid"`
}

// advertisement is a router advertisement listing old with preferred lifetime 0: clients stop choosing their
// addresses from it. Its router fields repeat networkd's, so clients keep their default route as they were.
// The kernel fills the checksum on a raw ICMPv6 socket.
func advertisement(old netip.Prefix, valid uint32, routerLifetime uint16, managed, other bool, preference string) []byte {
	const ( // RFC 4861 sections 4.2 and 4.6.2, RFC 4191 section 2.1
		routerAdvertisement = 134
		curHopLimit         = 64
		managedFlag         = 0x80
		otherFlag           = 0x40
		preferenceHigh      = 0x08
		preferenceLow       = 0x18
		prefixInformation   = 3
		optionLength        = 4 // in units of 8 bytes
		onLinkFlag          = 0x80
		autonomousFlag      = 0x40
	)
	b := make([]byte, 48)
	b[0], b[4] = routerAdvertisement, curHopLimit
	if managed {
		b[5] |= managedFlag
	}
	if other {
		b[5] |= otherFlag
	}
	b[5] |= map[string]byte{"high": preferenceHigh, "low": preferenceLow}[preference]
	binary.BigEndian.PutUint16(b[6:], routerLifetime)
	opt := b[16:]
	opt[0], opt[1], opt[2], opt[3] = prefixInformation, optionLength, byte(old.Bits()), onLinkFlag|autonomousFlag
	binary.BigEndian.PutUint32(opt[4:], valid)
	a := old.Masked().Addr().As16()
	copy(opt[16:], a[:])
	return b
}

// recordReplaced adds the /64s the delegated segments lost since before, and drops entries past their window.
func (r Realizer) recordReplaced(links []delegatedLink, before, after delegation.State, now time.Time) ([]replaced, error) {
	var list []replaced
	raw, _ := os.ReadFile(r.Root + replacedPrefixes)
	_ = json.Unmarshal(raw, &list) // a damaged list only costs deprecations already under way
	current := map[string]netip.Prefix{}
	for _, l := range links {
		if c := after.WANs[l.Uplink].Current; c != nil {
			if p, ok := delegation.Place(c.Prefix, l.SubnetID, 64); ok {
				current[l.Interface] = p
			}
		}
	}
	for _, l := range links {
		old := before.WANs[l.Uplink].Current
		if old == nil {
			continue
		}
		if p, ok := delegation.Place(old.Prefix, l.SubnetID, 64); ok {
			list = append(list, replaced{l.Interface, p, now, old.Valid})
		}
	}
	// A prefix that came back, or never left, is current: never advertise it deprecated.
	list = slices.DeleteFunc(list, func(d replaced) bool {
		return now.Sub(d.Seen) > deprecationWindow || !d.Valid.After(now) || current[d.Interface] == d.Prefix
	})
	data, _ := json.Marshal(list)
	if bytes.Equal(data, raw) || len(list) == 0 && len(raw) == 0 {
		return list, nil
	}
	return list, writeAtomic(r.Root+replacedPrefixes, data, 0o644)
}

// sendDeprecations advertises each recorded /64 on its segment, if the segment announces its delegated prefix.
// A change seen in this run waits DeprecateAfter, so networkd's own advertisement listing it goes first.
func (r Realizer) sendDeprecations(links []delegatedLink, list []replaced, now time.Time) {
	send := r.SendRA
	if send == nil {
		send = sendRA
	}
	waited := false
	for _, d := range list {
		for _, l := range links {
			if l.Interface != d.Interface || !l.Announce {
				continue
			}
			if d.Seen.Equal(now) && !waited {
				time.Sleep(r.DeprecateAfter)
				waited = true
			}
			valid := min(7200, uint32(d.Valid.Sub(now)/time.Second))
			if err := send(l.Interface, advertisement(d.Prefix, valid, l.RouterLifetime, l.Managed, l.Other, l.Preference)); err != nil {
				slog.Warn("deprecate a replaced prefix", "interface", l.Interface, "prefix", d.Prefix, "error", err)
			}
		}
	}
}

// sendRA sends an ICMPv6 message to all nodes on ifname from its link-local address.
func sendRA(ifname string, body []byte) error {
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	if err != nil {
		return fmt.Errorf("open an ICMPv6 socket: %w", err)
	}
	defer unix.Close(fd)
	// RFC 4861: hosts ignore an advertisement whose hop limit is not 255.
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255); err != nil {
		return err
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, ifc.Index); err != nil {
		return err
	}
	if err := unix.BindToDevice(fd, ifname); err != nil {
		return err
	}
	to := &unix.SockaddrInet6{ZoneId: uint32(ifc.Index), Addr: netip.MustParseAddr("ff02::1").As16()}
	return unix.Sendto(fd, body, 0, to)
}
