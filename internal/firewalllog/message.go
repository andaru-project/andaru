// Package firewalllog writes the packets Andaru's firewall rules log to a journal of their own, the namespace firewall:
// it reads them from a netlink group, where the kernel puts them, and counts the ones that came too fast.
package firewalllog

import (
	"bytes"
	"encoding/binary"
	"iter"

	"golang.org/x/sys/unix"
)

// The kernel's numbers of linux/netfilter/nfnetlink_log.h, which golang.org/x/sys lacks.
const (
	packetMessage = unix.NFNL_SUBSYS_ULOG << 8
	configMessage = unix.NFNL_SUBSYS_ULOG<<8 | 1

	attrHeader  = 1
	attrIn      = 4
	attrOut     = 5
	attrPayload = 9
	attrPrefix  = 10
	attrSeq     = 12

	configCommand = 1
	configMode    = 2
	configTimeout = 4
	configFlags   = 6
)

// The hooks of the chains Andaru logs in, as linux/netfilter.h numbers them.
const (
	hookUnknown    = -1
	hookPrerouting = 0
	hookInput      = 1
	hookForward    = 2
)

// packet is what the kernel says of one logged packet.
type packet struct {
	prefix   string
	hook     int
	in, out  uint32 // the interfaces' indexes; 0: none
	seq      uint32
	numbered bool
	data     []byte // from its IP header on, as much as the kernel copied
}

// messages are the netlink messages in b, up to the first that is not whole.
func messages(b []byte) iter.Seq2[uint16, []byte] {
	return func(yield func(uint16, []byte) bool) {
		for len(b) >= unix.NLMSG_HDRLEN {
			size := uint64(binary.NativeEndian.Uint32(b))
			if size < unix.NLMSG_HDRLEN || size > uint64(len(b)) || !yield(binary.NativeEndian.Uint16(b[4:]), b[unix.NLMSG_HDRLEN:size]) {
				return
			}
			b = b[min(len(b), int(size+3)&^3):]
		}
	}
}

// readPacket reads a packet's message, up to its first attribute that is not whole.
func readPacket(b []byte) packet {
	p := packet{hook: hookUnknown}
	b = b[min(len(b), 4):] // the nfgenmsg header
	for len(b) >= unix.SizeofNlAttr {
		size := int(binary.NativeEndian.Uint16(b))
		if size < unix.SizeofNlAttr || size > len(b) {
			break
		}
		value := b[unix.SizeofNlAttr:size]
		switch kind := binary.NativeEndian.Uint16(b[2:]) &^ (unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER); {
		case kind == attrHeader && len(value) >= 4:
			p.hook = int(value[2])
		case kind == attrIn && len(value) >= 4:
			p.in = binary.BigEndian.Uint32(value)
		case kind == attrOut && len(value) >= 4:
			p.out = binary.BigEndian.Uint32(value)
		case kind == attrPayload:
			p.data = value
		case kind == attrPrefix:
			text, _, _ := bytes.Cut(value, []byte{0})
			p.prefix = string(text)
		case kind == attrSeq && len(value) >= 4:
			p.seq, p.numbered = binary.BigEndian.Uint32(value), true
		}
		b = b[min(len(b), (size+3)&^3):]
	}
	return p
}

// attribute is a netlink attribute.
func attribute(kind uint16, value []byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(unix.SizeofNlAttr+len(value)))
	return pad(append(binary.NativeEndian.AppendUint16(b, kind), value...))
}

// pad fills b up to the 4 bytes that netlink aligns to.
func pad(b []byte) []byte {
	return append(b, make([]byte, -len(b)&3)...)
}
