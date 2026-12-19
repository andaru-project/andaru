package firewalllog

import (
	"encoding/binary"
	"reflect"
	"testing"
)

// message is a netlink message of kind with this body, padded as the kernel pads it.
func message(kind uint16, body []byte) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
	b = binary.NativeEndian.AppendUint16(b, kind)
	b = append(b, make([]byte, 10)...)
	return pad(append(b, body...))
}

// logged is the body of a packet's message: the nfgenmsg header, then the attributes.
func logged(attrs ...[]byte) []byte {
	b := []byte{2, 0, 0, 1}
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func whole() []byte {
	return logged(
		attribute(attrHeader, []byte{8, 0, 2, 0}),
		attribute(attrIn, u32(3)),
		attribute(attrOut, u32(4)),
		attribute(attrPrefix, []byte("andaru drop rul_1\x00")),
		attribute(attrPayload, []byte{0x45, 1, 2}),
		attribute(attrSeq, u32(7)),
	)
}

func TestReadPacket(t *testing.T) {
	p := readPacket(whole())
	want := packet{prefix: "andaru drop rul_1", hook: hookForward, in: 3, out: 4, seq: 7, numbered: true, data: []byte{0x45, 1, 2}}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("got %+v, want %+v", p, want)
	}
	// The kernel marks a nested attribute and one in network byte order in the two highest bits of its kind.
	if p := readPacket(logged(attribute(attrSeq|0x4000, u32(9)))); p.seq != 9 {
		t.Errorf("flagged attribute: %+v", p)
	}
}

func TestReadPacketWithoutItsAttributes(t *testing.T) {
	none := packet{hook: hookUnknown}
	for name, body := range map[string][]byte{
		"empty":               nil,
		"half a header":       {2, 0},
		"no attribute":        logged(),
		"unknown attribute":   logged(attribute(99, u32(1))),
		"short values":        logged(attribute(attrHeader, []byte{8, 0}), attribute(attrIn, []byte{1}), attribute(attrOut, nil), attribute(attrSeq, []byte{0, 0, 7})),
		"length 0":            logged([]byte{0, 0, attrSeq, 0}, u32(1)),
		"length under header": logged([]byte{3, 0, attrSeq, 0}, u32(1)),
		"length over the end": logged([]byte{200, 0, attrPrefix, 0}, []byte("andaru")),
		"half an attribute":   logged([]byte{8, 0, attrSeq}),
	} {
		if p := readPacket(body); !reflect.DeepEqual(p, none) {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

// Wherever a message is cut, it reads without a panic, and what stands whole before the cut stays.
func TestReadPacketCutAnywhere(t *testing.T) {
	b := whole()
	for n := range b {
		p := readPacket(b[:n])
		if p.numbered || n >= 40 && (p.in != 3 || p.out != 4) {
			t.Errorf("cut at %d: %+v", n, p)
		}
	}
}

func TestMessages(t *testing.T) {
	type got struct {
		kind uint16
		body string
	}
	read := func(b []byte) (out []got) {
		for kind, body := range messages(b) {
			out = append(out, got{kind, string(body)})
		}
		return out
	}
	two := append(message(1, []byte("a")), message(2, []byte("bcde"))...)
	if g := read(two); !reflect.DeepEqual(g, []got{{1, "a"}, {2, "bcde"}}) {
		t.Errorf("two messages: %v", g)
	}
	for n := range two {
		want := 0
		if n >= 17 {
			want = 1
		}
		if g := read(two[:n]); len(g) != want {
			t.Errorf("cut at %d: %v", n, g)
		}
	}
	for _, length := range []uint32{0, 15, 18, 1 << 31, 1<<32 - 1} {
		b := message(1, []byte("a"))[:17]
		binary.NativeEndian.PutUint32(b, length)
		if g := read(b); g != nil {
			t.Errorf("length %d: %v", length, g)
		}
	}
}
