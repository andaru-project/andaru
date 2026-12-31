package generation

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// A message can come from another process than the kernel, and may be cut short.
func TestLostAddressSurvivesAShortMessage(t *testing.T) {
	b := make([]byte, unix.SizeofNlMsghdr)
	binary.NativeEndian.PutUint32(b, unix.SizeofNlMsghdr)
	binary.NativeEndian.PutUint16(b[4:], unix.RTM_DELADDR)
	if lostAddress(b, "wan0") {
		t.Fatal("no address was named")
	}
}
