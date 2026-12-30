// SPDX-License-Identifier: AGPL-3.0-or-later

package rtlplayground

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/andaru-project/andaru/internal/netplane/model"
)

// GET /mib is every hardware counter of every port in binary, as doc/prometheus.md of the
// firmware describes it: mibMagic, a byte each for the format version, the chip's counter
// set, the number of ports and the counters of a port, then for each port its number in one
// byte and its counters in 8 bytes each, most significant byte first.
const (
	mibMagic      = "RMIB"
	mibVersion    = 1
	mibHeaderSize = len(mibMagic) + 4
	mibValueSize  = 8
)

// mibSetID is the chip's counter set, as the header gives it.
type mibSetID byte

const (
	mibSetRTL837x mibSetID = 1
	mibSetRTL836x mibSetID = 2
)

// mibValues are the values of one port. An RTL837x packs two 32-bit counters into most of
// them; an RTL836x has one in the low half of each, except for its 64-bit octet counters.
type mibValues []byte

func (v mibValues) high(value int) *uint64 { return v.counter(value * mibValueSize) }
func (v mibValues) low(value int) *uint64  { return v.counter(value*mibValueSize + 4) }

func (v mibValues) counter(offset int) *uint64 {
	return new(uint64(binary.BigEndian.Uint32(v[offset:])))
}

type mibSet struct {
	perPort int // values for each port
	fill    func(*model.PortCounters, mibValues)
}

// mibSets has the values in the order of the firmware's doc/api.md.
var mibSets = map[mibSetID]mibSet{
	mibSetRTL837x: {52, func(c *model.PortCounters, v mibValues) {
		c.RxPause, c.TxPause = v.low(12), v.high(13)
		c.TxCollisions, c.LateCollisions = v.high(20), v.low(10)
		c.RxFragments, c.RxJabbers = v.low(18), v.low(19)
		c.SymbolErrors = v.low(11)
	}},
	mibSetRTL836x: {58, func(c *model.PortCounters, v mibValues) {
		c.RxPause, c.TxPause = v.low(3), v.low(35)
		c.TxCollisions, c.LateCollisions = v.low(33), v.low(32)
		c.RxFragments, c.RxJabbers = v.low(5), v.low(6)
		c.SymbolErrors = v.low(2)
	}},
}

type mibDump struct {
	set   mibSet
	ports map[int]mibValues
}

// fill sets the counters the dump has for port and leaves the others absent.
func (d mibDump) fill(port int, c *model.PortCounters) {
	if v, ok := d.ports[port]; ok {
		d.set.fill(c, v)
	}
}

// parseMIB takes only a complete dump: the switch ends one early when it cannot read a counter.
// One in a format this driver does not know is as good as none, so it is errNotServed.
func parseMIB(body []byte) (mibDump, error) {
	if len(body) < mibHeaderSize {
		return mibDump{}, errors.New("incomplete dump")
	}
	if !bytes.HasPrefix(body, []byte(mibMagic)) {
		return mibDump{}, fmt.Errorf("not a counter dump: %w", errNotServed)
	}
	version, setNumber, ports, perPort := body[4], mibSetID(body[5]), int(body[6]), int(body[7])
	set, known := mibSets[setNumber]
	if version != mibVersion || !known || perPort != set.perPort {
		return mibDump{}, fmt.Errorf("version %d, set %d of %d counters: %w", version, setNumber, perPort, errNotServed)
	}
	record := 1 + perPort*mibValueSize
	if len(body) != mibHeaderSize+ports*record {
		return mibDump{}, errors.New("incomplete dump")
	}
	d := mibDump{set, make(map[int]mibValues, ports)}
	for at := mibHeaderSize; at < len(body); at += record {
		d.ports[int(body[at])] = body[at+1 : at+record]
	}
	return d, nil
}

func (c *client) fetchMIB(ctx context.Context, metricsURL string) (mibDump, error) {
	body, err := c.getExporter(ctx, metricsURL, "mib")
	if err != nil {
		return mibDump{}, err
	}
	d, err := parseMIB(body)
	if err != nil {
		return mibDump{}, fmt.Errorf("rtlplayground /mib: %w", err)
	}
	return d, nil
}
