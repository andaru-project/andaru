// SPDX-License-Identifier: AGPL-3.0-or-later

package rtlplayground

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/andaru-project/andaru/internal/netplane/model"
)

// GET /mib is every hardware counter of every port in binary, as doc/prometheus.md of the
// firmware describes it: mibMagic, a byte each for the format version, the chip's counter
// set, the number of ports and the counters of a port, then for each port its number in one
// byte and its counters in 8 bytes each, most significant byte first.
const (
	mibMagic      = "RMIB"
	mibVersion    = 1
	mibVersionAt  = len(mibMagic)
	mibSetAt      = mibVersionAt + 1
	mibPortsAt    = mibSetAt + 1
	mibPerPortAt  = mibPortsAt + 1
	mibHeaderSize = mibPerPortAt + 1
	mibValueSize  = 8
)

// mibSetID is the chip's counter set, as the header gives it.
type mibSetID byte

const (
	mibSetRTL837x mibSetID = 1
	mibSetRTL836x mibSetID = 2
)

// The values of an RTL837x port that hold what the driver reads, by the firmware's doc/api.md. Most
// hold two 32-bit counters: H and L say whether it is the high or the low half.
const (
	rtl837xLateCollisionsL = 10
	rtl837xSymbolErrorsL   = 11
	rtl837xRxPauseL        = 12
	rtl837xTxPauseH        = 13
	rtl837xRxFragmentsL    = 18
	rtl837xRxJabbersL      = 19
	rtl837xCollisionsH     = 20
	rtl837xValues          = 52 // for each port
)

// The same of an RTL836x port, where a value is one counter.
const (
	rtl836xSymbolErrors   = 2
	rtl836xRxPause        = 3
	rtl836xRxFragments    = 5
	rtl836xRxJabbers      = 6
	rtl836xLateCollisions = 32
	rtl836xCollisions     = 33
	rtl836xTxPause        = 35
	rtl836xValues         = 58 // for each port
)

// mibValues are the values of one port.
type mibValues []byte

func (v mibValues) whole(value int) *uint64 {
	return new(binary.BigEndian.Uint64(v[value*mibValueSize:]))
}
func (v mibValues) high(value int) *uint64 { return new(*v.whole(value) >> 32) }
func (v mibValues) low(value int) *uint64  { return new(*v.whole(value) & math.MaxUint32) }

type mibSet struct {
	perPort int // values for each port
	fill    func(*model.PortCounters, mibValues)
}

var mibSets = map[mibSetID]mibSet{
	mibSetRTL837x: {rtl837xValues, func(c *model.PortCounters, v mibValues) {
		c.RxPause, c.TxPause = v.low(rtl837xRxPauseL), v.high(rtl837xTxPauseH)
		c.TxCollisions, c.LateCollisions = v.high(rtl837xCollisionsH), v.low(rtl837xLateCollisionsL)
		c.RxFragments, c.RxJabbers = v.low(rtl837xRxFragmentsL), v.low(rtl837xRxJabbersL)
		c.SymbolErrors = v.low(rtl837xSymbolErrorsL)
	}},
	mibSetRTL836x: {rtl836xValues, func(c *model.PortCounters, v mibValues) {
		c.RxPause, c.TxPause = v.whole(rtl836xRxPause), v.whole(rtl836xTxPause)
		c.TxCollisions, c.LateCollisions = v.whole(rtl836xCollisions), v.whole(rtl836xLateCollisions)
		c.RxFragments, c.RxJabbers = v.whole(rtl836xRxFragments), v.whole(rtl836xRxJabbers)
		c.SymbolErrors = v.whole(rtl836xSymbolErrors)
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
	version, setNumber, ports, perPort := body[mibVersionAt], mibSetID(body[mibSetAt]), int(body[mibPortsAt]), int(body[mibPerPortAt])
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
