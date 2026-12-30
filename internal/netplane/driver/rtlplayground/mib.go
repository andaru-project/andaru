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

// mibCounter is a 32-bit counter of the dump that the model has a field for.
type mibCounter struct {
	offset int // of its 4 bytes in the counters of a port
	field  func(*model.PortCounters) **uint64
}

// An RTL837x packs two 32-bit counters into most values; an RTL836x has one in each.
func high(value int) int { return value * mibValueSize }
func low(value int) int  { return value*mibValueSize + 4 }

func rxPause(c *model.PortCounters) **uint64        { return &c.RxPause }
func txPause(c *model.PortCounters) **uint64        { return &c.TxPause }
func txCollisions(c *model.PortCounters) **uint64   { return &c.TxCollisions }
func lateCollisions(c *model.PortCounters) **uint64 { return &c.LateCollisions }
func rxFragments(c *model.PortCounters) **uint64    { return &c.RxFragments }
func rxJabbers(c *model.PortCounters) **uint64      { return &c.RxJabbers }
func rxOversize(c *model.PortCounters) **uint64     { return &c.RxOversize }
func symbolErrors(c *model.PortCounters) **uint64   { return &c.SymbolErrors }

type mibSet struct {
	perPort  int // values for each port
	counters []mibCounter
}

// mibSets are the counter sets by their number, with the values in the order of the
// firmware's doc/api.md.
var mibSets = map[byte]mibSet{
	1: {52, []mibCounter{ // RTL837x
		{low(12), rxPause}, {high(13), txPause}, {high(20), txCollisions}, {low(10), lateCollisions},
		{low(18), rxFragments}, {low(19), rxJabbers}, {low(17), rxOversize}, {low(11), symbolErrors},
	}},
	2: {58, []mibCounter{ // RTL836x: it counts oversize frames of both directions together only
		{low(3), rxPause}, {low(35), txPause}, {low(33), txCollisions}, {low(32), lateCollisions},
		{low(5), rxFragments}, {low(6), rxJabbers}, {low(2), symbolErrors},
	}},
}

type mibDump struct {
	counters []mibCounter
	ports    map[int][]byte
}

// fill sets the counters the dump has for port and leaves the others absent.
func (d mibDump) fill(port int, c *model.PortCounters) {
	values, ok := d.ports[port]
	if !ok {
		return
	}
	for _, m := range d.counters {
		*m.field(c) = new(uint64(binary.BigEndian.Uint32(values[m.offset:])))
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
	version, setNumber, ports, perPort := body[4], body[5], int(body[6]), int(body[7])
	set, known := mibSets[setNumber]
	if version != mibVersion || !known || perPort != set.perPort {
		return mibDump{}, fmt.Errorf("version %d, set %d of %d counters: %w", version, setNumber, perPort, errNotServed)
	}
	record := 1 + perPort*mibValueSize
	if len(body) != mibHeaderSize+ports*record {
		return mibDump{}, errors.New("incomplete dump")
	}
	d := mibDump{set.counters, make(map[int][]byte, ports)}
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
