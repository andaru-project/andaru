// SPDX-License-Identifier: AGPL-3.0-or-later

package rtlplayground

import (
	"context"
	"encoding/binary"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/model"
)

// dumpOf is a complete dump of a counter set. Every 32-bit half of
// every value tells its port, its value's number and which half it is.
func dumpOf(set mibSetID, ports ...byte) []byte {
	perPort := map[mibSetID]byte{mibSetRTL837x: 52, mibSetRTL836x: 58}[set]
	b := append([]byte("RMIB"), 1, byte(set), byte(len(ports)), perPort)
	for _, p := range ports {
		b = append(b, p)
		for i := range perPort {
			upper := half(p, i, 1)
			if set == mibSetRTL836x {
				upper = 0 // its values are single 32-bit counters
			}
			b = binary.BigEndian.AppendUint32(b, uint32(upper))
			b = binary.BigEndian.AppendUint32(b, uint32(half(p, i, 0)))
		}
	}
	return b
}

func half(port, value, upper byte) uint64 {
	return 0xf0000000 | uint64(port)<<16 | uint64(value)<<8 | uint64(upper)
}

func (f *fakeSwitch) setMIB(body []byte, code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mib, f.mibCode = body, code
}

func countersOf(t *testing.T, snap *driver.Snapshot, ifName string) *model.PortCounters {
	t.Helper()
	for _, l := range snap.Links {
		if l.IfName == ifName {
			if l.Counters == nil {
				t.Fatalf("%s has no counters", ifName)
			}
			return l.Counters
		}
	}
	t.Fatalf("no link %s", ifName)
	return nil
}

// checkOptionals compares the counters that /mib fills. One that want leaves nil must be absent.
func checkOptionals(t *testing.T, got *model.PortCounters, want model.PortCounters) {
	t.Helper()
	for name, c := range map[string]struct{ got, want *uint64 }{
		"rx_pause":        {got.RxPause, want.RxPause},
		"tx_pause":        {got.TxPause, want.TxPause},
		"tx_collisions":   {got.TxCollisions, want.TxCollisions},
		"late_collisions": {got.LateCollisions, want.LateCollisions},
		"rx_fragments":    {got.RxFragments, want.RxFragments},
		"rx_jabbers":      {got.RxJabbers, want.RxJabbers},
		"symbol_errors":   {got.SymbolErrors, want.SymbolErrors},
	} {
		switch {
		case c.want == nil && c.got != nil:
			t.Errorf("%s = %#x, want it absent", name, *c.got)
		case c.want != nil && c.got == nil:
			t.Errorf("%s is absent, want %#x", name, *c.want)
		case c.want != nil && *c.got != *c.want:
			t.Errorf("%s = %#x, want %#x", name, *c.got, *c.want)
		}
	}
}

func TestMIBCounters(t *testing.T) {
	for name, tt := range map[string]struct {
		set  mibSetID
		want model.PortCounters
	}{
		// By the tables of the firmware's doc/api.md
		"RTL837x": {mibSetRTL837x, model.PortCounters{
			RxPause:        new(half(9, 12, 0)),
			TxPause:        new(half(9, 13, 1)),
			TxCollisions:   new(half(9, 20, 1)),
			LateCollisions: new(half(9, 10, 0)),
			RxFragments:    new(half(9, 18, 0)),
			RxJabbers:      new(half(9, 19, 0)),
			SymbolErrors:   new(half(9, 11, 0)),
		}},
		"RTL836x": {mibSetRTL836x, model.PortCounters{
			RxPause:        new(half(9, 3, 0)),
			TxPause:        new(half(9, 35, 0)),
			TxCollisions:   new(half(9, 33, 0)),
			LateCollisions: new(half(9, 32, 0)),
			RxFragments:    new(half(9, 5, 0)),
			RxJabbers:      new(half(9, 6, 0)),
			SymbolErrors:   new(half(9, 2, 0)),
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f, srv := newFakeSwitch(t)
			f.setMIB(dumpOf(tt.set, 2, 9), 0) // lan1 is not in it
			snap := pollAs(t, New(), srv, "")
			checkOptionals(t, countersOf(t, snap, "lan9"), tt.want)
			checkOptionals(t, countersOf(t, snap, "lan1"), model.PortCounters{})
			if countersOf(t, snap, "lan1").RxBytes == 0 {
				t.Error("the counters of /metrics are gone")
			}
		})
	}
}

// A counter that is 0 on the switch is 0, not absent.
func TestMIBZeroIsNotAbsent(t *testing.T) {
	f, srv := newFakeSwitch(t)
	body := dumpOf(mibSetRTL837x, 9)
	clear(body[mibHeaderSize+1:])
	f.setMIB(body, 0)
	checkOptionals(t, countersOf(t, pollAs(t, New(), srv, ""), "lan9"), model.PortCounters{
		RxPause:        new(uint64(0)),
		TxPause:        new(uint64(0)),
		TxCollisions:   new(uint64(0)),
		LateCollisions: new(uint64(0)),
		RxFragments:    new(uint64(0)),
		RxJabbers:      new(uint64(0)),
		SymbolErrors:   new(uint64(0)),
	})
}

// Without a usable dump the fields are absent, the poll succeeds, and /mib is left alone for a
// while: longer when the switch does not serve what the driver reads than after a failure.
func TestMIBUnusable(t *testing.T) {
	edited := func(at int, b byte) []byte {
		d := dumpOf(mibSetRTL837x, 1, 9)
		d[at] = b
		return d
	}
	for name, tt := range map[string]struct {
		body []byte
		code int
		wait time.Duration
	}{
		"older firmware":   {nil, http.StatusNotFound, fdbEvery},
		"refused":          {nil, http.StatusForbidden, fdbEvery},
		"another page":     {[]byte("<!doctype html><title>Sign in</title>"), 0, fdbEvery},
		"unknown version":  {edited(4, 2), 0, fdbEvery},
		"unknown set":      {edited(5, 3), 0, fdbEvery},
		"unexpected count": {edited(7, 58), 0, fdbEvery},
		"server error":     {nil, http.StatusBadGateway, retryAfter},
		"empty":            {[]byte{}, 0, retryAfter},
		"cut short":        {dumpOf(mibSetRTL837x, 1, 9)[:mibHeaderSize+1+52*8], 0, retryAfter},
		"too long":         {append(dumpOf(mibSetRTL837x, 1, 9), 0), 0, retryAfter},
	} {
		t.Run(name, func(t *testing.T) {
			f, srv := newFakeSwitch(t)
			f.setMIB(dumpOf(mibSetRTL837x, 1, 9), 0)
			synctest.Test(t, func(t *testing.T) {
				drv := New()
				pollAs(t, drv, srv, "")
				f.setMIB(tt.body, tt.code)
				checkOptionals(t, countersOf(t, pollAs(t, drv, srv, ""), "lan9"), model.PortCounters{})

				f.setMIB(dumpOf(mibSetRTL837x, 1, 9), 0)
				time.Sleep(tt.wait - time.Second)
				if pollAs(t, drv, srv, ""); f.count("/mib") != 2 {
					t.Fatalf("%d requests before the wait was over, want 2", f.count("/mib"))
				}
				time.Sleep(time.Second)
				if c := countersOf(t, pollAs(t, drv, srv, ""), "lan9"); c.RxPause == nil {
					t.Fatal("not read again after the wait")
				}
			})
		})
	}
}

// A poll cancelled during /mib is not a failure: the next poll reads it at once.
func TestMIBCancelled(t *testing.T) {
	f, srv := newFakeSwitch(t)
	f.setMIB(dumpOf(mibSetRTL837x, 1, 9), 0)
	ctx, cancel := context.WithCancel(t.Context())
	f.onMIB = cancel
	drv := New()
	if _, err := drv.Poll(ctx, cfgFor(srv, "")); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.onMIB = nil
	f.mu.Unlock()
	if countersOf(t, pollAs(t, drv, srv, ""), "lan9").RxPause == nil {
		t.Fatal("not read at the next poll")
	}
}

// Another metrics URL may be another switch: what the first one did not serve says nothing of it.
func TestMIBReadAtANewMetricsURL(t *testing.T) {
	_, older := newFakeSwitch(t)
	f, newer := newFakeSwitch(t)
	f.setMIB(dumpOf(mibSetRTL837x, 1, 9), 0)
	drv := New()
	pollAs(t, drv, older, "")
	cfg := cfgFor(older, "")
	cfg.Settings["metrics_url"] = newer.URL + "/metrics"
	snap, err := drv.Poll(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if countersOf(t, snap, "lan9").RxPause == nil {
		t.Fatal("/mib of the new URL was not read")
	}
}
