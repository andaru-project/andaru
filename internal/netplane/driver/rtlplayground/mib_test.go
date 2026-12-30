// SPDX-License-Identifier: AGPL-3.0-or-later

package rtlplayground

import (
	"bytes"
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
// every value tells its port, its value's number and which half it is; an RTL836x's high halves
// are 0, as its values are single counters.
func dumpOf(set mibSetID, ports ...byte) []byte {
	perPort := map[mibSetID]byte{mibSetRTL837x: rtl837xValues, mibSetRTL836x: rtl836xValues}[set]
	b := append([]byte("RMIB"), 1, byte(set), byte(len(ports)), perPort)
	for _, p := range ports {
		b = append(b, p)
		for i := range perPort {
			upper := half(p, i, 1)
			if set == mibSetRTL836x {
				upper = 0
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
		want func(port byte) model.PortCounters
	}{
		// By the tables of the firmware's doc/api.md
		"RTL837x": {mibSetRTL837x, func(port byte) model.PortCounters {
			return model.PortCounters{
				RxPause:        new(half(port, 12, 0)),
				TxPause:        new(half(port, 13, 1)),
				TxCollisions:   new(half(port, 20, 1)),
				LateCollisions: new(half(port, 10, 0)),
				RxFragments:    new(half(port, 18, 0)),
				RxJabbers:      new(half(port, 19, 0)),
				SymbolErrors:   new(half(port, 11, 0)),
			}
		}},
		"RTL836x": {mibSetRTL836x, func(port byte) model.PortCounters {
			return model.PortCounters{
				RxPause:        new(half(port, 3, 0)),
				TxPause:        new(half(port, 35, 0)),
				TxCollisions:   new(half(port, 33, 0)),
				LateCollisions: new(half(port, 32, 0)),
				RxFragments:    new(half(port, 5, 0)),
				RxJabbers:      new(half(port, 6, 0)),
				SymbolErrors:   new(half(port, 2, 0)),
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f, srv := newFakeSwitch(t)
			f.setMIB(dumpOf(tt.set, 2, 9), 0) // lan1 is not in it
			snap := pollAs(t, New(), srv, "")
			checkOptionals(t, countersOf(t, snap, "lan2"), tt.want(2))
			checkOptionals(t, countersOf(t, snap, "lan9"), tt.want(9))
			checkOptionals(t, countersOf(t, snap, "lan1"), model.PortCounters{})
			if countersOf(t, snap, "lan1").RxBytes == 0 {
				t.Error("the counters of /metrics are gone")
			}
		})
	}
}

// A counter that is 0 on the switch is 0, not absent.
func TestMIBZeroIsNotAbsent(t *testing.T) {
	for _, set := range []mibSetID{mibSetRTL837x, mibSetRTL836x} {
		f, srv := newFakeSwitch(t)
		body := dumpOf(set, 9)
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
}

// Without a usable dump the poll succeeds, and /mib is left alone for a while. What the last good
// one said stays after a failure, and goes when the switch does not serve what the driver reads.
func TestMIBUnusable(t *testing.T) {
	good := dumpOf(mibSetRTL837x, 1, 9)
	edited := func(at int, b byte) []byte {
		d := bytes.Clone(good)
		d[at] = b
		return d
	}
	for name, tt := range map[string]struct {
		body   []byte
		code   int
		failed bool // else it is not served
	}{
		"older firmware":     {code: http.StatusNotFound},
		"refused":            {code: http.StatusForbidden},
		"another page":       {body: []byte("<!doctype html><title>Sign in</title>")},
		"another format":     {body: edited(0, 'X')},
		"unknown version":    {body: edited(mibVersionAt, mibVersion+1)},
		"unknown set":        {body: edited(mibSetAt, 3)},
		"unknown, empty set": {body: []byte{'R', 'M', 'I', 'B', mibVersion, 3, 1, 0, 9}},
		"unexpected count":   {body: edited(mibPerPortAt, rtl836xValues)},
		"server error":       {code: http.StatusBadGateway, failed: true},
		"proxy is busy":      {code: http.StatusTooManyRequests, failed: true},
		"proxy timed out":    {code: http.StatusRequestTimeout, failed: true},
		"empty":              {body: []byte{}, failed: true},
		"cut in the header":  {body: good[:mibHeaderSize-1], failed: true},
		"cut after a port":   {body: good[:mibHeaderSize+1+rtl837xValues*mibValueSize], failed: true},
		"too long":           {body: append(bytes.Clone(good), 0), failed: true},
	} {
		t.Run(name, func(t *testing.T) {
			f, srv := newFakeSwitch(t)
			f.setMIB(good, 0)
			synctest.Test(t, func(t *testing.T) {
				// The wait runs from the failure, which comes this long after the poll's start.
				gap := requestGap
				requestGap = 5 * time.Second
				defer func() { requestGap = gap }()
				drv := New()
				pollAs(t, drv, srv, "")
				f.setMIB(tt.body, tt.code)
				if c := countersOf(t, pollAs(t, drv, srv, ""), "lan9"); (c.RxPause != nil) != tt.failed {
					t.Fatalf("pause frames known: %v after the reading, want %v", c.RxPause != nil, tt.failed)
				}

				f.setMIB(good, 0)
				wait := notServedRetry
				if tt.failed {
					wait = retryAfter
				}
				time.Sleep(wait - time.Second)
				if pollAs(t, drv, srv, ""); f.count("/mib") != 2 {
					t.Fatalf("%d requests before the wait was over, want 2", f.count("/mib"))
				}
				time.Sleep(time.Second)
				if c := countersOf(t, pollAs(t, drv, srv, ""), "lan9"); f.count("/mib") != 3 || c.RxPause == nil {
					t.Fatalf("%d requests after the wait, counters %+v", f.count("/mib"), c)
				}
			})
		})
	}
}

// The last good reading stays while /mib fails, for as long as mibKeep and the switch's uptime.
func TestMIBKeptWhileItFails(t *testing.T) {
	const boot = "node_boot_time_seconds 1795315744\n"
	for name, tt := range map[string]struct {
		boot string     // what the exporter says instead
		info *infoReply // from the web server
		age  time.Duration
		kept bool
	}{
		"young enough":             {boot, nil, mibKeep, true},
		"too old":                  {boot, nil, mibKeep + time.Second, false},
		"restarted 30 seconds ago": {"node_boot_time_seconds 1795356695\n", nil, time.Minute, false},
		"restarted, no clock":      {"", &infoReply{Uptime: "0x1e"}, time.Minute, false},
		"no clock and no uptime":   {"", nil, time.Minute, true},
	} {
		t.Run(name, func(t *testing.T) {
			f, srv := newFakeSwitch(t)
			f.setMIB(dumpOf(mibSetRTL837x, 1, 9), 0)
			synctest.Test(t, func(t *testing.T) {
				drv := New()
				pollAs(t, drv, srv, "")
				f.setMIB(nil, http.StatusBadGateway)
				f.mu.Lock()
				if !bytes.Contains(f.metrics, []byte(boot)) {
					t.Error("the metrics have no start time to replace")
				}
				f.metrics = bytes.Replace(f.metrics, []byte(boot), []byte(tt.boot), 1)
				f.mu.Unlock()
				time.Sleep(tt.age)
				st := drv.state(cfgFor(srv, "").ID)
				st.info, st.infoS.ok = tt.info, time.Now()
				if c := countersOf(t, pollAs(t, drv, srv, ""), "lan9"); (c.RxPause != nil) != tt.kept || c.RxBytes == 0 {
					t.Fatalf("counters = %+v, want the old reading kept: %v", c, tt.kept)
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
	f.mu.Lock()
	f.onMIB = cancel
	f.mu.Unlock()
	drv := New()
	if _, err := drv.Poll(ctx, cfgFor(srv, "")); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("/mib was not asked for")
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
