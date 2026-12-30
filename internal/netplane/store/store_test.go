// SPDX-License-Identifier: AGPL-3.0-or-later
package store

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/model"
)

func TestStoreSnapshotRates(t *testing.T) {
	st := New()

	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	rxDbm := -5.4
	tempC := 43.2

	snap1 := &driver.Snapshot{
		TargetID:    "t1",
		CollectedAt: t0,
		Devices: []model.Device{{
			ID:         "openwrt:02:51:0a:00:00:01",
			Driver:     "openwrt",
			TargetID:   "t1",
			Name:       "LG510S",
			Role:       model.RoleSwitch,
			PrimaryMAC: "02510A000001",
			Online:     true,
			LastSeen:   t0,
		}},
		Links: []model.Link{{
			DeviceID: "openwrt:02:51:0a:00:00:01",
			Index:    9,
			IfName:   "sfp1",
			Media:    model.MediaSFPPl,
			AdminUp:  true,
			LinkUp:   true,
			SFP:      &model.SfpDom{Present: true, RxPowerDbm: &rxDbm, TempC: &tempC},
			Counters: &model.PortCounters{RxBytes: 1000, TxBytes: 2000},
		}},
	}
	prev, err := st.SaveSnapshot(snap1)
	if err != nil {
		t.Fatalf("SaveSnapshot 1: %v", err)
	}
	if prev != nil {
		t.Fatalf("expected nil prev on first save, got %+v", prev)
	}

	// Second poll 10s later: +10,000 RxBytes = 8,000 bps; +20,000 TxBytes = 16,000 bps.
	t1 := t0.Add(10 * time.Second)
	snap2 := &driver.Snapshot{
		TargetID:    "t1",
		CollectedAt: t1,
		Devices:     snap1.Devices,
		Links: []model.Link{{
			DeviceID: "openwrt:02:51:0a:00:00:01",
			Index:    9,
			IfName:   "sfp1",
			Media:    model.MediaSFPPl,
			AdminUp:  true,
			LinkUp:   true,
			SFP:      &model.SfpDom{Present: true, RxPowerDbm: &rxDbm, TempC: &tempC},
			Counters: &model.PortCounters{RxBytes: 11000, TxBytes: 22000},
		}},
	}
	prev, err = st.SaveSnapshot(snap2)
	if err != nil {
		t.Fatalf("SaveSnapshot 2: %v", err)
	}
	if prev == nil || prev.CollectedAt != t0 {
		t.Fatalf("unexpected prev snapshot: %+v", prev)
	}
	if snap2.Links[0].Rates == nil || snap2.Links[0].Rates.RxBps != 8000 || snap2.Links[0].Rates.TxBps != 16000 {
		t.Fatalf("unexpected computed rates: %+v", snap2.Links[0].Rates)
	}

	// A device is found by its ID in the merged state.
	state := st.LoadState()
	if dev := state.Device("openwrt:02:51:0a:00:00:01"); dev == nil || dev.PrimaryMAC != "02:51:0a:00:00:01" || len(state.Devices) != 1 || len(state.Links) != 1 {
		t.Fatalf("state = %+v", state)
	}
	if state.Device("nonexistent") != nil {
		t.Fatal("found a device that nobody reported")
	}

	// Third poll 20m later: too long for a bitrate.
	t2 := t0.Add(20 * time.Minute)
	snap3 := &driver.Snapshot{
		TargetID:    "t1",
		CollectedAt: t2,
		Devices:     snap1.Devices,
		Links: []model.Link{{
			DeviceID: "openwrt:02:51:0a:00:00:01",
			Index:    9,
			IfName:   "sfp1",
			Media:    model.MediaSFPPl,
			SFP:      &model.SfpDom{Present: true, RxPowerDbm: &rxDbm, TempC: &tempC},
			Counters: &model.PortCounters{RxBytes: 500, TxBytes: 500}, // simulates counter reset
		}},
	}
	if _, err := st.SaveSnapshot(snap3); err != nil {
		t.Fatalf("SaveSnapshot 3: %v", err)
	}
	if snap3.Links[0].Rates != nil {
		t.Fatalf("bitrate across 20 minutes and a counter reset: %+v, want none", snap3.Links[0].Rates)
	}

	if _, err := st.SaveSnapshot(nil); err == nil {
		t.Fatal("expected error for nil snapshot")
	}
}

func TestLoadStateEmptyEncodesNoNull(t *testing.T) {
	b, _ := json.Marshal(New().LoadState())
	if strings.Contains(string(b), "null") {
		t.Fatalf("empty state encodes null: %s", b)
	}
}

func TestLoadStateMergesOverlappingTargets(t *testing.T) {
	st := New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	router := &driver.Snapshot{TargetID: "router", Clients: []model.Client{
		{MAC: "aa:bb:cc:dd:ee:ff", Hostname: "phone", IPs: []string{"192.0.2.7"}, LastSeen: t0},
	}}
	ap := &driver.Snapshot{TargetID: "ap", Clients: []model.Client{
		{MAC: "aa:bb:cc:dd:ee:ff", Online: true, AttachedDeviceID: "ap1", IPs: []string{"2001:db8::7"}, LastSeen: t0.Add(time.Minute)},
	}}
	for _, s := range []*driver.Snapshot{router, ap} {
		if _, err := st.SaveSnapshot(s); err != nil {
			t.Fatal(err)
		}
	}
	state := st.LoadState()
	if len(state.Clients) != 1 {
		t.Fatalf("clients = %+v", state.Clients)
	}
	c := state.Clients[0]
	if !c.Online || c.AttachedDeviceID != "ap1" || c.Hostname != "phone" || len(c.IPs) != 2 || !c.LastSeen.Equal(t0.Add(time.Minute)) {
		t.Fatalf("merged client = %+v", c)
	}
}

func TestMergeClientsPrefersFreshAssociation(t *testing.T) {
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	got := mergeClients([]model.Client{
		{MAC: "aa:bb:cc:dd:ee:ff", AttachedDeviceID: "ap-a", LastSeen: t0},
		{MAC: "aa:bb:cc:dd:ee:ff", AttachedDeviceID: "ap-b", Online: true, LastSeen: t0.Add(5 * time.Minute)},
	})
	if len(got) != 1 || got[0].AttachedDeviceID != "ap-b" || !got[0].Online {
		t.Fatalf("merged = %+v", got)
	}
}

func TestMergeClientsThreeWay(t *testing.T) {
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	got := mergeClients([]model.Client{
		{MAC: "aa:bb:cc:dd:ee:ff", AttachedDeviceID: "ap-a", LastSeen: t0},
		{MAC: "aa:bb:cc:dd:ee:ff", Online: true, LastSeen: t0.Add(2 * time.Minute)},
		{MAC: "aa:bb:cc:dd:ee:ff", AttachedDeviceID: "ap-b", Online: true, LastSeen: t0.Add(time.Minute)},
	})
	if len(got) != 1 || got[0].AttachedDeviceID != "ap-b" || !got[0].LastSeen.Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("merged = %+v", got)
	}

}

func TestNoBitrateAcrossLongGap(t *testing.T) {
	st := New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	snap := func(at time.Time, rx uint64) *driver.Snapshot {
		return &driver.Snapshot{TargetID: "t1", CollectedAt: at, Links: []model.Link{{
			DeviceID: "d1", IfName: "lan1", Counters: &model.PortCounters{RxBytes: rx},
		}}}
	}
	if _, err := st.SaveSnapshot(snap(t0, 1000)); err != nil {
		t.Fatal(err)
	}
	s2 := snap(t0.Add(2*time.Hour), 1_000_000)
	if _, err := st.SaveSnapshot(s2); err != nil {
		t.Fatal(err)
	}
	if s2.Links[0].Rates != nil {
		t.Fatalf("rate across a 2h gap = %+v, want none", s2.Links[0].Rates)
	}
	s3 := snap(t0.Add(2*time.Hour+30*time.Second), 1_000_000+3750)
	if _, err := st.SaveSnapshot(s3); err != nil {
		t.Fatal(err)
	}
	if s3.Links[0].Rates.RxBps != 1000 {
		t.Fatalf("rate after the gap = %v, want 1000", s3.Links[0].Rates.RxBps)
	}
}

func TestOverlappingTargetsKeepDeviceAndCounterState(t *testing.T) {
	st := New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	save := func(target string, at time.Time, rx uint64, c32 bool, withDev bool) *driver.Snapshot {
		t.Helper()
		snap := &driver.Snapshot{TargetID: target, CollectedAt: at, Links: []model.Link{{
			DeviceID: "d1", IfName: "lan1", Counters: &model.PortCounters{RxBytes: rx, Counter32: c32},
		}}}
		if withDev {
			snap.Devices = []model.Device{{ID: "d1", Name: target, TargetID: target, LastSeen: at}}
		}
		if _, err := st.SaveSnapshot(snap); err != nil {
			t.Fatal(err)
		}
		return snap
	}
	// a sees d1 later than b, but b saves last: the lookup must pick a.
	save("a", t0.Add(time.Second), 1000, false, true)
	save("b", t0, 5000, true, true)
	if dev := st.LoadState().Device("d1"); dev == nil || dev.Name != "a" {
		t.Fatalf("device = %+v, want a's record", dev)
	}
	// b stops reporting d1; a still does.
	save("b", t0.Add(10*time.Second), 5000+1250, true, false)
	if dev := st.LoadState().Device("d1"); dev == nil || dev.Name != "a" {
		t.Fatalf("device after b dropped d1 = %+v", dev)
	}
	// Each target computes its rate from its own baseline despite differing counter widths.
	if s := save("a", t0.Add(11*time.Second), 1000+1250, false, true); s.Links[0].Rates.RxBps != 1000 {
		t.Fatalf("a rate = %v, want 1000", s.Links[0].Rates.RxBps)
	}
}

func TestSaveSnapshotCarriesUnavailableSections(t *testing.T) {
	st := New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	first := &driver.Snapshot{TargetID: "u1", CollectedAt: t0, Clients: []model.Client{{MAC: "aa:aa:aa:aa:aa:01", Online: true}}}
	if _, err := st.SaveSnapshot(first); err != nil {
		t.Fatal(err)
	}
	second := &driver.Snapshot{TargetID: "u1", CollectedAt: t0.Add(time.Minute), Unavailable: []driver.Section{driver.SectionClients}}
	prev, err := st.SaveSnapshot(second)
	if err != nil {
		t.Fatal(err)
	}
	// The saved snapshot (and the one the poller diffs) still has the client.
	if len(second.Clients) != 1 || len(prev.Clients) != 1 {
		t.Fatalf("clients not carried: %v", second.Clients)
	}
	state := st.LoadState()
	if len(state.Clients) != 1 {
		t.Fatalf("state clients = %v", state.Clients)
	}
}

func TestSaveSnapshotCarryWindowFollowsPollInterval(t *testing.T) {
	st := New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	if _, err := st.SaveSnapshot(&driver.Snapshot{TargetID: "u1", CollectedAt: t0, Clients: []model.Client{{MAC: "aa:aa:aa:aa:aa:01"}}}); err != nil {
		t.Fatal(err)
	}
	// 40 minutes later on a 20-minute interval: within three intervals, so carried.
	s := &driver.Snapshot{TargetID: "u1", CollectedAt: t0.Add(40 * time.Minute), PollInterval: 20 * time.Minute, Unavailable: []driver.Section{driver.SectionClients}}
	if _, err := st.SaveSnapshot(s); err != nil || len(s.Clients) != 1 {
		t.Fatalf("clients = %v, %v", s.Clients, err)
	}
	// Fresh again, then 61 minutes later on a 20-minute interval: past three intervals.
	if _, err := st.SaveSnapshot(&driver.Snapshot{TargetID: "u1", CollectedAt: t0.Add(50 * time.Minute), Clients: []model.Client{{MAC: "aa:aa:aa:aa:aa:01"}}}); err != nil {
		t.Fatal(err)
	}
	late := &driver.Snapshot{TargetID: "u1", CollectedAt: t0.Add(111 * time.Minute), PollInterval: 20 * time.Minute, Unavailable: []driver.Section{driver.SectionClients}}
	if _, err := st.SaveSnapshot(late); err != nil || len(late.Clients) != 0 {
		t.Fatalf("carried past three intervals: %v, %v", late.Clients, err)
	}
}

// A counter that is read with another width, as when SNMP falls back from ifXTable, does not go on from the one before.
func TestNoBitrateWhenTheCounterWidthChanges(t *testing.T) {
	st := New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	for i, tc := range []struct{ counter32, want bool }{{false, false}, {true, false}, {true, true}} {
		snap := &driver.Snapshot{TargetID: "t", CollectedAt: t0.Add(time.Duration(i) * 30 * time.Second), Links: []model.Link{{DeviceID: "d", IfName: "p1",
			Counters: &model.PortCounters{RxBytes: uint64(1000 * (i + 1)), Counter32: tc.counter32}}}}
		if _, err := st.SaveSnapshot(snap); err != nil {
			t.Fatal(err)
		}
		if got := snap.Links[0].Rates != nil; got != tc.want {
			t.Errorf("reading %d: rate %+v, want one: %v", i, snap.Links[0].Rates, tc.want)
		}
	}
}

// A 32-bit counter that may have started again more than once between two readings gives no rate.
func TestNoBitrateWhenACounterMayHaveWrapped(t *testing.T) {
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		speed     int
		counter32 bool
		after     time.Duration
		want      bool
	}{
		{"1 Gbit/s, before it can", 1000, true, 34 * time.Second, true},
		{"1 Gbit/s, when it can", 1000, true, 35 * time.Second, false},
		{"100 Mbit/s", 100, true, 5 * time.Minute, true},
		{"64 bits", 1000, false, 5 * time.Minute, true},
		{"unknown speed", 0, true, 5 * time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := New()
			var snap *driver.Snapshot
			for i, at := range []time.Time{t0, t0.Add(tc.after)} {
				snap = &driver.Snapshot{TargetID: "t", CollectedAt: at, Links: []model.Link{{DeviceID: "d", IfName: "p1", SpeedMbps: tc.speed,
					Counters: &model.PortCounters{RxBytes: uint64(1000 * (i + 1)), Counter32: tc.counter32}}}}
				if _, err := st.SaveSnapshot(snap); err != nil {
					t.Fatal(err)
				}
			}
			if got := snap.Links[0].Rates != nil; got != tc.want {
				t.Errorf("rate %+v, want one: %v", snap.Links[0].Rates, tc.want)
			}
		})
	}
}

// A target that stopped answering has no traffic rate, so it does not keep the last one.
func TestOfflineTargetHasNoBitrate(t *testing.T) {
	st := New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	if _, err := st.SaveSnapshot(&driver.Snapshot{TargetID: "t", CollectedAt: t0, Links: []model.Link{{DeviceID: "d", IfName: "p1", LinkUp: true,
		Rates: &model.PortRates{RxBps: 1000}}}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.MarkTargetOffline("t", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	state := st.LoadState()
	if len(state.Links) != 1 || state.Links[0].Rates != nil {
		t.Errorf("state = %+v, want the link without a rate", state)
	}
}

func TestDeleteTargetDropsWhatWasReadOfIt(t *testing.T) {
	st := New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	save := func(target string, at time.Time) *driver.Snapshot {
		t.Helper()
		snap := &driver.Snapshot{TargetID: target, CollectedAt: at, Devices: []model.Device{{ID: "seen-by-" + target}},
			Links: []model.Link{{DeviceID: "seen-by-" + target, IfName: "p1", Counters: &model.PortCounters{RxBytes: 1}}}}
		if _, err := st.SaveSnapshot(snap); err != nil {
			t.Fatal(err)
		}
		return snap
	}
	save("kept", t0)
	save("gone", t0)
	st.DeleteTargets("gone")
	if state := st.LoadState(); len(state.Devices) != 1 || state.Device("seen-by-kept") == nil {
		t.Fatalf("devices = %+v, want only the kept target's", state.Devices)
	}
	if again := save("gone", t0.Add(30*time.Second)); again.Links[0].Rates != nil {
		t.Errorf("a rate from the readings of before: %+v", again.Links[0].Rates)
	}
	st.ForgetCounters("never read")
	if prev, curr, err := st.MarkTargetOffline("never read", t0); prev != nil || curr != nil || err != nil {
		t.Errorf("a target nothing was read of went offline: %+v, %+v, %v", prev, curr, err)
	}
}

// The poller and the API's readers change what they get, and a driver may keep what it returned: none of that changes
// what is kept.
func TestStateIsNotShared(t *testing.T) {
	st := New()
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	read := func() *driver.Snapshot {
		return &driver.Snapshot{TargetID: "t", CollectedAt: t0, Devices: []model.Device{{ID: "d", Name: "first", MACs: []string{"02:00:00:00:00:01"}}},
			Clients: []model.Client{{MAC: "02:00:00:00:00:02", IPs: []string{"192.0.2.7"}}}}
	}
	spoil := func(devices []model.Device, clients []model.Client) {
		devices[0].Name, devices[0].MACs[0], clients[0].IPs[0] = "spoiled", "spoiled", "spoiled"
	}
	snap := read()
	if _, err := st.SaveSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	want := st.LoadState()
	check := func(who string) {
		t.Helper()
		if got := st.LoadState(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s changed the kept state: %+v", who, got)
		}
	}
	spoil(snap.Devices, snap.Clients)
	check("the saver")
	loaded := st.LoadState()
	spoil(loaded.Devices, loaded.Clients)
	check("a reader")
	prev, err := st.SaveSnapshot(read())
	if err != nil {
		t.Fatal(err)
	}
	spoil(prev.Devices, prev.Clients)
	check("the user of the previous snapshot")
}

// A reading that cannot be kept, such as one with a number JSON has no form for, leaves the last state as it was.
func TestRefusedSnapshotKeepsTheLastState(t *testing.T) {
	st := New()
	nan := math.NaN()
	bad := &driver.Snapshot{TargetID: "t", Links: []model.Link{{DeviceID: "d", IfName: "p1", SFP: &model.SfpDom{Present: true, TempC: &nan}}}}
	if _, err := st.SaveSnapshot(bad); err == nil {
		t.Fatal("no error")
	}
	if prev, err := st.SaveSnapshot(&driver.Snapshot{TargetID: "t", Devices: []model.Device{{ID: "d"}}}); err != nil || prev != nil {
		t.Fatalf("after a refused first snapshot: previous %+v, %v", prev, err)
	}
	if _, err := st.SaveSnapshot(bad); err == nil || st.LoadState().Device("d") == nil {
		t.Errorf("err = %v, state = %+v", err, st.LoadState())
	}
}

// counted is a reading of t of one second per n, of links that have received rx bytes.
func counted(n int, rx uint64, links ...string) *driver.Snapshot {
	snap := &driver.Snapshot{TargetID: "t", CollectedAt: time.Date(2026, 1, 2, 3, 4, 5+n, 0, time.UTC)}
	for _, name := range links {
		snap.Links = append(snap.Links, model.Link{DeviceID: "d", IfName: name, Counters: &model.PortCounters{RxBytes: rx}})
	}
	return snap
}

// The next bitrate is worked out from the last reading that was kept, not from a refused one after it.
func TestRefusedSnapshotKeepsTheCounterReadings(t *testing.T) {
	st := New()
	if _, err := st.SaveSnapshot(counted(0, 1000, "p1")); err != nil {
		t.Fatal(err)
	}
	bad, nan := counted(30, 4000, "p1"), math.NaN()
	bad.Links[0].SFP = &model.SfpDom{Present: true, TempC: &nan}
	if _, err := st.SaveSnapshot(bad); err == nil {
		t.Fatal("no error")
	}
	next := counted(40, 5000, "p1")
	if _, err := st.SaveSnapshot(next); err != nil {
		t.Fatal(err)
	}
	if rates := next.Links[0].Rates; rates == nil || rates.RxBps != 800 { // 4000 bytes in 40 seconds
		t.Errorf("rates = %+v, want 800 bit/s", rates)
	}
}

// Counter readings are kept of the links in the last snapshot only, so that a device that names its links anew at each
// poll does not fill the memory. One poll without its counters does not cost a link its bitrate at the next.
func TestCounterReadingsAreOfTheLastLinks(t *testing.T) {
	st := New()
	uncounted := counted(3, 0, "p3", "p4")
	uncounted.Links[0].Counters = nil
	last := counted(4, 1500, "p1", "p3")
	for i, snap := range []*driver.Snapshot{counted(0, 1000, "p1", "p2"), counted(1, 1000, "p2", "p3"), counted(2, 1000, "p3"), uncounted, last} {
		if _, err := st.SaveSnapshot(snap); err != nil {
			t.Fatal(err)
		}
		if got := len(st.targets["t"].counters); got != len(snap.Links) {
			t.Errorf("snapshot %d has %d links, and %d counter readings are kept", i, len(snap.Links), got)
		}
	}
	if last.Links[0].Rates != nil || last.Links[1].Rates == nil || last.Links[1].Rates.RxBps != 2000 {
		t.Errorf("rates: a link that was gone %+v, one without counters once %+v", last.Links[0].Rates, last.Links[1].Rates)
	}
}

// Two targets that saw one device at the same moment give the same answer at every read.
func TestStateIsMergedInTheOrderOfTheTargets(t *testing.T) {
	st := New()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, id := range []string{"e", "b", "d", "a", "c"} {
		if _, err := st.SaveSnapshot(&driver.Snapshot{TargetID: id, Devices: []model.Device{{ID: "dev", Name: id, LastSeen: at}}, Links: []model.Link{{DeviceID: "dev", IfName: id}}}); err != nil {
			t.Fatal(err)
		}
	}
	for range 20 {
		state := st.LoadState()
		order := ""
		for _, l := range state.Links {
			order += l.IfName
		}
		if order != "abcde" || len(state.Devices) != 1 || state.Devices[0].Name != "a" {
			t.Fatalf("links %s, devices %+v", order, state.Devices)
		}
	}
}
