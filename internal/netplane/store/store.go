// SPDX-License-Identifier: AGPL-3.0-or-later
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/model"
)

// NetworkState aggregates the latest snapshots across all polled targets.
type NetworkState struct {
	driver.Inventory
}

// Device returns the device of that ID, or nil.
func (n *NetworkState) Device(id string) *model.Device {
	if i := slices.IndexFunc(n.Devices, func(d model.Device) bool { return d.ID == id }); i >= 0 {
		return &n.Devices[i]
	}
	return nil
}

// Store holds what was last read of each target, in memory only: it starts empty, and the first read of the devices
// after a start fills it again (Scheduler.PollDue).
type Store struct {
	mu       sync.Mutex
	targets  map[string]*targetState
	revision uint64
}

type targetState struct {
	snapshot []byte                    // JSON, so that nobody who changes a snapshot after a save or a load changes this one
	counters map[linkID]counterReading // of the snapshot's links only
}

type linkID struct{ deviceID, ifName string }

// counterReading is what a link's next bitrate is worked out from.
type counterReading struct {
	at               time.Time
	rxBytes, txBytes uint64
	counter32        bool
}

// New returns an empty store.
func New() *Store {
	return &Store{targets: map[string]*targetState{}}
}

// DeleteTargets drops everything read of the targets, of all at once.
func (s *Store) DeleteTargets(ids ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		delete(s.targets, id)
	}
	s.revision++
}

// Revision changes with every change of the state: a state loaded after a revision was read is of that one or later.
func (s *Store) Revision() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revision
}

// maxCounterGap bounds the time between two counter readings used for a bitrate; after a
// longer outage the average over the gap says nothing about current traffic.
// shortcut: fixed bound, not tied to the target's poll interval; derive it if intervals exceed ~5m.
const maxCounterGap = 15 * time.Minute

// maxCarryOver bounds how long a section the driver keeps failing to refresh is carried over.
const maxCarryOver = 15 * time.Minute

// ForgetCounters drops the target's counter readings, so that no bitrate is worked out from them: each link has one
// again from its second reading on.
func (s *Store) ForgetCounters(targetID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.targets[targetID]; t != nil {
		clear(t.counters)
	}
}

// SaveSnapshot normalizes snap, computes its links' bitrates from their previous counter readings, and keeps a copy of
// it as the target's last state. Returns the previous snapshot for diffing (nil on first poll). A snapshot that it
// refuses changes nothing.
func (s *Store) SaveSnapshot(snap *driver.Snapshot) (*driver.Snapshot, error) {
	if snap == nil || snap.TargetID == "" {
		return nil, errors.New("snapshot and target_id are required")
	}
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = time.Now().UTC()
	}
	snap.Normalize()

	s.mu.Lock()
	defer s.mu.Unlock()
	var prev *driver.Snapshot
	var readings map[linkID]counterReading
	if t := s.targets[snap.TargetID]; t != nil {
		prev, readings = decode(t.snapshot), t.counters
	}

	// Sections the driver could not refresh keep their last data for a while, so a failed
	// best-effort call does not look like every client or neighbour leaving.
	snap.CarryOver(prev, maxCarryOver)

	at := snap.CollectedAt.Round(0) // the wall clock: the monotonic one stands still while the machine is suspended
	counters := map[linkID]counterReading{}
	for i := range snap.Links {
		l := &snap.Links[i]
		link := linkID{l.DeviceID, l.IfName}
		last, known := readings[link]
		elapsed := at.Sub(last.at)
		known = known && elapsed <= maxCounterGap
		if l.Counters == nil {
			if known {
				counters[link] = last
			}
			continue
		}
		l.Rates = nil // known only from two readings that can be compared
		// At the link's speed, a 32-bit counter may have wrapped more than once: no telling how many times.
		ambiguous := l.Counters.Counter32 && float64(l.SpeedMbps)*1e6/8*elapsed.Seconds() >= 1<<32
		// A counter width change (e.g. SNMP falling back from ifXTable) makes the delta meaningless.
		if known && elapsed > 0 && last.counter32 == l.Counters.Counter32 && !ambiguous {
			l.Rates = &model.PortRates{
				RxBps: model.ComputeBitrate(last.rxBytes, l.Counters.RxBytes, elapsed, l.Counters.Counter32),
				TxBps: model.ComputeBitrate(last.txBytes, l.Counters.TxBytes, elapsed, l.Counters.Counter32),
			}
		}
		counters[link] = counterReading{at: at, rxBytes: l.Counters.RxBytes, txBytes: l.Counters.TxBytes, counter32: l.Counters.Counter32}
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("marshal snapshot: %w", err)
	}
	s.targets[snap.TargetID] = &targetState{snapshot: raw, counters: counters}
	s.revision++
	return prev, nil
}

// decode returns a new copy of a kept snapshot.
func decode(raw []byte) *driver.Snapshot {
	snap := &driver.Snapshot{}
	_ = json.Unmarshal(raw, snap) // SaveSnapshot encoded it
	return snap
}

// MarkTargetOffline flags every device and client in the target's last snapshot offline,
// for a target that stopped answering. It returns the snapshot before and after the change
// for diffing, or nil, nil when nothing was read of the target.
func (s *Store) MarkTargetOffline(targetID string, at time.Time) (prev, curr *driver.Snapshot, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.targets[targetID]
	if t == nil {
		return nil, nil, nil
	}
	prev, curr = decode(t.snapshot), decode(t.snapshot)
	curr.CollectedAt = at.UTC()
	curr.MarkedOffline = true // its sections are not fresh: never carry them over
	for i := range curr.Links {
		curr.Links[i].Rates = nil // the last ones, from while it answered, are not its rates now
	}
	for i := range curr.Devices {
		curr.Devices[i].Online = false
	}
	for i := range curr.Clients {
		curr.Clients[i].Online = false
	}
	raw, err := json.Marshal(curr)
	if err != nil {
		return nil, nil, err
	}
	t.snapshot = raw
	s.revision++
	return prev, curr, nil
}

// TargetDevices returns the devices of a target's last snapshot.
func (s *Store) TargetDevices(targetID string) []model.Device {
	s.mu.Lock()
	var raw []byte
	if t := s.targets[targetID]; t != nil {
		raw = t.snapshot
	}
	s.mu.Unlock()
	return decode(raw).Devices
}

// LoadState merges the last snapshots of all targets into one sorted NetworkState.
func (s *Store) LoadState() *NetworkState {
	s.mu.Lock()
	var snapshots [][]byte
	for _, id := range slices.Sorted(maps.Keys(s.targets)) {
		snapshots = append(snapshots, s.targets[id].snapshot)
	}
	s.mu.Unlock()

	state := &NetworkState{}
	for _, raw := range snapshots {
		state.Append(decode(raw).Inventory)
	}
	state.FillNil()
	state.Devices = dedupeDevices(state.Devices)
	state.Clients = mergeClients(state.Clients)
	sort.Slice(state.Devices, func(i, j int) bool { return state.Devices[i].ID < state.Devices[j].ID })
	return state
}

// dedupeDevices keeps one device per ID (the most recently seen) when targets overlap.
func dedupeDevices(in []model.Device) []model.Device {
	idx := make(map[string]int, len(in))
	out := in[:0]
	for _, d := range in {
		if i, ok := idx[d.ID]; ok {
			if d.LastSeen.After(out[i].LastSeen) {
				out[i] = d
			}
			continue
		}
		idx[d.ID] = len(out)
		out = append(out, d)
	}
	return out
}

// betterClient reports whether a is the better base record than b: attached beats
// unattached, then online beats offline, then the more recently seen wins.
func betterClient(a, b model.Client) bool {
	if (a.AttachedDeviceID != "") != (b.AttachedDeviceID != "") {
		return a.AttachedDeviceID != ""
	}
	if a.Online != b.Online {
		return a.Online
	}
	return a.LastSeen.After(b.LastSeen)
}

// mergeClients folds clients reported by several targets (e.g. a router's DHCP view and an
// AP's association list) into one record per MAC, based on the best record (see betterClient).
func mergeClients(in []model.Client) []model.Client {
	idx := make(map[string]int, len(in))
	out := make([]model.Client, 0, len(in))
	for _, c := range in {
		if i, ok := idx[c.MAC]; !ok {
			idx[c.MAC] = len(out)
			out = append(out, c)
		} else if betterClient(c, out[i]) {
			out[i] = c
		}
	}
	// Fold the other records into each MAC's best record, compared on its own fields above.
	for _, c := range in {
		m := &out[idx[c.MAC]]
		m.Online = m.Online || c.Online
		if c.LastSeen.After(m.LastSeen) {
			m.LastSeen = c.LastSeen
		}
		if m.Hostname == "" {
			m.Hostname = c.Hostname
		}
		for _, ip := range c.IPs {
			if !slices.Contains(m.IPs, ip) {
				m.IPs = append(m.IPs, ip)
			}
		}
	}
	return out
}
