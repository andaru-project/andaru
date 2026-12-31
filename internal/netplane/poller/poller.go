// SPDX-License-Identifier: AGPL-3.0-or-later
package poller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/events"
	"github.com/andaru-project/andaru/internal/netplane/store"
	"github.com/andaru-project/andaru/internal/netplane/topology"
	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/secret"
)

// TargetStatus captures runtime health for one polled target.
type TargetStatus struct {
	TargetID            string     `json:"target_id"`
	Driver              string     `json:"driver"`
	LastAttempt         time.Time  `json:"last_attempt,omitempty"`
	LastSuccess         time.Time  `json:"last_success,omitempty"`
	LastError           *msg.Error `json:"last_error,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	// FailingSince is when the first of the consecutive failures was; zero without any.
	FailingSince time.Time `json:"failing_since,omitzero"`
	// Partial says that the last attempt read the target, but not the part of it that LastError tells of.
	Partial bool `json:"partial,omitempty"`

	// lacksRest says that the last reading was a partial one.
	lacksRest bool
	// missed counts the readings in a row without a part; neverRead if none had it since the status began (the start, or
	// the target's last change). Never edited once set.
	missed map[driver.Section]int
}

// neverRead marks a part that no reading had: nothing tells it from one that the device does not offer.
const neverRead = -1

// missingAfter is how many readings in a row lack a part before it counts as missing. The texts for it say two.
const missingAfter = 2

// MissingParts are the parts that the last two readings, or more, could not read, though one before them could. A part
// that failed ever since the status began is not among them.
func (t TargetStatus) MissingParts() []driver.Section {
	var missing []driver.Section
	for part, n := range t.missed {
		if n >= missingAfter {
			missing = append(missing, part)
		}
	}
	slices.Sort(missing)
	return missing
}

const (
	pollerPollFailed      msg.Key = "netplane.poller.pollFailed"
	pollerTopologyUpdated msg.Key = "netplane.poller.topologyUpdated"
)

// ReadOrGivenUp says that the target was read since its status began (the start, or its last change), or failed often
// enough to count as down. Until then, what the store lacks of it says nothing about it.
func (t TargetStatus) ReadOrGivenUp() bool {
	return !t.LastSuccess.IsZero() || t.KeepsFailing()
}

// Incomplete says that what was last read of the target lacked its configuration, or a part that a reading before had. One
// reading without it is enough: when the target then fails, no other one gives the part.
func (t TargetStatus) Incomplete() bool {
	for _, n := range t.missed {
		if n != neverRead {
			return true
		}
	}
	return t.lacksRest
}

// KeepsFailing says that the target failed often enough in a row to count as down.
func (t TargetStatus) KeepsFailing() bool { return t.ConsecutiveFailures >= offlineAfterFailures }

// Scheduler polls the configured targets, each on its own.
type Scheduler struct {
	registry *driver.Registry
	store    *store.Store
	bus      *events.Bus
	logger   *slog.Logger

	mu     sync.RWMutex
	status map[string]TargetStatus
	// generation is each target's current one; a target never changed has none, and its configuration 0.
	generation map[string]uint64
	// commitMu is read-held from a result's generation check until it is stored, never while a device is read, so
	// that after Supersede no older result is stored.
	commitMu sync.RWMutex

	// pollLocks serializes polls of one target (one a read started vs a manual API poll), so a
	// failed attempt can never mark offline a snapshot that a concurrent poll just saved.
	pollLocks sync.Map // target ID -> *targetPolls

	// topologyMu guards the last solved graph and the state it is of, and keeps topology.updated events in the order of
	// the states they tell of.
	topologyMu sync.Mutex
	solved     topology.Graph
	solvedFrom *store.NetworkState // nil before the first
	solvedAt   uint64              // the store's revision
}

// targetPolls is held while its target is polled, and guards what is known of the target's polls.
type targetPolls struct {
	sync.Mutex
	began, ended time.Time // the last one that got an answer or failed; zero before the first
	// paused is set when the target was not polled for long, until the stored state is from after that.
	paused  bool
	resumed time.Time // when the last such time was over
}

// A target was paused when it was not polled for pausedIntervals times as long as it would have waited, and for no less
// than minPause: a reader need not be as fast as the shortest interval.
const (
	pausedIntervals = 3
	minPause        = time.Minute
)

// dueTolerance lets a read that comes a moment early start the poll. A reader's timer often runs at a divisor of the
// poll interval; without this, the read meant to start the next poll is just too soon, and a whole round is lost.
const dueTolerance = time.Second

// maxBackoff is the longest wait between polls of a failing target, unless its interval is longer.
const maxBackoff = 2 * time.Minute

// New creates a Scheduler wired to the given Registry, Store, and EventBus.
func New(reg *driver.Registry, st *store.Store, bus *events.Bus, logger *slog.Logger) *Scheduler {
	if logger == nil {
		logger = slog.Default()
	}
	return &Scheduler{
		registry:   reg,
		store:      st,
		bus:        bus,
		logger:     logger,
		status:     make(map[string]TargetStatus),
		generation: make(map[string]uint64),
	}
}

// PollDue polls, once, each enabled target whose next poll is due and that is not being polled, and blocks until those
// polls have ended. Called whenever the devices are read, it polls them only while someone reads.
func (s *Scheduler) PollDue(ctx context.Context, targets []driver.TargetConfig) {
	var wg sync.WaitGroup
	for _, cfg := range targets {
		if cfg.Enabled {
			wg.Go(func() { s.pollIfDue(ctx, cfg) })
		}
	}
	wg.Wait()
}

func (s *Scheduler) pollIfDue(ctx context.Context, cfg driver.TargetConfig) {
	polls := s.targetPolls(cfg.ID)
	if !polls.TryLock() {
		return
	}
	defer polls.Unlock()
	st := s.Status()[cfg.ID]
	wait := s.pollWait(cfg)
	// The interval counts from the last poll's start. A device that takes long to answer still gets half of it to
	// itself: the end of a poll makes an open page read again, which would otherwise start the next at once.
	known := !st.LastAttempt.IsZero() // else it is new, or changed since
	if known && (time.Since(polls.began) < max(wait-dueTolerance, s.minInterval(cfg)) || time.Since(polls.ended) < wait/2) {
		return
	}
	if err := s.poll(ctx, cfg, polls); err != nil && ctx.Err() == nil && !errors.Is(err, ErrSuperseded) {
		s.logger.Warn("target poll failed", "target", cfg, "failures", st.ConsecutiveFailures+1, "err", err)
	}
}

func (s *Scheduler) targetPolls(targetID string) *targetPolls {
	polls, _ := s.pollLocks.LoadOrStore(targetID, &targetPolls{})
	return polls.(*targetPolls)
}

// offlineAfterFailures is how many consecutive failed polls mark a target's devices offline;
// one failure alone is often a transient timeout.
const offlineAfterFailures = 2

// ErrSuperseded says that the target was changed or removed before its poll ended, so that what it read was dropped.
var ErrSuperseded = errors.New("the target was changed or removed while it was read")

// PollOnce executes a single synchronous poll cycle for cfg, keeping what it read and emitting diff events and
// topology.updated. The result of a configuration that was replaced or removed meanwhile (Supersede), good or bad, says
// nothing about the target now: it is dropped, and the error is ErrSuperseded.
func (s *Scheduler) PollOnce(ctx context.Context, cfg driver.TargetConfig) error {
	polls := s.targetPolls(cfg.ID)
	polls.Lock()
	defer polls.Unlock()
	return s.poll(ctx, cfg, polls)
}

// poll is PollOnce for a caller that holds polls, the target's own.
func (s *Scheduler) poll(ctx context.Context, cfg driver.TargetConfig, polls *targetPolls) error {
	if s.superseded(cfg) {
		return ErrSuperseded // replaced while it waited: its credentials are not sent to its address any more
	}
	began := time.Now()
	if time.Since(polls.ended) >= max(pausedIntervals*s.pollWait(cfg), minPause) { // true before the first: nothing says how long ago
		polls.paused, polls.resumed = true, began
		// A bitrate worked out from the readings of before would be an average over the pause.
		s.store.ForgetCounters(cfg.ID)
	}

	now := began.UTC()
	var snap *driver.Snapshot
	var err error
	if drv, ok := s.registry.Get(cfg.Driver); ok {
		snap, err = drv.Poll(ctx, cfg)
	} else {
		// A failure like any other: the target's retained devices must still go offline.
		err = fmt.Errorf("unknown driver %q", cfg.Driver)
	}
	if ctx.Err() != nil {
		return ctx.Err() // shutdown or caller cancellation: no failure of the target, and what was read may lack parts
	}
	if err != nil {
		err = WithoutSecrets(err, cfg.ResolvedSecrets)
	}
	polls.began, polls.ended = began, time.Now()
	s.commitMu.RLock()
	defer s.commitMu.RUnlock()
	if s.superseded(cfg) {
		return ErrSuperseded
	}
	var prev *driver.Snapshot
	if err == nil {
		if snap.TargetID == "" {
			snap.TargetID = cfg.ID
		}
		if snap.CollectedAt.IsZero() {
			snap.CollectedAt = now
		}
		snap.PollInterval = s.pollInterval(cfg)
		prev, err = s.store.SaveSnapshot(snap) // an answer that cannot be kept is a failure too
	}
	if err != nil {
		// On every failure past the threshold, as a mark could fail.
		if s.recordError(cfg, now, err, false) >= offlineAfterFailures {
			s.markOffline(cfg, now, polls)
		}
		return err
	}

	afterPause := polls.paused
	polls.paused = false
	s.recordSuccess(cfg, now, snap.Unavailable)
	// Log when a section stops refreshing and when its carried data runs out, not on every
	// poll of a permanent failure.
	for _, sec := range snap.Unavailable {
		_, carried := snap.Stale[sec]
		switch {
		case prev == nil || !slices.Contains(prev.Unavailable, sec):
			s.logger.Warn("target section stopped refreshing", "target_id", cfg.ID, "section", sec, "keeping_last_data", carried)
		case !carried && hasKey(prev.Stale, sec):
			s.logger.Warn("target section still not refreshing; dropped its last data", "target_id", cfg.ID, "section", sec)
		}
	}

	if s.bus != nil {
		// After a pause, a difference happened some time during it, not now: the state shows it, no event does. Only a
		// device that a poll since then found gone did come back now.
		wentOffline := prev != nil && prev.MarkedOffline && !prev.CollectedAt.Before(polls.resumed)
		if prev != nil {
			// The same goes for a section that prev has from before the pause, or not at all.
			for _, sec := range prev.Unavailable {
				if freshAt, carried := prev.Stale[sec]; !carried || freshAt.Before(polls.resumed) {
					prev.TakeSection(snap, sec)
				}
			}
		}
		for _, ev := range events.DiffSnapshots(prev, snap) {
			if prev == nil || !afterPause || wentOffline && ev.Type == events.DeviceOnline {
				s.bus.Publish(ev)
			}
		}
	}

	s.publishTopology(cfg.ID)
	return nil
}

// IngestSnapshot keeps a pre-built snapshot (such as an in-process local host observation)
// through the same per-target lock and event publication as PollOnce. missing is why a part of the target could not be
// read, or nil: the rest is kept, and the attempt counts as a failure and returns it.
func (s *Scheduler) IngestSnapshot(snap *driver.Snapshot, missing error) error {
	if snap == nil || snap.TargetID == "" {
		return fmt.Errorf("snapshot target_id is required")
	}
	polls := s.targetPolls(snap.TargetID)
	polls.Lock()
	defer polls.Unlock()

	now := time.Now().UTC()
	cfg := driver.TargetConfig{ID: snap.TargetID, Driver: "andaru"}
	prev, err := s.store.SaveSnapshot(snap)
	if err != nil {
		s.recordError(cfg, now, err, false)
		return fmt.Errorf("save snapshot %s: %w", snap.TargetID, err)
	}
	if missing != nil {
		s.recordError(cfg, now, missing, true)
	} else {
		s.recordSuccess(cfg, now, snap.Unavailable)
	}

	if s.bus != nil {
		for _, ev := range events.DiffSnapshots(prev, snap) {
			s.bus.Publish(ev)
		}
	}
	s.publishTopology(snap.TargetID)
	return missing
}

// RecordFailure notes that a target whose snapshots are ingested could not be read.
func (s *Scheduler) RecordFailure(cfg driver.TargetConfig, err error) {
	s.recordError(cfg, time.Now().UTC(), WithoutSecrets(err, cfg.ResolvedSecrets), false)
}

// markOffline flags a failing target's devices and clients offline, publishes the resulting
// device.offline / client.left events unless they may be from a pause, and topology.updated.
func (s *Scheduler) markOffline(cfg driver.TargetConfig, now time.Time, polls *targetPolls) {
	prev, curr, err := s.store.MarkTargetOffline(cfg.ID, now)
	if err != nil {
		s.logger.Warn("mark target offline failed", "target_id", cfg.ID, "err", err)
		return
	}
	if curr == nil {
		return
	}
	evs := events.DiffSnapshots(prev, curr)
	if s.bus != nil && !polls.paused {
		for _, ev := range evs {
			s.bus.Publish(ev)
		}
	}
	if len(evs) > 0 {
		s.publishTopology(cfg.ID)
	}
}

// Topology is the graph of the devices and the state it was solved from, which callers share and do not change. It is
// solved once for each change of the state, however often it is read: one device can report enough neighbors to make
// that slow.
func (s *Scheduler) Topology() (*store.NetworkState, topology.Graph) {
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	return s.topologyLocked()
}

func (s *Scheduler) topologyLocked() (*store.NetworkState, topology.Graph) {
	if revision := s.store.Revision(); s.solvedFrom == nil || s.solvedAt != revision {
		s.solvedFrom, s.solvedAt = s.store.LoadState(), revision
		s.solved = topology.Solve(s.solvedFrom, time.Now().UTC())
	}
	return s.solvedFrom, s.solved
}

// publishTopology says that the topology may have changed.
func (s *Scheduler) publishTopology(targetID string) {
	if s.bus == nil {
		return
	}
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	_, graph := s.topologyLocked()
	s.bus.Publish(events.Event{
		Type:      events.TopologyUpdated,
		Severity:  events.SeverityInfo,
		Timestamp: time.Now().UTC(),
		TargetID:  targetID,
		Summary:   msg.New(pollerTopologyUpdated).With(map[string]any{"nodes": len(graph.Nodes), "edges": len(graph.Edges)}),
	})
}

// Status returns a copy of all target polling statuses.
func (s *Scheduler) Status() map[string]TargetStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]TargetStatus, len(s.status))
	for k, v := range s.status {
		out[k] = v
	}
	return out
}

// Supersede starts a new generation of a target whose configuration is replaced or removed, and drops its status. Its
// new configuration carries the returned generation. Once it returns, no poll of an earlier one stores anything.
func (s *Scheduler) Supersede(targetID string) uint64 {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.status, targetID)
	s.generation[targetID]++
	return s.generation[targetID]
}

func (s *Scheduler) superseded(cfg driver.TargetConfig) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cfg.Generation != s.generation[cfg.ID]
}

// pollInterval is the target's interval (default 15s), raised to its driver's floor.
func (s *Scheduler) pollInterval(cfg driver.TargetConfig) time.Duration {
	d := cfg.PollInterval
	if d <= 0 {
		d = 15 * time.Second
	}
	return max(d, s.minInterval(cfg))
}

// minInterval is the shortest interval the target's driver allows, or 0.
func (s *Scheduler) minInterval(cfg driver.TargetConfig) time.Duration {
	if drv, ok := s.registry.Get(cfg.Driver); ok {
		if m, ok := drv.(driver.MinIntervalDriver); ok {
			return m.MinPollInterval()
		}
	}
	return 0
}

// pollWait is how long to wait from one poll of the target to the next, after the failures there were.
func (s *Scheduler) pollWait(cfg driver.TargetConfig) time.Duration {
	return backoffDuration(s.pollInterval(cfg), s.Status()[cfg.ID].ConsecutiveFailures, maxBackoff)
}

func backoffDuration(base time.Duration, failures int, capDur time.Duration) time.Duration {
	if failures <= 0 {
		return base
	}
	capDur = max(capDur, base) // never retry sooner than the driver's floor allows
	d := base
	for i := 1; i < failures && d < capDur; i++ {
		d *= 2
	}
	if d > capDur {
		return capDur
	}
	return d
}

// recordSuccess records a reading that lacks unavailable.
func (s *Scheduler) recordSuccess(cfg driver.TargetConfig, at time.Time, unavailable []driver.Section) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.status[cfg.ID]
	missed := make(map[driver.Section]int, len(unavailable))
	for _, part := range unavailable {
		if n := before.missed[part]; before.LastSuccess.IsZero() || n == neverRead {
			missed[part] = neverRead
		} else {
			missed[part] = n + 1
		}
	}
	s.status[cfg.ID] = TargetStatus{
		TargetID:            cfg.ID,
		Driver:              cfg.Driver,
		LastAttempt:         at,
		LastSuccess:         at,
		ConsecutiveFailures: 0,
		missed:              missed,
	}
}

// recordError records a failed attempt, partial when it read a part of the target, and returns the consecutive failure
// count.
func (s *Scheduler) recordError(cfg driver.TargetConfig, at time.Time, err error, partial bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status[cfg.ID]
	st.TargetID = cfg.ID
	st.Driver = cfg.Driver
	st.LastAttempt = at
	st.LastError = msg.Keep(pollerPollFailed, err)
	if st.ConsecutiveFailures == 0 {
		st.FailingSince = at
	}
	st.ConsecutiveFailures++
	st.Partial = partial
	st.lacksRest = st.lacksRest || partial // until a whole reading
	s.status[cfg.ID] = st
	return st.ConsecutiveFailures
}

// WithoutSecrets is err's text, scrubbed of the target's credentials and then cleaned and cut short (cleaned first, a
// credential could no longer be told): a device can echo what it was sent, and the text reaches the log and whoever may
// read or poll targets, or run a diagnostic.
func WithoutSecrets(err error, secrets map[string]string) error {
	// Andaru's own message (an address it refuses to connect to) holds nothing a device said: it is kept, so that the
	// status can say it in the reader's language.
	if own, ok := errors.AsType[*msg.Error](err); ok {
		return own
	}
	return errors.New(driver.CleanMessage(redact.Text(err.Error(), redact.Forms(credentials(secrets)))))
}

// JSONWithoutSecrets is the JSON document b, what a target answered, scrubbed of its credentials. b may hold what the
// caller typed, so a cut credential stays, as in redact.JSON. A caller who types a whole one still sees that it is right.
func JSONWithoutSecrets(b []byte, secrets map[string]string) []byte {
	return redact.JSON(b, redact.DataForms(credentials(secrets)))
}

func credentials(secrets map[string]string) []secret.SecretValue {
	values := make([]secret.SecretValue, 0, len(secrets))
	for _, v := range secrets {
		values = append(values, secret.SecretValue(v))
	}
	return values
}

func hasKey[K comparable, V any](m map[K]V, k K) bool {
	_, ok := m[k]
	return ok
}
