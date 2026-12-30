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
}

const (
	pollerPollFailed      msg.Key = "netplane.poller.pollFailed"
	pollerTopologyUpdated msg.Key = "netplane.poller.topologyUpdated"
)

// Scheduler polls the configured targets, each apart from the others: all the time (Run), or only when they are read
// (PollDue).
type Scheduler struct {
	registry   *driver.Registry
	store      *store.Store
	bus        *events.Bus
	logger     *slog.Logger
	maxBackoff time.Duration

	mu     sync.RWMutex
	topoMu sync.Mutex
	// topoStale (guarded by topoMu) records a failed topology save, so the next offline
	// mark re-solves even when nothing new went offline.
	topoStale bool
	status    map[string]TargetStatus
	// generation is each target's current one; a target never changed has none, and its configuration 0.
	generation map[string]uint64
	// commitMu is read-held from a result's generation check until it is stored, never while a device is read, so
	// that after Supersede no older result is stored.
	commitMu sync.RWMutex

	// pollLocks serializes polls of one target (Run's loop, a read, a manual poll), so a
	// failed attempt can never mark offline a snapshot that a concurrent poll just saved.
	pollLocks sync.Map // target ID -> *targetPolls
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
		maxBackoff: 2 * time.Minute,
		status:     make(map[string]TargetStatus),
		generation: make(map[string]uint64),
	}
}

// SetMaxBackoff overrides the maximum backoff cap on consecutive target failures.
func (s *Scheduler) SetMaxBackoff(d time.Duration) {
	if d > 0 {
		s.maxBackoff = d
	}
}

// Run starts polling loops for all enabled targets and blocks until ctx is cancelled
// and all worker goroutines have exited.
func (s *Scheduler) Run(ctx context.Context, targets []driver.TargetConfig) {
	var wg sync.WaitGroup
	for _, cfg := range targets {
		if !cfg.Enabled {
			continue
		}
		wg.Add(1)
		go func(c driver.TargetConfig) {
			defer wg.Done()
			s.runTarget(ctx, c)
		}(cfg)
	}
	wg.Wait()
}

// PollDue polls, once, each enabled target whose next poll is due and that is not being polled, and blocks until those
// polls have ended. Called whenever the devices are read, in place of Run, it polls them only while someone reads.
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
	if err := s.poll(ctx, cfg, polls); err != nil && ctx.Err() == nil {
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

// PollOnce executes a single synchronous poll cycle for cfg, persisting state,
// emitting diff events, and updating the solved topology snapshot. The result of a configuration that was replaced or
// removed meanwhile (Supersede), good or bad, says nothing about the target now: it is dropped, without an error.
func (s *Scheduler) PollOnce(ctx context.Context, cfg driver.TargetConfig) error {
	polls := s.targetPolls(cfg.ID)
	polls.Lock()
	defer polls.Unlock()
	return s.poll(ctx, cfg, polls)
}

// poll is PollOnce for a caller that holds polls, the target's own.
func (s *Scheduler) poll(ctx context.Context, cfg driver.TargetConfig, polls *targetPolls) error {
	if s.superseded(cfg) {
		return nil // replaced while it waited: its credentials are not sent to its address any more
	}
	began := time.Now()
	if time.Since(polls.ended) >= max(pausedIntervals*s.pollWait(cfg), minPause) { // true before the first: nothing says how long ago
		polls.paused, polls.resumed = true, began
		// A bitrate worked out from the readings of before would be an average over the pause.
		if err := s.store.ForgetCounters(ctx, cfg.ID); err != nil && ctx.Err() == nil {
			s.logger.Warn("the next bitrates of a target may be averages over the time it was not polled", "target_id", cfg.ID, "err", err)
		}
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
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err() // shutdown or caller cancellation, not a target failure
		}
		err = withoutSecrets(err, cfg.ResolvedSecrets)
	}
	polls.began, polls.ended = began, time.Now()
	s.commitMu.RLock()
	defer s.commitMu.RUnlock()
	if s.superseded(cfg) {
		return nil
	}
	if err != nil {
		// Retried on every failure past the threshold, so a failed mark is recovered; it
		// re-solves the topology when something went offline or a previous save failed.
		if s.recordError(cfg, now, err) >= offlineAfterFailures {
			s.markOffline(ctx, cfg, now, polls)
		}
		return err
	}
	if snap.TargetID == "" {
		snap.TargetID = cfg.ID
	}
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = now
	}

	snap.PollInterval = s.pollInterval(cfg)
	prev, err := s.store.SaveSnapshot(ctx, snap)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		s.recordError(cfg, now, err)
		return err
	}

	afterPause := polls.paused
	polls.paused = false
	s.recordSuccess(cfg, now)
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

	s.recomputeTopology(ctx, cfg.ID)
	return nil
}

// IngestSnapshot persists a pre-built snapshot (such as an in-process local host observation)
// through the same per-target lock, diff/event publication, and topology recomputation path as PollOnce.
func (s *Scheduler) IngestSnapshot(ctx context.Context, snap *driver.Snapshot) error {
	if snap == nil || snap.TargetID == "" {
		return fmt.Errorf("snapshot target_id is required")
	}
	polls := s.targetPolls(snap.TargetID)
	polls.Lock()
	defer polls.Unlock()

	now := time.Now().UTC()
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = now
	}
	snap.Normalize()

	cfg := driver.TargetConfig{ID: snap.TargetID, Driver: "andaru"}
	prev, err := s.store.SaveSnapshot(ctx, snap)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		s.recordError(cfg, now, err)
		return fmt.Errorf("save snapshot %s: %w", snap.TargetID, err)
	}
	s.recordSuccess(cfg, now)

	if s.bus != nil {
		for _, ev := range events.DiffSnapshots(prev, snap) {
			s.bus.Publish(ev)
		}
	}
	s.recomputeTopology(ctx, snap.TargetID)
	return nil
}

// RecordFailure notes that a target whose snapshots are ingested could not be read.
func (s *Scheduler) RecordFailure(cfg driver.TargetConfig, err error) {
	s.recordError(cfg, time.Now().UTC(), err)
}

// markOffline flags a failing target's devices and clients offline, publishes the resulting
// device.offline / client.left events unless they may be from a pause, and re-solves the topology.
func (s *Scheduler) markOffline(ctx context.Context, cfg driver.TargetConfig, now time.Time, polls *targetPolls) {
	prev, curr, err := s.store.MarkTargetOffline(ctx, cfg.ID, now)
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
	s.topoMu.Lock()
	stale := s.topoStale
	s.topoMu.Unlock()
	if len(evs) > 0 || stale {
		s.recomputeTopology(ctx, cfg.ID)
	}
}

func (s *Scheduler) recomputeTopology(ctx context.Context, targetID string) {
	// Serialize LoadState -> Solve -> SaveTopology so concurrent target pollers
	// never overwrite a fresher topology snapshot with stale state; the generation time is
	// taken under the lock so the saved generated_at never goes backwards.
	s.topoMu.Lock()
	now := time.Now().UTC()
	state, loadErr := s.store.LoadState(ctx)
	if loadErr != nil {
		s.topoStale = true
		s.topoMu.Unlock()
		s.logger.Warn("load state for topology failed", "target_id", targetID, "err", loadErr)
		return
	}
	graph := topology.Solve(state, now)
	saveErr := s.store.SaveTopology(ctx, now, graph)
	s.topoStale = saveErr != nil
	s.topoMu.Unlock()
	if saveErr != nil {
		s.logger.Warn("save topology failed", "target_id", targetID, "err", saveErr)
	} else if s.bus != nil {
		s.bus.Publish(events.Event{
			Type:      events.TopologyUpdated,
			Severity:  events.SeverityInfo,
			Timestamp: now,
			TargetID:  targetID,
			Summary:   msg.New(pollerTopologyUpdated).With(map[string]any{"nodes": len(graph.Nodes), "edges": len(graph.Edges)}),
		})
	}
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

func (s *Scheduler) runTarget(ctx context.Context, cfg driver.TargetConfig) {
	baseInterval := s.pollInterval(cfg)

	failures := 0
	for {
		if err := s.PollOnce(ctx, cfg); err != nil {
			failures++
			s.logger.Warn("target poll failed", "target", cfg, "failures", failures, "err", err)
		} else {
			failures = 0
		}

		wait := backoffDuration(baseInterval, failures, s.maxBackoff)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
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
	return backoffDuration(s.pollInterval(cfg), s.Status()[cfg.ID].ConsecutiveFailures, s.maxBackoff)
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

func (s *Scheduler) recordSuccess(cfg driver.TargetConfig, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status[cfg.ID] = TargetStatus{
		TargetID:            cfg.ID,
		Driver:              cfg.Driver,
		LastAttempt:         at,
		LastSuccess:         at,
		ConsecutiveFailures: 0,
	}
}

// recordError records a failed attempt and returns the consecutive failure count.
func (s *Scheduler) recordError(cfg driver.TargetConfig, at time.Time, err error) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status[cfg.ID]
	st.TargetID = cfg.ID
	st.Driver = cfg.Driver
	st.LastAttempt = at
	st.LastError = msg.Keep(pollerPollFailed, err)
	st.ConsecutiveFailures++
	s.status[cfg.ID] = st
	return st.ConsecutiveFailures
}

// withoutSecrets is err's text, scrubbed of the target's credentials and then cleaned and cut short (cleaned first, a
// credential could no longer be told): a device can echo what it was sent, and the text reaches the log and whoever may
// read or poll targets.
func withoutSecrets(err error, secrets map[string]string) error {
	// Andaru's own message (an address it refuses to connect to) holds nothing a device said: it is kept, so that the
	// status can say it in the reader's language.
	if own, ok := errors.AsType[*msg.Error](err); ok {
		return own
	}
	values := make([]secret.SecretValue, 0, len(secrets))
	for _, v := range secrets {
		values = append(values, secret.SecretValue(v))
	}
	return errors.New(driver.CleanMessage(redact.Text(err.Error(), redact.Forms(values))))
}

func hasKey[K comparable, V any](m map[K]V, k K) bool {
	_, ok := m[k]
	return ok
}
