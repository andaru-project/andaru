package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

const (
	addonBusRetryDelay    = 5 * time.Second
	addonBusSyncTimeout   = 30 * time.Second
	addonBusTokenTempGlob = "addon-bus-tokens-*.json"
	addonEventTempGlob    = "addon-event-*.json"
	addonRuntimeDir       = "/run/andaru-addons/"
)

// addonBusSync keeps dynamic add-on event bus clients and their /run/andaru-addons/<slug>/bus/token files
// synchronized with the applied (live) generation's granted topics. Tokens are 256-bit random values kept
// only in engine memory and /run tmpfs—never in saved configuration or backups.
type addonBusSync struct {
	root       string
	stateDir   string
	runtimeDir string
	catalog    catalogAt
	events     *bus.Bus
	grantsAt   func(context.Context, config.Version) ([]config.AddonBusGrant, error)
	realize    func(ctx context.Context, tokensFile string) error
	retryDelay time.Duration
	onReady    func()

	mu          sync.Mutex
	cleanedTemp bool
	preparing   bool // true while an activate/rollback realize transition holds the prepared target
	bootReady   bool // true once at least one live-generation sync has succeeded
	synced      bool
	lastLive    int64
	registered  map[string]bus.Grants // "addon.<slug>" -> active grants
	// queues are the topics each add-on of generation queuesAt with a queue may listen to, by user name; nil when
	// some are unknown.
	queues   map[string][]string
	queuesAt int64

	// The live generation's event handlers: what ends their subscriptions, and the generation they are for.
	eventStops   []func()
	eventsSynced bool
	eventsLive   int64
	eventsDone   map[string]chan struct{} // closed when each add-on's latest worker has finished
	// realizeEvent has realize run an add-on's event handler for the event staged in file.
	realizeEvent func(ctx context.Context, file string) error

	wake chan struct{}
}

func newAddonBusSync(
	root, stateDir, runtimeDir string,
	catalog catalogAt,
	events *bus.Bus,
	grantsAt func(context.Context, config.Version) ([]config.AddonBusGrant, error),
	realize func(ctx context.Context, tokensFile string) error,
) *addonBusSync {
	return &addonBusSync{
		root:       root,
		stateDir:   stateDir,
		runtimeDir: runtimeDir,
		catalog:    catalog,
		events:     events,
		grantsAt:   grantsAt,
		realize:    realize,
		retryDelay: addonBusRetryDelay,
		registered: map[string]bus.Grants{},
		wake:       make(chan struct{}, 1),
	}
}

func (s *addonBusSync) nudge() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *addonBusSync) isReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bootReady
}

func (s *addonBusSync) runWithInitial(ctx context.Context, initialRetry bool) {
	var retry *time.Timer
	var retryCh <-chan time.Time
	schedule := func(needRetry bool) {
		if retry != nil {
			retry.Stop()
			retry = nil
			retryCh = nil
		}
		if needRetry {
			delay := s.retryDelay
			if delay <= 0 {
				delay = addonBusRetryDelay
			}
			retry = time.NewTimer(delay)
			retryCh = retry.C
		}
	}
	defer func() {
		if retry != nil {
			retry.Stop()
		}
	}()
	schedule(initialRetry)
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			schedule(s.sync(ctx))
		case <-retryCh:
			schedule(s.sync(ctx))
		}
	}
}

// beginPrepare pre-syncs add-on bus tokens and grants (and immediately revokes dropped/changed grants)
// for a generation about to be activated or rolled back to, while suppressing background apply/+ syncs
// until the returned finish function runs after realize completes. On failure, it clears the prepare
// window, reconciles back to the current live generation so revoked clients are restored, and returns
// the error so activation can abort before starting add-ons without credentials.
func (s *addonBusSync) beginPrepare(ctx context.Context, id int) (func(context.Context), error) {
	var target *int
	if id > 0 {
		target = &id
	}
	s.mu.Lock()
	s.preparing = true
	err, _ := s.syncTargetLocked(ctx, target, false)
	if err != nil {
		s.preparing = false
		reconcileErr, notifyReady := s.syncLiveLocked(ctx)
		s.mu.Unlock()
		if notifyReady != nil {
			notifyReady()
		}
		if reconcileErr != nil {
			s.nudge()
		}
		return nil, err
	}
	s.mu.Unlock()
	return func(doneCtx context.Context) {
		s.mu.Lock()
		s.preparing = false
		syncErr, notifyReady := s.syncLiveLocked(doneCtx)
		s.mu.Unlock()
		if notifyReady != nil {
			notifyReady()
		}
		if syncErr != nil {
			s.nudge()
		}
	}, nil
}

func (s *addonBusSync) sync(ctx context.Context) (retry bool) {
	s.mu.Lock()
	if s.preparing {
		s.mu.Unlock()
		return false
	}
	err, notifyReady := s.syncLiveLocked(ctx)
	s.mu.Unlock()
	if notifyReady != nil {
		notifyReady()
	}
	return err != nil
}

// syncLiveLocked reads pointers.json and syncs the live generation. Caller holds s.mu.
func (s *addonBusSync) syncLiveLocked(ctx context.Context) (err error, notifyReady func()) {
	dir := generation.Dir(s.stateDir)
	p, err := generation.ReadPointers(dir)
	if err != nil {
		slog.WarnContext(ctx, "addon bus: read generation pointers", "error", err)
		return err, nil
	}
	err, notifyReady = s.syncTargetLocked(ctx, p.Live, true)
	if err == nil && p.Live != nil && p.Confirmed != nil && *p.Confirmed == *p.Live && s.queuesAt == int64(*p.Live) && s.queues != nil {
		if err := s.events.KeepQueues(s.queues); err != nil {
			slog.WarnContext(ctx, "addon bus: delete the queues of add-ons gone", "error", err)
		}
	}
	if err == nil {
		if err = s.syncEventsLocked(ctx, p.Live); err != nil {
			slog.WarnContext(ctx, "addon bus: subscribe add-on event handlers", "error", err)
		}
	}
	return err, notifyReady
}

func (s *addonBusSync) syncTargetLocked(ctx context.Context, target *int, isLive bool) (err error, notifyReady func()) {
	if !s.cleanedTemp {
		s.cleanedTemp = true
		if s.runtimeDir != "" {
			for _, pattern := range []string{addonBusTokenTempGlob, addonEventTempGlob} {
				matches, _ := filepath.Glob(filepath.Join(s.runtimeDir, pattern))
				for _, m := range matches {
					_ = os.Remove(m)
				}
			}
		}
	}

	syncCtx, cancel := context.WithTimeout(ctx, addonBusSyncTimeout)
	defer cancel()

	dir := generation.Dir(s.stateDir)
	liveID := int64(0)
	if target != nil {
		liveID = int64(*target)
	}
	markReady := func() {
		if isLive && !s.bootReady {
			s.bootReady = true
			if s.onReady != nil {
				notifyReady = s.onReady
			}
		}
	}
	if s.synced && liveID == s.lastLive {
		markReady()
		return nil, notifyReady
	}

	desired, queues, complete, retryErr := s.desiredGrants(syncCtx, dir, target)
	if retryErr != nil {
		slog.WarnContext(ctx, "addon bus: compute live grants", "error", retryErr)
		return retryErr, nil
	}
	// Mark unsynced BEFORE mutating bus clients so a transient failure followed by rollback to lastLive
	// never skips re-registering the rolled-back generation's clients.
	s.synced = false

	// Step 1: immediately revoke any removed or grant-changed clients so revoked grants have zero window.
	for user, oldGrants := range s.registered {
		slug := strings.TrimPrefix(user, "addon.")
		newGrants, ok := desired[slug]
		if !ok || !sameBusGrants(oldGrants, newGrants) {
			s.events.RemoveClient(user)
			delete(s.registered, user)
		}
	}

	// Each queue exists before its add-on may connect. One is deleted only under the confirmed generation, which
	// syncLiveLocked checks: a generation still being prepared, or awaiting confirmation, may be rolled back.
	for user := range queues {
		if err := s.events.EnsureQueue(user); err != nil {
			slog.WarnContext(ctx, "addon bus: create a queue", "user", user, "error", err)
			return err, nil
		}
	}
	if !complete {
		queues = nil
	}
	s.queues, s.queuesAt = queues, liveID

	// Fast path when no add-on uses the event bus and no stale token files exist on disk.
	if len(desired) == 0 && !hasStaleAddonBusTokens(s.root) {
		s.synced = true
		s.lastLive = liveID
		markReady()
		return nil, notifyReady
	}

	// Step 2: generate fresh 256-bit random tokens and write them via realize before updating bus clients
	// so reconnecting add-ons immediately read the new token from /run/andaru/bus/token.
	tokens := make(map[string]string, len(desired))
	for slug := range desired {
		tok, err := randomBusToken()
		if err != nil {
			slog.Error("addon bus: generate token", "slug", slug, "error", err)
			return err, nil
		}
		tokens[slug] = tok
	}
	if err := s.deliverTokens(syncCtx, tokens); err != nil {
		slog.WarnContext(ctx, "addon bus: sync token files", "error", err)
		return err, nil
	}

	// Step 3: register each desired client on the bus (closing old connections for rotated tokens).
	// Validation errors from SetClient are permanent for this generation: log and drop only the offending
	// client instead of retrying every 5s and disconnecting healthy add-ons in a loop.
	for slug, grants := range desired {
		user := "addon." + slug
		if err := s.events.SetClient(user, tokens[slug], grants); err != nil {
			slog.ErrorContext(ctx, "addon bus: register client refused", "user", user, "error", err)
			s.events.RemoveClient(user)
			delete(s.registered, user)
			continue
		}
		s.registered[user] = grants
	}
	s.synced = true
	s.lastLive = liveID
	markReady()
	return nil, notifyReady
}

// desiredGrants returns the bus grants of the add-ons target runs, and the queues of the add-ons it enables whose
// manifests declare topics to subscribe to, by user name, with the topics each was granted. complete is false when
// some enabled add-on's queue is unknown, as with no generation, its saved version unavailable, or a pin that does
// not load.
func (s *addonBusSync) desiredGrants(ctx context.Context, dir string, target *int) (desired map[string]bus.Grants, queues map[string][]string, complete bool, err error) {
	desired, queues = map[string]bus.Grants{}, map[string][]string{}
	if target == nil {
		return desired, queues, false, nil
	}
	g, err := generation.Read(dir, *target)
	if err != nil {
		return nil, nil, false, err
	}
	realized := map[string]bool{}
	for _, f := range g.Files {
		if slug, ok := generation.AddonUnit(f.Path); ok {
			realized[slug] = true
		}
	}
	if g.SavedVersion == "" {
		return desired, queues, false, nil
	}
	entries, err := s.grantsAt(ctx, config.Version(g.SavedVersion))
	if fault := (*config.Fault)(nil); errors.As(err, &fault) && fault.Code == "NOT_FOUND" {
		slog.WarnContext(ctx, "addon bus: live generation saved version unavailable; granting no bus access",
			"generation", g.ID, "version", g.SavedVersion, "error", err)
		return desired, queues, false, nil
	}
	var catalog *addon.Catalog
	if err == nil {
		// The manifests the live generation's version pinned, not the catalog's newer ones.
		catalog, err = s.catalog(ctx, config.Version(g.SavedVersion))
	}
	if err != nil && len(realized) == 0 {
		return desired, queues, false, nil // no add-on runs to grant: its queues wait for a read
	}
	if err != nil {
		return nil, nil, false, err
	}
	complete = true
	for _, entry := range entries {
		if !entry.Enabled {
			continue
		}
		m, ok := catalog.ByID(entry.ID)
		if !ok || catalog.PinUnavailable(entry.ID) {
			complete = false // an add-on whose slug or pinned topics are unknown: its queue cannot be told from a gone one's
			continue
		}
		if m.Bus != nil && len(m.Bus.Subscribe) > 0 {
			user := "addon." + m.Slug
			queues[user] = []string{}
			for _, spec := range m.Bus.Subscribe {
				if entry.Subscribe[spec.Topic] == "granted" {
					queues[user] = append(queues[user], spec.Topic)
				}
			}
		}
		if catalog.PinUnavailable(entry.ID) || m.Bus == nil || !realized[m.Slug] {
			continue
		}
		var gr bus.Grants
		for _, spec := range m.Bus.Publish {
			if entry.Publish[spec.Topic] == "granted" {
				gr.Publish = append(gr.Publish, spec.Topic)
			}
		}
		for _, spec := range m.Bus.Subscribe {
			if entry.Subscribe[spec.Topic] == "granted" {
				gr.Subscribe = append(gr.Subscribe, spec.Topic)
			}
		}
		if len(gr.Publish) == 0 && len(gr.Subscribe) == 0 {
			continue
		}
		slices.Sort(gr.Publish)
		slices.Sort(gr.Subscribe)
		desired[m.Slug] = gr
	}
	return desired, queues, complete, nil
}

func (s *addonBusSync) deliverTokens(ctx context.Context, tokens map[string]string) error {
	return s.stageAndRealize(ctx, addonBusTokenTempGlob, tokens, s.realize)
}

// stageAndRealize writes v as JSON to a root-only file matching pattern in the runtime directory, for realize, and
// removes it afterwards.
func (s *addonBusSync) stageAndRealize(ctx context.Context, pattern string, v any, realize func(context.Context, string) error) error {
	// Unescaped, so an event stays as large as it was published.
	var payload bytes.Buffer
	enc := json.NewEncoder(&payload)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.runtimeDir, pattern)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := f.Write(payload.Bytes()); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	return realize(ctx, tmpPath)
}

func randomBusToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func sameBusGrants(a, b bus.Grants) bool {
	return slices.Equal(a.Publish, b.Publish) && slices.Equal(a.Subscribe, b.Subscribe)
}

func hasStaleAddonBusTokens(root string) bool {
	runBase := root + "/run/andaru-addons"
	entries, err := os.ReadDir(runBase)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		return true
	}
	for _, e := range entries {
		if e.Name() == "bus-socket" || !addon.ValidSlug(e.Name()) {
			continue
		}
		// Note: if Podman :U chowned a non-root add-on's bus/ dir, engine (without CAP_DAC_OVERRIDE)
		// receives EACCES here and fails closed to true, triggering realize cleanup once disabled.
		if _, err := os.Lstat(filepath.Join(runBase, e.Name(), "bus", "token")); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

// liveAddons is the manifest of an add-on as the live generation runs it, the one its saved version pinned, for the
// notifications layer to read the messages its notifications name. None runs without a live generation, with one
// whose version is gone or not a version, as AddonPinsAt skips one, or with one that has no unit for it: a catalog
// lists add-ons that are not installed too.
func liveAddons(ctx context.Context, stateDir string, catalog catalogAt) func(slug string) (*addon.Manifest, error) {
	return func(slug string) (*addon.Manifest, error) {
		m, _, err := liveManifest(ctx, stateDir, catalog, slug)
		return m, err
	}
}

// liveManifest is the manifest of add-on slug as the live generation's saved version pinned it, and that version; nil
// when the generation does not run it.
func liveManifest(ctx context.Context, stateDir string, catalog catalogAt, slug string) (*addon.Manifest, config.Version, error) {
	dir := generation.Dir(stateDir)
	p, err := generation.ReadPointers(dir)
	if err != nil || p.Live == nil {
		return nil, "", err
	}
	g, err := generation.Read(dir, *p.Live)
	if err != nil || g.SavedVersion == "" {
		return nil, "", err
	}
	if !slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { s, ok := generation.AddonUnit(f.Path); return ok && s == slug }) {
		return nil, "", nil
	}
	version := config.Version(g.SavedVersion)
	c, err := catalog(ctx, version)
	if versionGone(err) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if m, ok := c.BySlug(slug); ok && !c.PinUnavailable(m.ID) {
		return m, version, nil
	}
	return nil, "", nil
}

// versionGone reports whether err is the store no longer reading a saved version, which leaves nothing running there.
func versionGone(err error) bool {
	fault := (*config.Fault)(nil)
	return errors.As(err, &fault) && (fault.Code == "NOT_FOUND" || fault.Code == "INVALID_REQUEST")
}
