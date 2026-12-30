// SPDX-License-Identifier: AGPL-3.0-or-later
package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/msg"
	npapi "github.com/andaru-project/andaru/internal/netplane/api"
	npdriver "github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/driver/andaru"
	npevents "github.com/andaru-project/andaru/internal/netplane/events"
	nppoller "github.com/andaru-project/andaru/internal/netplane/poller"
	npproxy "github.com/andaru-project/andaru/internal/netplane/proxy"
	npstore "github.com/andaru-project/andaru/internal/netplane/store"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of the fleet API.
const (
	fleetLocalTargetProtected msg.Key = "api.fleet.localTargetProtected"
	fleetPollFailed           msg.Key = "api.fleet.pollFailed"
	fleetTargetInvalid        msg.Key = "api.fleet.targetInvalid"
	fleetTargetNotFound       msg.Key = "api.fleet.targetNotFound"
	fleetTargetPayloadInvalid msg.Key = "api.fleet.targetPayloadInvalid"
	fleetTargetTrailingData   msg.Key = "api.fleet.targetTrailingData"
	fleetUnavailable          msg.Key = "api.fleet.unavailable"
	fleetUnknownDriver        msg.Key = "api.fleet.unknownDriver"
)

const (
	fleetAPIPrefix       = "/api/v1/fleet"
	fleetEventsPath      = fleetAPIPrefix + "/events/stream"
	fleetLocalInterval   = 15 * time.Second
	defaultFleetInterval = 30 * time.Second
	maxFleetTargetBodySz = 64 * 1024
)

// fleetUnavailableHandler returns 503 on /api/v1/fleet/* when the fleet store failed to initialize,
// so a corrupt fleet DB never prevents the core firewall engine from starting.
func fleetUnavailableHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeMessage(w, r, http.StatusServiceUnavailable, "FLEET_UNAVAILABLE", msg.New(fleetUnavailable))
	})
}

// fleetDevices is where the devices Netplane polls are saved: the configuration store.
type fleetDevices interface {
	NetplaneDevices(context.Context) ([]config.NetplaneDevice, error)
	SaveNetplaneDevices(context.Context, authz.Actor, ...config.NetplaneDevice) error
	DeleteNetplaneDevice(ctx context.Context, actor authz.Actor, id string, expected *config.Version) error
}

// fleetService polls the devices of the saved configuration, and keeps what it observes in its own store.
type fleetService struct {
	store   *npstore.Store
	reg     *npdriver.Registry
	bus     *npevents.Bus
	poller  *nppoller.Scheduler
	devices fleetDevices
	local   localHostSource
	addrs   deviceAddresses
	api     *npapi.Server
	logger  *slog.Logger
	// saved asks for the devices to be read again: a save may have changed them.
	saved chan struct{}
	old   *oldTargets // what older versions left, nil once it is moved

	idle   map[string]bool // devices removed, disabled or moved to another address whose last state is still to be deleted; mutateMu guards it
	pruned bool            // pruneState ran, once the saved devices were first known; mutateMu guards it

	mutateMu    sync.Mutex // serializes changes of the devices, across the saved configuration, targets and the poller
	mu          sync.Mutex
	targets     map[string]npdriver.TargetConfig
	pollMu      sync.Mutex      // taken before mu
	runCtx      context.Context // nil before Start and after Close, as pollCtx is
	pollCtx     context.Context // of the polls that reads start
	pollCancel  context.CancelFunc
	pollers     sync.WaitGroup // the polls that reads started, canceled ones that are still ending included
	localCancel context.CancelFunc
	localDone   chan struct{}
	following   sync.WaitGroup // the loop that follows the saved devices
}

type fleetTargetRequest struct {
	ID           string                   `json:"id"`
	Name         string                   `json:"name"`
	Driver       string                   `json:"driver"`
	Endpoint     string                   `json:"endpoint"`
	Enabled      *bool                    `json:"enabled,omitempty"`
	PollInterval string                   `json:"poll_interval,omitempty"`
	Settings     map[string]any           `json:"settings,omitempty"`
	Secrets      map[string]requestSecret `json:"secrets,omitempty"`
	// ExpectedVersion is the version of the device the change was made from, "0" to add it.
	ExpectedVersion config.Version `json:"expected_version"`
}

// openFleetService opens the fleet, whose devices are read by the service at socket.
func openFleetService(ctx context.Context, stateDir, socket string, devices fleetDevices, local localHostSource, logger *slog.Logger) (*fleetService, error) {
	if logger == nil {
		logger = slog.Default()
	}
	st, err := npstore.Open(ctx, filepath.Join(stateDir, "netplane.db"))
	if err != nil {
		return nil, fmt.Errorf("open fleet store: %w", err)
	}

	reg := npdriver.NewRegistry()
	for _, d := range npproxy.Drivers(socket, newLocalDiagnostics().Run) {
		_ = reg.Register(d)
	}

	bus := npevents.NewBus()
	sched := nppoller.New(reg, st, bus, logger)

	fs := &fleetService{
		store:   st,
		reg:     reg,
		bus:     bus,
		poller:  sched,
		devices: devices,
		local:   local,
		addrs:   deviceAddresses{local: local, lookup: net.DefaultResolver.LookupNetIP},
		logger:  logger,
		targets: map[string]npdriver.TargetConfig{},
		idle:    map[string]bool{},
		saved:   make(chan struct{}, 1),
		old:     &oldTargets{store: st, dir: stateDir},
	}
	fs.api = npapi.New(npapi.Options{
		Version:           buildVersion,
		Store:             st,
		Registry:          reg,
		Poller:            sched,
		Bus:               bus,
		Targets:           fs.allTargetConfigsLocked(),
		SkipBrowserGuards: true,
		Logger:            logger,
		OnRead:            fs.pollDue,
	})
	fs.catchUp(ctx)
	return fs, nil
}

func (f *fleetService) Start(ctx context.Context) {
	localCtx, localCancel := context.WithCancel(ctx)
	f.mu.Lock()
	f.localCancel = localCancel
	f.localDone = make(chan struct{})
	f.mu.Unlock()

	f.pollMu.Lock()
	f.pollCtx, f.pollCancel = context.WithCancel(ctx)
	f.runCtx = ctx
	f.pollMu.Unlock()

	f.following.Go(func() {
		var again <-chan time.Time
		for {
			select {
			case <-localCtx.Done():
				return
			case <-f.saved:
			case <-again:
			}
			if again = nil; !f.catchUp(localCtx) {
				again = time.After(fleetLocalInterval)
			}
		}
	})
	go func() {
		defer close(f.localDone)
		if err := f.refreshLocal(localCtx); err != nil && localCtx.Err() == nil {
			f.logger.Warn("initial local host fleet snapshot failed", "error", err)
		}
		ticker := time.NewTicker(fleetLocalInterval)
		defer ticker.Stop()
		for {
			select {
			case <-localCtx.Done():
				return
			case <-ticker.C:
				if err := f.refreshLocal(localCtx); err != nil && localCtx.Err() == nil {
					f.logger.Warn("local host fleet snapshot failed", "error", err)
				}
			}
		}
	}()
}

// nudge reads the saved devices again.
func (f *fleetService) nudge() {
	select {
	case f.saved <- struct{}{}:
	default:
	}
}

// catchUp moves what older versions left, if anything, and follows the saved devices. It says whether those were
// read, which Start tries again soon; what else fails is tried again after the next save.
func (f *fleetService) catchUp(ctx context.Context) bool {
	f.mutateMu.Lock()
	defer f.mutateMu.Unlock()
	if f.old != nil {
		done, err := f.old.move(ctx, f.devices)
		if done {
			f.old = nil
		}
		if err != nil && ctx.Err() == nil {
			f.logger.Error("devices saved by an older version are not all in the saved configuration", "error", err)
		}
	}
	err := f.followLocked(ctx)
	if err != nil && ctx.Err() == nil {
		f.logger.Error("the saved devices could not be read: those of before stay", "error", err)
	}
	if err == nil && !f.pruned {
		f.pruneState(ctx)
		f.pruned = true
	}
	return err == nil
}

// followLocked brings the polled devices to the saved ones. It polls none itself: the next read does (pollDue). One that
// did not change keeps its state.
// The caller holds mutateMu.
func (f *fleetService) followLocked(ctx context.Context) error {
	devices, err := f.devices.NetplaneDevices(ctx)
	if err != nil {
		return err
	}
	f.changeTargets(func() (changed bool) {
		next := make(map[string]npdriver.TargetConfig, len(devices))
		for _, device := range devices {
			cfg := targetConfig(device, f.addrs)
			old, known := f.targets[cfg.ID]
			if cfg.Enabled {
				delete(f.idle, cfg.ID)
			}
			if cfg.Generation = old.Generation; !known || !sameTarget(old, cfg) {
				changed = true
				cfg.Generation = f.poller.Supersede(cfg.ID)
				// Another device may answer at a new address, such as one a restore brings under this ID.
				if !cfg.Enabled || known && (old.Driver != cfg.Driver || old.Endpoint != cfg.Endpoint) {
					f.idle[cfg.ID] = true
				}
			}
			next[cfg.ID] = cfg
		}
		for id := range f.targets {
			if _, saved := next[id]; !saved {
				changed = true
				f.poller.Supersede(id)
				f.idle[id] = true
			}
		}
		f.targets = next
		return changed
	})
	// Cleared only now that no poll of the old configuration can store the state again.
	for id := range f.idle {
		if err := f.store.DeleteTarget(context.WithoutCancel(ctx), id); err != nil {
			f.logger.Error("the last state of a device no longer polled, or polled elsewhere, stays until the next save or start", "target", id, "error", err)
			continue
		}
		delete(f.idle, id)
	}
	return nil
}

// pruneState drops the state of devices that were removed or disabled while nothing followed the configuration.
func (f *fleetService) pruneState(ctx context.Context) {
	keep := map[string]bool{fleetLocalTargetID: true}
	old, err := f.store.ListTargets(ctx)
	for _, t := range old { // not moved yet
		keep[t.ID] = true
	}
	for id, t := range f.targets {
		keep[id] = keep[id] || t.Enabled
	}
	if err == nil {
		err = f.store.PruneTargets(ctx, keep)
	}
	if err != nil {
		f.logger.Warn("devices no longer polled may still be shown", "error", err)
	}
}

// targetConfig is a saved device as its driver takes it.
func targetConfig(device config.NetplaneDevice, addrs deviceAddresses) npdriver.TargetConfig {
	cfg := npdriver.TargetConfig{ID: device.ID, Name: device.Name, Driver: device.Driver, Endpoint: device.Endpoint, Enabled: device.Enabled,
		PollInterval: device.PollInterval, Settings: device.Settings, ResolvedSecrets: make(map[string]string, len(device.Secrets)), Version: string(device.Version),
		DialControl: addrs.dialControl}
	for key, v := range device.Secrets {
		cfg.ResolvedSecrets[key] = string(v)
	}
	return cfg
}

func sameTarget(a, b npdriver.TargetConfig) bool {
	a.Generation, a.Version = b.Generation, b.Version
	a.DialControl, b.DialControl = nil, nil // the same for every device; functions do not compare
	return reflect.DeepEqual(a, b)
}

func (f *fleetService) Close() error {
	f.mu.Lock()
	if f.localCancel != nil {
		f.localCancel()
	}
	localDone := f.localDone
	f.mu.Unlock()

	f.pollMu.Lock()
	if f.pollCancel != nil {
		f.pollCancel()
	}
	f.runCtx, f.pollCtx, f.pollCancel = nil, nil, nil
	f.pollMu.Unlock()

	if localDone != nil {
		<-localDone
	}
	f.following.Wait()
	f.pollers.Wait()
	return f.store.Close()
}

// changeTargets has change edit the targets, and ends the polls that run if it says that a device changed: most saves of
// the configuration are of something else. It does not wait for them: one may be held up by
// a slow device, and what they still read of a changed target is dropped (Scheduler.Supersede). A read of the devices
// once they have ended starts new ones; none can start between the two, with the new targets and the ended context.
func (f *fleetService) changeTargets(change func() bool) {
	f.pollMu.Lock()
	defer f.pollMu.Unlock()
	f.mu.Lock()
	changed := change()
	f.api.SetTargets(f.allTargetConfigsLocked())
	f.mu.Unlock()
	if changed && f.runCtx != nil {
		f.pollCancel()
		f.pollCtx, f.pollCancel = context.WithCancel(f.runCtx)
	}
}

// pollDue starts a poll of the devices whose next one is due, and does not wait for it. It is called at each read of the
// devices, and nothing else polls them: while nobody looks, no device is polled and the service that reads them stays off.
func (f *fleetService) pollDue() {
	f.pollMu.Lock()
	defer f.pollMu.Unlock()
	if f.pollCtx == nil {
		return // not started, or closed
	}
	ctx := f.pollCtx
	f.mu.Lock()
	remote := f.remoteTargetConfigsLocked()
	f.mu.Unlock()
	f.pollers.Go(func() { f.poller.PollDue(ctx, remote) })
}

func (f *fleetService) remoteTargetConfigsLocked() []npdriver.TargetConfig {
	out := make([]npdriver.TargetConfig, 0, len(f.targets))
	for _, t := range f.targets {
		out = append(out, t)
	}
	return out
}

func (f *fleetService) allTargetConfigsLocked() []npdriver.TargetConfig {
	out := make([]npdriver.TargetConfig, 0, len(f.targets)+1)
	out = append(out, npdriver.TargetConfig{
		ID:           fleetLocalTargetID,
		Name:         "Local Andaru Host",
		Driver:       "andaru",
		Endpoint:     andaru.LocalEndpoint,
		Enabled:      true,
		PollInterval: fleetLocalInterval,
	})
	for _, t := range f.targets {
		out = append(out, t)
	}
	return out
}

func (f *fleetService) refreshLocal(ctx context.Context) error {
	snap, err := buildLocalSnapshot(ctx, f.local, time.Now().UTC())
	if err != nil {
		if ctx.Err() == nil {
			f.poller.RecordFailure(npdriver.TargetConfig{ID: fleetLocalTargetID, Driver: "andaru"}, err)
		}
		return err
	}
	snap.PollInterval = fleetLocalInterval
	return f.poller.IngestSnapshot(ctx, snap)
}

func (f *fleetService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, fleetAPIPrefix)
	if rel == r.URL.Path || rel == "" {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}

	switch {
	case rel == "/targets" && r.Method == http.MethodPost:
		f.handleUpsertTarget(w, r)
		return
	case strings.HasPrefix(rel, "/targets/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(rel, "/targets/")
		if id == "" || strings.Contains(id, "/") {
			writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
			return
		}
		f.handleDeleteTarget(w, r, id)
		return
	case rel == "/targets/"+fleetLocalTargetID+"/poll" && r.Method == http.MethodPost:
		if err := f.refreshLocal(r.Context()); err != nil {
			writeMessage(w, r, http.StatusBadGateway, "POLL_FAILED", msg.Wrap(fleetPollFailed, err))
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"target_id": fleetLocalTargetID, "ok": true})
		return
	}

	// Delegate all read, remote-poll, diagnostics, and SSE endpoints to internal/netplane/api.Server.
	rewritten := r.Clone(r.Context())
	urlCopy := *r.URL
	urlCopy.Path = "/api/v1" + rel
	urlCopy.RawPath = ""
	rewritten.URL = &urlCopy
	f.api.ServeHTTP(w, rewritten)
}

func (f *fleetService) handleUpsertTarget(w http.ResponseWriter, r *http.Request) {
	body := http.MaxBytesReader(w, r.Body, maxFleetTargetBodySz)
	var req fleetTargetRequest
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	dec.UseNumber() // a driver's settings keep their numbers as written
	if err := dec.Decode(&req); err != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(fleetTargetPayloadInvalid).With(map[string]any{"error": err.Error()}))
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(fleetTargetTrailingData))
		return
	}

	req.ID = strings.TrimSpace(req.ID)
	req.Name = strings.TrimSpace(req.Name)
	req.Driver = strings.TrimSpace(req.Driver)
	req.Endpoint = strings.TrimSpace(req.Endpoint)
	device := config.NetplaneDevice{ID: req.ID, Name: req.Name, Driver: req.Driver, Endpoint: req.Endpoint, Enabled: req.Enabled == nil || *req.Enabled,
		PollInterval: defaultFleetInterval, Settings: req.Settings, Version: req.ExpectedVersion}
	if req.PollInterval != "" {
		device.PollInterval, _ = time.ParseDuration(req.PollInterval) // 0 is out of range
	}
	if _, m := device.Check(); m != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_TARGET", m)
		return
	}
	drv, ok := f.reg.Get(device.Driver)
	if !ok {
		writeMessage(w, r, http.StatusBadRequest, "UNKNOWN_DRIVER", msg.New(fleetUnknownDriver).With(map[string]any{"driver": device.Driver}))
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	if req.ExpectedVersion == "" {
		writeConfigurationError(w, r, &config.Fault{Code: "PRECONDITION_REQUIRED"})
		return
	}

	f.mutateMu.Lock()
	defer f.mutateMu.Unlock()
	saved, found, err := f.savedDevice(r.Context(), device.ID)
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	// The save checks it too. Here it keeps the driver from refusing credentials that went with a removed device.
	if saved.Version != device.Version {
		writeConfigurationError(w, r, &config.Fault{Code: "PRECONDITION_FAILED", Current: &config.Current{Kind: "object",
			Collection: config.CollectionNetplaneDevices, ID: device.ID, Version: saved.Version, Deleted: !found}})
		return
	}
	// Kept when the request leaves them out, also when the address changes: the right address is the operator's to enter,
	// and deviceAddresses keeps it off the internet (#743).
	device.Secrets = saved.Secrets
	if req.Secrets != nil {
		device.Secrets = map[string]secret.SecretValue{}
		for key, v := range req.Secrets {
			if v.SecretValue != "" {
				device.Secrets[key] = v.SecretValue
			}
		}
	}
	if err := drv.ValidateConfig(targetConfig(device, f.addrs)); err != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_TARGET", msg.Wrap(fleetTargetInvalid, err))
		return
	}
	// An early word to the operator; every connection is checked again. A device whose address stays may be saved, so
	// that one saved before this rule can still be renamed or turned off.
	if !found || saved.Endpoint != device.Endpoint {
		if refused := f.addrs.refuseEndpoint(r.Context(), device.Endpoint); refused != nil {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_TARGET", refused)
			return
		}
	}
	if err := f.devices.SaveNetplaneDevices(r.Context(), actor.Actor, device); err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	// The save is made, whatever becomes of the request now.
	if err := f.followLocked(context.WithoutCancel(r.Context())); err != nil {
		f.nudge()
		writeConfigurationError(w, r, err)
		return
	}
	f.logger.InfoContext(r.Context(), "fleet target saved", "target", device.ID, "driver", device.Driver, "enabled", device.Enabled)
	f.mu.Lock()
	cfg := f.targets[device.ID]
	f.mu.Unlock()
	writeJSON(w, r, http.StatusOK, cfg) // ResolvedSecrets is json:"-"
}

// savedDevice is the saved device id, of version "0" when there is none.
func (f *fleetService) savedDevice(ctx context.Context, id string) (config.NetplaneDevice, bool, error) {
	devices, err := f.devices.NetplaneDevices(ctx)
	if err != nil {
		return config.NetplaneDevice{}, false, err
	}
	if i := slices.IndexFunc(devices, func(d config.NetplaneDevice) bool { return d.ID == id }); i >= 0 {
		return devices[i], true, nil
	}
	return config.NetplaneDevice{Version: "0"}, false, nil
}

func (f *fleetService) handleDeleteTarget(w http.ResponseWriter, r *http.Request, id string) {
	if id == fleetLocalTargetID {
		writeMessage(w, r, http.StatusConflict, "TARGET_PROTECTED", msg.New(fleetLocalTargetProtected))
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	expected, err := objectPrecondition(id, r.Header.Values("If-Match"), false)
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}

	f.mutateMu.Lock()
	defer f.mutateMu.Unlock()
	_, found, err := f.savedDevice(r.Context(), id)
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	if found || expected != nil { // a version is a saved device's: the store says whether it was changed or removed since
		if err := f.devices.DeleteNetplaneDevice(r.Context(), actor.Actor, id, expected); err != nil {
			writeConfigurationError(w, r, err)
			return
		}
		if err := f.followLocked(context.WithoutCancel(r.Context())); err != nil {
			f.nudge()
			writeConfigurationError(w, r, err)
			return
		}
	} else if dropped, err := f.old.drop(context.WithoutCancel(r.Context()), id); err != nil {
		f.logger.ErrorContext(r.Context(), "a device of an older version was not removed", "target", id, "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(configStorageUnavailable))
		return
	} else if !dropped {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(fleetTargetNotFound).With(map[string]any{"id": id}))
		return
	} else {
		f.nudge() // it may have been all that was left to move
	}
	f.logger.InfoContext(r.Context(), "fleet target deleted", "target", id)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": id})
}
