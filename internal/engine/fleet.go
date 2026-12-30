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
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/msg"
	npapi "github.com/andaru-project/andaru/internal/netplane/api"
	npdriver "github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/driver/andaru"
	npevents "github.com/andaru-project/andaru/internal/netplane/events"
	nppoller "github.com/andaru-project/andaru/internal/netplane/poller"
	npproxy "github.com/andaru-project/andaru/internal/netplane/proxy"
	npstore "github.com/andaru-project/andaru/internal/netplane/store"
)

// Message keys of the fleet API.
const (
	fleetCredentialsStoreFailed   msg.Key = "api.fleet.credentialsStoreFailed"
	fleetDisabledStateClearFailed msg.Key = "api.fleet.disabledStateClearFailed"
	fleetEndpointCredentials      msg.Key = "api.fleet.endpointCredentials"
	fleetLocalEndpointReserved    msg.Key = "api.fleet.localEndpointReserved"
	fleetLocalTargetProtected     msg.Key = "api.fleet.localTargetProtected"
	fleetPollFailed               msg.Key = "api.fleet.pollFailed"
	fleetPollIntervalRange        msg.Key = "api.fleet.pollIntervalRange"
	fleetTargetDriverRequired     msg.Key = "api.fleet.targetDriverRequired"
	fleetTargetIdInvalid          msg.Key = "api.fleet.targetIdInvalid"
	fleetTargetInvalid            msg.Key = "api.fleet.targetInvalid"
	fleetTargetNameTooLong        msg.Key = "api.fleet.targetNameTooLong"
	fleetTargetNotFound           msg.Key = "api.fleet.targetNotFound"
	fleetTargetPayloadInvalid     msg.Key = "api.fleet.targetPayloadInvalid"
	fleetTargetPersistFailed      msg.Key = "api.fleet.targetPersistFailed"
	fleetTargetStateRemoveFailed  msg.Key = "api.fleet.targetStateRemoveFailed"
	fleetTargetTrailingData       msg.Key = "api.fleet.targetTrailingData"
	fleetUnavailable              msg.Key = "api.fleet.unavailable"
	fleetUnixSocketForbidden      msg.Key = "api.fleet.unixSocketForbidden"
	fleetUnknownDriver            msg.Key = "api.fleet.unknownDriver"
)

const (
	fleetAPIPrefix       = "/api/v1/fleet"
	fleetEventsPath      = fleetAPIPrefix + "/events/stream"
	fleetLocalInterval   = 15 * time.Second
	minFleetPollInterval = 5 * time.Second
	// The store works out no rates from readings more than 15 minutes apart, poll time included.
	maxFleetPollInterval = 10 * time.Minute
	maxFleetTargetBodySz = 64 * 1024
	maxFleetTargetName   = 128
)

// fleetEndpointUserinfo finds credentials in an endpoint, which is shown to whoever may read the configuration.
var fleetEndpointUserinfo = regexp.MustCompile(`^([^/?#]*://)?[^/?#]*@`)

var validFleetTargetID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// fleetUnavailableHandler returns 503 on /api/v1/fleet/* when the fleet store failed to initialize,
// so a corrupt fleet DB or secrets file never prevents the core firewall engine from starting.
func fleetUnavailableHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeMessage(w, r, http.StatusServiceUnavailable, "FLEET_UNAVAILABLE", msg.New(fleetUnavailable))
	})
}

type fleetService struct {
	store   *npstore.Store
	reg     *npdriver.Registry
	bus     *npevents.Bus
	poller  *nppoller.Scheduler
	secrets *fleetSecrets
	local   localHostSource
	addrs   deviceAddresses
	api     *npapi.Server
	logger  *slog.Logger

	mutateMu    sync.Mutex // serializes target upsert/delete across store, secrets, map, and poller
	mu          sync.Mutex
	targets     map[string]npdriver.TargetConfig
	pollMu      sync.Mutex      // taken before mu
	runCtx      context.Context // nil before Start and after Close, as pollCtx is
	pollCtx     context.Context // of the polls that reads start
	pollCancel  context.CancelFunc
	pollers     sync.WaitGroup // the polls that reads started, canceled ones that are still ending included
	localCancel context.CancelFunc
	localDone   chan struct{}
}

type fleetTargetRequest struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Driver       string            `json:"driver"`
	Endpoint     string            `json:"endpoint"`
	Enabled      *bool             `json:"enabled,omitempty"`
	PollInterval string            `json:"poll_interval,omitempty"`
	Settings     map[string]any    `json:"settings,omitempty"`
	Secrets      map[string]string `json:"secrets,omitempty"`
}

// openFleetService opens the fleet, whose devices are read by the service at socket.
func openFleetService(ctx context.Context, stateDir, socket string, local localHostSource, logger *slog.Logger) (*fleetService, error) {
	if logger == nil {
		logger = slog.Default()
	}
	secrets, err := openFleetSecrets(stateDir)
	if err != nil {
		return nil, err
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

	storedTargets, err := st.ListTargets(ctx)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("load fleet targets: %w", err)
	}

	addrs := deviceAddresses{local: local, lookup: net.DefaultResolver.LookupNetIP}
	targets := make(map[string]npdriver.TargetConfig, len(storedTargets))
	for _, t := range storedTargets {
		if t.ID == fleetLocalTargetID {
			continue
		}
		t.ResolvedSecrets = secrets.Get(t.ID)
		t.DialControl = addrs.dialControl
		targets[t.ID] = t
	}

	fs := &fleetService{
		store:   st,
		reg:     reg,
		bus:     bus,
		poller:  sched,
		secrets: secrets,
		local:   local,
		addrs:   addrs,
		logger:  logger,
		targets: targets,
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
	f.pollers.Wait()
	return f.store.Close()
}

// changeTargets has change edit the targets, and ends the polls that run. It does not wait for them: one may be held up by
// a slow device, and what they still read of a changed target is dropped (Scheduler.Supersede). A read of the devices
// once they have ended starts new ones; none can start between the two, with the new targets and the ended context.
func (f *fleetService) changeTargets(change func()) {
	f.pollMu.Lock()
	defer f.pollMu.Unlock()
	f.mu.Lock()
	change()
	f.api.SetTargets(f.allTargetConfigsLocked())
	f.mu.Unlock()
	if f.runCtx != nil {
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

func normalizeTargetSecrets(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if k != "" && v != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (f *fleetService) handleUpsertTarget(w http.ResponseWriter, r *http.Request) {
	body := http.MaxBytesReader(w, r.Body, maxFleetTargetBodySz)
	var req fleetTargetRequest
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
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
	// "." and ".." are no path segments: such a target could be saved, but not reached to remove it.
	if !validFleetTargetID.MatchString(req.ID) || req.ID == fleetLocalTargetID || req.ID == "." || req.ID == ".." {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(fleetTargetIdInvalid))
		return
	}
	if utf8.RuneCountInString(req.Name) > maxFleetTargetName {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(fleetTargetNameTooLong))
		return
	}
	if req.Driver == "" || req.Endpoint == "" {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(fleetTargetDriverRequired))
		return
	}
	// Reject unix:// endpoints in engine-hosted mode: the engine runs as root and the local Andaru
	// host is already built in as target "local".
	if strings.HasPrefix(strings.ToLower(req.Endpoint), "unix://") {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_TARGET", msg.New(fleetUnixSocketForbidden))
		return
	}
	// local:// is the built-in target's, which runs diagnostics in process.
	if strings.HasPrefix(strings.ToLower(req.Endpoint), "local://") {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_TARGET", msg.New(fleetLocalEndpointReserved))
		return
	}

	if fleetEndpointUserinfo.MatchString(req.Endpoint) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_TARGET", msg.New(fleetEndpointCredentials))
		return
	}

	pollInterval := 30 * time.Second
	if req.PollInterval != "" {
		d, err := time.ParseDuration(req.PollInterval)
		if err != nil || d < minFleetPollInterval || d > maxFleetPollInterval {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(fleetPollIntervalRange).With(map[string]any{"minimum": minFleetPollInterval.String(), "maximum": maxFleetPollInterval.String()}))
			return
		}
		pollInterval = d
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	f.mutateMu.Lock()
	defer f.mutateMu.Unlock()

	// Preserve existing secrets if caller omitted the secrets map on update, also when the address changes: the right
	// address is the operator's to enter, and deviceAddresses keeps it off the internet (#743). Otherwise normalize
	// (dropping empty entries) before validation so runtime and post-restart behavior match.
	var resolvedSecrets map[string]string
	if req.Secrets == nil {
		resolvedSecrets = f.secrets.Get(req.ID)
	} else {
		resolvedSecrets = normalizeTargetSecrets(req.Secrets)
	}

	cfg := npdriver.TargetConfig{
		ID:              req.ID,
		Name:            req.Name,
		Driver:          req.Driver,
		Endpoint:        req.Endpoint,
		Enabled:         enabled,
		PollInterval:    pollInterval,
		Settings:        req.Settings,
		ResolvedSecrets: resolvedSecrets,
		DialControl:     f.addrs.dialControl,
	}
	drv, ok := f.reg.Get(cfg.Driver)
	if !ok {
		writeMessage(w, r, http.StatusBadRequest, "UNKNOWN_DRIVER", msg.New(fleetUnknownDriver).With(map[string]any{"driver": cfg.Driver}))
		return
	}
	if err := drv.ValidateConfig(cfg); err != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_TARGET", msg.Wrap(fleetTargetInvalid, err))
		return
	}
	// An early word to the operator; every connection is checked again. A target whose address stays may be saved, so
	// that one saved before this rule can still be renamed or turned off.
	f.mu.Lock()
	saved, known := f.targets[cfg.ID]
	f.mu.Unlock()
	if !known || saved.Endpoint != cfg.Endpoint {
		if refused := f.addrs.refuseEndpoint(r.Context(), cfg.Endpoint); refused != nil {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_TARGET", refused)
			return
		}
	}

	opCtx := context.WithoutCancel(r.Context())
	if err := f.store.UpsertTarget(opCtx, cfg); err != nil {
		f.logger.ErrorContext(r.Context(), "persist fleet target failed", "target", cfg.ID, "error", err)
		writeMessage(w, r, http.StatusInternalServerError, "STORE_ERROR", msg.New(fleetTargetPersistFailed))
		return
	}
	if req.Secrets != nil {
		if err := f.secrets.Set(cfg.ID, resolvedSecrets); err != nil {
			f.logger.ErrorContext(r.Context(), "persist fleet target secrets failed", "target", cfg.ID, "error", err)
			writeMessage(w, r, http.StatusInternalServerError, "SECRET_STORE_ERROR", msg.New(fleetCredentialsStoreFailed))
			return
		}
	}

	f.changeTargets(func() {
		cfg.Generation = f.poller.Supersede(cfg.ID)
		f.targets[cfg.ID] = cfg
	})
	// Cleared only now that no poll of the old configuration can store the state again.
	var clearErr error
	if !cfg.Enabled {
		clearErr = f.store.ClearTargetState(opCtx, cfg.ID)
	}
	if clearErr != nil {
		f.logger.ErrorContext(r.Context(), "clear disabled fleet target state failed", "target", cfg.ID, "error", clearErr)
		writeMessage(w, r, http.StatusInternalServerError, "STORE_ERROR", msg.New(fleetDisabledStateClearFailed))
		return
	}

	f.logger.InfoContext(r.Context(), "fleet target saved", "target", cfg.ID, "driver", cfg.Driver, "enabled", cfg.Enabled)
	writeJSON(w, r, http.StatusOK, cfg) // ResolvedSecrets is json:"-"
}

func (f *fleetService) handleDeleteTarget(w http.ResponseWriter, r *http.Request, id string) {
	if id == fleetLocalTargetID {
		writeMessage(w, r, http.StatusConflict, "TARGET_PROTECTED", msg.New(fleetLocalTargetProtected))
		return
	}

	f.mutateMu.Lock()
	defer f.mutateMu.Unlock()

	f.mu.Lock()
	_, exists := f.targets[id]
	f.mu.Unlock()
	if !exists {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(fleetTargetNotFound).With(map[string]any{"id": id}))
		return
	}

	// Persist deletion before mutating memory, using WithoutCancel so a client disconnect cannot
	// leave the row surviving after reporting success.
	opCtx := context.WithoutCancel(r.Context())
	if err := f.store.DeleteTarget(opCtx, id); err != nil {
		f.logger.ErrorContext(r.Context(), "delete fleet target failed", "target", id, "error", err)
		writeMessage(w, r, http.StatusInternalServerError, "STORE_ERROR", msg.New(fleetTargetStateRemoveFailed))
		return
	}
	if err := f.secrets.Delete(id); err != nil {
		f.logger.WarnContext(r.Context(), "delete fleet target secrets failed", "target", id, "error", err)
	}

	f.changeTargets(func() {
		f.poller.Supersede(id)
		delete(f.targets, id)
	})
	// A poll that ended after the target was deleted may have stored its state again; from here on none can.
	if err := f.store.ClearTargetState(opCtx, id); err != nil {
		f.logger.WarnContext(r.Context(), "clear deleted fleet target state failed", "target", id, "error", err)
	}

	f.logger.InfoContext(r.Context(), "fleet target deleted", "target", id)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": id})
}
