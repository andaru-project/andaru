// SPDX-License-Identifier: AGPL-3.0-or-later
package api

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/events"
	"github.com/andaru-project/andaru/internal/netplane/model"
	"github.com/andaru-project/andaru/internal/netplane/poller"
	"github.com/andaru-project/andaru/internal/netplane/store"
	"github.com/andaru-project/andaru/internal/netplane/topology"
	"github.com/andaru-project/andaru/internal/netplane/vlanflow"
)

// Message keys of the API's errors.
const (
	apiDeviceNotFound                msg.Key = "netplane.api.deviceNotFound"
	apiDiagnosticBusy                msg.Key = "netplane.api.diagnosticBusy"
	apiDiagnosticFailed              msg.Key = "netplane.api.diagnosticFailed"
	apiDiagnosticInvalid             msg.Key = "netplane.api.diagnosticInvalid"
	apiDiagnosticUnsupported         msg.Key = "netplane.api.diagnosticUnsupported"
	apiJSONInvalid                   msg.Key = "netplane.api.jsonInvalid"
	apiPollFailed                    msg.Key = "netplane.api.pollFailed"
	apiNotReadYet                    msg.Key = "netplane.api.notReadYet"
	apiPollerUnavailable             msg.Key = "netplane.api.pollerUnavailable"
	apiTargetChanged                 msg.Key = "netplane.api.targetChanged"
	apiTargetDisabled                msg.Key = "netplane.api.targetDisabled"
	apiTargetNotFound                msg.Key = "netplane.api.targetNotFound"
	diagnosticFdbMatched             msg.Key = "netplane.diagnostics.fdbMatched"
	diagnosticFdbNoMatch             msg.Key = "netplane.diagnostics.fdbNoMatch"
	diagnosticFdbNoMatchKnown        msg.Key = "netplane.diagnostics.fdbNoMatchKnown"
	diagnosticsDeviceRequired        msg.Key = "netplane.diagnostics.deviceRequired"
	diagnosticsDeviceChanged         msg.Key = "netplane.diagnostics.deviceChanged"
	diagnosticsDeviceTargetNotFound  msg.Key = "netplane.diagnostics.deviceTargetNotFound"
	diagnosticsDriverNotRegistered   msg.Key = "netplane.diagnostics.driverNotRegistered"
	diagnosticsKindAndTargetRequired msg.Key = "netplane.diagnostics.kindAndTargetRequired"
	diagnosticsKindUnknown           msg.Key = "netplane.diagnostics.kindUnknown"
	diagnosticsKindUnsupported       msg.Key = "netplane.diagnostics.kindUnsupported"
)

//go:embed openapi.json
var openAPIJSON []byte

// Options configures the HTTP/SSE API server.
type Options struct {
	Version             string
	Store               *store.Store
	Registry            *driver.Registry
	Poller              *poller.Scheduler
	Bus                 *events.Bus
	Targets             []driver.TargetConfig
	MoreTargets         bool // Targets lacks some that are not known yet: SetTargets gives them all
	APIToken            string
	TrustIngressProxy   bool
	IngressOnly         bool // without APIToken: the API answers only the trusted ingress proxy
	TrustedIngressCIDRs []string
	AllowedHosts        []string // extra Host names accepted without an API token
	TrustedOrigins      []string // extra origins allowed to send writes, as browsers serialize them
	SkipBrowserGuards   bool     // true when mounted inside an authenticated host (e.g. internal/engine)
	WebFS               fs.FS    // optional embedded SPA root containing index.html
	Logger              *slog.Logger
	OnRead              func() // called at each read of device data, before the answer; must not block
}

// DeviceDetail aggregates a device with all its associated observed entities.
type DeviceDetail struct {
	Device          model.Device           `json:"device"`
	Links           []model.Link           `json:"links"`
	LagGroups       []model.LagGroup       `json:"lag_groups"`
	Segments        []model.Segment        `json:"segments"`
	Zones           []model.Zone           `json:"zones"`
	Gateways        []model.GatewayStatus  `json:"gateways"`
	Routes          []model.Route          `json:"routes"`
	VPNs            []model.VpnTunnel      `json:"vpns"`
	Firewall        *model.FirewallState   `json:"firewall,omitempty"`
	Radios          []model.WirelessRadio  `json:"radios"`
	WirelessUplinks []model.WirelessUplink `json:"wireless_uplinks"`
	Clients         []model.Client         `json:"clients"`
}

// Server serves the netplane REST API, SSE stream, OpenAPI contract, and embedded SPA.
type Server struct {
	opts           Options
	mux            *http.ServeMux
	handler        http.Handler
	trustedIngress []netip.Prefix
	csrf           *http.CrossOriginProtection
	targetsMu      sync.RWMutex
	targets        map[string]driver.TargetConfig
	moreTargets    bool                                         // as in Options
	pollStatus     func() map[string]poller.TargetStatus        // the poller's
	topology       func() (*store.NetworkState, topology.Graph) // the poller's
}

// New constructs a Server ready to mount on an http.Server.
func New(opts Options) *Server {
	if opts.Version == "" {
		opts.Version = "0.1.0-dev"
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	s := &Server{
		opts:           opts,
		mux:            http.NewServeMux(),
		trustedIngress: parseTrustedCIDRs(opts.TrustedIngressCIDRs),
		csrf:           http.NewCrossOriginProtection(),
		targets:        make(map[string]driver.TargetConfig, len(opts.Targets)),
		moreTargets:    opts.MoreTargets,
	}
	for _, t := range opts.Targets {
		s.targets[t.ID] = t
	}
	polls := opts.Poller
	if polls == nil { // nothing polls: no target has a status
		polls = poller.New(opts.Registry, opts.Store, nil, opts.Logger)
	}
	s.pollStatus, s.topology = polls.Status, polls.Topology

	s.registerRoutes()
	s.opts.AllowedHosts = make([]string, len(opts.AllowedHosts)) // never alias the caller's slice
	for i, h := range opts.AllowedHosts {                        // config.Parse validates; also accept callers that skip it
		s.opts.AllowedHosts[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	}
	for _, o := range opts.TrustedOrigins {
		if err := s.csrf.AddTrustedOrigin(o); err != nil {
			opts.Logger.Warn("ignoring invalid trusted origin", "origin", o, "err", err) // config.Parse validates
		}
	}
	if opts.SkipBrowserGuards {
		s.handler = s.mux
	} else {
		s.handler = s.withBrowserGuards(s.withIngress(s.withAuth(s.mux)))
	}
	return s
}

// SetTargets replaces the server's active target map safely at runtime. What was read of a target that moved must be
// gone from the store before: a diagnostic takes a device that is there to be at its target's address.
func (s *Server) SetTargets(targets []driver.TargetConfig) {
	next := make(map[string]driver.TargetConfig, len(targets))
	for _, t := range targets {
		next[t.ID] = t
	}
	s.targetsMu.Lock()
	s.targets, s.moreTargets = next, false
	s.targetsMu.Unlock()
}

// ServeHTTP delegates to the wrapped middleware chain, bounding unread request bodies on every route
// without affecting body-free SSE streams.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(15 * time.Second))
	}
	s.handler.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/openapi.json", s.handleOpenAPI)
	s.mux.HandleFunc("GET /api/v1/state", s.read(s.handleState))
	s.mux.HandleFunc("GET /api/v1/devices", s.read(s.handleListDevices))
	s.mux.HandleFunc("GET /api/v1/devices/{id}", s.read(s.handleGetDevice))
	s.mux.HandleFunc("GET /api/v1/topology", s.read(s.handleTopology))
	s.mux.HandleFunc("GET /api/v1/vlans/flow", s.read(s.handleVLANFlow))
	s.mux.HandleFunc("GET /api/v1/clients", s.read(s.handleClients))
	s.mux.HandleFunc("GET /api/v1/targets", s.handleListTargets)
	s.mux.HandleFunc("POST /api/v1/targets/{id}/poll", s.handlePollTarget)
	s.mux.HandleFunc("POST /api/v1/diagnostics", s.handleRunDiagnostic)
	s.mux.HandleFunc("GET /api/v1/events/stream", s.handleEventStream)
	s.mux.HandleFunc("/", s.handleSPA)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	// Anew: the server's has run since the request came, also while a device was read.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(AnswerTimeout))
	setJSONHeaders(w)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeRawJSON writes pre-encoded JSON with a 200 status.
func writeRawJSON(w http.ResponseWriter, raw []byte) {
	setJSONHeaders(w)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func setJSONHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
}

// filter returns the elements of xs that keep accepts, never nil (so JSON emits []).
func filter[T any](xs []T, keep func(T) bool) []T {
	out := []T{}
	for _, x := range xs {
		if keep(x) {
			out = append(out, x)
		}
	}
	return out
}

// apiError is the body of an error response; Key and Params name its message in the web UI's catalog.
type apiError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Key     string         `json:"key,omitempty"`
	Params  map[string]any `json:"params,omitempty"`
}

// writeKeyed answers with an error with the message m, whose key names engine.<key> in the web UI's catalog.
func writeKeyed(w http.ResponseWriter, status int, code string, m *msg.Error) {
	writeJSON(w, status, map[string]any{"error": apiError{Code: code, Message: m.Error(), Key: string(m.Key), Params: m.Params}})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{"status": "ok", "version": s.opts.Version}
	// Per-target errors can name internal hosts, so unauthenticated callers get liveness only.
	if s.opts.Poller != nil && s.authenticated(r) {
		body["targets"] = s.opts.Poller.Status()
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	writeRawJSON(w, openAPIJSON)
}

// read is h for a route that answers with what was read from the devices.
func (s *Server) read(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead { // which asks only whether the route answers
			s.noteRead()
		}
		h(w, r)
	}
}

func (s *Server) noteRead() {
	if s.opts.OnRead != nil {
		s.opts.OnRead()
	}
}

// stateView is the state, and whether what it lacks may only not have been read yet.
type stateView struct {
	*store.NetworkState
	AwaitingFirstRead bool `json:"awaiting_first_read"`
	// Unread are the targets that were not read: not yet, or not any more.
	Unread []unreadTarget `json:"unread"`
	// MissingParts are the targets that answer, but whose last two readings, or more, lack parts that one before had.
	MissingParts []missingParts `json:"missing_parts"`
}

type missingParts struct {
	TargetID string           `json:"target_id"`
	Parts    []driver.Section `json:"parts"`
}

// unreadTarget gives no name, as missingParts gives none.
type unreadTarget struct {
	// TargetID is empty for the targets that are not known yet (Options.MoreTargets).
	TargetID string `json:"target_id"`
	// DeviceIDs are the devices that it had when it was last read; none if it never was.
	DeviceIDs []string `json:"device_ids"`
	// Failed says that reading it keeps failing, or that it lacks its configuration now; else it is still being read for the first time.
	Failed bool `json:"failed"`
	// Partial says that the target itself was read, and only its configuration could not be.
	Partial bool `json:"partial,omitempty"`
	// Incomplete says that already its last reading lacked something, so that DeviceIDs may lack devices, and they VLANs.
	Incomplete   bool       `json:"incomplete,omitempty"`
	FailingSince *time.Time `json:"failing_since,omitempty"`
}

func (s *Server) handleState(w http.ResponseWriter, _ *http.Request) {
	// Asked before and after, as in loadState: whatever was unread at either moment may lack in the state.
	unreadBefore, missingBefore := s.unread(), s.missingParts()
	state := s.opts.Store.LoadState()
	unread, missing := s.unread(), s.missingParts()
	for _, u := range unreadBefore {
		if !slices.ContainsFunc(unread, func(o unreadTarget) bool { return o.TargetID == u.TargetID }) {
			unread = append(unread, u)
		}
	}
	for _, m := range missingBefore {
		if !slices.ContainsFunc(missing, func(o missingParts) bool { return o.TargetID == m.TargetID }) {
			missing = append(missing, m)
		}
	}
	awaiting := slices.ContainsFunc(unread, func(u unreadTarget) bool { return !u.Failed })
	writeJSON(w, http.StatusOK, stateView{state, awaiting, unread, missing})
}

// loadState also says whether what the state lacks may only not have been read yet.
func (s *Server) loadState() (*store.NetworkState, bool) {
	// Asked before the state is loaded: a poll that ends in between then leaves a complete state marked as incomplete
	// until the next read, and never the other way round. And after it: a save in between drops what was read of a device.
	awaiting := s.awaitingFirstRead()
	state := s.opts.Store.LoadState()
	return state, awaiting || s.awaitingFirstRead()
}

// unread asks each target for its own devices: in the merged state, another one's may stand under the same ID. A target
// that is off is not polled, and does not count. A poll that ends meanwhile can make it wrong, in both directions, until
// the next read.
func (s *Server) unread() []unreadTarget {
	s.targetsMu.RLock()
	defer s.targetsMu.RUnlock()
	statuses := s.pollStatus()
	out := []unreadTarget{}
	if s.moreTargets {
		out = append(out, unreadTarget{DeviceIDs: []string{}})
	}
	for _, id := range slices.Sorted(maps.Keys(s.targets)) {
		status := statuses[id]
		// Networks and VLANs from the configuration are gone with the first reading that lacks it, so one failure counts.
		failed := status.KeepsFailing() || status.Partial && !status.LastSuccess.IsZero()
		if !s.targets[id].Enabled || status.ReadOrGivenUp() && !failed {
			continue
		}
		u := unreadTarget{TargetID: id, DeviceIDs: []string{}}
		if failed {
			u.Failed, u.Partial, u.FailingSince = true, status.Partial, &status.FailingSince
		}
		for _, d := range s.opts.Store.TargetDevices(id) {
			u.DeviceIDs = append(u.DeviceIDs, d.ID)
		}
		// Devices without a reading are from before the target was changed, and nothing tells what that reading lacked.
		u.Incomplete = !u.Partial && (status.Incomplete() || status.LastSuccess.IsZero() && len(u.DeviceIDs) > 0)
		out = append(out, u)
	}
	return out
}

// missingParts leaves out a target that does not answer at all: it is among unread. It gives no
// name: a target's configuration is not for everyone who may read the state.
func (s *Server) missingParts() []missingParts {
	s.targetsMu.RLock()
	defer s.targetsMu.RUnlock()
	statuses := s.pollStatus()
	out := []missingParts{}
	for _, id := range slices.Sorted(maps.Keys(s.targets)) {
		if parts := statuses[id].MissingParts(); len(parts) > 0 && !statuses[id].KeepsFailing() {
			out = append(out, missingParts{id, parts})
		}
	}
	return out
}

// failsToRead says whether a target keeps failing, or keeps failing to give one of parts. A partial failure is only
// about the target's configuration.
func (s *Server) failsToRead(parts []driver.Section) bool {
	s.targetsMu.RLock()
	defer s.targetsMu.RUnlock()
	statuses := s.pollStatus()
	for id := range s.targets {
		if statuses[id].KeepsFailing() && !statuses[id].Partial || slices.ContainsFunc(statuses[id].MissingParts(), func(p driver.Section) bool { return slices.Contains(parts, p) }) {
			return true
		}
	}
	return false
}

// awaitingFirstRead says whether an enabled target was neither read nor given up yet, since the start or its last change,
// or is not even known yet.
func (s *Server) awaitingFirstRead() bool {
	s.targetsMu.RLock()
	defer s.targetsMu.RUnlock()
	if s.moreTargets {
		return true
	}
	statuses := s.pollStatus()
	for id, t := range s.targets {
		if t.Enabled && !statuses[id].ReadOrGivenUp() {
			return true
		}
	}
	return false
}

// writeNoDevice answers for a device that the state lacks. awaiting is as of loadState: then the device
// may only not have been read yet.
func writeNoDevice(w http.ResponseWriter, id string, awaiting bool) {
	if awaiting {
		writeKeyed(w, http.StatusServiceUnavailable, "NOT_READ_YET", msg.New(apiNotReadYet))
		return
	}
	writeKeyed(w, http.StatusNotFound, "NOT_FOUND", msg.New(apiDeviceNotFound).With(map[string]any{"id": id}))
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	state := s.opts.Store.LoadState()
	writeJSON(w, http.StatusOK, map[string]any{"items": state.Devices})
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	state, awaiting := s.loadState()
	found := state.Device(id)
	if found == nil {
		writeNoDevice(w, id, awaiting)
		return
	}

	onDev := func(devID string) bool { return devID == id }
	detail := DeviceDetail{
		Device:          *found,
		Links:           filter(state.Links, func(l model.Link) bool { return onDev(l.DeviceID) }),
		LagGroups:       filter(state.LagGroups, func(g model.LagGroup) bool { return onDev(g.DeviceID) }),
		Segments:        filter(state.Segments, func(g model.Segment) bool { return onDev(g.DeviceID) }),
		Zones:           filter(state.Zones, func(z model.Zone) bool { return onDev(z.DeviceID) }),
		Gateways:        filter(state.Gateways, func(g model.GatewayStatus) bool { return onDev(g.DeviceID) }),
		Routes:          filter(state.Routes, func(rt model.Route) bool { return onDev(rt.DeviceID) }),
		VPNs:            filter(state.VPNs, func(v model.VpnTunnel) bool { return onDev(v.DeviceID) }),
		Radios:          filter(state.Radios, func(r model.WirelessRadio) bool { return onDev(r.DeviceID) }),
		WirelessUplinks: filter(state.WirelessUplinks, func(u model.WirelessUplink) bool { return onDev(u.DeviceID) }),
		Clients:         filter(state.Clients, func(c model.Client) bool { return onDev(c.AttachedDeviceID) }),
	}
	if i := slices.IndexFunc(state.Firewalls, func(f model.FirewallState) bool { return onDev(f.DeviceID) }); i >= 0 {
		detail.Firewall = &state.Firewalls[i]
	}

	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	_, graph := s.topology()
	writeJSON(w, http.StatusOK, graph)
}

func (s *Server) handleVLANFlow(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, vlanflow.Analyze(s.topology()))
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	state := s.opts.Store.LoadState()
	onlineOnly := r.URL.Query().Get("online") == "true"
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	out := []model.Client{}
	for _, c := range state.Clients {
		if onlineOnly && !c.Online {
			continue
		}
		if q != "" {
			match := strings.Contains(strings.ToLower(c.MAC), q) ||
				strings.Contains(strings.ToLower(c.Hostname), q) ||
				strings.Contains(strings.ToLower(c.SSID), q)
			for _, ip := range c.IPs {
				if strings.Contains(strings.ToLower(ip), q) {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}
		out = append(out, c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// targetView is a listed target and how its last poll went: no status until it was polled.
type targetView struct {
	driver.TargetConfig
	Status *poller.TargetStatus `json:"status,omitempty"`
}

func (s *Server) handleListTargets(w http.ResponseWriter, _ *http.Request) {
	s.targetsMu.RLock()
	// Read after the targets: a saved target's old status is dropped before the target is replaced here.
	statuses := s.pollStatus()
	items := make([]targetView, 0, len(s.targets))
	for _, t := range s.targets {
		item := targetView{TargetConfig: t} // ResolvedSecrets is json:"-"
		if st, ok := statuses[t.ID]; ok {
			item.Status = &st
		}
		items = append(items, item)
	}
	s.targetsMu.RUnlock()
	slices.SortFunc(items, func(a, b targetView) int { return strings.Compare(a.ID, b.ID) })
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handlePollTarget(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.targetsMu.RLock()
	cfg, ok := s.targets[id]
	s.targetsMu.RUnlock()
	if !ok {
		writeKeyed(w, http.StatusNotFound, "NOT_FOUND", msg.New(apiTargetNotFound).With(map[string]any{"id": id}))
		return
	}
	if !cfg.Enabled {
		// Nothing is shown of it; a manual poll would bring its devices back.
		writeKeyed(w, http.StatusConflict, "TARGET_DISABLED", msg.New(apiTargetDisabled).With(map[string]any{"id": id}))
		return
	}
	if s.opts.Poller == nil {
		writeKeyed(w, http.StatusServiceUnavailable, "POLLER_UNAVAILABLE", msg.New(apiPollerUnavailable))
		return
	}
	err := s.opts.Poller.PollOnce(r.Context(), cfg)
	status, known := s.pollStatus()[id]
	s.targetsMu.RLock() // after the status: one of a later configuration is there only once that is the target's
	changed := !known || s.targets[id].Generation != cfg.Generation
	s.targetsMu.RUnlock()
	switch {
	case errors.Is(err, poller.ErrSuperseded), err == nil && changed: // before it answered, or just after
		writeKeyed(w, http.StatusConflict, "TARGET_CHANGED", msg.New(apiTargetChanged))
	case err != nil:
		writeKeyed(w, http.StatusBadGateway, "POLL_FAILED", msg.Keep(apiPollFailed, err))
	default:
		writeJSON(w, http.StatusOK, status)
	}
}

// handleRunDiagnostic returns the result to the caller and keeps no copy of it.
func (s *Server) handleRunDiagnostic(w http.ResponseWriter, r *http.Request) {
	var req model.DiagnosticRequest
	// Bound the body read in time, not only in size. The deadline is cleared only once the whole
	// body is read: an expired one would cancel a long diagnostic's context (via the server's
	// background read), and a cleared one would let the server block discarding an unread body.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyReadTimeout))
	body := http.MaxBytesReader(w, r.Body, 1<<20)
	err := json.NewDecoder(body).Decode(&req)
	if err == nil {
		_, err = io.Copy(io.Discard, body)
	}
	if err != nil {
		writeKeyed(w, http.StatusBadRequest, "INVALID_JSON", msg.Wrap(apiJSONInvalid, err))
		return
	}
	_ = rc.SetReadDeadline(time.Time{})
	if req.Kind == "" || strings.TrimSpace(req.Target) == "" {
		writeKeyed(w, http.StatusBadRequest, "INVALID_REQUEST", msg.New(diagnosticsKindAndTargetRequired))
		return
	}
	if !req.Kind.Valid() {
		writeKeyed(w, http.StatusBadRequest, "INVALID_REQUEST", msg.New(diagnosticsKindUnknown).With(map[string]any{"kind": string(req.Kind)}))
		return
	}

	started := time.Now().UTC()

	// Built-in cross-vendor fdb_lookup resolves any MAC or IP against merged state.
	if req.Kind == model.DiagFdbLookup {
		s.noteRead()
		writeJSON(w, http.StatusOK, s.runFdbLookup(req, started))
		return
	}

	if req.DeviceID == "" {
		writeKeyed(w, http.StatusBadRequest, "INVALID_REQUEST", msg.New(diagnosticsDeviceRequired))
		return
	}
	awaiting := s.awaitingFirstRead()
	// Together: a target that moves loses its devices before it is replaced here, and none is read at its new address
	// before that. So a device found under the lock was read at the address its target has here.
	s.targetsMu.RLock()
	dev := s.opts.Store.LoadState().Device(req.DeviceID)
	targets := s.targets // replaced as a whole, never edited
	s.targetsMu.RUnlock()
	if dev == nil {
		awaiting = awaiting || s.awaitingFirstRead() // as in loadState
		s.noteRead()                                 // which reads the devices, so that asking again finds it
		writeNoDevice(w, req.DeviceID, awaiting)
		return
	}
	if req.TargetVersion != dev.TargetVersion {
		writeKeyed(w, http.StatusConflict, "TARGET_CHANGED", msg.New(diagnosticsDeviceChanged))
		return
	}
	cfg, hasTarget := targets[dev.TargetID]
	if !hasTarget {
		writeKeyed(w, http.StatusNotFound, "NOT_FOUND", msg.New(diagnosticsDeviceTargetNotFound).With(map[string]any{"target": dev.TargetID, "device": req.DeviceID}))
		return
	}
	drv, hasDrv := s.opts.Registry.Get(cfg.Driver)
	if !hasDrv {
		writeKeyed(w, http.StatusNotImplemented, "DRIVER_UNAVAILABLE", msg.New(diagnosticsDriverNotRegistered).With(map[string]any{"driver": cfg.Driver}))
		return
	}
	diagDrv, ok := drv.(driver.DiagnosticDriver)
	if !ok {
		writeKeyed(w, http.StatusNotImplemented, "UNSUPPORTED", msg.New(diagnosticsKindUnsupported).With(map[string]any{"driver": cfg.Driver, "kind": string(req.Kind)}))
		return
	}

	res, err := diagDrv.RunDiagnostic(r.Context(), cfg, req)
	switch {
	case errors.Is(err, driver.ErrDiagnosticRequest):
		writeKeyed(w, http.StatusBadRequest, "INVALID_REQUEST", msg.Wrap(apiDiagnosticInvalid, err))
		return
	case errors.Is(err, driver.ErrDiagnosticUnsupported):
		writeKeyed(w, http.StatusNotImplemented, "UNSUPPORTED", msg.Wrap(apiDiagnosticUnsupported, err))
		return
	case errors.Is(err, driver.ErrDiagnosticBusy):
		writeKeyed(w, http.StatusServiceUnavailable, "DIAG_BUSY", msg.Wrap(apiDiagnosticBusy, err))
		return
	case err != nil:
		writeKeyed(w, http.StatusBadGateway, "DIAG_FAILED", msg.Keep(apiDiagnosticFailed, err))
		return
	}
	if res.ID == "" {
		res.ID = fmt.Sprintf("diag-%d", started.UnixNano())
	}
	if res.StartedAt.IsZero() {
		res.StartedAt = started
	}
	if res.DurationMs == 0 {
		res.DurationMs = time.Since(started).Milliseconds()
	}
	// Encoded before the status is sent: a device's output can hold a number JSON cannot carry (a time that overflows).
	raw, err := json.Marshal(res)
	if err != nil {
		writeKeyed(w, http.StatusBadGateway, "DIAG_FAILED", msg.Wrap(apiDiagnosticFailed, err))
		return
	}
	writeRawJSON(w, raw)
}

// bodyReadTimeout bounds how long a client may take to send a request body.
var bodyReadTimeout = 10 * time.Second

// sameIP compares two addresses by value (2001:db8::1 equals 2001:0db8:0::1), falling back
// to a case-insensitive text match for anything that does not parse.
func sameIP(a, b string) bool {
	pa, errA := netip.ParseAddr(a)
	pb, errB := netip.ParseAddr(b)
	if errA != nil || errB != nil {
		return strings.EqualFold(a, b)
	}
	return pa.Unmap() == pb.Unmap()
}

func (s *Server) runFdbLookup(req model.DiagnosticRequest, started time.Time) *model.DiagnosticResult {
	state, awaiting := s.loadState()

	query := strings.TrimSpace(req.Target)
	targetMAC, macErr := model.NormalizeMAC(query)
	matchedIPs := []string{}
	if macErr != nil {
		// Treat query as IP or hostname; resolve MAC from Neighbors, DHCP, or Clients.
		qLower := strings.ToLower(query)
		for _, n := range state.Neighbors {
			if sameIP(n.IP, query) && n.MAC != "" {
				targetMAC = n.MAC
				matchedIPs = append(matchedIPs, n.IP)
				break
			}
		}
		if targetMAC == "" {
			for _, l := range state.DHCP {
				if (sameIP(l.IP, query) || strings.EqualFold(l.Hostname, qLower)) && l.MAC != "" {
					targetMAC = l.MAC
					matchedIPs = append(matchedIPs, l.IP)
					break
				}
			}
		}
		if targetMAC == "" {
		clients:
			for _, c := range state.Clients {
				if strings.EqualFold(c.Hostname, qLower) {
					targetMAC = c.MAC
					matchedIPs = append(matchedIPs, c.IPs...)
					break
				}
				for _, ip := range c.IPs {
					if sameIP(ip, query) {
						targetMAC = c.MAC
						matchedIPs = append(matchedIPs, ip)
						break clients
					}
				}
			}
		}
	}

	fdbHits := []model.FdbEntry{}
	clientHits := []model.Client{}
	if targetMAC != "" {
		for _, f := range state.FDB {
			if f.MAC == targetMAC {
				fdbHits = append(fdbHits, f)
			}
		}
		for _, c := range state.Clients {
			if c.MAC == targetMAC {
				clientHits = append(clientHits, c)
			}
		}
	}

	found := targetMAC != "" && (len(fdbHits) > 0 || len(clientHits) > 0)
	summary := msg.New(diagnosticFdbNoMatch).With(map[string]any{"query": query})
	used := []driver.Section{driver.SectionFDB, driver.SectionClients}
	if macErr != nil {
		used = append(used, driver.SectionNeighbors, driver.SectionDHCP)
	}
	if s.failsToRead(used) {
		summary = msg.New(diagnosticFdbNoMatchKnown).With(map[string]any{"query": query})
	}
	if awaiting {
		summary = msg.New(apiNotReadYet)
	}
	if found {
		summary = msg.New(diagnosticFdbMatched).With(map[string]any{"mac": targetMAC, "fdb": len(fdbHits), "clients": len(clientHits)})
	}

	return &model.DiagnosticResult{
		ID:         fmt.Sprintf("diag-%d", started.UnixNano()),
		Kind:       model.DiagFdbLookup,
		DeviceID:   req.DeviceID,
		Target:     query,
		OK:         found,
		StartedAt:  started,
		DurationMs: time.Since(started).Milliseconds(),
		Summary:    summary,
		Structured: map[string]any{
			"mac":     targetMAC,
			"ips":     matchedIPs,
			"fdb":     fdbHits,
			"clients": clientHits,
		},
	}
}
