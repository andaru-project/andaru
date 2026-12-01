package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

const (
	ipsecStatusPath = "/api/v1/status/vpn/ipsec"
	ipsecAPIPrefix  = "/api/v1/vpn/ipsec/"
	ipsecWait       = 40 * time.Second
)

// ipsecAPI serves the IPsec connections' status and their initiate and terminate actions.
type ipsecAPI struct {
	store    *config.Store
	audits   *audit.Store
	stateDir string
	// status runs andaru realize ipsec-status into file, which the engine created inside stateDir.
	status func(ctx context.Context, file string) error
	// control runs andaru realize ipsec-ctl action id.
	control func(ctx context.Context, action, id string) error
}

func (a *ipsecAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	only := func(methods ...string) bool {
		if slices.Contains(methods, r.Method) {
			return true
		}
		w.Header().Set("Allow", strings.Join(methods, ", "))
		writeKeyedError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "common.methodNotAllowed", "Method not allowed.", nil)
		return false
	}
	if r.URL.Path == ipsecStatusPath {
		if only(http.MethodGet, http.MethodHead) {
			a.statusView(w, r)
		}
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, ipsecAPIPrefix), "/")
	if len(parts) == 2 && parts[0] != "" && (parts[1] == "initiate" || parts[1] == "terminate") {
		if only(http.MethodPost) {
			a.act(w, r, parts[0], parts[1])
		}
		return
	}
	writeKeyedError(w, r, http.StatusNotFound, "NOT_FOUND", "common.notFound", "Resource not found.", nil)
}

type ipsecSAStatus struct {
	UniqueID       string                    `json:"uniqueId"`
	State          string                    `json:"state"`
	LocalHost      string                    `json:"localHost"`
	RemoteHost     string                    `json:"remoteHost"`
	EstablishedSec int64                     `json:"establishedSec"`
	ChildSAs       []generation.IPsecChildSA `json:"childSAs"`
}

type ipsecStatus struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Mode    string          `json:"mode"`
	Applied bool            `json:"applied"`
	Active  bool            `json:"active"`
	IKESAs  []ipsecSAStatus `json:"ikeSAs"`
}

// statusView joins strongSwan's SAs with the saved connections: each saved one with the SAs of its name, active
// while one of them is established.
func (a *ipsecAPI) statusView(w http.ResponseWriter, r *http.Request) {
	conns, err := a.store.IPsecConnections(r.Context())
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	runtime, err := a.runtime(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "IPsec status unavailable", "error", err)
		writeKeyedError(w, r, http.StatusServiceUnavailable, "STATUS_UNAVAILABLE", "api.ipsec.statusUnavailable", "The IPsec status is unavailable; inspect the engine journal.", nil)
		return
	}
	items := []ipsecStatus{}
	for _, c := range conns {
		item := ipsecStatus{
			ID:      c.ID,
			Name:    c.Name,
			Mode:    c.Mode,
			Applied: slices.Contains(runtime.Connections, c.ID),
			IKESAs:  []ipsecSAStatus{},
		}
		for _, sa := range runtime.SAs {
			if sa.Name != c.ID {
				continue
			}
			children := sa.ChildSAs
			if children == nil {
				children = []generation.IPsecChildSA{}
			}
			s := ipsecSAStatus{UniqueID: sa.UniqueID, State: sa.State, LocalHost: sa.LocalHost, RemoteHost: sa.RemoteHost, EstablishedSec: sa.EstablishedSec, ChildSAs: children}
			item.Active = item.Active || sa.State == "ESTABLISHED"
			item.IKESAs = append(item.IKESAs, s)
		}
		items = append(items, item)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"serviceActive": runtime.ServiceActive, "items": items})
}

// act initiates or terminates a saved, enabled connection the running strongSwan holds; it is audited.
func (a *ipsecAPI) act(w http.ResponseWriter, r *http.Request, id, action string) {
	conns, err := a.store.IPsecConnections(r.Context())
	if err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	i := slices.IndexFunc(conns, func(c config.IPsecConnection) bool { return c.ID == id })
	if i < 0 {
		writeKeyedError(w, r, http.StatusNotFound, "NOT_FOUND", "api.ipsec.connectionNotFound", "The connection does not exist.", nil)
		return
	}
	switch {
	case !conns[i].Enabled:
		writeKeyedError(w, r, http.StatusConflict, "IPSEC_DISABLED", "api.ipsec.connectionDisabled", "The connection is disabled.", nil)
		return
	case action == "initiate" && conns[i].Mode == "road-warrior":
		writeKeyedError(w, r, http.StatusConflict, "IPSEC_NOT_INITIATOR", "api.ipsec.notInitiator", "A road-warrior connection waits for its clients; it cannot be initiated.", nil)
		return
	}
	runtime, err := a.runtime(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "IPsec status unavailable", "error", err)
		writeKeyedError(w, r, http.StatusServiceUnavailable, "STATUS_UNAVAILABLE", "api.ipsec.statusUnavailable", "The IPsec status is unavailable; inspect the engine journal.", nil)
		return
	}
	switch {
	case !runtime.ServiceActive:
		writeKeyedError(w, r, http.StatusConflict, "IPSEC_SERVICE_STOPPED", "api.ipsec.serviceStopped", "strongSwan is not running; apply an enabled connection first.", nil)
		return
	case !slices.Contains(runtime.Connections, id):
		writeKeyedError(w, r, http.StatusConflict, "IPSEC_NOT_APPLIED", "api.ipsec.notApplied", "The running strongSwan does not hold this connection; apply it first.", nil)
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeKeyedError(w, r, http.StatusForbidden, "FORBIDDEN", "common.actorRequired", "A verified actor is required.", nil)
		return
	}
	auditAction := map[string]audit.Action{"initiate": audit.ActionIPsecInitiated, "terminate": audit.ActionIPsecTerminated}[action]
	// The intent is durable before strongSwan is told; an action audit storage cannot record does not happen.
	finish, err := beginAudit(r.Context(), a.audits, actor, auditAction, id)
	if err != nil {
		writeKeyedError(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "common.auditUnavailable", "Security audit storage is unavailable.", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), ipsecWait)
	defer cancel()
	if err = a.control(ctx, action, id); err != nil {
		finish(audit.ResultFailure)
		slog.ErrorContext(r.Context(), "IPsec "+action+" failed", "connection", id, "error", err)
		if action == "initiate" {
			writeKeyedError(w, r, http.StatusBadGateway, "IPSEC_CONTROL_FAILED", "api.ipsec.initiateFailed", "strongSwan could not initiate the connection; inspect the journal.", nil)
		} else {
			writeKeyedError(w, r, http.StatusBadGateway, "IPSEC_CONTROL_FAILED", "api.ipsec.terminateFailed", "strongSwan could not terminate the connection; inspect the journal.", nil)
		}
		return
	}
	finish(audit.ResultSuccess)
	writeJSON(w, r, http.StatusOK, map[string]bool{"ok": true})
}

// runtime asks andaru realize for strongSwan's state, through a file of the engine's own in its state directory.
func (a *ipsecAPI) runtime(ctx context.Context) (generation.IPsecStatus, error) {
	var status generation.IPsecStatus
	if a.status == nil || a.stateDir == "" {
		return status, errors.New("no realizer")
	}
	tmp, err := os.CreateTemp(a.stateDir, "ipsec-status-*.json")
	if err != nil {
		return status, err
	}
	path := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(path)
	ctx, cancel := context.WithTimeout(ctx, ipsecWait)
	defer cancel()
	if err = a.status(ctx, path); err != nil {
		return status, err
	}
	raw, err := readFileNoFollow(path, 4<<20)
	if err == nil {
		err = json.Unmarshal(raw, &status)
	}
	return status, err
}
