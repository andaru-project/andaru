package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the UPnP API.
const (
	upnpNotRunning        msg.Key = "api.upnp.notRunning"
	upnpRestartFailed     msg.Key = "api.upnp.restartFailed"
	upnpStatusUnavailable msg.Key = "api.upnp.statusUnavailable"
)

const (
	upnpStatusPath = "/api/v1/status/upnp"
	upnpClearPath  = "/api/v1/upnp/mappings/clear"
	upnpWait       = 40 * time.Second
)

// upnpAPI serves miniupnpd's mappings and clears them.
type upnpAPI struct {
	audits   *audit.Store
	stateDir string
	// status runs andaru realize upnp-status into file, which the engine created inside stateDir.
	status func(ctx context.Context, file string) error
	// clear runs andaru realize upnp-ctl clear.
	clear func(ctx context.Context) error
}

func (a *upnpAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == upnpStatusPath && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		status, err := a.runtime(r.Context())
		if err != nil {
			slog.ErrorContext(r.Context(), "UPnP status unavailable", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "STATUS_UNAVAILABLE", msg.New(upnpStatusUnavailable, "The UPnP status is unavailable; inspect the engine journal."))
			return
		}
		writeJSON(w, r, http.StatusOK, status)
	case r.URL.Path == upnpStatusPath:
		w.Header().Set("Allow", "GET, HEAD")
		writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed, "Method not allowed."))
	case r.URL.Path == upnpClearPath && r.Method == http.MethodPost:
		a.clearMappings(w, r)
	case r.URL.Path == upnpClearPath:
		w.Header().Set("Allow", "POST")
		writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed, "Method not allowed."))
	default:
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
	}
}

// clearMappings restarts a running miniupnpd, which drops every mapping; it is audited.
func (a *upnpAPI) clearMappings(w http.ResponseWriter, r *http.Request) {
	// An unreadable mapping list is no reason not to restart: the restart rebuilds miniupnpd's table, and the verb
	// checks again that miniupnpd runs.
	if status, err := a.runtime(r.Context()); err == nil && !status.ServiceActive {
		writeMessage(w, r, http.StatusConflict, "UPNP_NOT_RUNNING", msg.New(upnpNotRunning, "miniupnpd is not running; apply an enabled UPnP service first."))
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired, "A verified actor is required."))
		return
	}
	// The intent is durable before miniupnpd restarts; an action audit storage cannot record does not happen.
	finish, err := beginAudit(r.Context(), a.audits, actor, audit.ActionUPnPMappingsCleared, "")
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable, "Security audit storage is unavailable."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), upnpWait)
	defer cancel()
	if err = a.clear(ctx); err != nil {
		finish(audit.ResultFailure)
		slog.ErrorContext(r.Context(), "UPnP clear failed", "error", err)
		writeMessage(w, r, http.StatusBadGateway, "UPNP_CONTROL_FAILED", msg.New(upnpRestartFailed, "miniupnpd could not be restarted; inspect the journal."))
		return
	}
	finish(audit.ResultSuccess)
	writeJSON(w, r, http.StatusOK, map[string]bool{"ok": true})
}

// runtime asks andaru realize for miniupnpd's state, through a file of the engine's own in its state directory.
func (a *upnpAPI) runtime(ctx context.Context) (generation.UPnPStatus, error) {
	var status generation.UPnPStatus
	if a.status == nil || a.stateDir == "" {
		return status, errors.New("no realizer")
	}
	tmp, err := os.CreateTemp(a.stateDir, "upnp-status-*.json")
	if err != nil {
		return status, err
	}
	path := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(path)
	ctx, cancel := context.WithTimeout(ctx, upnpWait)
	defer cancel()
	if err = a.status(ctx, path); err != nil {
		return status, err
	}
	raw, err := readFileNoFollow(path, 4<<20)
	if err == nil {
		err = json.Unmarshal(raw, &status)
	}
	if status.Mappings == nil {
		status.Mappings = []generation.UPnPMapping{}
	}
	return status, err
}
