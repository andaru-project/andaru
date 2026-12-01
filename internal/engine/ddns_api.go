package engine

import (
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the dynamic DNS API.
const (
	ddnsEntryNotFound     msg.Key = "api.ddns.entryNotFound"
	ddnsRateLimited       msg.Key = "api.ddns.rateLimited"
	ddnsStatusUnavailable msg.Key = "api.ddns.statusUnavailable"
	ddnsUnavailable       msg.Key = "api.ddns.unavailable"
)

const (
	ddnsStatusPath = "/api/v1/status/ddns"
	ddnsAPIPrefix  = "/api/v1/ddns/"
)

var ddnsID = regexp.MustCompile(`^ddn_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// ddnsAPI shows the dynamic DNS entries' state and asks for one's update now.
type ddnsAPI struct {
	ddns   *ddnsCoordinator
	audits *audit.Store
}

func (a *ddnsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !noQuery(w, r) {
		return
	}
	if r.URL.Path == ddnsStatusPath {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		status, err := a.ddns.status(r.Context())
		if err != nil {
			slog.ErrorContext(r.Context(), "dynamic DNS status unavailable", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "STATUS_UNAVAILABLE", msg.New(ddnsStatusUnavailable, "The dynamic DNS status is unavailable; inspect the engine journal."))
			return
		}
		writeJSON(w, r, http.StatusOK, status)
		return
	}
	id, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, ddnsAPIPrefix), "/update")
	if !ok || id == "" || strings.Contains(id, "/") {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
		return
	}
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, "POST")
		return
	}
	if !requireNoBody(w, r) {
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired, "A verified actor is required."))
		return
	}
	// The audit target must be an entry's ID; anything else is no entry.
	if !ddnsID.MatchString(id) {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(ddnsEntryNotFound, "No enabled dynamic DNS entry has this ID."))
		return
	}
	finish, err := beginAudit(r.Context(), a.audits, actor, audit.ActionDDNSUpdate, id)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable, "Security audit storage is unavailable."))
		return
	}
	found, wait, err := a.ddns.updateNow(r.Context(), id)
	switch {
	case err != nil:
		finish(audit.ResultFailure)
		slog.ErrorContext(r.Context(), "ask for a dynamic DNS update", "entry", id, "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "DDNS_UNAVAILABLE", msg.New(ddnsUnavailable, "Dynamic DNS is temporarily unavailable."))
	case !found:
		finish(audit.ResultFailure)
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(ddnsEntryNotFound, "No enabled dynamic DNS entry has this ID."))
	case wait > 0:
		finish(audit.ResultFailure)
		seconds := strconv.Itoa(int(math.Ceil(wait.Seconds())))
		w.Header().Set("Retry-After", seconds)
		writeMessage(w, r, http.StatusTooManyRequests, "RATE_LIMITED", msg.New(ddnsRateLimited, "An update of this entry was asked for in the last 10 seconds. Ask again in "+seconds+" s.").With(map[string]any{"seconds": seconds}))
	default:
		finish(audit.ResultSuccess)
		writeJSON(w, r, http.StatusAccepted, map[string]bool{"ok": true})
	}
}
