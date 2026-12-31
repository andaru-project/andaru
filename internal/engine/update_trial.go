package engine

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

// changesNothing are the operations that answer a request with a body and change nothing, which a trial leaves alone; not one
// that is audited, as the event would be lost. Any
// other that is no GET is refused, so that a new one needs no entry anywhere.
// A session or an API token may also ask for these while an apply is handed to realize (allowedInHandoff).
var changesNothing = map[string]bool{
	"/api/v1/restores/preview":       true,
	"/api/v1/config/upgrade/preview": true,
	"/api/v1/vpn/wireguard/keypair":  true,
}

// refusedInTrial answers a request that would change something while an update is on trial: the change would be lost, or a
// removed account back, if the box went back to the image before it. onTrial says why, or nil.
func refusedInTrial(w http.ResponseWriter, r *http.Request, onTrial func() *msg.Error) bool {
	if onTrial == nil || !requestChangesState(r.Method) {
		return false
	}
	if route, ok := routeForRequest(r.Method, r.URL.Path); ok && changesNothing[route.Path] {
		return false
	}
	refusal := onTrial()
	if refusal == nil {
		return false
	}
	writeMessage(w, r, http.StatusConflict, "UPDATE_TRIAL", refusal)
	return true
}

// updateTrialPath is where the web UI asks whether an update is on trial.
const updateTrialPath = "/api/v1/session/update-trial"

// updateTrial says whether an update is on trial, to any signed-in human: no capability governs it. It is not in the session,
// as a read of that counts as activity, and the web UI asks this again and again.
func (h *webAPI) updateTrial(w http.ResponseWriter, r *http.Request, source string) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r, http.MethodGet)
		return
	}
	if !noQuery(w, r) || !requireNoBody(w, r) {
		return
	}
	if _, _, _, _, _, ok := h.cookiePrincipal(w, r, source); !ok {
		return
	}
	onTrial := false
	if h.coordinator.readTrial != nil {
		var err error
		if onTrial, err = h.coordinator.readTrial(); err != nil {
			slog.ErrorContext(r.Context(), "whether an update is on trial cannot be told", "error", err)
			writeMessage(w, r, http.StatusServiceUnavailable, "UPDATE_UNAVAILABLE", msg.New(updateStatusUnavailable))
			return
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]bool{"onTrial": onTrial})
}

// noteFaults has PID 1 write down each minute what fails on the box, which a later update's trial leaves out: the engine's
// sandbox reaches neither the web interface nor Kea's and Unbound's sockets.
func noteFaults(ctx context.Context, runner realizeRunner) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		if err := runner.Realize(ctx, "update-baseline", 0); err != nil && ctx.Err() == nil {
			slog.Warn("what fails now is not written down for the next update", "error", err)
		}
	}
}
