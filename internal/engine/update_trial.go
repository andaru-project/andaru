package engine

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/andaru-project/andaru/internal/update"
)

// changesNothing are the operations that answer a request with a body and change nothing, which a trial leaves alone. Any
// other that is no GET is refused, so that a new one needs no entry anywhere.
var changesNothing = map[string]bool{
	"/api/v1/restores/preview":                         true,
	"/api/v1/config/upgrade/preview":                   true,
	"/api/v1/vpn/wireguard/keypair":                    true,
	"/api/v1/vpn/wireguard/{id}/peers/{peerId}/config": true,
}

// refusedInTrial answers a request that would change something while an update is on trial: the change would be lost, or a
// removed account back, if the box went back to the image before it.
func refusedInTrial(w http.ResponseWriter, r *http.Request, onTrial func() bool) bool {
	if onTrial == nil || !requestChangesState(r.Method) {
		return false
	}
	if route, ok := routeForRequest(r.Method, r.URL.Path); ok && changesNothing[route.Path] || !onTrial() {
		return false
	}
	writeMessage(w, r, http.StatusConflict, "UPDATE_TRIAL", update.ErrTrial)
	return true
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
