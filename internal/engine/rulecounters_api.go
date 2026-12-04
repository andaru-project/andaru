package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
)

const ruleCountersUnavailable msg.Key = "api.ruleCounters.unavailable"

const (
	ruleCountersPath = "/api/v1/status/rule-counters"
	ruleCountersWait = 20 * time.Second
)

// ruleCountersAPI serves the firewall's counters: each rule's by its ID, each default policy's by its chain, and
// what they blocked and allowed in total.
type ruleCountersAPI struct {
	stateDir string
	// read runs andaru realize rule-counters into file, which the engine created inside stateDir.
	read func(ctx context.Context, file string) error
}

func (a *ruleCountersAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
		return
	}
	counters, err := a.counters(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "rule counters unavailable", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "STATUS_UNAVAILABLE", msg.New(ruleCountersUnavailable))
		return
	}
	writeJSON(w, r, http.StatusOK, counters)
}

// counters asks andaru realize for the totals, through a file of the engine's own in its state directory.
func (a *ruleCountersAPI) counters(ctx context.Context) (generation.Counters, error) {
	var counters generation.Counters
	if a.read == nil || a.stateDir == "" {
		return counters, errors.New("no realizer")
	}
	tmp, err := os.CreateTemp(a.stateDir, "rule-counters-*.json")
	if err != nil {
		return counters, err
	}
	path := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(path)
	ctx, cancel := context.WithTimeout(ctx, ruleCountersWait)
	defer cancel()
	if err = a.read(ctx, path); err != nil {
		return counters, err
	}
	raw, err := readFileNoFollow(path, 4<<20)
	if err != nil {
		return counters, err
	}
	return counters, json.Unmarshal(raw, &counters)
}
