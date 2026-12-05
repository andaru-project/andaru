package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the history's retention.
const (
	retentionKeepInvalid msg.Key = "api.retention.keepInvalid"
	retentionUnavailable msg.Key = "api.retention.unavailable"
)

const retentionPath = "/api/v1/versions/retention"

// historyPruner keeps the settings history to the saved head's keepSavedVersions (#402): it removes the older saved
// versions and the generations applied from them. It keeps the versions of the retained generations (confirmed,
// last-known-good, pending and live) and those saved after the live one, which the review of an apply reads.
type historyPruner struct {
	store interface {
		PruneHistory(ctx context.Context, keep int, protect func(id int64) bool, dryRun bool) (int, map[config.Version]bool, error)
	}
	dir  string
	wake chan struct{}
}

func (p *historyPruner) nudge() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *historyPruner) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		}
		if _, err := p.prune(ctx, 0, false); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "settings history not pruned; retrying after the next save", "error", err)
		}
	}
}

// prune removes what the history keeps no more, keep 0 being the saved head's setting. With dryRun it only counts the
// saved versions it would remove. It removes nothing while an apply is pending, nor before the first apply.
func (p *historyPruner) prune(ctx context.Context, keep int, dryRun bool) (removed int, err error) {
	err = generation.Observe(ctx, p.dir, func(observed generation.Observation) error {
		if observed.Live == nil || observed.Pending != nil && !dryRun {
			return nil
		}
		pointers, generations, err := generation.List(p.dir)
		if err != nil {
			return err
		}
		live, err := strconv.ParseInt(observed.LiveSavedVersion, 10, 64)
		if err != nil {
			return err
		}
		retained := map[int]bool{}
		protected := map[config.Version]bool{}
		for _, id := range []*int{pointers.Confirmed, pointers.LastKnownGood, pointers.Pending, pointers.Live} {
			if id != nil {
				retained[*id] = true
			}
		}
		for _, g := range generations {
			if retained[g.ID] {
				protected[config.Version(g.SavedVersion)] = true
			}
		}
		var held map[config.Version]bool
		removed, held, err = p.store.PruneHistory(ctx, keep, func(id int64) bool {
			return id > live || protected[config.Version(strconv.FormatInt(id, 10))]
		}, dryRun)
		if err != nil || dryRun {
			return err
		}
		// generations are newest first; the newest stays, as generation.Create numbers the next one after it.
		for i, g := range generations {
			if i > 0 && !retained[g.ID] && !held[config.Version(g.SavedVersion)] {
				if err := os.RemoveAll(filepath.Join(p.dir, strconv.Itoa(g.ID))); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return removed, err
}

// ServeHTTP answers GET /api/v1/versions/retention?keepSavedVersions=n with how many saved versions saving that
// setting would remove.
func (p *historyPruner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, r, "GET, HEAD")
		return
	}
	keep, err := strconv.Atoi(r.URL.Query().Get("keepSavedVersions"))
	if err != nil || keep < config.MinKeepSavedVersions || keep > config.MaxKeepSavedVersions || len(r.URL.Query()) != 1 {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(retentionKeepInvalid))
		return
	}
	// Saving the setting is itself a saved version, which takes one of the places kept.
	removes, err := p.prune(r.Context(), keep-1, true)
	if err != nil {
		var fault *config.Fault
		if !errors.As(err, &fault) {
			slog.ErrorContext(r.Context(), "count the saved versions a retention removes", "error", err)
		}
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(retentionUnavailable))
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]int{"removes": removes})
}
