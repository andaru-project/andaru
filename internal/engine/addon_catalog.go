package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
)

const (
	addonCatalogPath        = addonsAPIPrefix + "/catalog"
	addonCatalogRefreshPath = addonCatalogPath + "/refresh"

	addonCatalogFirstDelay = 30 * time.Second
	addonCatalogInterval   = 6 * time.Hour
	addonCatalogJitter     = 30 * time.Minute
	// A failed check, or a download waiting for the box to be idle, is tried again sooner than the next check.
	addonCatalogRetry = 15 * time.Minute
	// The verb stops at 600s (runner_linux.go); this bounds a wait on a hung systemd-run.
	addonCatalogFetchTimeout = 11 * time.Minute
)

var errAddonCatalogBusy = errors.New("a network apply is pending or active")

// addonCatalogRefresher keeps the add-on catalog current: `andaru realize addon-catalog-fetch` downloads a newer
// signed catalog into the cache (the engine has no network), and the engine verifies it again and swaps it in only
// while no apply is pending or active.
type addonCatalogRefresher struct {
	source    *addon.CatalogSource
	cacheRoot string
	stateDir  string
	pub       ed25519.PublicKey
	fetch     func(ctx context.Context, held int64) error
	checkIdle func(stateDir string) error
	now       func() time.Time

	run sync.Mutex // one refresh at a time

	mu          sync.Mutex
	serial      int64 // the catalog in use
	pending     int64 // downloaded, waiting for the box to be idle
	refreshedAt time.Time
	checkedAt   time.Time
	lastErr     string
}

type addonCatalogStatus struct {
	Serial      int64      `json:"serial"`
	RefreshedAt *time.Time `json:"refreshedAt"`
	CheckedAt   *time.Time `json:"checkedAt"`
	Error       *string    `json:"error"`
	Source      string     `json:"source"`
}

// loadAddonCatalog loads the cached catalog at startup. A missing key or a cache that fails verification is an
// empty catalog, logged: add-ons are not needed to run the router, and the next refresh replaces it.
func loadAddonCatalog(cacheRoot string) (*addon.Catalog, int64, ed25519.PublicKey) {
	pub, err := addon.ReadCatalogPublicKey()
	if err != nil {
		slog.Error("add-on catalog unavailable", "error", err)
		return addon.EmptyCatalog(), 0, nil
	}
	cat, serial, err := addon.LoadCachedCatalog(cacheRoot, pub)
	if err != nil {
		slog.Error("cached add-on catalog refused; starting with an empty catalog", "error", err)
		return addon.EmptyCatalog(), 0, pub
	}
	return cat, serial, pub
}

// refresh checks for a newer catalog and swaps in a downloaded one if the box is idle. It returns
// errAddonCatalogBusy when a download waits for the box to be idle.
func (c *addonCatalogRefresher) refresh(ctx context.Context) error {
	c.run.Lock()
	defer c.run.Unlock()
	c.mu.Lock()
	held := max(c.serial, c.pending)
	c.mu.Unlock()
	got, err := c.check(ctx, held)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checkedAt = c.now().UTC()
	if err != nil {
		c.lastErr = err.Error()
		return err
	}
	c.lastErr = ""
	c.refreshedAt = c.checkedAt
	if got > 0 {
		c.pending = got
	}
	if c.pending == 0 {
		return nil
	}
	if err := c.checkIdle(c.stateDir); err != nil {
		return errAddonCatalogBusy
	}
	cat, err := addon.ActivateCatalog(c.cacheRoot, c.pub, c.pending)
	if err != nil {
		c.lastErr = err.Error()
		c.pending = 0
		return err
	}
	c.source.Store(cat)
	slog.Info("add-on catalog updated", "serial", c.pending, "previous", c.serial)
	c.serial, c.pending = c.pending, 0
	return nil
}

// check runs the fetch verb and returns the serial it downloaded, or 0 when held is current.
func (c *addonCatalogRefresher) check(ctx context.Context, held int64) (int64, error) {
	if c.pub == nil {
		return 0, errors.New("the image holds no add-on catalog key")
	}
	result := filepath.Join(c.cacheRoot, addon.CatalogFetchResultFile)
	if err := os.Remove(result); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, addonCatalogFetchTimeout)
	defer cancel()
	runErr := c.fetch(ctx, held)
	raw, err := readFileNoFollow(result, 64<<10)
	if err != nil {
		if runErr != nil {
			slog.Warn("add-on catalog fetch failed", "error", runErr)
			return 0, errors.New("the add-on catalog fetch did not run")
		}
		return 0, err
	}
	var out addon.CatalogFetchResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, err
	}
	if out.Error != "" {
		return 0, errors.New(out.Error)
	}
	if runErr != nil {
		return 0, runErr
	}
	return out.Serial, nil
}

// loop refreshes shortly after startup and then every six hours, with jitter so appliances do not ask together.
func (c *addonCatalogRefresher) loop(ctx context.Context) {
	delay := addonCatalogFirstDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = addonCatalogInterval + time.Duration(rand.Int64N(int64(2*addonCatalogJitter))) - addonCatalogJitter
		if err := c.refresh(ctx); err != nil && ctx.Err() == nil {
			if !errors.Is(err, errAddonCatalogBusy) {
				slog.Warn("add-on catalog refresh", "error", err)
			}
			delay = addonCatalogRetry
		}
	}
}

func (c *addonCatalogRefresher) status() addonCatalogStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := addonCatalogStatus{Serial: c.serial, Source: addon.CatalogURL}
	if !c.refreshedAt.IsZero() {
		t := c.refreshedAt
		st.RefreshedAt = &t
	}
	if !c.checkedAt.IsZero() {
		t := c.checkedAt
		st.CheckedAt = &t
	}
	if c.lastErr != "" {
		e := c.lastErr
		st.Error = &e
	}
	return st
}

func (c *addonCatalogRefresher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case addonCatalogPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		writeJSON(w, r, http.StatusOK, c.status())
	case addonCatalogRefreshPath:
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, "POST")
			return
		}
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		// A busy box refuses before downloading; a download that then finds it busy is kept for the next tick.
		if c.checkIdle(c.stateDir) != nil {
			writeError(w, r, http.StatusConflict, "SYSTEM_BUSY", "A network apply is pending or active; finish or confirm it before updating the add-on catalog.")
			return
		}
		switch err := c.refresh(r.Context()); {
		case errors.Is(err, errAddonCatalogBusy):
			writeError(w, r, http.StatusConflict, "SYSTEM_BUSY", "A network apply is pending or active; the downloaded add-on catalog is used once it finishes.")
		case err != nil:
			writeError(w, r, http.StatusBadGateway, "ADDON_CATALOG_FAILED", err.Error())
		default:
			writeJSON(w, r, http.StatusOK, c.status())
		}
	default:
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Resource not found.")
	}
}
