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
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/config"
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

// catalogAt is the catalog a saved version's add-ons use: their pinned manifests over the live catalog.
type catalogAt func(context.Context, config.Version) (*addon.Catalog, error)

// addonCatalogRefresher keeps the live add-on catalog current: `andaru realize addon-catalog-fetch` downloads a newer
// signed catalog into the cache (the engine has no network), and the engine verifies it again and swaps it in only
// while no apply is pending or active. Installed add-ons keep their pinned manifests, so a swap changes only what the
// catalog offers: new add-ons and updates.
type addonCatalogRefresher struct {
	source    *addon.CatalogSource
	cacheRoot string
	stateDir  string
	pub       ed25519.PublicKey
	// fetch runs the verb with the serial held, writing its result into outPath.
	fetch     func(ctx context.Context, held int64, outPath string) error
	checkIdle func() error
	// applies is the applies' lock: no apply prepares while the catalog it would read changes.
	applies sync.Locker
	// swapped runs after each swap, outside the locks: it pins add-ons saved before pins and collects what nothing
	// retained needs.
	swapped func(ctx context.Context)
	// audit records who asked for a refresh, and its outcome.
	audit func(w http.ResponseWriter, r *http.Request) (func(audit.Result), bool)
	// lifetime is the engine's: a refresh asked for over the API outlives the request.
	lifetime context.Context
	now      func() time.Time

	run sync.Mutex // one refresh, and so one fetch verb, at a time

	mu        sync.Mutex
	serial    int64 // the catalog in use
	pending   int64 // downloaded, waiting for the box to be idle
	running   bool
	checkedAt time.Time
	lastErr   string
}

type addonCatalogStatus struct {
	Serial    int64      `json:"serial"`
	CheckedAt *time.Time `json:"checkedAt"`
	Error     *string    `json:"error"`
	Running   bool       `json:"running"`
}

// loadAddonCatalog loads the cached catalog at startup. A missing key or a cache that fails verification is an
// empty catalog, logged: installed add-ons keep their pinned manifests, and the next refresh replaces it.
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
	c.running = true
	// The floor survives a refused or lost cache: high-water lies outside it.
	held := max(c.serial, c.pending, addon.CatalogHighWater(c.cacheRoot))
	c.mu.Unlock()
	got, err := c.check(ctx, held)
	c.mu.Lock()
	c.checkedAt = c.now().UTC()
	c.lastErr = ""
	if err != nil {
		c.lastErr = err.Error()
	} else if got > 0 {
		c.pending = got
	}
	pending := c.pending
	c.running = false
	c.mu.Unlock()
	if err != nil || pending == 0 {
		return err
	}
	if err := c.swap(pending); err != nil {
		return err
	}
	if c.swapped != nil {
		c.swapped(ctx)
	}
	return nil
}

// swap makes the downloaded catalog current, holding the applies' lock so no apply starts between the idle check
// and the swap.
func (c *addonCatalogRefresher) swap(pending int64) error {
	c.applies.Lock()
	defer c.applies.Unlock()
	if c.checkIdle() != nil {
		return errAddonCatalogBusy
	}
	cat, err := addon.ActivateCatalog(c.cacheRoot, c.pub, pending)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.lastErr = err.Error()
		c.pending = 0
		return err
	}
	c.source.Store(cat)
	slog.Info("add-on catalog updated", "serial", pending, "previous", c.serial)
	c.serial, c.pending = pending, 0
	return nil
}

// check runs the fetch verb and returns the serial it downloaded, or 0 when held is current.
func (c *addonCatalogRefresher) check(ctx context.Context, held int64) (int64, error) {
	if c.pub == nil {
		return 0, errors.New("the image holds no add-on catalog key")
	}
	tmp, err := os.CreateTemp(c.stateDir, "addon-catalog-fetch-*.json")
	if err != nil {
		return 0, err
	}
	out := tmp.Name()
	tmp.Close()
	defer os.Remove(out)
	ctx, cancel := context.WithTimeout(ctx, addonCatalogFetchTimeout)
	defer cancel()
	runErr := c.fetch(ctx, held, out)
	raw, err := readFileNoFollow(out, 64<<10)
	var result addon.CatalogFetchResult
	if err == nil && len(raw) > 0 {
		err = json.Unmarshal(raw, &result)
	}
	switch {
	case err == nil && result.Error != "":
		return 0, errors.New(result.Error)
	case runErr != nil:
		slog.Warn("add-on catalog fetch failed", "error", runErr)
		return 0, errors.New("the add-on catalog fetch did not run")
	case err != nil:
		return 0, err
	}
	return result.Serial, nil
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
	st := addonCatalogStatus{Serial: c.serial, Running: c.running}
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

// ServeHTTP serves the two paths api.go routes here.
func (c *addonCatalogRefresher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == addonCatalogPath {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		writeJSON(w, r, http.StatusOK, c.status())
		return
	}
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, "POST")
		return
	}
	if !noQuery(w, r) || !requireNoBody(w, r) {
		return
	}
	if c.checkIdle() != nil {
		writeError(w, r, http.StatusConflict, "SYSTEM_BUSY", "A network apply is pending or active; finish or confirm it before updating the add-on catalog.")
		return
	}
	c.mu.Lock()
	running := c.running
	if !running {
		c.running = true // reported at once; refresh sets it again under the run lock
	}
	c.mu.Unlock()
	// A refresh already running answers this request too.
	if !running {
		finish, ok := c.audit(w, r)
		if !ok {
			c.mu.Lock()
			c.running = false
			c.mu.Unlock()
			return
		}
		go func() {
			result := audit.ResultSuccess
			if err := c.refresh(c.lifetime); err != nil && !errors.Is(err, errAddonCatalogBusy) {
				result = audit.ResultFailure
			}
			finish(result)
		}()
	}
	writeJSON(w, r, http.StatusAccepted, c.status())
}
