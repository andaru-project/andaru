package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the add-on catalog.
const (
	addonCatalogActivateFailed msg.Key = "api.addonCatalog.activateFailed"
	addonCatalogFetchNoResult  msg.Key = "api.addonCatalog.fetchNoResult"
	addonCatalogFetchNotRun    msg.Key = "api.addonCatalog.fetchNotRun"
	addonCatalogKeyMissing     msg.Key = "api.addonCatalog.keyMissing"
	addonCatalogRefreshFailed  msg.Key = "api.addonCatalog.refreshFailed"
	addonCatalogStopping       msg.Key = "api.addonCatalog.stopping"
)

const (
	addonCatalogPath        = addonsAPIPrefix + "/catalog"
	addonCatalogRefreshPath = addonCatalogPath + "/refresh"

	addonCatalogFirstDelay = 30 * time.Second
	addonCatalogInterval   = 6 * time.Hour
	addonCatalogJitter     = 30 * time.Minute
	// A failed check is tried again sooner than the next one.
	addonCatalogRetry = 15 * time.Minute
	// The verb stops at 600s (runner_linux.go); this bounds a wait on a hung systemd-run.
	addonCatalogFetchTimeout = 11 * time.Minute
	// A refresh asked for over the API answers with its outcome once it ends within this, below andaru-web's 180s
	// wait for a response; else with the status while it runs.
	addonCatalogAnswerWait = time.Minute
)

// catalogAt is the catalog a saved version's add-ons use: their pinned manifests over the live catalog.
type catalogAt func(context.Context, config.Version) (*addon.Catalog, error)

// addonCatalogRefresher keeps the live add-on catalog current: `andaru realize addon-catalog-fetch` downloads a newer
// signed catalog into the cache (the engine has no network), and the engine verifies it again and swaps it in.
// Installed add-ons keep their pinned manifests, so a swap changes only what the catalog offers, new add-ons and
// updates, and needs no idle box.
type addonCatalogRefresher struct {
	source    *addon.CatalogSource
	cacheRoot string
	stateDir  string
	pub       ed25519.PublicKey
	// fetch runs the verb with the rollback floor and the serial in use, writing its result into outPath.
	fetch func(ctx context.Context, floor, current int64, outPath string) error
	// swapped runs after each swap: the collector may unstage images the old catalog alone named.
	swapped func()
	// lifetime is the engine's: a refresh asked for over the API outlives the request, and loop waits for it.
	lifetime context.Context
	now      func() time.Time

	run    sync.Mutex // one refresh, and so one fetch verb, at a time
	asked  sync.WaitGroup
	mu     sync.Mutex
	serial int64 // the catalog in use
	// running counts the refreshes running or waiting for the run lock; closed refuses new ones once loop is done.
	running int
	// idle is closed when running drops to 0.
	idle      chan struct{}
	closed    bool
	checkedAt time.Time
	lastErr   *msg.Error
}

type addonCatalogStatus struct {
	Serial    int64      `json:"serial"`
	CheckedAt *time.Time `json:"checkedAt"`
	Error     *msg.Error `json:"error"`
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

// refresh checks for a newer catalog and swaps it in.
func (c *addonCatalogRefresher) refresh(ctx context.Context) error {
	c.mu.Lock()
	c.begin()
	c.mu.Unlock()
	defer c.end()
	c.run.Lock()
	defer c.run.Unlock()
	// The floor is the high-water mark, which survives a refused or lost cache; a catalog of that serial is then
	// taken again, since the one in use is not it.
	c.mu.Lock()
	current := c.serial
	c.mu.Unlock()
	got, err := c.check(ctx, max(current, addon.CatalogHighWater(c.cacheRoot)), current)
	if err == nil && got > 0 {
		err = c.swap(got)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checkedAt = c.now().UTC()
	c.lastErr = nil
	if err != nil {
		c.lastErr = msg.Keep(addonCatalogRefreshFailed, err)
	}
	return err
}

// begin counts a refresh running, under mu; end counts it done.
func (c *addonCatalogRefresher) begin() {
	if c.running == 0 {
		c.idle = make(chan struct{})
	}
	c.running++
}

func (c *addonCatalogRefresher) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running--; c.running == 0 {
		close(c.idle)
	}
}

func (c *addonCatalogRefresher) swap(serial int64) error {
	cat, err := addon.ActivateCatalog(c.cacheRoot, c.pub, serial)
	if err != nil {
		return msg.Wrap(addonCatalogActivateFailed, err)
	}
	c.source.Store(cat)
	c.mu.Lock()
	slog.Info("add-on catalog updated", "serial", serial, "previous", c.serial)
	c.serial = serial
	c.mu.Unlock()
	if c.swapped != nil {
		c.swapped()
	}
	return nil
}

// check runs the fetch verb and returns the serial it downloaded, or 0 when current is the published one.
func (c *addonCatalogRefresher) check(ctx context.Context, floor, current int64) (int64, error) {
	if c.pub == nil {
		return 0, msg.New(addonCatalogKeyMissing)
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
	runErr := c.fetch(ctx, floor, current, out)
	raw, err := readFileNoFollow(out, 64<<10)
	var result addon.CatalogFetchResult
	if err == nil {
		if len(raw) == 0 {
			err = msg.New(addonCatalogFetchNoResult)
		} else {
			err = json.Unmarshal(raw, &result)
		}
	}
	switch {
	case err == nil && result.Error != nil:
		return 0, result.Error
	case runErr != nil:
		slog.Warn("add-on catalog fetch failed", "error", runErr)
		return 0, msg.New(addonCatalogFetchNotRun)
	case err != nil:
		return 0, err
	}
	return result.Serial, nil
}

// loop refreshes shortly after startup and then every six hours, with jitter so appliances do not ask together. It
// returns once the refreshes asked for over the API are done too.
func (c *addonCatalogRefresher) loop(ctx context.Context) {
	defer func() {
		// Under mu, so no request adds to asked once Wait may run.
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.asked.Wait()
	}()
	delay := addonCatalogFirstDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = addonCatalogInterval + time.Duration(rand.Int64N(int64(2*addonCatalogJitter))) - addonCatalogJitter
		if err := c.refresh(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("add-on catalog refresh", "error", err)
			delay = addonCatalogRetry
		}
	}
}

func (c *addonCatalogRefresher) status() addonCatalogStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := addonCatalogStatus{Serial: c.serial, Running: c.running > 0}
	if !c.checkedAt.IsZero() {
		t := c.checkedAt
		st.CheckedAt = &t
	}
	st.Error = c.lastErr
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
	// A refresh running or waiting answers this request too.
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		writeMessage(w, r, http.StatusServiceUnavailable, "ADDON_CATALOG_UNAVAILABLE", msg.New(addonCatalogStopping))
		return
	}
	if c.running == 0 {
		c.begin() // reported at once, until the refresh is done
		c.asked.Add(1)
		go func() {
			defer c.asked.Done()
			defer c.end()
			_ = c.refresh(c.lifetime) // the status holds its outcome
		}()
	}
	idle := c.idle
	c.mu.Unlock()
	// The answer is the refresh's outcome, not the status before it, with the last check's error; a refresh that
	// outlasts the wait or the request goes on, and the status says when it ends.
	wait := time.NewTimer(addonCatalogAnswerWait)
	defer wait.Stop()
	select {
	case <-idle:
		writeJSON(w, r, http.StatusOK, c.status())
	case <-wait.C:
		writeJSON(w, r, http.StatusAccepted, c.status())
	case <-r.Context().Done():
	}
}
