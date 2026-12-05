package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
)

type catalogFixture struct {
	t         *testing.T
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	mu        sync.Mutex
	files     map[string][]byte
	srv       *httptest.Server
	fixture   *addon.Catalog
	cacheRoot string
	fetches   int
	swaps     int
	// gate, when set, holds each fetch until it is closed.
	gate chan struct{}
}

// addonFixtureDir is internal/addon's test catalog; root integration runs carry no source tree.
func addonFixtureDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "addon", "testdata", "catalog")
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		t.Skip("no source tree:", err)
	}
	return dir
}

func newCatalogFixture(t *testing.T) (*catalogFixture, *addonCatalogRefresher) {
	fixtureDir := addonFixtureDir(t)
	f := &catalogFixture{t: t, files: map[string][]byte{}}
	f.pub, f.priv, _ = ed25519.GenerateKey(rand.Reader)
	var err error
	if f.fixture, err = addon.LoadCatalog(fixtureDir); err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		body, ok := f.files[strings.TrimPrefix(r.URL.Path, "/")]
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(f.srv.Close)
	stateDir := t.TempDir()
	f.cacheRoot = addon.CatalogCacheDir(stateDir)
	c := &addonCatalogRefresher{source: addon.NewCatalogSource(addon.EmptyCatalog()), cacheRoot: f.cacheRoot, stateDir: stateDir, pub: f.pub,
		now:      func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) },
		lifetime: t.Context(),
		swapped:  func() { f.mu.Lock(); f.swaps++; f.mu.Unlock() },
		// What the realize verb does: download from the signed test catalog and write the result file.
		fetch: func(ctx context.Context, floor, current int64, out string) error {
			f.mu.Lock()
			f.fetches++
			gate := f.gate
			f.mu.Unlock()
			if gate != nil {
				<-gate
			}
			var res addon.CatalogFetchResult
			var err error
			res.Serial, err = addon.DownloadCatalog(ctx, f.srv.Client(), f.srv.URL+"/", f.pub, f.cacheRoot, floor, current)
			if err != nil {
				res.Error = addon.CatalogFetchError(err)
			}
			raw, _ := json.Marshal(res)
			if wErr := os.WriteFile(out, raw, 0o600); wErr != nil {
				return wErr
			}
			return err
		}}
	return f, c
}

func (f *catalogFixture) publish(serial int64) {
	f.t.Helper()
	raw, err := addon.BuildCatalogIndex(addonFixtureDir(f.t), f.fixture, serial)
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[addon.CatalogIndexFile], f.files[addon.CatalogSignatureFile] = raw, ed25519.Sign(f.priv, raw)
	for _, path := range []string{"tailscale/manifest.json", "tailscale/i18n/en.json"} {
		f.files[path], _ = os.ReadFile(filepath.Join(addonFixtureDir(f.t), filepath.FromSlash(path)))
	}
}

// do serves one request; a refresh it starts has finished when do returns.
func do(t *testing.T, c *addonCatalogRefresher, method, path string) (int, addonCatalogStatus, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	if rec.Code == http.StatusAccepted {
		c.asked.Wait() // the refresh runs on the engine's context
	}
	var st addonCatalogStatus
	json.Unmarshal(rec.Body.Bytes(), &st)
	return rec.Code, c.status(), rec.Body.String()
}

func TestAddonCatalogRefresher(t *testing.T) {
	f, c := newCatalogFixture(t)

	if code, _, body := do(t, c, http.MethodGet, addonCatalogPath); code != http.StatusOK ||
		body != `{"serial":0,"checkedAt":null,"error":null,"running":false}`+"\n" {
		t.Fatalf("initial status: %d %s", code, body)
	}

	// Nothing published: the error is reported and the catalog stays empty.
	if code, st, _ := do(t, c, http.MethodPost, addonCatalogRefreshPath); code != http.StatusAccepted || st.Error == nil || st.Error.Key != "addon.catalog.fileStatus" || !strings.Contains(st.Error.Error(), "status 404") || st.CheckedAt == nil {
		t.Fatalf("unpublished: %d %+v", code, st)
	}

	f.publish(100)
	if code, st, _ := do(t, c, http.MethodPost, addonCatalogRefreshPath); code != http.StatusAccepted || st.Serial != 100 || st.Error != nil {
		t.Fatalf("refresh: %d %+v", code, st)
	}
	if _, ok := c.source.Current().BySlug("tailscale"); !ok || f.swaps != 1 {
		t.Fatalf("catalog not swapped in (%d swaps)", f.swaps)
	}
	// The same serial again swaps nothing.
	if _, st, _ := do(t, c, http.MethodPost, addonCatalogRefreshPath); st.Error != nil || f.swaps != 1 {
		t.Fatalf("same serial: %+v, %d swaps", st, f.swaps)
	}

	// An older catalog is refused and the one in use kept.
	f.publish(50)
	if _, st, _ := do(t, c, http.MethodPost, addonCatalogRefreshPath); st.Error == nil || st.Error.Key != "addon.catalog.serialOlder" || !strings.Contains(st.Error.Error(), "older") || st.Serial != 100 {
		t.Fatalf("rollback: %+v", st)
	}

	if code, _, _ := do(t, c, http.MethodPost, addonCatalogPath); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status: %d", code)
	}
	if code, _, _ := do(t, c, http.MethodGet, addonCatalogRefreshPath); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET refresh: %d", code)
	}
}

// A POST while a refresh runs joins it, and the status says running until both are done.
func TestAddonCatalogRefresherJoins(t *testing.T) {
	f, c := newCatalogFixture(t)
	f.publish(100)
	f.gate = make(chan struct{})
	tick := make(chan error)
	go func() { tick <- c.refresh(t.Context()) }()
	for f.fetchCount() == 0 {
		time.Sleep(time.Millisecond)
	}
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, addonCatalogRefreshPath, nil))
	if rec.Code != http.StatusAccepted || !c.status().Running {
		t.Fatalf("joined POST: %d, running %v", rec.Code, c.status().Running)
	}
	// The answer while it runs is not the last check's outcome: its error is gone until this one ends.
	var st addonCatalogStatus
	if json.Unmarshal(rec.Body.Bytes(), &st); !st.Running || st.Error != nil {
		t.Fatalf("answer while running: %s", rec.Body.String())
	}
	close(f.gate)
	if err := <-tick; err != nil {
		t.Fatal(err)
	}
	c.asked.Wait()
	if c.status().Running || f.fetchCount() != 1 || c.status().Serial != 100 {
		t.Fatalf("after: %+v, %d fetches", c.status(), f.fetchCount())
	}
}

// After a refused or lost cache, the high-water serial itself is taken again; only a lower one is refused.
func TestAddonCatalogRefresherFloor(t *testing.T) {
	f, c := newCatalogFixture(t)
	f.publish(100)
	if err := c.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A restart whose cache verification failed starts at serial 0.
	c.serial = 0
	if err := os.RemoveAll(filepath.Join(f.cacheRoot, "100")); err != nil {
		t.Fatal(err)
	}
	f.publish(50)
	if err := c.refresh(t.Context()); err == nil || !strings.Contains(err.Error(), "older than the held 100") {
		t.Fatalf("older catalog after a lost cache: %v", err)
	}
	f.publish(100)
	if err := c.refresh(t.Context()); err != nil || c.serial != 100 {
		t.Fatalf("high-water serial after a lost cache: %v, serial %d", err, c.serial)
	}
}

func TestAddonCatalogRefresherEmptyResult(t *testing.T) {
	_, c := newCatalogFixture(t)
	c.fetch = func(context.Context, int64, int64, string) error { return nil }
	if err := c.refresh(t.Context()); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Fatalf("empty result: %v", err)
	}
}

func (f *catalogFixture) fetchCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.fetches }

// Once loop has stopped, a refresh is refused rather than started after the engine waited for them.
func TestAddonCatalogRefresherClosed(t *testing.T) {
	_, c := newCatalogFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c.loop(ctx)
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, addonCatalogRefreshPath, nil))
	if rec.Code != http.StatusServiceUnavailable || c.status().Running {
		t.Fatalf("refresh after shutdown: %d, running %v", rec.Code, c.status().Running)
	}
}
