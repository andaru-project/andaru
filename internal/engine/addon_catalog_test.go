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
	"github.com/andaru-project/andaru/internal/audit"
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
	busy      bool
	fetches   int
	audited   []audit.Result
	swaps     int
}

func newCatalogFixture(t *testing.T) (*catalogFixture, *addonCatalogRefresher) {
	f := &catalogFixture{t: t, files: map[string][]byte{}}
	f.pub, f.priv, _ = ed25519.GenerateKey(rand.Reader)
	var err error
	if f.fixture, err = addon.LoadCatalog(filepath.Join("..", "addon", "testdata", "catalog")); err != nil {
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
		applies:  &sync.Mutex{},
		lifetime: t.Context(),
		checkIdle: func() error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.busy {
				return errors.New("busy")
			}
			return nil
		},
		swapped: func(context.Context) { f.mu.Lock(); f.swaps++; f.mu.Unlock() },
		audit: func(http.ResponseWriter, *http.Request) (func(audit.Result), bool) {
			return func(r audit.Result) { f.mu.Lock(); f.audited = append(f.audited, r); f.mu.Unlock() }, true
		},
		// What the realize verb does: download from the signed test catalog and write the result file.
		fetch: func(ctx context.Context, held int64, out string) error {
			f.mu.Lock()
			f.fetches++
			f.mu.Unlock()
			var res addon.CatalogFetchResult
			var err error
			res.Serial, err = addon.DownloadCatalog(ctx, f.srv.Client(), f.srv.URL+"/", f.pub, f.cacheRoot, held)
			if err != nil {
				res.Error = err.Error()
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
	raw, err := addon.BuildCatalogIndex(filepath.Join("..", "addon", "testdata", "catalog"), f.fixture, serial)
	if err != nil {
		f.t.Fatal(err)
	}
	manifest, _ := os.ReadFile(filepath.Join("..", "addon", "testdata", "catalog", "tailscale", "manifest.json"))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[addon.CatalogIndexFile], f.files[addon.CatalogSignatureFile] = raw, ed25519.Sign(f.priv, raw)
	f.files["tailscale/manifest.json"] = manifest
}

func (f *catalogFixture) setBusy(busy bool) { f.mu.Lock(); f.busy = busy; f.mu.Unlock() }

// do serves one request; a refresh it starts has finished when do returns.
func do(t *testing.T, c *addonCatalogRefresher, method, path string) (int, addonCatalogStatus, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	if rec.Code == http.StatusAccepted {
		// The refresh runs on the engine's context; it takes the run lock before it is done.
		for c.status().Running {
			time.Sleep(time.Millisecond)
		}
		c.run.Lock()
		c.run.Unlock() // the refresh, swap included, is done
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

	// Nothing published: the error is reported, audited as a failure, and the catalog stays empty.
	if code, st, _ := do(t, c, http.MethodPost, addonCatalogRefreshPath); code != http.StatusAccepted || st.Error == nil || !strings.Contains(*st.Error, "status 404") || st.CheckedAt == nil {
		t.Fatalf("unpublished: %d %+v", code, st)
	}

	// A refresh while busy is refused before it downloads.
	f.publish(100)
	f.setBusy(true)
	if code, _, _ := do(t, c, http.MethodPost, addonCatalogRefreshPath); code != http.StatusConflict || f.fetches != 1 {
		t.Fatalf("busy refresh: %d after %d fetches", code, f.fetches)
	}
	// A background refresh downloads but keeps the download until the box is idle.
	if err := c.refresh(t.Context()); !errors.Is(err, errAddonCatalogBusy) {
		t.Fatalf("busy tick: %v", err)
	}
	if len(c.source.Current().All()) != 0 || c.pending != 100 {
		t.Fatalf("catalog swapped while busy, pending %d", c.pending)
	}
	f.setBusy(false)
	if code, st, _ := do(t, c, http.MethodPost, addonCatalogRefreshPath); code != http.StatusAccepted || st.Serial != 100 || st.Error != nil {
		t.Fatalf("idle refresh: %d %+v", code, st)
	}
	if _, ok := c.source.Current().BySlug("tailscale"); !ok || f.swaps != 1 {
		t.Fatalf("catalog not swapped in (%d swaps)", f.swaps)
	}
	if len(f.audited) != 2 || f.audited[0] != audit.ResultFailure || f.audited[1] != audit.ResultSuccess {
		t.Fatalf("audited %v", f.audited)
	}

	// An older catalog is refused and the one in use kept.
	f.publish(50)
	if _, st, _ := do(t, c, http.MethodPost, addonCatalogRefreshPath); st.Error == nil || !strings.Contains(*st.Error, "older") || st.Serial != 100 {
		t.Fatalf("rollback: %+v", st)
	}

	if code, _, _ := do(t, c, http.MethodPost, addonCatalogPath); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status: %d", code)
	}
	if code, _, _ := do(t, c, http.MethodGet, addonCatalogRefreshPath); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET refresh: %d", code)
	}
}

// The rollback floor is the high-water mark, not what a refused or lost cache left in memory.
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
}

// A download that fails activation is dropped, so the next check downloads again instead of retrying it.
func TestAddonCatalogRefresherDropsFailedActivation(t *testing.T) {
	f, c := newCatalogFixture(t)
	f.publish(100)
	f.setBusy(true)
	if err := c.refresh(t.Context()); !errors.Is(err, errAddonCatalogBusy) {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.cacheRoot, "100", "tailscale", "manifest.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.setBusy(false)
	if err := c.swap(c.pending); err == nil {
		t.Fatal("tampered download activated")
	}
	if c.pending != 0 || c.status().Error == nil {
		t.Fatalf("after a failed activation: pending %d, %+v", c.pending, c.status())
	}
	if err := c.refresh(t.Context()); err != nil || c.serial != 100 {
		t.Fatalf("next refresh: %v, serial %d", err, c.serial)
	}
}
