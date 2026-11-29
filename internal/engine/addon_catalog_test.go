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
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
)

// TestAddonCatalogRefresher drives the refresher with a fetch that does what the realize verb does: download from a
// signed test catalog into the cache and leave the result file.
func TestAddonCatalogRefresher(t *testing.T) {
	fixture := filepath.Join("..", "addon", "testdata", "catalog")
	cat, err := addon.LoadCatalog(fixture)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	files := map[string][]byte{}
	publish := func(serial int64) {
		raw, err := addon.BuildCatalogIndex(fixture, cat, serial)
		if err != nil {
			t.Fatal(err)
		}
		manifest, _ := os.ReadFile(filepath.Join(fixture, "tailscale", "manifest.json"))
		files[addon.CatalogIndexFile], files[addon.CatalogSignatureFile] = raw, ed25519.Sign(priv, raw)
		files["tailscale/manifest.json"] = manifest
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	cacheRoot := addon.CatalogCacheDir(stateDir)
	busy := false
	fetches := 0
	source := addon.NewCatalogSource(addon.EmptyCatalog())
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	c := &addonCatalogRefresher{source: source, cacheRoot: cacheRoot, stateDir: stateDir, pub: pub, now: func() time.Time { return now },
		checkIdle: func(string) error {
			if busy {
				return errors.New("busy")
			}
			return nil
		},
		fetch: func(ctx context.Context, held int64) error {
			fetches++
			var res addon.CatalogFetchResult
			var err error
			res.Serial, err = addon.DownloadCatalog(ctx, srv.Client(), srv.URL+"/", pub, cacheRoot, held)
			if err != nil {
				res.Error = err.Error()
			}
			raw, _ := json.Marshal(res)
			os.MkdirAll(cacheRoot, 0o700)
			if wErr := os.WriteFile(filepath.Join(cacheRoot, addon.CatalogFetchResultFile), raw, 0o600); wErr != nil {
				return wErr
			}
			return err
		}}
	do := func(method, path string) (int, addonCatalogStatus, string) {
		rec := httptest.NewRecorder()
		c.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		var st addonCatalogStatus
		json.Unmarshal(rec.Body.Bytes(), &st)
		return rec.Code, st, rec.Body.String()
	}

	if code, _, body := do(http.MethodGet, addonCatalogPath); code != http.StatusOK ||
		body != `{"serial":0,"refreshedAt":null,"checkedAt":null,"error":null,"source":"https://addons.andaru.io/"}`+"\n" {
		t.Fatalf("initial status: %d %s", code, body)
	}

	// Nothing published: the error is reported and the catalog stays empty.
	if code, _, body := do(http.MethodPost, addonCatalogRefreshPath); code != http.StatusBadGateway || !strings.Contains(body, "status 404") {
		t.Fatalf("unpublished: %d %s", code, body)
	}
	if _, st, _ := do(http.MethodGet, addonCatalogPath); st.Error == nil || st.CheckedAt == nil || st.RefreshedAt != nil {
		t.Fatalf("status after failure: %+v", st)
	}

	// A refresh while busy is refused before it downloads.
	publish(100)
	busy = true
	if code, _, _ := do(http.MethodPost, addonCatalogRefreshPath); code != http.StatusConflict || fetches != 1 {
		t.Fatalf("busy refresh: %d after %d fetches", code, fetches)
	}
	// A background refresh downloads but keeps the download until the box is idle.
	if err := c.refresh(context.Background()); !errors.Is(err, errAddonCatalogBusy) {
		t.Fatalf("busy tick: %v", err)
	}
	if len(source.Current().All()) != 0 {
		t.Fatal("catalog swapped while busy")
	}
	busy = false
	if code, st, body := do(http.MethodPost, addonCatalogRefreshPath); code != http.StatusOK || st.Serial != 100 || st.Error != nil {
		t.Fatalf("idle refresh: %d %s", code, body)
	}
	if _, ok := source.Current().BySlug("tailscale"); !ok {
		t.Fatal("catalog not swapped in")
	}
	if got, serial, err := addon.LoadCachedCatalog(cacheRoot, pub); err != nil || serial != 100 || len(got.All()) != 1 {
		t.Fatalf("cache: %d %v", serial, err)
	}

	// An older catalog is refused and the one in use kept.
	publish(50)
	if code, _, body := do(http.MethodPost, addonCatalogRefreshPath); code != http.StatusBadGateway || !strings.Contains(body, "older") {
		t.Fatalf("rollback: %d %s", code, body)
	}
	if _, st, _ := do(http.MethodGet, addonCatalogPath); st.Serial != 100 {
		t.Fatalf("serial after rollback attempt: %d", st.Serial)
	}

	if code, _, _ := do(http.MethodPost, addonCatalogPath); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status: %d", code)
	}
	if code, _, _ := do(http.MethodGet, addonCatalogRefreshPath); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET refresh: %d", code)
	}
}
