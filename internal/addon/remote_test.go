package addon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// testPublisher serves a signed catalog the way the catalog repository's Pages site does.
type testPublisher struct {
	t     *testing.T
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	mu    sync.Mutex
	files map[string][]byte
	srv   *httptest.Server
}

func newTestPublisher(t *testing.T) *testPublisher {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &testPublisher{t: t, priv: priv, pub: pub, files: map[string][]byte{}}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		body, ok := p.files[strings.TrimPrefix(r.URL.Path, "/addons/")]
		p.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *testPublisher) url() string { return p.srv.URL + "/addons/" }

// publish serves the catalog in dir as serial.
func (p *testPublisher) publish(dir string, serial int64) {
	p.t.Helper()
	cat, err := LoadCatalog(dir)
	if err != nil {
		p.t.Fatal(err)
	}
	raw, err := BuildCatalogIndex(dir, cat, serial)
	if err != nil {
		p.t.Fatal(err)
	}
	var idx CatalogIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		p.t.Fatal(err)
	}
	files := map[string][]byte{CatalogIndexFile: raw, CatalogSignatureFile: ed25519.Sign(p.priv, raw)}
	for _, f := range idx.Files {
		body, err := os.ReadFile(filepath.Join(dir, f.Path))
		if err != nil {
			p.t.Fatal(err)
		}
		files[f.Path] = body
	}
	p.mu.Lock()
	p.files = files
	p.mu.Unlock()
}

func (p *testPublisher) set(name string, body []byte) {
	p.mu.Lock()
	p.files[name] = body
	p.mu.Unlock()
}

func (p *testPublisher) resign() {
	p.mu.Lock()
	p.files[CatalogSignatureFile] = ed25519.Sign(p.priv, p.files[CatalogIndexFile])
	p.mu.Unlock()
}

func (p *testPublisher) download(cacheRoot string, held int64) (int64, error) {
	return DownloadCatalog(context.Background(), p.srv.Client(), p.url(), p.pub, cacheRoot, held, held)
}

func fixtureCatalog(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("testdata", "catalog"))); err != nil {
		t.Fatal(err)
	}
	icon := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>`
	if err := os.WriteFile(filepath.Join(dir, "tailscale", IconFile), []byte(icon), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tailscale", ChangelogFile), []byte("# 1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestBuildCatalogIndex(t *testing.T) {
	dir := fixtureCatalog(t)
	cat, err := LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := BuildCatalogIndex(dir, cat, 1764400000)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := parseCatalogIndex(raw)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range idx.Files {
		paths = append(paths, f.Path)
	}
	if got := strings.Join(paths, " "); got != "tailscale/CHANGELOG.md tailscale/i18n/en.json tailscale/icon.svg tailscale/manifest.json" {
		t.Fatalf("paths = %s", got)
	}
	if !strings.HasPrefix(string(raw), "{\n  \"formatVersion\": 1,\n  \"serial\": 1764400000,\n") || !strings.HasSuffix(string(raw), "}\n") {
		t.Fatalf("encoding:\n%s", raw)
	}
}

func TestParseCatalogIndexRejects(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for name, raw := range map[string]string{
		"format":       `{"formatVersion":2,"serial":1,"files":[]}`,
		"serial":       `{"formatVersion":1,"serial":0,"files":[]}`,
		"unknown":      `{"formatVersion":1,"serial":1,"files":[],"x":1}`,
		"traversal":    `{"formatVersion":1,"serial":1,"files":[{"path":"../etc/passwd","size":1,"sha256":"` + hash + `"}]}`,
		"dotdot":       `{"formatVersion":1,"serial":1,"files":[{"path":"a/../manifest.json","size":1,"sha256":"` + hash + `"}]}`,
		"name":         `{"formatVersion":1,"serial":1,"files":[{"path":"a/run.sh","size":1,"sha256":"` + hash + `"}]}`,
		"locale":       `{"formatVersion":1,"serial":1,"files":[{"path":"a/i18n/../x.json","size":1,"sha256":"` + hash + `"}]}`,
		"deep":         `{"formatVersion":1,"serial":1,"files":[{"path":"a/b/manifest.json","size":1,"sha256":"` + hash + `"}]}`,
		"duplicate":    `{"formatVersion":1,"serial":1,"files":[{"path":"a/manifest.json","size":1,"sha256":"` + hash + `"},{"path":"a/manifest.json","size":1,"sha256":"` + hash + `"}]}`,
		"unsorted":     `{"formatVersion":1,"serial":1,"files":[{"path":"b/manifest.json","size":1,"sha256":"` + hash + `"},{"path":"a/manifest.json","size":1,"sha256":"` + hash + `"}]}`,
		"oversized":    `{"formatVersion":1,"serial":1,"files":[{"path":"a/icon.svg","size":65537,"sha256":"` + hash + `"}]}`,
		"hash":         `{"formatVersion":1,"serial":1,"files":[{"path":"a/manifest.json","size":1,"sha256":"` + strings.Repeat("A", 64) + `"}]}`,
		"dupKey":       `{"formatVersion":1,"formatVersion":1,"serial":1,"files":[]}`,
		"i18nSubdir":   `{"formatVersion":1,"serial":1,"files":[{"path":"a/i18n/en/x.json","size":1,"sha256":"` + hash + `"}]}`,
		"scriptDots":   `{"formatVersion":1,"serial":1,"files":[{"path":"a/scripts/../x.star","size":1,"sha256":"` + hash + `"}]}`,
		"scriptSubdir": `{"formatVersion":1,"serial":1,"files":[{"path":"a/scripts/b/x.star","size":1,"sha256":"` + hash + `"}]}`,
		"scriptName":   `{"formatVersion":1,"serial":1,"files":[{"path":"a/scripts/x.py","size":1,"sha256":"` + hash + `"}]}`,
		"dataDot":      `{"formatVersion":1,"serial":1,"files":[{"path":"a/data/.x","size":1,"sha256":"` + hash + `"}]}`,
	} {
		if _, err := parseCatalogIndex([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := `{"formatVersion":1,"serial":1,"files":[{"path":"a/data/conditions.json","size":1,"sha256":"` + hash + `"},{"path":"a/i18n/pt-BR.json","size":1,"sha256":"` + hash + `"},{"path":"a/manifest.json","size":1,"sha256":"` + hash + `"},{"path":"a/scripts/x.star","size":1,"sha256":"` + hash + `"}]}`
	if _, err := parseCatalogIndex([]byte(ok)); err != nil {
		t.Fatalf("valid index: %v", err)
	}
}

func TestDownloadAndActivateCatalog(t *testing.T) {
	p := newTestPublisher(t)
	src := fixtureCatalog(t)
	p.publish(src, 100)
	root := filepath.Join(t.TempDir(), "addon-catalog")

	// Nothing cached yet: an empty catalog.
	if cat, serial, err := LoadCachedCatalog(root, p.pub); err != nil || serial != 0 || len(cat.All()) != 0 {
		t.Fatalf("empty cache: %v %d %v", cat, serial, err)
	}
	serial, err := p.download(root, 0)
	if err != nil || serial != 100 {
		t.Fatalf("download: %d %v", serial, err)
	}
	cat, err := ActivateCatalog(root, p.pub, 100)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := cat.BySlug("tailscale")
	if !ok || len(m.Icon()) == 0 || !strings.HasPrefix(m.changelogPath, filepath.Join(root, "100")) {
		t.Fatalf("activated catalog: %+v", m)
	}
	if cat, serial, err := LoadCachedCatalog(root, p.pub); err != nil || serial != 100 || len(cat.All()) != 1 {
		t.Fatalf("cached: %d %v", serial, err)
	}

	// The same serial again downloads nothing; an older one is refused.
	if serial, err := p.download(root, 100); err != nil || serial != 0 {
		t.Fatalf("equal serial: %d %v", serial, err)
	}
	if _, err := p.download(root, 101); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("older serial: %v", err)
	}

	// Two more serials: the newest and the one before stay.
	for _, s := range []int64{200, 300} {
		p.publish(src, s)
		if got, err := p.download(root, s-100); err != nil || got != s {
			t.Fatalf("download %d: %d %v", s, got, err)
		}
		if _, err := ActivateCatalog(root, p.pub, s); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(root)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if got := strings.Join(names, " "); got != "200 300 current high-water" {
		t.Fatalf("cache holds %s", got)
	}

	// A file changed on disk after the download fails the startup load.
	if err := os.WriteFile(filepath.Join(root, "300", "tailscale", IconFile), []byte("<svg/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadCachedCatalog(root, p.pub); err == nil {
		t.Fatal("tampered cache loaded")
	}
	if err := os.WriteFile(filepath.Join(root, "200", "tailscale", "extra.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ActivateCatalog(root, p.pub, 200); err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatalf("unlisted file: %v", err)
	}
}

func TestDownloadCatalogRejects(t *testing.T) {
	src := fixtureCatalog(t)
	for name, tc := range map[string]struct {
		tamper func(p *testPublisher)
		want   string
	}{
		"bad signature": {func(p *testPublisher) {
			p.set(CatalogSignatureFile, make([]byte, ed25519.SignatureSize))
		}, "signature"},
		"tampered file": {func(p *testPublisher) {
			p.set("tailscale/icon.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="2" height="1"/></svg>`))
		}, "does not match"},
		"oversized file": {func(p *testPublisher) {
			p.set("tailscale/CHANGELOG.md", []byte("# 1.0.0\nmore\n"))
		}, "exceeds"},
		"path traversal": {func(p *testPublisher) {
			p.set(CatalogIndexFile, []byte(strings.Replace(string(p.files[CatalogIndexFile]), "tailscale/icon.svg", "../icon.svg", 1)))
			p.resign()
		}, "not <slug>"},
		"unknown file name": {func(p *testPublisher) {
			p.set(CatalogIndexFile, []byte(strings.Replace(string(p.files[CatalogIndexFile]), "tailscale/icon.svg", "tailscale/icon.png", 1)))
			p.resign()
		}, "not <slug>"},
		"missing file": {func(p *testPublisher) { delete(p.files, "tailscale/manifest.json") }, "status 404"},
		"invalid manifest": {func(p *testPublisher) {
			// Signed and hashed, but LoadCatalog refuses it: nothing is kept.
			body := []byte(`{"manifestVersion":1}`)
			p.set("tailscale/manifest.json", body)
			var parsed CatalogIndex
			json.Unmarshal(p.files[CatalogIndexFile], &parsed)
			for i, f := range parsed.Files {
				if f.Path == "tailscale/manifest.json" {
					parsed.Files[i].Size, parsed.Files[i].SHA256 = int64(len(body)), sha256Hex(body)
				}
			}
			raw, _ := json.MarshalIndent(parsed, "", "  ")
			p.set(CatalogIndexFile, raw)
			p.resign()
		}, "parse"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTestPublisher(t)
			root := filepath.Join(t.TempDir(), "addon-catalog")
			p.publish(src, 50)
			if _, err := p.download(root, 0); err != nil {
				t.Fatal(err)
			}
			if _, err := ActivateCatalog(root, p.pub, 50); err != nil {
				t.Fatal(err)
			}
			p.publish(src, 100)
			tc.tamper(p)
			if _, err := p.download(root, 50); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			// current is untouched and nothing else is left behind.
			if _, serial, err := LoadCachedCatalog(root, p.pub); err != nil || serial != 50 {
				t.Fatalf("current after failure: %d %v", serial, err)
			}
			entries, _ := os.ReadDir(root)
			if len(entries) != 3 { // 50, current, high-water
				t.Fatalf("cache holds %d entries", len(entries))
			}
		})
	}
}

func TestDownloadCatalogTransport(t *testing.T) {
	p := newTestPublisher(t)
	p.publish(fixtureCatalog(t), 1)
	root := t.TempDir()
	if _, err := DownloadCatalog(context.Background(), p.srv.Client(), "http://andaru.invalid/addons/", p.pub, root, 0, 0); err == nil {
		t.Fatal("http base URL accepted")
	}
	other := httptest.NewTLSServer(http.RedirectHandler("https://elsewhere.invalid/addons/catalog.json", http.StatusFound))
	defer other.Close()
	if _, err := DownloadCatalog(context.Background(), other.Client(), other.URL+"/addons/", p.pub, root, 0, 0); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("off-host redirect: %v", err)
	}
	wrong, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := DownloadCatalog(context.Background(), p.srv.Client(), p.url(), wrong, root, 0, 0); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("other key: %v", err)
	}
}

func TestParseCatalogPublicKey(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "image", "files", "usr", "share", "andaru", "addon-catalog.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCatalogPublicKey(raw); err != nil {
		t.Fatalf("shipped key: %v", err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	if got, err := ParseCatalogPublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})); err != nil || !got.Equal(pub) {
		t.Fatalf("generated key: %v", err)
	}
	if _, err := ParseCatalogPublicKey([]byte("nope")); err == nil {
		t.Fatal("garbage accepted")
	}
}

// The guards of the startup load: each turns a cache that verifies otherwise into a refused one.
func TestLoadCachedCatalogGuards(t *testing.T) {
	p := newTestPublisher(t)
	p.publish(fixtureCatalog(t), 100)
	fresh := func(t *testing.T) string {
		root := filepath.Join(t.TempDir(), "addon-catalog")
		if _, err := p.download(root, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := ActivateCatalog(root, p.pub, 100); err != nil {
			t.Fatal(err)
		}
		return root
	}
	for name, tc := range map[string]struct {
		break_ func(t *testing.T, root string)
		want   string
	}{
		"non-regular file": {func(t *testing.T, root string) {
			if err := os.Symlink("manifest.json", filepath.Join(root, "100", "tailscale", "link.json")); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		"listed file missing": {func(t *testing.T, root string) {
			if err := os.Remove(filepath.Join(root, "100", "tailscale", IconFile)); err != nil {
				t.Fatal(err)
			}
		}, "missing"},
		"serial is not the directory's": {func(t *testing.T, root string) {
			if err := os.Rename(filepath.Join(root, "100"), filepath.Join(root, "101")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(root, "current")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("101", filepath.Join(root, "current")); err != nil {
				t.Fatal(err)
			}
		}, "holds serial 100"},
	} {
		t.Run(name, func(t *testing.T) {
			root := fresh(t)
			tc.break_(t, root)
			if _, _, err := LoadCachedCatalog(root, p.pub); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCatalogIndexTotalCap(t *testing.T) {
	hash := strings.Repeat("a", 64)
	var files []string
	for i := range 17 {
		files = append(files, `{"path":"a`+strings.Repeat("a", i)+`/CHANGELOG.md","size":1048576,"sha256":"`+hash+`"}`)
	}
	raw := `{"formatVersion":1,"serial":1,"files":[` + strings.Join(files, ",") + `]}`
	if _, err := parseCatalogIndex([]byte(raw)); err == nil || !strings.Contains(err.Error(), "in total") {
		t.Fatalf("17 MiB catalog: %v", err)
	}
	raw = `{"formatVersion":1,"serial":1,"files":[` + strings.Join(files[:16], ",") + `]}`
	if _, err := parseCatalogIndex([]byte(raw)); err != nil {
		t.Fatalf("16 MiB catalog: %v", err)
	}
}

// A download of a serial an earlier, never activated download left behind replaces it.
func TestDownloadCatalogReplacesLeftover(t *testing.T) {
	p := newTestPublisher(t)
	p.publish(fixtureCatalog(t), 100)
	root := filepath.Join(t.TempDir(), "addon-catalog")
	if err := os.MkdirAll(filepath.Join(root, "100", "stale"), 0o700); err != nil {
		t.Fatal(err)
	}
	if serial, err := p.download(root, 0); err != nil || serial != 100 {
		t.Fatalf("download: %d %v", serial, err)
	}
	if _, err := os.Stat(filepath.Join(root, "100", "stale")); !os.IsNotExist(err) {
		t.Fatalf("leftover kept: %v", err)
	}
	if _, err := ActivateCatalog(root, p.pub, 100); err != nil {
		t.Fatal(err)
	}
}

// The floor survives a cache that is lost: only activation raises it.
func TestCatalogHighWater(t *testing.T) {
	p := newTestPublisher(t)
	src := fixtureCatalog(t)
	root := filepath.Join(t.TempDir(), "addon-catalog")
	if CatalogHighWater(root) != 0 {
		t.Fatal("high water without a catalog")
	}
	for _, s := range []int64{200, 100} {
		p.publish(src, s)
		if _, err := p.download(root, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := ActivateCatalog(root, p.pub, s); err != nil {
			t.Fatal(err)
		}
	}
	if got := CatalogHighWater(root); got != 200 {
		t.Fatalf("high water %d", got)
	}
	if err := os.RemoveAll(filepath.Join(root, "200")); err != nil {
		t.Fatal(err)
	}
	if got := CatalogHighWater(root); got != 200 {
		t.Fatalf("high water after losing the cache: %d", got)
	}
}

// Exactly catalogMaxRedirects redirects are followed.
func TestDownloadCatalogRedirectLimit(t *testing.T) {
	p := newTestPublisher(t)
	p.publish(fixtureCatalog(t), 1)
	hops := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := len(r.URL.RawQuery); n < hops {
			http.Redirect(w, r, r.URL.Path+"?"+strings.Repeat("r", n+1), http.StatusFound)
			return
		}
		p.srv.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	for _, tc := range []struct {
		hops int
		ok   bool
	}{{catalogMaxRedirects, true}, {catalogMaxRedirects + 1, false}} {
		hops = tc.hops
		_, err := DownloadCatalog(context.Background(), srv.Client(), srv.URL+"/addons/", p.pub, t.TempDir(), 0, 0)
		if (err == nil) != tc.ok {
			t.Errorf("%d redirects: %v", tc.hops, err)
		}
	}
}

// An entry for a newer Andaru is left out of the catalog, which still loads, signed and verified; the strict load
// the linter uses refuses it, and any other invalid entry still fails the catalog.
func TestCatalogSkipsEntriesForNewerAndaru(t *testing.T) {
	src := fixtureCatalog(t)
	raw, err := os.ReadFile(filepath.Join(src, "tailscale", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	future := strings.Replace(strings.Replace(string(raw), `"slug": "tailscale"`, `"slug": "future"`, 1), `"manifestVersion": 1`, `"manifestVersion": 2`, 1)
	newerAPI := strings.Replace(strings.Replace(string(raw), `"slug": "tailscale"`, `"slug": "newer-api"`, 1), `">=1.0.0 <2.0.0"`, `">=2.0.0 <3.0.0"`, 1)
	for slug, manifest := range map[string]string{"future": future, "newer-api": newerAPI} {
		if err := os.MkdirAll(filepath.Join(src, slug), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, slug, "manifest.json"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cat, err := LoadCatalog(src)
	if err != nil || len(cat.All()) != 1 {
		t.Fatalf("catalog with entries for a newer Andaru: %v, %d entries", err, len(cat.All()))
	}
	if _, err := LoadCatalogStrict(src); !errors.Is(err, ErrUnsupportedManifestVersion) {
		t.Fatalf("strict load: %v", err)
	}

	// Published by a newer Andaru's linter, whose index lists every entry's files, the catalog downloads, verifies
	// and loads here without the entries this Andaru cannot run.
	p := newTestPublisher(t)
	idx := CatalogIndex{FormatVersion: CatalogFormatVersion, Serial: 100}
	files := map[string][]byte{}
	for _, path := range []string{"future/manifest.json", "newer-api/manifest.json", "tailscale/CHANGELOG.md", "tailscale/i18n/en.json", "tailscale/icon.svg", "tailscale/manifest.json"} {
		body, err := os.ReadFile(filepath.Join(src, path))
		if err != nil {
			t.Fatal(err)
		}
		files[path] = body
		idx.Files = append(idx.Files, CatalogFile{Path: path, Size: int64(len(body)), SHA256: sha256Hex(body)})
	}
	index, _ := json.MarshalIndent(idx, "", "  ")
	files[CatalogIndexFile], files[CatalogSignatureFile] = index, ed25519.Sign(p.priv, index)
	p.mu.Lock()
	p.files = files
	p.mu.Unlock()
	root := filepath.Join(t.TempDir(), "addon-catalog")
	if _, err := p.download(root, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := ActivateCatalog(root, p.pub, 100); err != nil || len(got.All()) != 1 {
		t.Fatalf("activate: %v", err)
	}

	if err := os.WriteFile(filepath.Join(src, "future", "manifest.json"), []byte(`{"manifestVersion": 1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCatalog(src); err == nil {
		t.Fatal("malformed entry skipped")
	}
}
