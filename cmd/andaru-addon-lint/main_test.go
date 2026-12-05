package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
)

func TestRun(t *testing.T) {
	fixture := filepath.Join("..", "..", "internal", "addon", "testdata", "catalog")
	if code := run([]string{fixture}); code != 0 {
		t.Fatalf("fixture catalog: exit %d", code)
	}
	empty := t.TempDir()
	if code := run([]string{empty}); code != 1 {
		t.Fatalf("empty catalog: exit %d", code)
	}
	if code := run([]string{filepath.Join(empty, "missing")}); code != 1 {
		t.Fatalf("missing dir: exit %d", code)
	}
	bad := filepath.Join(empty, "x")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{empty}); code != 1 {
		t.Fatalf("dir without manifest: exit %d", code)
	}
	if code := run(nil); code != 2 {
		t.Fatalf("no args: exit %d", code)
	}
	if code := run([]string{"-h"}); code != 0 {
		t.Fatalf("-h: exit %d", code)
	}
	if code := run([]string{"-x", fixture}); code != 2 {
		t.Fatalf("unknown flag: exit %d", code)
	}
}

// TestRunRefusesEnglishText: a published catalog writes every user-facing text as an i18n key, so it can be
// translated.
func TestRunRefusesEnglishText(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "tailscale"), os.DirFS(filepath.Join("..", "..", "internal", "addon", "testdata", "catalog", "tailscale"))); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tailscale", "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	english := strings.Replace(string(raw), `{
        "i18n": "properties.hostname.title"
      }`, `"Tailnet hostname"`, 1)
	if english == string(raw) {
		t.Fatal("the fixture's hostname title is not an i18n key")
	}
	if err := os.WriteFile(path, []byte(english), 0o644); err != nil {
		t.Fatal(err)
	}
	// en.json may not hold a key the manifest no longer uses.
	en := filepath.Join(dir, "tailscale", "i18n", "en.json")
	locale, err := os.ReadFile(en)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := strings.Replace(string(locale), `  "properties.hostname.title": "Tailnet hostname",
`, ``, 1)
	if trimmed == string(locale) {
		t.Fatal("en.json holds no hostname title to drop")
	}
	if err := os.WriteFile(en, []byte(trimmed), 0o644); err != nil {
		t.Fatal(err)
	}
	// The catalog loads, so the English text, and nothing else, is what the lint refuses.
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := cat.BySlug("tailscale"); !slices.Equal(m.LiteralTexts(), []string{"Tailnet hostname"}) {
		t.Fatalf("literal texts = %q", m.LiteralTexts())
	}
	if code := run([]string{dir}); code != 1 {
		t.Fatalf("English title: exit %d", code)
	}
}

const bothPlatforms = `{"platform":{"os":"linux","architecture":"amd64"}},{"platform":{"os":"linux","architecture":"arm64","variant":"v8"}}`

// TestRunRegistry runs the CLI with -registry on a copy of the fixture catalog whose image points at a fake
// registry, so the exit code a catalog repository's CI relies on is covered.
func TestRunRegistry(t *testing.T) {
	fixture := filepath.Join("..", "..", "internal", "addon", "testdata", "catalog", "tailscale")
	raw, err := os.ReadFile(filepath.Join(fixture, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := addon.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	index := []byte(`{"schemaVersion":2,"manifests":[` + bothPlatforms + `]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/org/tailscale/manifests/"+m.Runtime.ImageTag {
			http.NotFound(w, r)
			return
		}
		w.Write(index)
	}))
	defer srv.Close()
	registryScheme = "http"
	defer func() { registryScheme = "https" }()

	catalog := func(digest string) string {
		dir := t.TempDir()
		if err := os.CopyFS(filepath.Join(dir, "tailscale"), os.DirFS(fixture)); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "tailscale", "manifest.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		image := regexp.MustCompile(`"image": "[^"]+"`)
		raw = image.ReplaceAll(raw, []byte(`"image": "`+strings.TrimPrefix(srv.URL, "http://")+`/org/tailscale@`+digest+`"`))
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	sum := sha256.Sum256(index)
	if code := run([]string{"-registry", catalog("sha256:" + hex.EncodeToString(sum[:]))}); code != 0 {
		t.Fatalf("matching tag: exit %d", code)
	}
	if code := run([]string{"-registry", catalog("sha256:" + strings.Repeat("0", 64))}); code != 1 {
		t.Fatalf("mismatched tag: exit %d", code)
	}
	good := catalog("sha256:" + hex.EncodeToString(sum[:]))
	if code := run([]string{"-registry", good, "tailscale"}); code != 0 {
		t.Fatalf("named add-on: exit %d", code)
	}
	if code := run([]string{"-registry", good, "nope"}); code != 1 {
		t.Fatalf("unknown add-on: exit %d", code)
	}
	if code := run([]string{good, "tailscale"}); code != 2 {
		t.Fatalf("add-on without -registry: exit %d", code)
	}
}

func TestCheckImageTag(t *testing.T) {
	index := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` + bothPlatforms + `]}`)
	single := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`)
	untyped := []byte(`{"schemaVersion":2,"manifests":[` + bothPlatforms + `]}`)
	amd64Only := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` +
		`{"platform":{"os":"linux","architecture":"amd64"}},{"platform":{"os":"unknown","architecture":"unknown"}}]}`)
	digestOf := func(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			if r.URL.Query().Get("scope") != "repository:org/app:pull,push" || r.URL.Query().Get("service") != "reg" {
				http.Error(w, "bad scope", http.StatusBadRequest)
				return
			}
			if r.URL.Query().Get("account") != "anon" {
				http.Error(w, "realm query lost", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, `{"access_token":"t0k"}`)
		case r.Header.Get("Authorization") != "Bearer t0k":
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token?account=anon",service="reg",scope="repository:org/app:pull,push"`)
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/v2/org/app/manifests/v1.2.3", r.URL.Path == "/v2/org/app/manifests/"+digestOf(index):
			w.Write(index)
		case r.URL.Path == "/v2/org/app/manifests/v1.2.3-single":
			w.Write(single)
		case r.URL.Path == "/v2/org/app/manifests/v1.2.3-untyped":
			w.Write(untyped)
		case r.URL.Path == "/v2/org/app/manifests/v1.2.3-amd64":
			w.Write(amd64Only)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	registryScheme = "http"
	defer func() { registryScheme = "https" }()
	host := strings.TrimPrefix(srv.URL, "http://")

	for _, tc := range []struct {
		name, digest, tag, wantErr string
	}{
		{"tag resolves to pinned index", digestOf(index), "v1.2.3", ""},
		{"tag moved or digest mistyped", digestOf(single), "v1.2.3", "resolves to " + digestOf(index)},
		{"single-platform digest", digestOf(single), "v1.2.3-single", "lists no platform images"},
		{"index with one platform and an attestation", digestOf(amd64Only), "v1.2.3-amd64", "no linux/arm64 image"},
		{"index without mediaType", digestOf(untyped), "v1.2.3-untyped", ""},
		{"digest repeated as tag", digestOf(index), digestOf(index), ""},
		{"unknown tag", digestOf(index), "v9", "404"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &addon.Manifest{Runtime: addon.Runtime{Image: host + "/org/app@" + tc.digest, ImageTag: tc.tag}}
			err := checkImageTag(srv.Client(), m)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("got %v, want %q", err, tc.wantErr)
			}
		})
	}

	basic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="private"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer basic.Close()
	m := &addon.Manifest{Runtime: addon.Runtime{Image: strings.TrimPrefix(basic.URL, "http://") + "/org/app@" + digestOf(index), ImageTag: "v1"}}
	if err := checkImageTag(basic.Client(), m); err == nil || !strings.Contains(err.Error(), "only public images") {
		t.Fatalf("basic auth registry: got %v", err)
	}
}

func TestRunIndex(t *testing.T) {
	fixture := filepath.Join("..", "..", "internal", "addon", "testdata", "catalog")
	out := filepath.Join(t.TempDir(), "catalog.json")
	if code := run([]string{"-index", out, "-serial", "1764400000", fixture}); code != 0 {
		t.Fatalf("index: exit %d", code)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var entries []string
	for _, path := range []string{"tailscale/i18n/en.json", "tailscale/manifest.json"} {
		body, err := os.ReadFile(filepath.Join(fixture, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		entries = append(entries, fmt.Sprintf("    {\n      \"path\": \"%s\",\n      \"size\": %d,\n      \"sha256\": \"%s\"\n    }", path, len(body), hex.EncodeToString(sum[:])))
	}
	want := "{\n  \"formatVersion\": 1,\n  \"serial\": 1764400000,\n  \"files\": [\n" + strings.Join(entries, ",\n") + "\n  ]\n}\n"
	if string(raw) != want {
		t.Fatalf("index:\n%s\nwant:\n%s", raw, want)
	}
	for name, args := range map[string][]string{
		"no serial":     {"-index", out, fixture},
		"zero serial":   {"-index", out, "-serial", "0", fixture},
		"serial alone":  {"-serial", "1", fixture},
		"with registry": {"-index", out, "-serial", "1", "-registry", fixture},
		"with slug":     {"-index", out, "-serial", "1", fixture, "tailscale"},
	} {
		if code := run(args); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if code := run([]string{"-index", out, "-serial", "1", t.TempDir()}); code != 1 {
		t.Fatalf("empty catalog: exit %d", code)
	}
}

// The linter runs the newest Andaru: an entry it cannot run fails the catalog instead of being left out.
func TestRunRejectsEntriesForNewerAndaru(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join("..", "..", "internal", "addon", "testdata", "catalog", "tailscale")
	if err := os.CopyFS(filepath.Join(dir, "tailscale"), os.DirFS(fixture)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tailscale", "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `"manifestVersion": 1`, `"manifestVersion": 2`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{dir}); code != 1 {
		t.Fatalf("entry for a newer Andaru: exit %d", code)
	}
}

// scriptCatalog is the fixture catalog with a render script and its test.
func scriptCatalog(t *testing.T, script, test string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "tailscale"), os.DirFS(filepath.Join("..", "..", "internal", "addon", "testdata", "catalog", "tailscale"))); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tailscale", "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), `"runtime":`, `"scripts": {"render": "scripts/main.star"}, "runtime":`, 1))
	if err := os.MkdirAll(filepath.Join(dir, "tailscale", "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"manifest.json": string(raw), "scripts/main.star": script, "scripts/main_test.star": test} {
		if err := os.WriteFile(filepath.Join(dir, "tailscale", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRunScripts(t *testing.T) {
	const render = "def render(ctx): return {\"files\": {\"a.cfg\": ctx[\"settings\"][\"name\"]}}\n"
	const test = "load(\"main.star\", \"render\")\ndef test_render():\n  if render({\"settings\": {\"name\": \"x\"}}) != {\"files\": {\"a.cfg\": \"x\"}}: fail(\"wrong\")\n"
	good := scriptCatalog(t, render, test)
	if code := run([]string{good}); code != 0 {
		t.Fatalf("lint: exit %d", code)
	}
	if code := run([]string{"test", good}); code != 0 {
		t.Fatalf("test: exit %d", code)
	}
	if code := run([]string{"test", good, "tailscale"}); code != 0 {
		t.Fatalf("test tailscale: exit %d", code)
	}
	if code := run([]string{"test", good, "nope"}); code != 1 {
		t.Fatalf("test of a missing add-on: exit %d", code)
	}
	if code := run([]string{"test", filepath.Join(good, "missing")}); code != 1 {
		t.Fatalf("test of a missing directory: exit %d", code)
	}
	if code := run([]string{"test"}); code != 2 {
		t.Fatalf("test without a directory: exit %d", code)
	}
	if code := run([]string{scriptCatalog(t, "def other(ctx): pass\n", "")}); code != 1 {
		t.Fatal("lint passed a script without render")
	}
	if code := run([]string{"test", scriptCatalog(t, render, strings.Replace(test, `"x"}}:`, `"y"}}:`, 1))}); code != 1 {
		t.Fatal("a failing test passed")
	}
}

// TestRunWarnsUndeclaredSync: a property with no sync is a warning on stderr, never a failure.
func TestRunWarnsUndeclaredSync(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	code := run([]string{filepath.Join("..", "..", "internal", "addon", "testdata", "catalog")})
	os.Stderr = stderr
	w.Close()
	out, _ := io.ReadAll(r)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(string(out), `tailscale: warning: property "hostname" declares no sync`) {
		t.Fatalf("stderr = %s", out)
	}
}

// TestRunTrustAndListSecrets: the lint accepts a trust certificate reference, at the top level and in a list's rows,
// and a secret in a list's rows.
func TestRunTrustAndListSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "tailscale"), os.DirFS(filepath.Join("..", "..", "internal", "addon", "testdata", "catalog", "tailscale"))); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tailscale", "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	added := strings.Replace(string(raw), `"properties": [`, `"properties": [
    { "name": "upstream", "type": "certificate-reference", "format": "trust", "title": { "i18n": "properties.upstream.title" },
      "binding": { "type": "certificate", "name": "upstream", "certEnv": "UPSTREAM_CA" } },
    { "name": "destinations", "type": "object-list", "key": "name", "title": { "i18n": "properties.destinations.title" },
      "binding": { "type": "file", "name": "destinations", "format": "json" },
      "items": [
        { "name": "name", "type": "string", "required": true, "title": { "i18n": "properties.destinations.name.title" } },
        { "name": "ca", "type": "certificate-reference", "format": "trust", "title": { "i18n": "properties.destinations.ca.title" } },
        { "name": "password", "type": "secret-reference", "title": { "i18n": "properties.destinations.password.title" } }
      ] },`, 1)
	if added == string(raw) {
		t.Fatal("the fixture has no properties")
	}
	en := filepath.Join(dir, "tailscale", "i18n", "en.json")
	locale, err := os.ReadFile(en)
	if err != nil {
		t.Fatal(err)
	}
	keys := strings.Replace(string(locale), "{\n", `{
  "properties.destinations.ca.title": "CA",
  "properties.destinations.name.title": "Name",
  "properties.destinations.password.title": "Password",
  "properties.destinations.title": "Destinations",
  "properties.upstream.title": "Upstream CA",
`, 1)
	if os.WriteFile(path, []byte(added), 0o644) != nil || os.WriteFile(en, []byte(keys), 0o644) != nil {
		t.Fatal("write fixture")
	}
	if code := run([]string{dir}); code != 0 {
		t.Fatalf("trust and list secrets: exit %d", code)
	}
}
