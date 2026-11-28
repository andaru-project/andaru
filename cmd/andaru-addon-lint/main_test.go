package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
)

func TestRun(t *testing.T) {
	shipped := filepath.Join("..", "..", "image", "files", "usr", "share", "andaru", "addons")
	if code := run([]string{shipped}); code != 0 {
		t.Fatalf("shipped catalog: exit %d", code)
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
	if code := run([]string{"-x", shipped}); code != 2 {
		t.Fatalf("unknown flag: exit %d", code)
	}
}

func TestCheckImageTag(t *testing.T) {
	index := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
	single := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`)
	untyped := []byte(`{"schemaVersion":2,"manifests":[]}`)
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
		case r.URL.Path == "/v2/org/app/manifests/v1.2.3":
			w.Write(index)
		case r.URL.Path == "/v2/org/app/manifests/v1.2.3-single":
			w.Write(single)
		case r.URL.Path == "/v2/org/app/manifests/v1.2.3-untyped":
			w.Write(untyped)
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
		{"single-platform digest", digestOf(single), "v1.2.3-single", "single-platform manifest"},
		{"index without mediaType", digestOf(untyped), "v1.2.3-untyped", ""},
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
