package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
)

func TestReadAddonBusTokensFileValidation(t *testing.T) {
	// Relative path rejected before touching disk.
	if _, err := readAddonBusTokensFile("relative.json"); err == nil {
		t.Fatal("expected error for relative path")
	}

	// Non-0600 file rejected.
	dir := t.TempDir()
	badMode := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(badMode, []byte(`{"sample":"abc"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readAddonBusTokensFile(badMode); err == nil {
		t.Fatal("expected error for 0644 file")
	}

	// Symlink rejected via O_NOFOLLOW.
	target := filepath.Join(dir, "real.json")
	if err := os.WriteFile(target, []byte(`{"sample":"abc"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readAddonBusTokensFile(link); err == nil {
		t.Fatal("expected error for symlink")
	}

	// Relative path to realizeCommand addon-bus-tokens is a usage error (exit 2).
	var stdout, stderr bytes.Buffer
	code := realizeCommand(context.Background(), []string{"addon-bus-tokens", "rel.json"}, &stdout, &stderr, func(string, string) (realizeVerbs, error) {
		return &fakeVerbs{}, nil
	})
	if code != 2 {
		t.Fatalf("realizeCommand relative path exit = %d, want 2 (stderr: %s)", code, stderr.String())
	}

	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	// Root-only valid & malformed JSON checks in a root-owned 0700 directory.
	rootDir, err := os.MkdirTemp("/var/tmp", "andaru-tok-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rootDir) })
	if err := os.Chmod(rootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(rootDir, "tokens.json")
	if err := os.WriteFile(good, []byte(`{"sample":"0123456789abcdef"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readAddonBusTokensFile(good)
	if err != nil {
		t.Fatalf("readAddonBusTokensFile valid: %v", err)
	}
	if got["sample"] != "0123456789abcdef" {
		t.Fatalf("got %+v", got)
	}
	for name, body := range map[string]string{
		"bad slug":    `{"Bad_Slug":"abc"}`,
		"empty token": `{"sample":""}`,
		"newline":     `{"sample":"a\nb"}`,
		"trailing":    `{"sample":"abc"}{}`,
		"null":        `null`,
		"malformed":   `not-json`,
	} {
		p := filepath.Join(rootDir, name+".json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readAddonBusTokensFile(p); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestWriteAddonLogOutput(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("writeAddonLogOutput requires root-owned state directory")
	}
	stateDir, err := os.MkdirTemp("/var/tmp", "andaru-log-state-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	catDir := t.TempDir()
	slugDir := filepath.Join(catDir, "sample")
	if err := os.MkdirAll(slugDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{
  "manifestVersion": 1, "description": "Test add-on.",
  "requires": [{"name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0"}],
  "id": "org.andaru.sample",
  "slug": "sample",
  "name": "Sample",
  "version": "1.0.0",
  "application": {"name": "Sample", "version": "1.0"},
  "permissions": [{"name": "logs", "title": "Logs"}],
  "runtime": {"image": "ghcr.io/example/sample@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1.0", "network": "host"},
  "storage": [{"name": "logs", "purpose": "state", "mountPath": "/var/log/sample"}],
  "logs": [{"name": "appfile", "title": "File", "permission": "logs", "source": {"type": "file", "storage": "logs", "path": "app.log"}}]
}`
	if err := os.WriteFile(filepath.Join(slugDir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	logDir := filepath.Join(root+addon.Home("sample"), "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "app.log"), []byte("a\nb\nc\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	loadSample := func() (*addon.Manifest, error) {
		cat, err := addon.LoadCatalog(catDir)
		if err != nil {
			return nil, err
		}
		m, _ := cat.BySlug("sample")
		return m, nil
	}
	outPath := filepath.Join(stateDir, "out.json")
	if err := os.WriteFile(outPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeAddonLogOutput(loadSample, root, stateDir, "sample", "appfile", 2, outPath); err != nil {
		t.Fatalf("writeAddonLogOutput: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Lines     []string `json:"lines"`
		Truncated bool     `json:"truncated"`
	}
	if err := json.Unmarshal(raw, &got); err != nil || !slices.Equal(got.Lines, []string{"b", "c"}) || !got.Truncated {
		t.Fatalf("got %+v (err=%v)", got, err)
	}

	// Output path outside stateDir is rejected.
	outside := filepath.Join(t.TempDir(), "escape.json")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeAddonLogOutput(loadSample, root, stateDir, "sample", "appfile", 2, outside); err == nil {
		t.Fatal("expected rejection for output path outside stateDir")
	}
}

// cert-sync reads its staged payload strictly and removes it, since it holds private keys.
func TestReadCertSyncFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs a root-owned staging directory")
	}
	dir, err := os.MkdirTemp("/var/tmp", "andaru-certsync-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(dir, "cert-sync-1.json")
	write := func(body string) {
		if err := os.WriteFile(staged, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"web":{"cert":"C","key":"K"},"addons":{"proxy":{"web.pem":"P"}}}`)
	got, err := readCertSyncFile(staged)
	if err != nil || got.Web.Key != "K" || got.Addons["proxy"]["web.pem"] != "P" {
		t.Fatalf("read = %+v, %v", got, err)
	}
	if _, err := os.Stat(staged); err == nil {
		t.Fatal("staged payload kept")
	}
	for _, body := range []string{`{"web":null,"addons":{"proxy":{"../x.crt":"P"}}}`, `{"web":null,"extra":1}`} {
		write(body)
		if _, err := readCertSyncFile(staged); err == nil {
			t.Fatalf("accepted %s", body)
		}
		if _, err := os.Stat(staged); err == nil {
			t.Fatal("refused payload kept")
		}
	}
	var stdout, stderr bytes.Buffer
	write(`{"web":null,"addons":{}}`)
	verbs := &fakeVerbs{}
	if code := realizeCommand(context.Background(), []string{"cert-sync", staged}, &stdout, &stderr, func(string, string) (realizeVerbs, error) { return verbs, nil }); code != 0 || len(verbs.calls) != 1 || verbs.calls[0] != "cert-sync 0" {
		t.Fatalf("cert-sync = %d %q %s", code, verbs.calls, stderr.String())
	}
}

func TestAddonCatalogFetchUsage(t *testing.T) {
	for _, held := range []string{"-1", "01", "x", "9223372036854775808", ""} {
		var stdout, stderr bytes.Buffer
		args := []string{"addon-catalog-fetch", held, "0", "/var/lib/andaru/engine/addon-catalog-fetch-1.json"}
		if held == "" {
			args = args[:1]
		}
		if code := realizeCommand(context.Background(), args, &stdout, &stderr, func(string, string) (realizeVerbs, error) { return &fakeVerbs{}, nil }); code != 2 {
			t.Errorf("held %q: exit %d", held, code)
		}
	}
}

func TestAddonVerbsUsage(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"addon-stage", "tailscale"},
		{"addon-stage", "tailscale", "nope"},
		{"addon-stage", "../x", digest},
		{"addon-unstage", "tailscale"},
		{"addon-unstage", "../x", "user", "ghcr.io/x/y@sha256:" + digest},
		{"addon-unstage", "tailscale", "elsewhere", "ghcr.io/x/y@sha256:" + digest},
		{"addon-log", "tailscale", "app", "10", "/var/lib/andaru/engine/out.json"},
		{"addon-log", "tailscale", "app", "10", "/var/lib/andaru/engine/out.json", "nope"},
		{"addon-catalog-fetch", "1", "1", "relative.json"},
		{"addon-catalog-fetch", "1", "01", "/var/lib/andaru/engine/addon-catalog-fetch-1.json"},
	} {
		var stdout, stderr bytes.Buffer
		if code := realizeCommand(context.Background(), args, &stdout, &stderr, func(string, string) (realizeVerbs, error) { return &fakeVerbs{}, nil }); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

// addon-event reads the engine's staged event strictly, removes it, and hands it to the realizer.
func TestAddonEventVerb(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs a root-owned staging directory")
	}
	dir, err := os.MkdirTemp("/var/tmp", "andaru-addon-event-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(dir, "addon-event-1.json")
	if err := os.WriteFile(staged, []byte(`{"slug":"proxy","filter":"config/+","topic":"config/head","event":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	verbs := &fakeVerbs{}
	if code := realizeCommand(context.Background(), []string{"addon-event", staged}, &stdout, &stderr, func(string, string) (realizeVerbs, error) { return verbs, nil }); code != 0 || len(verbs.calls) != 1 || verbs.calls[0] != "addon-event proxy config/head" {
		t.Fatalf("addon-event = %d %q %s", code, verbs.calls, stderr.String())
	}
	if _, err := os.Stat(staged); err == nil {
		t.Fatal("staged event kept")
	}
	other := filepath.Join(dir, "cert-sync-1.json")
	if err := os.WriteFile(other, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAddonEventFile(other); err == nil {
		t.Fatal("read a file not named addon-event-*.json")
	}
}
