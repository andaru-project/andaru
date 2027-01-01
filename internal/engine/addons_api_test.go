package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

type fakeSnapshotStore struct {
	raw []byte
	err error
	// pinned is the installed add-ons' catalog; nil is the live one.
	pinned *addon.Catalog
}

func (f fakeSnapshotStore) AddonCatalogAt(context.Context, config.Version) (*addon.Catalog, error) {
	return f.pinned, nil
}

// staticCatalog is a catalogAt that answers cat for every version.
func staticCatalog(cat *addon.Catalog) catalogAt {
	return func(context.Context, config.Version) (*addon.Catalog, error) { return cat, nil }
}

func (f fakeSnapshotStore) Snapshot(context.Context) (config.SnapshotView, error) {
	if f.err != nil {
		return config.SnapshotView{}, f.err
	}
	return config.SnapshotView{SavedVersion: "1", Value: f.raw}, nil
}

type fakeAddonRunner struct {
	calls []string
	err   error
}

func (f *fakeAddonRunner) Arm(context.Context, int, int) error { return nil }
func (f *fakeAddonRunner) Disarm(context.Context, int)         {}
func (f *fakeAddonRunner) Realize(_ context.Context, verb string, id int, extra ...string) error {
	f.calls = append(f.calls, verb+" "+strings.Join(extra, " "))
	return f.err
}

const testAPIAddonDigest = "ghcr.io/example/sample@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testAPIAddonCatalog(t *testing.T) *addon.Catalog {
	t.Helper()
	return testAPIAddonCatalogWith(t, nil)
}

// testAPIAddonCatalogWith also writes files (name to content) next to the sample manifest.
func testAPIAddonCatalogWith(t *testing.T, files map[string]string) *addon.Catalog {
	t.Helper()
	return testAPIAddonCatalogImage(t, testAPIAddonDigest, files)
}

// testAPIAddonCatalogImage is testAPIAddonCatalogWith with the sample's image digest replaced.
func testAPIAddonCatalogImage(t *testing.T, image string, files map[string]string) *addon.Catalog {
	t.Helper()
	dir := t.TempDir()
	slugDir := filepath.Join(dir, "sample")
	if err := os.MkdirAll(slugDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{
  "manifestVersion": 1,
  "requires": [{"name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0"}],
  "id": "org.andaru.sample",
  "slug": "sample",
  "name": "Sample Add-on",
  "description": "Sample description",
  "version": "1.2.3",
  "application": {"name": "Sample", "version": "1.2.3"},
  "permissions": [
    {"name": "view", "title": "View"},
    {"name": "logs", "title": "Logs"}
  ],
  "runtime": {
    "image": "` + image + `", "imageTag": "v1.2.3",
    "network": "host",
    "profile": "unprivileged"
  },
  "storage": [
    {"name": "logs", "purpose": "logs", "mountPath": "/var/log/sample", "backup": false}
  ],
  "endpoints": [
    {"name": "ui", "protocol": "https", "port": 8080, "exposure": "managed"}
  ],
  "webui": {
    "title": "Sample UI",
    "permission": "view",
    "endpoint": "ui",
    "hostnameSetting": "/uiHost",
    "path": "/app"
  },
  "bus": {
    "publish": [{"topic": "notification/addon.sample", "title": "Alerts"}],
    "subscribe": [{"topic": "certificate/renewed", "title": "Certificate renewals"}]
  },
  "logs": [
    {"name": "runtime", "title": "Runtime", "permission": "logs", "source": {"type": "runtime"}},
    {"name": "appfile", "title": "File", "permission": "logs", "source": {"type": "file", "storage": "logs", "path": "app.log"}}
  ],
  "properties": [
    {"name": "uiHost", "type": "string", "format": "hostname", "title": "WebUI host", "deprecated": {"replacement": "Use the add-on's own address."}}
  ]
}`
	if err := os.WriteFile(filepath.Join(slugDir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(slugDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func withActor(r *http.Request, caps ...authz.Capability) *http.Request {
	const id = "00000000-0000-4000-8000-000000000001"
	actor := requestActor{
		Actor:        authz.Actor{Kind: authz.ActorAccount, ID: id},
		AccountID:    id,
		Source:       "127.0.0.1",
		Capabilities: caps,
	}
	return r.WithContext(context.WithValue(r.Context(), authenticatedActorKey{}, actor))
}

func TestAddonsAPICapabilityGatingWebUIOriginAndLogs(t *testing.T) {
	root := t.TempDir()
	stateDir := t.TempDir()
	cat := testAPIAddonCatalog(t)
	runner := &fakeAddonRunner{}

	savedJSON := []byte(`{"schemaVersion":5,"addons":[{"id":"org.andaru.sample","enabled":true,"settings":{"uiHost":"admin.corp"},"busGrants":{"publish":{"notification/addon.sample":"granted"}}}]}`)
	store := fakeSnapshotStore{raw: savedJSON}

	// Seed staged state and live generation.
	stagedBytes, _ := json.Marshal(addon.StagedState{
		Images: map[string]addon.StagedImage{
			addon.StagedKey("sample", "user", testAPIAddonDigest): {Digest: testAPIAddonDigest, Slug: "sample", StagedAt: time.Now().UTC()},
		},
	})
	if err := os.WriteFile(filepath.Join(stateDir, addon.StagedStateFile), stagedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	seedLiveGeneration(t, stateDir, 1, "1", "sample")

	// Seed file log + symlink escape attempt.
	logDir := filepath.Join(root+addon.Home("sample"), "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "app.log"), []byte("line1\nline2\nline3\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	api := newAddonsAPI(addon.NewCatalogSource(cat), store, stateDir, root, []string{"https://fw.lan", "https://admin.corp:8443"}, runner, nil)
	api.readUnit = func(context.Context, string) (string, string, error) { return "active", "running", nil }
	api.readJournal = func(_ context.Context, _ string, lines int, cursor string) ([]string, string, bool, error) {
		return []string{"j1", "j2"}, "s=abc;i=1", false, nil
	}

	// 1. addons.read ONLY: saved settings MUST be omitted, unreviewedBusCount=1 (certificate/renewed unreviewed), WebUI suppressed because uiHost matches second origin admin.corp!
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample", nil), authz.AddonsRead))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET detail status = %d: %s", rec.Code, rec.Body.String())
	}
	var detail addonDetailResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Saved != nil || detail.Deprecations != nil {
		t.Fatalf("saved config leaked to addons.read-only caller: %+v %+v", detail.Saved, detail.Deprecations)
	}
	if !detail.Installed || detail.UnreviewedBusCount != 1 {
		t.Fatalf("installed=%v unreviewed=%d", detail.Installed, detail.UnreviewedBusCount)
	}
	if detail.Runtime.ActiveState != "active" || detail.Runtime.Health != "running" {
		t.Fatalf("runtime = %+v", detail.Runtime)
	}
	if detail.WebUI == nil || !detail.WebUI.OriginConflict || detail.WebUI.URL != "" {
		t.Fatalf("expected multi-origin conflict suppression for admin.corp, got %+v", detail.WebUI)
	}
	if c := detail.WebUI.Conflict; c == nil || c.Key != addonsWebUIManagementHost {
		t.Fatalf("conflict = %+v, want the management host key", c)
	}

	// 1b. GET /api/v1/addons list endpoint respects capability gating.
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons", nil), authz.AddonsRead))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/addons = %d: %s", rec.Code, rec.Body.String())
	}
	var listResp addonListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil || len(listResp.Items) != 1 || listResp.Items[0].Saved != nil {
		t.Fatalf("listResp = %+v, err=%v", listResp, err)
	}

	// 1c. Authority injection / alternate IPv4 WebUI hostname is suppressed.
	for _, evilHost := range []string{"x@admin.corp", "0xc0a80101", "3232235777", "0177.0.0.1"} {
		api.store = fakeSnapshotStore{raw: []byte(`{"schemaVersion":5,"addons":[{"id":"org.andaru.sample","enabled":true,"settings":{"uiHost":"` + evilHost + `"}}]}`)}
		rec = httptest.NewRecorder()
		api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample", nil), authz.AddonsRead))
		var evilDetail addonDetailResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &evilDetail); err != nil {
			t.Fatal(err)
		}
		if evilDetail.WebUI == nil || !evilDetail.WebUI.OriginConflict || evilDetail.WebUI.URL != "" {
			t.Fatalf("host %q was not suppressed: %+v", evilHost, evilDetail.WebUI)
		}
		if c := evilDetail.WebUI.Conflict; c == nil ||
			(c.Key != addonsWebUIHostnameInvalid && c.Key != addonsWebUIManagementHost && c.Key != addonsWebUIURLInvalid) {
			t.Fatalf("host %q: conflict = %+v, want a keyed reason", evilHost, c)
		}
	}

	// 2. With distinct WebUI hostname and configuration.read: saved IS included and WebUI URL is populated.
	api.store = fakeSnapshotStore{raw: []byte(`{"schemaVersion":5,"addons":[{"id":"org.andaru.sample","enabled":true,"settings":{"uiHost":"sample.lan"}}]}`)}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample", nil), authz.AddonsRead, authz.ConfigurationRead))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET detail with config.read status = %d", rec.Code)
	}
	detail = addonDetailResponse{}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Saved == nil || detail.Saved.Settings["uiHost"] != "sample.lan" {
		t.Fatalf("expected saved config for configuration.read caller, got %+v", detail.Saved)
	}
	if d := detail.Deprecations; len(d) != 1 || d[0].Path != "/uiHost" || d[0].Replacement.Literal != "Use the add-on's own address." {
		t.Fatalf("deprecations = %+v", d)
	}
	if detail.WebUI == nil || detail.WebUI.OriginConflict || detail.WebUI.Conflict != nil || detail.WebUI.URL != "https://sample.lan:8080/app" {
		t.Fatalf("unexpected WebUI view: %+v", detail.WebUI)
	}

	// 3. Lifecycle control: refused in safe mode (409 SAFE_MODE_ACTIVE), succeeds when safe mode off.
	if err := os.MkdirAll(filepath.Join(root, "run", "andaru-boot"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+generation.AddonsHeldFile, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodPost, "/api/v1/addons/sample/restart", nil), authz.AddonsManage))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "SAFE_MODE_ACTIVE") {
		t.Fatalf("expected 409 SAFE_MODE_ACTIVE, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = os.Remove(root + generation.AddonsHeldFile)
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodPost, "/api/v1/addons/sample/restart", nil), authz.AddonsManage))
	if rec.Code != http.StatusOK {
		t.Fatalf("restart status = %d: %s", rec.Code, rec.Body.String())
	}
	if !slices.Contains(runner.calls, "addon-ctl restart sample") {
		t.Fatalf("runner calls = %v", runner.calls)
	}

	// 4. DELETE /stage fails closed on snapshot errors AND refuses while saved head or generation references the image.
	api.store = fakeSnapshotStore{err: config.ErrUpgradePending}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodDelete, "/api/v1/addons/sample/stage", nil), authz.AddonsManage))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ADDON_IMAGE_IN_USE") {
		t.Fatalf("expected fail-closed 409 on ErrUpgradePending, got %d: %s", rec.Code, rec.Body.String())
	}
	api.store = fakeSnapshotStore{raw: []byte(`{"schemaVersion":5,"addons":[{"id":"org.andaru.sample","enabled":true,"settings":{"uiHost":"sample.lan"}}]}`)}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodDelete, "/api/v1/addons/sample/stage", nil), authz.AddonsManage))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ADDON_IMAGE_IN_USE") {
		t.Fatalf("expected 409 ADDON_IMAGE_IN_USE, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Runtime logs & file logs (bounded tail + invalid params).
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample/logs/runtime?lines=50", nil), authz.AddonsRead))
	if rec.Code != http.StatusOK {
		t.Fatalf("runtime logs status = %d: %s", rec.Code, rec.Body.String())
	}
	var logsResp addonLogsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &logsResp); err != nil || len(logsResp.Lines) != 2 || logsResp.Cursor != "s=abc;i=1" {
		t.Fatalf("runtime logs = %+v, err=%v", logsResp, err)
	}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample/logs/appfile?lines=2", nil), authz.AddonsRead))
	if rec.Code != http.StatusOK {
		t.Fatalf("file logs status = %d: %s", rec.Code, rec.Body.String())
	}
	logsResp = addonLogsResponse{}
	if err := json.Unmarshal(rec.Body.Bytes(), &logsResp); err != nil || !slices.Equal(logsResp.Lines, []string{"line2", "line3"}) || !logsResp.Truncated {
		t.Fatalf("file logs = %+v, err=%v", logsResp, err)
	}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample/logs/runtime?cursor=--evil", nil), authz.AddonsRead))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid cursor, got %d", rec.Code)
	}

	// 6. Symlink escape, intra-root symlink, and FIFO are all rejected with 503 LOGS_UNAVAILABLE (never hanging).
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(logDir, "app.log"))
	if err := os.Symlink(outside, filepath.Join(logDir, "app.log")); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample/logs/appfile", nil), authz.AddonsRead))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "LOGS_UNAVAILABLE") {
		t.Fatalf("external symlink expected 503 LOGS_UNAVAILABLE, got %d: %s", rec.Code, rec.Body.String())
	}

	// Intra-root symlink must also be rejected by RESOLVE_NO_SYMLINKS / O_NOFOLLOW.
	if err := os.WriteFile(filepath.Join(logDir, "other.log"), []byte("OTHER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(logDir, "app.log"))
	if err := os.Symlink("other.log", filepath.Join(logDir, "app.log")); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample/logs/appfile", nil), authz.AddonsRead))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "LOGS_UNAVAILABLE") {
		t.Fatalf("intra-root symlink expected 503 LOGS_UNAVAILABLE, got %d: %s", rec.Code, rec.Body.String())
	}

	// FIFO must fail immediately without blocking.
	_ = os.Remove(filepath.Join(logDir, "app.log"))
	if err := syscall.Mkfifo(filepath.Join(logDir, "app.log"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample/logs/appfile", nil), authz.AddonsRead))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "LOGS_UNAVAILABLE") {
		t.Fatalf("FIFO expected 503 LOGS_UNAVAILABLE, got %d: %s", rec.Code, rec.Body.String())
	}
}

type blockingAddonRunner struct {
	started chan struct{}
	unblock chan struct{}
}

func (b *blockingAddonRunner) Arm(context.Context, int, int) error { return nil }
func (b *blockingAddonRunner) Disarm(context.Context, int)         {}
func (b *blockingAddonRunner) Realize(_ context.Context, _ string, _ int, _ ...string) error {
	close(b.started)
	<-b.unblock
	return nil
}

func TestAddonsAPIAsyncStageAndConcurrentConflict(t *testing.T) {
	cat := testAPIAddonCatalog(t)
	runner := &blockingAddonRunner{started: make(chan struct{}), unblock: make(chan struct{})}
	api := newAddonsAPI(addon.NewCatalogSource(cat), fakeSnapshotStore{raw: []byte(`{"schemaVersion":5}`)}, t.TempDir(), t.TempDir(), nil, runner, nil)

	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodPost, "/api/v1/addons/sample/stage", nil), authz.AddonsManage))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /stage = %d: %s", rec.Code, rec.Body.String())
	}
	var st addonStagedView
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || !st.Staging {
		t.Fatalf("expected staging=true, got %+v (%v)", st, err)
	}
	<-runner.started

	rec2 := httptest.NewRecorder()
	api.ServeHTTP(rec2, withActor(httptest.NewRequest(http.MethodPost, "/api/v1/addons/sample/stage", nil), authz.AddonsManage))
	if rec2.Code != http.StatusConflict || !strings.Contains(rec2.Body.String(), "STAGE_IN_PROGRESS") {
		t.Fatalf("concurrent POST /stage = %d: %s", rec2.Code, rec2.Body.String())
	}
	close(runner.unblock)
}

func TestParseJournalOutputBoundsTailAndUTF8(t *testing.T) {
	// Exact-limit write to tailBuffer must NOT mark truncated or drop the first line.
	var exact tailBuffer
	exact.limit = 11
	_, _ = exact.Write([]byte("line1\nline2"))
	if exact.Truncated() || string(exact.Bytes()) != "line1\nline2" {
		t.Fatalf("exact-limit tailBuffer truncated=%v bytes=%q", exact.Truncated(), exact.Bytes())
	}

	// Edge case that previously panicked: raw length > limit before TrimRight, < limit after TrimRight.
	trailingNewlines := append([]byte(strings.Repeat("a", maxAddonLogBytes-1)), '\n', '\n')
	lines, cursor, truncated := parseJournalOutput(trailingNewlines, false, maxAddonLogBytes)
	if len(lines) != 1 || cursor != "" || truncated {
		t.Fatalf("unexpected trailing-newline result: lines=%d cursor=%q truncated=%v", len(lines), cursor, truncated)
	}

	// Oversized multi-byte UTF-8 output preserves newest lines, valid UTF-8, and trailing cursor.
	var tb tailBuffer
	tb.limit = 128
	_, _ = tb.Write([]byte(strings.Repeat("é", 100) + "\nnewest-line\n-- cursor: s=999\n"))
	lines, cursor, truncated = parseJournalOutput(tb.Bytes(), tb.Truncated(), 64)
	if !truncated || cursor != "s=999" || !slices.Contains(lines, "newest-line") {
		t.Fatalf("oversized journal parse: lines=%v cursor=%q truncated=%v", lines, cursor, truncated)
	}
	for _, line := range lines {
		if !utf8.ValidString(line) {
			t.Fatalf("invalid UTF-8 in journal line: %q", line)
		}
	}
	// Cutoff landing immediately after '\n' keeps the complete first retained line.
	lines, cursor, truncated = parseJournalOutput([]byte("old\nkept1\nkept2"), false, len("kept1\nkept2"))
	if !truncated || cursor != "" || !slices.Equal(lines, []string{"kept1", "kept2"}) {
		t.Fatalf("line-boundary cutoff dropped first line: lines=%v truncated=%v", lines, truncated)
	}
}

func TestManagementOriginsRejectsEmptyAndNoncanonicalHostnames(t *testing.T) {
	for _, bad := range []string{"https://:8443", "https://127.1", "https://0xc0a80101", "https://3232235777"} {
		if _, _, err := managementOrigins([]string{bad}); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	for _, good := range []string{"https://fw.lan", "https://192.168.1.1:8443", "https://[::1]:8443"} {
		if _, _, err := managementOrigins([]string{good}); err != nil {
			t.Fatalf("expected %q to be accepted: %v", good, err)
		}
	}
}

func TestAddonsAPIBeginAndFinishAuditCommitsEvent(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("audit store requires root")
	}
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	audits, err := audit.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer audits.Close()

	root := t.TempDir()
	seedLiveGeneration(t, stateDir, 1, "1", "sample")

	cat := testAPIAddonCatalog(t)
	runner := &fakeAddonRunner{}
	coord := &securityCoordinator{audits: audits}
	api := newAddonsAPI(addon.NewCatalogSource(cat), fakeSnapshotStore{raw: []byte(`{"schemaVersion":5}`)}, stateDir, root, nil, runner, coord)
	api.readUnit = func(context.Context, string) (string, string, error) { return "active", "running", nil }

	rec := httptest.NewRecorder()
	req := withActor(httptest.NewRequest(http.MethodPost, "/api/v1/addons/sample/restart", nil), authz.AddonsManage)
	api.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /restart = %d: %s", rec.Code, rec.Body.String())
	}

	events, err := audits.ListEvents(t.Context(), 0, 10)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d audit events, want 2 (%+v)", len(events), events)
	}
	if events[0].Action != audit.ActionAddonRestarted || events[0].Target != "sample" || events[0].Result != audit.ResultPending {
		t.Fatalf("unexpected begin audit event: %+v", events[0])
	}
	if events[1].Action != audit.ActionAddonRestarted || events[1].Target != "sample" || events[1].Result != audit.ResultSuccess || events[1].OperationID != events[0].OperationID {
		t.Fatalf("unexpected finish audit event: %+v", events[1])
	}
	report, err := audits.Verify(t.Context())
	if err != nil {
		t.Fatalf("audits.Verify: %v", err)
	}
	if !report.Valid || report.PendingOperations != 0 {
		t.Fatalf("unexpected audit verify report: %+v", report)
	}
}

func TestAddonsAPIChangelogAndIcon(t *testing.T) {
	do := func(cat *addon.Catalog, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		api := newAddonsAPI(addon.NewCatalogSource(cat), fakeSnapshotStore{raw: []byte(`{"schemaVersion":5}`)}, t.TempDir(), t.TempDir(), nil, &fakeAddonRunner{}, nil)
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, withActor(httptest.NewRequest(method, path, nil), authz.AddonsRead))
		return rec
	}
	get := func(cat *addon.Catalog, path string) *httptest.ResponseRecorder { return do(cat, http.MethodGet, path) }
	bare := testAPIAddonCatalog(t)
	for _, path := range []string{"/api/v1/addons/sample/changelog", "/api/v1/addons/sample/icon.svg"} {
		if rec := get(bare, path); rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s without file = %d", path, rec.Code)
		}
	}
	var list addonListResponse
	if err := json.Unmarshal(get(bare, "/api/v1/addons").Body.Bytes(), &list); err != nil || list.Items[0].HasChangelog || list.Items[0].HasIcon {
		t.Fatalf("bare summary = %+v (%v)", list.Items, err)
	}

	const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>`
	full := testAPIAddonCatalogWith(t, map[string]string{"CHANGELOG.md": "## 1.0.0\n", "icon.svg": svg})
	if err := json.Unmarshal(get(full, "/api/v1/addons").Body.Bytes(), &list); err != nil || !list.Items[0].HasChangelog || !list.Items[0].HasIcon {
		t.Fatalf("full summary = %+v (%v)", list.Items, err)
	}
	rec := get(full, "/api/v1/addons/sample/changelog")
	var notes addonChangelogResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &notes); rec.Code != http.StatusOK || err != nil || notes.Markdown != "## 1.0.0\n" {
		t.Fatalf("changelog = %d %q (%v)", rec.Code, rec.Body.String(), err)
	}
	rec = get(full, "/api/v1/addons/sample/icon.svg")
	if rec.Code != http.StatusOK || rec.Body.String() != svg || rec.Header().Get("Content-Type") != "image/svg+xml" ||
		rec.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox" {
		t.Fatalf("icon = %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	etag := rec.Header().Get("ETag")
	api := newAddonsAPI(addon.NewCatalogSource(full), fakeSnapshotStore{raw: []byte(`{"schemaVersion":5}`)}, t.TempDir(), t.TempDir(), nil, &fakeAddonRunner{}, nil)
	req := withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample/icon.svg", nil), authz.AddonsRead)
	req.Header.Set("If-None-Match", etag)
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	if etag == "" || rec.Code != http.StatusNotModified {
		t.Fatalf("revalidation with ETag %q = %d", etag, rec.Code)
	}
	for _, path := range []string{"/api/v1/addons/sample/changelog", "/api/v1/addons/sample/icon.svg"} {
		if rec := do(full, http.MethodHead, path); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Fatalf("HEAD %s = %d with %d body bytes", path, rec.Code, rec.Body.Len())
		}
		if rec := get(full, path+"?x=1"); rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s?x=1 = %d", path, rec.Code)
		}
		if rec := do(full, http.MethodPost, path); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s = %d", path, rec.Code)
		}
	}
}

// An installed add-on shows, stages and unstages from its pinned manifest whatever the live catalog holds: dropped,
// or newer, which it offers as an update. Only installed add-ons are offered one.
func TestAddonsAPIPinnedManifests(t *testing.T) {
	pinned := testAPIAddonCatalog(t)
	newer := testAPIAddonCatalogImage(t, imageN(1), map[string]string{addon.ChangelogFile: "# 1.3.0\n"})
	pm, _ := pinned.BySlug("sample")
	nm, _ := newer.BySlug("sample")
	saved := []byte(`{"schemaVersion":5,"addons":[{"id":"org.andaru.sample","enabled":true}]}`)
	runner := &fakeAddonRunner{}
	get := func(api *addonsAPI, path string) addonDetailResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, path, nil), authz.AddonsRead))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
		}
		var body addonDetailResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}

	// The catalog dropped the add-on: it still lists, with its pinned manifest and no update.
	api := newAddonsAPI(addon.NewCatalogSource(addon.EmptyCatalog()), fakeSnapshotStore{raw: saved, pinned: pinned}, t.TempDir(), t.TempDir(), nil, runner, nil)
	if d := get(api, "/api/v1/addons/sample"); d.Version != pm.Version || d.Update != nil || !d.Installed {
		t.Fatalf("dropped add-on: %+v", d.addonSummary)
	}

	// Not installed: the catalog's entry is shown, and no update offered.
	composed := addon.ComposeCatalog(map[string]*addon.Manifest{pm.ID: pm}, nil, newer)
	api = newAddonsAPI(addon.NewCatalogSource(newer), fakeSnapshotStore{raw: []byte(`{"schemaVersion":5}`), pinned: composed}, t.TempDir(), t.TempDir(), nil, runner, nil)
	if d := get(api, "/api/v1/addons/sample"); d.Update != nil || d.Runtime.UpdateAvailable {
		t.Fatalf("update offered to an add-on not installed: %+v", d.Update)
	}
	// An install confirms the entry that the detail showed, which it names: here the one of the version's catalog.
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons/sample", nil), authz.AddonsRead))
	if !strings.Contains(rec.Body.String(), `"manifestDigest":"`+pm.Digest()+`"`) {
		t.Fatalf("the detail does not name its manifest's entry %s: %s", pm.Digest(), rec.Body)
	}

	// A pin that does not load: the catalog's entry is offered as the update, to pin it again.
	broken := addon.ComposeCatalog(nil, map[string]bool{pm.ID: true}, newer)
	api = newAddonsAPI(addon.NewCatalogSource(newer), fakeSnapshotStore{raw: saved, pinned: broken}, t.TempDir(), t.TempDir(), nil, runner, nil)
	if d := get(api, "/api/v1/addons/sample"); d.Update == nil || d.Update.ManifestDigest != nm.Digest() || !d.PinUnavailable {
		t.Fatalf("broken pin: %+v", d.addonSummary)
	}

	// A restored add-on that waits for its grants (#1167): the catalog's entry is offered as the update that confirms
	// them, and the detail names them.
	waiting := addon.ComposeCatalogWaiting(nil, nil, map[string][]string{pm.ID: {"journalAccess"}}, newer)
	api = newAddonsAPI(addon.NewCatalogSource(newer), fakeSnapshotStore{raw: saved, pinned: waiting}, t.TempDir(), t.TempDir(), nil, runner, nil)
	if d := get(api, "/api/v1/addons/sample"); d.Update == nil || d.Update.ManifestDigest != nm.Digest() || !d.PinUnavailable || !slices.Equal(d.GrantsUnconfirmed, []string{"journalAccess"}) {
		t.Fatalf("waiting for its grants: %+v", d.addonSummary)
	}
	var waitingList addonListResponse
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons", nil), authz.AddonsRead))
	if err := json.Unmarshal(rec.Body.Bytes(), &waitingList); err != nil || len(waitingList.Items) != 1 || !slices.Equal(waitingList.Items[0].GrantsUnconfirmed, []string{"journalAccess"}) {
		t.Fatalf("the list of an add-on that waits for its grants: %s (%v)", rec.Body, err)
	}

	// A newer catalog entry: offered as an update, staged only when asked by its digest.
	stateDir := t.TempDir()
	api = newAddonsAPI(addon.NewCatalogSource(newer), fakeSnapshotStore{raw: saved, pinned: composed}, stateDir, t.TempDir(), nil, runner, nil)
	d := get(api, "/api/v1/addons/sample")
	if d.Version != pm.Version || d.PinUnavailable || d.Update == nil || d.Update.ManifestDigest != nm.Digest() || d.Update.Manifest == nil || !d.Runtime.UpdateAvailable {
		t.Fatalf("update offer: %+v", d.addonSummary)
	}
	stage := func(query string) int {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodPost, "/api/v1/addons/sample/stage"+query, nil), authz.AddonsManage))
		return rec.Code
	}
	if code := stage("?manifest=" + strings.Repeat("0", 64)); code != http.StatusConflict {
		t.Fatalf("stale update digest: %d", code)
	}
	if code := stage("?other=1"); code != http.StatusBadRequest {
		t.Fatalf("unknown query: %d", code)
	}
	wait := func() {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			api.mu.Lock()
			done := len(api.staging) == 0
			api.mu.Unlock()
			if done {
				return
			}
		}
	}
	// A failed staging of the update's image is the update's error, not the installed image's.
	runner.err = errors.New("pull failed")
	if code := stage("?manifest=" + nm.Digest()); code != http.StatusAccepted {
		t.Fatalf("stage update: %d", code)
	}
	wait()
	if d := get(api, "/api/v1/addons/sample"); d.Update.Staged.Error == nil || d.Update.Staged.Error.Key != addonsStageFailed || d.Staged.Error != nil {
		t.Fatalf("staging errors: installed %v, update %v", d.Staged.Error, d.Update.Staged.Error)
	}
	runner.err = nil
	runner.calls = nil
	for _, query := range []string{"", "?manifest=" + nm.Digest()} {
		if code := stage(query); code != http.StatusAccepted {
			t.Fatalf("stage %q: %d", query, code)
		}
		wait()
	}
	if want := []string{"addon-stage sample " + pm.Digest(), "addon-stage sample " + nm.Digest()}; !slices.Equal(runner.calls, want) {
		t.Fatalf("realize calls %q, want %q", runner.calls, want)
	}
}

type exitError int

func (e exitError) Error() string { return "exit status" }
func (e exitError) ExitCode() int { return int(e) }

// The realizer's refusal to remove an image a generation names is a conflict, any other failure a bad gateway.
func TestAddonsAPIUnstageReferenced(t *testing.T) {
	cat := testAPIAddonCatalog(t)
	for _, tc := range []struct {
		err  error
		want int
	}{{exitError(addon.ExitImageReferenced), http.StatusConflict}, {exitError(1), http.StatusBadGateway}} {
		runner := &fakeAddonRunner{err: tc.err}
		api := newAddonsAPI(addon.NewCatalogSource(cat), fakeSnapshotStore{raw: []byte(`{"schemaVersion":5}`)}, "", t.TempDir(), nil, runner, nil)
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodDelete, "/api/v1/addons/sample/stage", nil), authz.AddonsManage))
		if rec.Code != tc.want || !slices.Equal(runner.calls, []string{"addon-unstage sample user " + testAPIAddonDigest}) {
			t.Fatalf("%v: %d %q", tc.err, rec.Code, runner.calls)
		}
	}
}

// An add-on uninstalled with its settings kept lists as not installed, with its settings, offers no update, and its
// image can be unstaged.
func TestAddonsAPIKeptSettings(t *testing.T) {
	newer := testAPIAddonCatalogImage(t, imageN(1), nil)
	saved := []byte(`{"schemaVersion":5,"addons":[{"id":"org.andaru.sample","enabled":false,"installed":false,"settings":{"uiHost":"sample.lan"}}]}`)
	runner := &fakeAddonRunner{}
	api := newAddonsAPI(addon.NewCatalogSource(newer), fakeSnapshotStore{raw: saved}, "", t.TempDir(), nil, runner, nil)
	for _, path := range []string{"/api/v1/addons", "/api/v1/addons/sample"} {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, path, nil), authz.AddonsRead, authz.ConfigurationRead))
		var body struct {
			Items []addonSummary `json:"items"`
			addonSummary
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
		}
		s := body.addonSummary
		if len(body.Items) == 1 {
			s = body.Items[0]
		}
		if s.Installed || !s.SettingsKept || s.Saved == nil || s.Saved.Settings["uiHost"] != "sample.lan" || s.Update != nil || s.UnreviewedBusCount != 0 {
			t.Fatalf("GET %s: %s", path, rec.Body)
		}
	}
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodDelete, "/api/v1/addons/sample/stage", nil), authz.AddonsManage))
	if rec.Code != http.StatusNoContent || len(runner.calls) != 1 {
		t.Fatalf("unstage the image of a kept add-on: %d %s %q", rec.Code, rec.Body, runner.calls)
	}
}

// The listing marks an add-on with system access; the reason stays in the manifest, which only the detail carries.
func TestAddonSummaryMarksSystemAccess(t *testing.T) {
	api := newAddonsAPI(nil, nil, "", "", nil, nil, nil)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"manifestVersion": 1, "requires": [{"name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0"}],
  "id": "org.andaru.net", "slug": "net", "name": "Net", "description": "Net.", "version": "1.0.0",
  "application": {"name": "Net", "version": "1"}, "permissions": [{"name": "view", "title": "View"}],
  "runtime": {"image": "` + testAPIAddonDigest + `", "imageTag": "v1", "network": "host", "profile": "network-interface", "capabilities": ["NET_ADMIN"]},
  "systemAccess": {"reasons": ["Creates an interface."]}}`
	if err := os.WriteFile(filepath.Join(dir, "net", "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	ts, ok := cat.BySlug("net")
	if !ok || ts.SystemAccess == nil {
		t.Fatal("the fixture declares no system access")
	}
	sample := testAPIAddonCatalog(t)
	plain, _ := sample.BySlug("sample")
	for _, tc := range []struct {
		cat  *addon.Catalog
		m    *addon.Manifest
		want bool
	}{{cat, ts, true}, {sample, plain, false}} {
		s := api.buildSummary(t.Context(), tc.m, tc.cat, false, false, false, nil, stagedSnapshot{}, nil, generation.SafeModeStatus{})
		raw, _ := json.Marshal(s)
		if s.SystemAccess != tc.want || strings.Contains(string(raw), "reason") {
			t.Fatalf("%s summary = %s", tc.m.Slug, raw)
		}
	}
}

// A listed add-on carries the metrics its installed manifest declares, for the metrics page; one not installed, one whose
// pin does not load (it lists the catalog's entry) and the detail carry none.
func TestAddonSummaryMetrics(t *testing.T) {
	api := newAddonsAPI(nil, nil, "", "", nil, nil, nil)
	cat := metricsAddonCatalog(t)
	m, _ := cat.BySlug("stats")
	installed := map[string]addonSavedEntry{m.ID: {ID: m.ID, Enabled: true}}
	summary := func(saved map[string]addonSavedEntry, pinUnavailable, detail bool) string {
		s := api.buildSummary(t.Context(), m, cat, pinUnavailable, detail, false, saved, stagedSnapshot{}, nil, generation.SafeModeStatus{})
		raw, err := json.Marshal(s.Metrics)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if got, want := summary(installed, false, false), `[{"name":"/","title":"All"},{"name":"dns","title":"DNS"}]`; got != want {
		t.Fatalf("installed: %s, want %s", got, want)
	}
	// A keyed title ships its texts beside it, for the UI to resolve.
	keyed := *m
	keyed.Metrics = slices.Clone(m.Metrics)
	keyed.Metrics[1].Title = addon.Text{I18n: "metrics.dns"}
	keyed.I18n = map[string]map[string]string{"en": {"metrics.dns": "DNS queries"}}
	if s := api.buildSummary(t.Context(), &keyed, cat, false, false, false, installed, stagedSnapshot{}, nil, generation.SafeModeStatus{}); s.I18n["en"]["metrics.dns"] != "DNS queries" {
		t.Errorf("keyed title texts: %v", s.I18n)
	}
	for name, got := range map[string]string{
		"not installed":   summary(nil, false, false),
		"pin unavailable": summary(installed, true, false),
		"detail":          summary(installed, false, true),
	} {
		if got != "null" {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// A saved entry the catalog no longer lists still lists, marked: an installed one with its pinned manifest, a kept one
// from its saved entry alone, and only to configuration readers.
func TestAddonsAPINotInCatalog(t *testing.T) {
	pinned := testAPIAddonCatalog(t)
	m, _ := pinned.BySlug("sample")
	// as is a catalog of the sample manifest under another ID and slug.
	as := func(id, slug string) *addon.Catalog {
		t.Helper()
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		raw = []byte(strings.NewReplacer(`"org.andaru.sample"`, `"`+id+`"`, `"slug":"sample"`, `"slug":"`+slug+`"`, "addon.sample", "addon."+slug).Replace(string(raw)))
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, slug), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, slug, "manifest.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		cat, err := addon.LoadCatalog(dir)
		if err != nil {
			t.Fatal(err)
		}
		return cat
	}
	other := as("org.andaru.other", "other")
	composed := addon.ComposeCatalog(map[string]*addon.Manifest{m.ID: m}, nil, other)
	saved := []byte(`{"schemaVersion":5,"addons":[{"id":"org.andaru.sample","enabled":true},{"id":"org.andaru.gone","enabled":false,"installed":false,"settings":{"host":"gone.lan"}},{"id":"org.andaru.broken","enabled":true}]}`)
	api := newAddonsAPI(addon.NewCatalogSource(other), fakeSnapshotStore{raw: saved, pinned: composed}, "", t.TempDir(), nil, &fakeAddonRunner{}, nil)
	list := func(caps ...authz.Capability) []addonSummary {
		t.Helper()
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, withActor(httptest.NewRequest(http.MethodGet, "/api/v1/addons", nil), caps...))
		var body addonListResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("GET: %d %s", rec.Code, rec.Body)
		}
		return body.Items
	}
	items := list(authz.AddonsRead, authz.ConfigurationRead)
	if len(items) != 4 {
		t.Fatalf("items: %+v", items)
	}
	if s := items[0]; s.ID != "org.andaru.other" || s.NotInCatalog {
		t.Fatalf("listed add-on: %+v", s)
	}
	if s := items[1]; s.ID != "org.andaru.sample" || s.Slug != "sample" || !s.Installed || !s.NotInCatalog {
		t.Fatalf("installed add-on the catalog dropped: %+v", s)
	}
	// An installed one with no manifest left (a pin that does not load) has a runtime nothing can read by slug.
	if s := items[2]; s.ID != "org.andaru.broken" || s.Slug != "" || !s.Installed || s.SettingsKept || !s.NotInCatalog || s.Runtime.ActiveState != "unknown" {
		t.Fatalf("installed add-on with no manifest: %+v", s)
	}
	if s := items[3]; s.ID != "org.andaru.gone" || s.Name != "org.andaru.gone" || s.Slug != "" || s.Installed || !s.SettingsKept || !s.NotInCatalog || s.Saved == nil || s.Saved.Settings["host"] != "gone.lan" {
		t.Fatalf("kept add-on the catalog dropped: %+v", s)
	}
	if items := list(authz.AddonsRead); len(items) != 2 || items[1].Saved != nil {
		t.Fatalf("without configuration.read: %+v", items)
	}

	// No catalog loaded marks nothing: it cannot tell what the catalog dropped.
	api = newAddonsAPI(addon.NewCatalogSource(addon.EmptyCatalog()), fakeSnapshotStore{raw: saved, pinned: pinned}, "", t.TempDir(), nil, &fakeAddonRunner{}, nil)
	for _, s := range list(authz.AddonsRead, authz.ConfigurationRead) {
		if s.NotInCatalog {
			t.Fatalf("marked with no catalog loaded: %+v", s)
		}
	}

	// A kept add-on whose slug a pinned one holds lists by its ID, so its settings can be deleted, but is not marked:
	// the catalog lists it.
	renamed := as("org.andaru.renamed", "sample")
	shadowed := []byte(`{"schemaVersion":5,"addons":[{"id":"org.andaru.sample","enabled":true},{"id":"org.andaru.renamed","enabled":false,"installed":false}]}`)
	api = newAddonsAPI(addon.NewCatalogSource(renamed), fakeSnapshotStore{raw: shadowed, pinned: addon.ComposeCatalog(map[string]*addon.Manifest{m.ID: m}, nil, renamed)}, "", t.TempDir(), nil, &fakeAddonRunner{}, nil)
	if items := list(authz.AddonsRead, authz.ConfigurationRead); len(items) != 2 || items[1].ID != "org.andaru.renamed" || !items[1].SettingsKept || items[1].NotInCatalog {
		t.Fatalf("kept add-on behind a pinned one's slug: %+v", items)
	}
}
