package engine

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/gitsync"
)

// joinChanges is the state a node joins with, as the docs ask: its management path alone (a static LAN segment it
// is managed on), and a PPPoE link whose password is the node's own secret.
const joinChanges = `{"operations": [
	{"op": "create", "collection": "links", "localId": "l0", "value": {"name": "uplink", "kind": "ethernet", "mtu": 1500, "enabled": true, "permanentMac": "52:54:00:aa:bb:02"}},
	{"op": "create", "collection": "links", "localId": "l1", "value": {"name": "wan-ppp", "kind": "pppoe", "mtu": 1492, "enabled": true, "parent": "@l0",
		"username": "TEST_ONLY", "password": {"secret": "PPP_PASSWORD", "set": "TEST_ONLY_JOIN", "expectedVersion": "0"}}},
	{"op": "create", "collection": "links", "localId": "l2", "value": {"name": "mgmt", "kind": "ethernet", "mtu": 1500, "enabled": true, "permanentMac": "52:54:00:aa:bb:03"}},
	{"op": "create", "collection": "zones", "localId": "z0", "value": {"name": "mgmt"}},
	{"op": "create", "collection": "segments", "localId": "s0", "value": {"name": "mgmt", "link": "@l2", "zone": "@z0",
		"addressing": {"ipv4": {"mode": "static", "addresses": ["192.0.2.8/24"]}, "ipv6": {"mode": "none"}}}},
	{"op": "replace", "collection": "management", "expectedVersion": "0", "value": {"segment": "@s0"}}
]}`

// joinFixture is node a, enabled, with two segments pushed to the remote, and node b, set up to join it.
type joinFixture struct {
	a   *importFixture
	b   *syncFixture
	api *syncAPI
	// mgmt is node b's management segment, lan node a's LAN segment it maps onto.
	mgmt, lan string
}

func newJoinFixture(t *testing.T) *joinFixture {
	t.Helper()
	f := &joinFixture{a: newImportFixture(t), b: newSyncFixture(t)}
	f.a.saveChanges(t)
	f.a.pushOut(t)
	f.api, _ = f.b.restoreAPI(t)
	changes, err := config.DecodeChanges([]byte(joinChanges))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.b.store.Save(t.Context(), authz.Actor{Kind: authz.ActorSystem, ID: "root"}, changes); err != nil {
		var fault *config.Fault
		errors.As(err, &fault)
		t.Fatalf("%v %+v", err, fault.Details)
	}
	if err = f.b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "b"); err != nil {
		t.Fatal(err)
	}
	f.mgmt, f.lan = segmentID(t, f.b.store, "mgmt"), segmentID(t, f.a.store, "lan")
	return f
}

// segmentID is the ID of the saved head's segment named name.
func segmentID(t *testing.T, store *config.Store, name string) string {
	t.Helper()
	docs, err := store.Export(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Segments []struct{ ID, Name, Link string }
	}
	if err = json.Unmarshal(docs.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	for _, s := range d.Segments {
		if s.Name == name {
			return s.ID
		}
	}
	t.Fatalf("no segment %s", name)
	return ""
}

// fetch asks node b's join fetch through the API, answers it as outbound does from node a's remote, and delivers
// the result.
func (f *joinFixture) fetch(t *testing.T) gitsync.FetchResult {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"allowedSigners": []string{"node:a " + f.a.sync.publicKey("signing")}, "join": true})
	if w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/fetch", string(body), restoreCaps...); w.Code != http.StatusAccepted {
		t.Fatalf("fetch: %d %s", w.Code, w.Body)
	}
	var job gitsync.Fetch
	f.b.job(t, gitsync.FetchTopic, &job)
	if !job.Join || job.Node != "b" {
		t.Fatalf("fetch job = %+v", job)
	}
	r := outboundFetch(t, f.a.remote, f.b.sync.inbox, job)
	if r.Error != nil {
		t.Fatal(r.Error)
	}
	f.b.deliverFetch(t, r)
	return r
}

// preview asks node b's join preview with mapping, and decodes its answer into v.
func (f *joinFixture) preview(t *testing.T, mapping map[string]string, v any) {
	t.Helper()
	extra := map[string]any{}
	if mapping != nil {
		extra["mapping"] = mapping
	}
	w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(f.a.sealed(t), syncTestPassphrase, extra), restoreCaps...)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), v) != nil {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
}

// join joins node b with mapping, from its preview, and returns the response's code and body.
func (f *joinFixture) join(t *testing.T, operation string, mapping map[string]string) (int, string) {
	t.Helper()
	var p syncRestorePreview
	f.preview(t, mapping, &p)
	w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore", restoreBody(f.a.sealed(t), syncTestPassphrase, map[string]any{
		"mapping": mapping, "password": "unique-admin-password-41", "operationId": operation,
		"expectedSavedVersion": p.ExpectedSavedVersion, "expectedIdentityRevision": p.ExpectedIdentityRevision, "expectedHead": p.Head,
	}), restoreCaps...)
	return w.Code, w.Body.String()
}

// sealed is node a's identity file.
func (f *importFixture) sealed(t *testing.T) []byte { return f.exportIdentity(t) }

// A node joins a two-segment repository: it maps its management segment onto one, the other starts unbound, its
// own PPPoE password still resolves, and its accounts become the repository's. Its first commit adds its folder
// and leaves the shared folder byte for byte, and the existing node pulls that folder and takes nothing.
func TestSyncJoin(t *testing.T) {
	f := newJoinFixture(t)
	fetched := f.fetch(t)
	var mapping syncJoinMapping
	f.preview(t, nil, &mapping)
	want := []config.JoinBinding{{Segment: f.mgmt, Name: "mgmt"}}
	if mapping.State != "join-mapping" || mapping.Head != fetched.Head || !slices.Equal(mapping.Join.Mapping, want) || len(mapping.Join.Segments) != 2 {
		t.Fatalf("mapping = %+v", mapping)
	}
	mapped := map[string]string{f.mgmt: f.lan}
	var p syncRestorePreview
	f.preview(t, mapped, &p)
	if p.Join == nil || p.Join.Mapping[0].Target != f.lan || p.RequiresRootAdministrator || len(p.RecoveryAdministrators) == 0 {
		t.Fatalf("preview = %+v", p)
	}
	if code, body := f.join(t, "join-1", mapped); code != http.StatusOK {
		t.Fatalf("join: %d %s", code, body)
	}
	b := f.b
	docs, err := b.store.Export(t.Context(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Segments []struct {
			ID, Name, Link string
		}
		Management struct{ Segment string }
	}
	if err = json.Unmarshal(docs.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	bound := map[string]bool{}
	for _, s := range d.Segments {
		bound[s.Name] = s.Link != ""
	}
	if d.Management.Segment != f.lan || len(d.Segments) != 2 || !bound["lan"] || bound["wan"] {
		t.Fatalf("joined segments %+v, management %+v", d.Segments, d.Management)
	}
	if !strings.Contains(string(docs.ConfigurationSecrets), `"PPP_PASSWORD"`) || !strings.Contains(string(docs.ConfigurationSecrets), "TEST_ONLY_JOIN") {
		t.Errorf("the PPPoE password does not resolve after the join")
	}
	if ok, err := b.identities.VerifyPassword(t.Context(), f.a.syncFixture.admin.ID, []byte("unique-admin-password-41")); err != nil || !ok {
		t.Fatalf("the repository's administrator did not come: %v %v", ok, err)
	}
	head := b.head(t)
	if parent := strings.TrimSpace(b.git(t, "rev-parse", "HEAD~")); parent != fetched.Head {
		t.Fatalf("the join's commit is on %s, not the fetched head", parent)
	}
	for _, p := range strings.Fields(b.git(t, "diff", "--name-only", fetched.Head, head)) {
		if !strings.HasPrefix(p, "nodes/b/") {
			t.Errorf("the join's commit changes %s", p)
		}
	}
	if subject := strings.TrimSpace(b.git(t, "log", "-1", "--format=%s")); subject != "Join this node to the repository at commit "+fetched.Head[:12] {
		t.Errorf("subject = %q", subject)
	}
	if st := b.state(t); !st.Enabled || st.Accepted != fetched.Head {
		t.Fatalf("settings after the join = %+v", st)
	}
	// Catch-up commits nothing more, and the join's commit is pushed.
	b.sync.cycle(t.Context())
	if b.head(t) != head || b.pushes() == 0 {
		t.Fatalf("after the join: head %s, %d pushes", b.head(t), b.pushes())
	}
	gitIn(t, b.sync.repo, "push", "-q", f.a.remote, "main:main")

	// Node a takes node b's folder: nothing held, nothing saved.
	a := f.a
	saved := a.saved(t)
	signers := append(a.state(t).AllowedSigners, "node:b "+b.sync.publicKey("signing"))
	if _, _, err := a.sync.setSigners(t.Context(), signers); err != nil {
		t.Fatal(err)
	}
	if r := a.pull(t, a.remote, false); r.Error != nil {
		t.Fatal(r.Error)
	}
	if st := a.state(t); st.Held != nil || st.Refused != nil || st.Accepted != head || a.saved(t) != saved {
		t.Fatalf("node a after the pull: %+v, saved %s (was %s)", st, a.saved(t), saved)
	}
}

// A join whose push is behind, as the existing node pushed meanwhile, pulls, and holds that change.
func TestSyncJoinBehind(t *testing.T) {
	f := newJoinFixture(t)
	f.fetch(t)
	if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code != http.StatusOK {
		t.Fatalf("join: %d %s", code, body)
	}
	f.a.saveZone(t, "Meanwhile")
	f.a.pushOut(t)
	b := &pullFixture{syncFixture: f.b, remote: f.a.remote}
	b.sync.cycle(t.Context())
	var job gitsync.Push
	b.job(t, gitsync.PushTopic, &job)
	payload, err := bus.NewEvent(gitsync.ResultType, "andaru-outbound", gitsync.Result{ID: job.ID, Commit: job.Commit, State: gitsync.StateRejected, Behind: true})
	if err != nil {
		t.Fatal(err)
	}
	b.deliver(t, gitsync.ResultTopic, payload)
	if r := b.pull(t, b.remote, false); r.Error != nil {
		t.Fatal(r.Error)
	}
	if st := b.state(t); st.Held == nil {
		t.Fatalf("the change node a pushed meanwhile is not held: %+v", st)
	}
	// The conflict can be accepted: node b's folder, not pushed yet, is its saved version's. Node b's accounts are
	// node a's now.
	f.b.admin = f.a.syncFixture.admin
	imp := &importFixture{pullFixture: b, api: f.api}
	p := imp.preview(t)
	if p.Kind != syncKindConflict || len(p.Errors) != 0 {
		t.Fatalf("preview: kind %s, errors %v", p.Kind, p.Errors)
	}
	if code, body := imp.accept(t, p, "accept-1", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	if names := strings.Join(imp.zoneNames(t), ","); !strings.Contains(names, "Meanwhile") {
		t.Errorf("zones after the accept: %s", names)
	}
}

func TestSyncJoinRefusals(t *testing.T) {
	t.Run("a mapping onto no repository segment", func(t *testing.T) {
		f := newJoinFixture(t)
		f.fetch(t)
		w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(f.a.sealed(t), syncTestPassphrase,
			map[string]any{"mapping": map[string]string{f.mgmt: f.mgmt}}), restoreCaps...)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "config.sync.joinMappingInvalid") {
			t.Fatalf("preview: %d %s", w.Code, w.Body)
		}
		// A join without its mapping is refused, and saves nothing.
		w = f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore", restoreBody(f.a.sealed(t), syncTestPassphrase, map[string]any{
			"password": "unique-admin-password-41", "operationId": "join-1", "expectedHead": f.b.sync.fetched(),
		}), restoreCaps...)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "config.sync.joinMappingRequired") || f.b.head(t) != "" {
			t.Fatalf("join without a mapping: %d %s", w.Code, w.Body)
		}
	})
	t.Run("a name whose folder exists", func(t *testing.T) {
		f := newJoinFixture(t)
		if err := f.b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]any{"allowedSigners": []string{"node:a " + f.a.sync.publicKey("signing")}, "join": true})
		if w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/fetch", string(body), restoreCaps...); w.Code != http.StatusAccepted {
			t.Fatalf("fetch: %d %s", w.Code, w.Body)
		}
		var job gitsync.Fetch
		f.b.job(t, gitsync.FetchTopic, &job)
		// A compromised outbound passes its check over: the engine checks again.
		clone := t.TempDir()
		gitIn(t, clone, "clone", "-q", "--bare", f.a.remote, "repo.git")
		head := gitIn(t, clone+"/repo.git", "rev-parse", "HEAD")
		bundle(t, clone+"/repo.git", head, f.b.sync.inbox)
		f.b.deliverFetch(t, gitsync.FetchResult{ID: job.ID, Head: head, Principal: "node:a"})
		w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(f.a.sealed(t), syncTestPassphrase, nil), restoreCaps...)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "gitsync.nodeExists") {
			t.Fatalf("preview: %d %s", w.Code, w.Body)
		}
	})
	t.Run("a repository without a recovery administrator", func(t *testing.T) {
		f := newJoinFixture(t)
		users := gitIn(t, f.a.sync.repo, "show", "HEAD:"+syncUsersPath)
		if !strings.Contains(users, `"enabled": true`) {
			t.Fatalf("users.json holds no enabled account:\n%s", users)
		}
		f.a.admin.commit(map[string]string{syncUsersPath: strings.ReplaceAll(users, `"enabled": true`, `"enabled": false`) + "\n"}, false)
		body, _ := json.Marshal(map[string]any{"allowedSigners": f.a.state(t).AllowedSigners, "join": true})
		if w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/fetch", string(body), restoreCaps...); w.Code != http.StatusAccepted {
			t.Fatalf("fetch: %d %s", w.Code, w.Body)
		}
		var job gitsync.Fetch
		f.b.job(t, gitsync.FetchTopic, &job)
		f.b.deliverFetch(t, outboundFetch(t, f.a.remote, f.b.sync.inbox, job))
		code, body2 := f.join(t, "join-1", map[string]string{f.mgmt: f.lan})
		if code != http.StatusForbidden || !strings.Contains(body2, string(backupRecoveryAdminRootOnly)) || f.b.head(t) != "" {
			t.Fatalf("join: %d %s", code, body2)
		}
	})
}

// An enable on a repository that holds another history is refused unless the node has a history of its own; one
// with no probe made under the pinned key asks for one first.
func TestSyncEnableOnAnOccupiedRepository(t *testing.T) {
	f := newSyncFixture(t)
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.exportIdentity(t)
	probes := len(f.published[gitsync.ProbeTopic])
	if err := f.sync.setEnabled(t.Context(), true); !errors.Is(err, errSyncProbePending) || len(f.published[gitsync.ProbeTopic]) != probes+1 {
		t.Fatalf("enable with no probe: %v, %d probes", err, len(f.published[gitsync.ProbeTopic]))
	}
	// One pending is not asked again.
	if err := f.sync.setEnabled(t.Context(), true); !errors.Is(err, errSyncProbePending) || len(f.published[gitsync.ProbeTopic]) != probes+1 {
		t.Fatalf("enable with a probe pending: %v", err)
	}
	f.probed(false)
	api := f.api(nil)
	if w := f.call(api, http.MethodPost, "/api/v1/sync/enable", `{"password":"unique-admin-password-41"}`, restoreCaps...); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), string(syncRepositoryOccupied)) {
		t.Fatalf("enable on an occupied repository: %d %s", w.Code, w.Body)
	}
	if f.state(t).Enabled {
		t.Fatal("enabled on an occupied repository")
	}
	f.probed(true)
	if err := f.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	// A node with a history of its own continues it, whatever the repository holds.
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	f.probed(false)
	if err := f.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatalf("re-enable with a history of its own: %v", err)
	}
}
