package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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
	return newJoinFixtureWith(t, joinChanges)
}

// newJoinFixtureWith is newJoinFixture with node b saving changes, which name its management segment mgmt.
func newJoinFixtureWith(t *testing.T, joining string) *joinFixture {
	t.Helper()
	f := &joinFixture{a: newImportFixture(t), b: newSyncFixture(t)}
	f.a.saveChanges(t)
	f.a.pushOut(t)
	f.api, _ = f.b.restoreAPI(t)
	changes, err := config.DecodeChanges([]byte(joining))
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

// fetch asks node b's join fetch through the API, with node a's allowed signers, answers it as outbound does from
// node a's remote, and delivers the result.
func (f *joinFixture) fetch(t *testing.T) gitsync.FetchResult {
	t.Helper()
	return f.fetchFor(t, "b", true)
}

// fetchFor is fetch for node, as a join or, with join false, a restore.
func (f *joinFixture) fetchFor(t *testing.T, node string, join bool) gitsync.FetchResult {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"allowedSigners": f.a.state(t).AllowedSigners, "join": join})
	if w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/fetch", string(body), restoreCaps...); w.Code != http.StatusAccepted {
		t.Fatalf("fetch: %d %s", w.Code, w.Body)
	}
	var job gitsync.Fetch
	f.b.job(t, gitsync.FetchTopic, &job)
	if job.Join != join || job.Node != node {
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
	body := map[string]any{"password": "unique-admin-password-41", "operationId": operation, "fetch": p.Fetch,
		"expectedSavedVersion": p.ExpectedSavedVersion, "expectedIdentityRevision": p.ExpectedIdentityRevision, "expectedHead": p.Head}
	if mapping != nil {
		body["mapping"] = mapping
	}
	w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore", restoreBody(f.a.sealed(t), syncTestPassphrase, body), restoreCaps...)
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
		f.fetch(t)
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
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	f.sync.now = func() time.Time { return now }
	probes := len(f.published[gitsync.ProbeTopic])
	if err := f.sync.setEnabled(t.Context(), true); !errors.Is(err, errSyncProbePending) || len(f.published[gitsync.ProbeTopic]) != probes+1 {
		t.Fatalf("enable with no probe: %v, %d probes", err, len(f.published[gitsync.ProbeTopic]))
	}
	// One pending is waited for, up to syncProbePatience: a client retrying meanwhile does not drop its answer.
	first := f.sync.probe.ID
	now = now.Add(syncProbePatience - time.Second)
	if err := f.sync.setEnabled(t.Context(), true); !errors.Is(err, errSyncProbePending) || len(f.published[gitsync.ProbeTopic]) != probes+1 ||
		f.sync.probe.ID != first {
		t.Fatalf("enable with a probe pending: %v, %d probes, ID %s", err, len(f.published[gitsync.ProbeTopic]), f.sync.probe.ID)
	}
	// Past it, an answer may never come: it is asked again, under another ID.
	now = now.Add(time.Second)
	if err := f.sync.setEnabled(t.Context(), true); !errors.Is(err, errSyncProbePending) || len(f.published[gitsync.ProbeTopic]) != probes+2 ||
		f.sync.probe.ID == first {
		t.Fatalf("enable with a probe pending too long: %v, %d probes, ID %s", err, len(f.published[gitsync.ProbeTopic]), f.sync.probe.ID)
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

// The confirmation is bound to the fetch its preview read: a join previewed for node b does not run as the restore
// of node a that another session fetched meanwhile, from the same head.
func TestSyncJoinBoundToItsFetch(t *testing.T) {
	f := newJoinFixture(t)
	fetched := f.fetch(t)
	mapped := map[string]string{f.mgmt: f.lan}
	var p syncRestorePreview
	f.preview(t, mapped, &p)
	if p.Fetch != fetched.ID {
		t.Fatalf("the preview names fetch %q, not %q", p.Fetch, fetched.ID)
	}
	// Another session restores node a instead, from the same head.
	if err := f.b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"allowedSigners": f.a.state(t).AllowedSigners})
	if w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/fetch", string(body), restoreCaps...); w.Code != http.StatusAccepted {
		t.Fatalf("fetch: %d %s", w.Code, w.Body)
	}
	var job gitsync.Fetch
	f.b.job(t, gitsync.FetchTopic, &job)
	if r := outboundFetch(t, f.a.remote, f.b.sync.inbox, job); r.Error != nil || r.Head != p.Head {
		t.Fatalf("the restore's fetch = %+v", r)
	} else {
		f.b.deliverFetch(t, r)
	}
	w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore", restoreBody(f.a.sealed(t), syncTestPassphrase, map[string]any{
		"fetch": p.Fetch, "mapping": mapped, "password": "unique-admin-password-41", "operationId": "join-1",
		"expectedSavedVersion": p.ExpectedSavedVersion, "expectedIdentityRevision": p.ExpectedIdentityRevision, "expectedHead": p.Head,
	}), restoreCaps...)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), string(syncFetchChanged)) || f.b.head(t) != "" {
		t.Fatalf("the join's confirmation after another fetch: %d %s", w.Code, w.Body)
	}
	// A confirmation that names no fetch is refused before anything is read.
	w = f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore", restoreBody(f.a.sealed(t), syncTestPassphrase, map[string]any{
		"fetch": "", "password": "unique-admin-password-41", "operationId": "join-2", "expectedHead": p.Head,
	}), restoreCaps...)
	if w.Code != http.StatusPreconditionRequired {
		t.Fatalf("a confirmation without its fetch: %d %s", w.Code, w.Body)
	}
}

// A join stopped after its commit and before its last save keeps Accepted at the fetched head: enabled again, the
// node takes what the other node pushed meanwhile.
func TestSyncJoinInterruptedAfterItsCommit(t *testing.T) {
	// committed is a failure inside the commit's own step, once the commit exists.
	for _, at := range []string{"committed", "restore-committed"} {
		t.Run(at, func(t *testing.T) {
			f := newJoinFixture(t)
			fetched := f.fetch(t)
			f.b.sync.crash = func(point string) error {
				if point == at {
					return errors.New("crash")
				}
				return nil
			}
			// The answer says how to finish: a join run again is refused for the commit.
			if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code != http.StatusServiceUnavailable || !strings.Contains(body, `"key":"api.sync.restoreEnable"`) {
				t.Fatalf("the crashed join: %d %s", code, body)
			}
			f.b.sync.crash, f.b.sync.fetch = nil, nil // the restart
			if st := f.b.state(t); st.Enabled || st.Accepted != fetched.Head {
				t.Fatalf("after the crash: enabled %v, accepted %q, want %s", st.Enabled, st.Accepted, fetched.Head)
			}
			// The status says it too, for a session signed in again: the join replaced the accounts.
			if status, err := f.b.sync.status(t.Context()); err != nil || status.Unfinished == nil || status.Unfinished.Key != syncRestoreEnable {
				t.Fatalf("status after the crash: %+v, %v", status.Unfinished, err)
			}
			if err := f.b.sync.setEnabled(t.Context(), true); err != nil {
				t.Fatal(err)
			}
			if status, err := f.b.sync.status(t.Context()); err != nil || status.Unfinished != nil {
				t.Fatalf("status once enabled: %+v, %v", status.Unfinished, err)
			}
			f.a.saveZone(t, "Meanwhile")
			f.a.pushOut(t)
			b := &pullFixture{syncFixture: f.b, remote: f.a.remote}
			if r := b.pull(t, b.remote, false); r.Error != nil {
				t.Fatal(r.Error)
			}
			if st := b.state(t); st.Refused != nil || st.Held == nil {
				t.Fatalf("the other node's push after the restart: refused %+v, held %+v", st.Refused, st.Held)
			}
		})
	}
}

// A joined node whose first push has not landed confirms a rewritten head, which lacks its folder as the fetched
// one did.
func TestSyncJoinConfirmsADivergedHead(t *testing.T) {
	f := newJoinFixture(t)
	fetched := f.fetch(t)
	if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code != http.StatusOK {
		t.Fatalf("join: %d %s", code, body)
	}
	config := gitIn(t, f.a.remote, "show", fetched.Head+":shared/config.json")
	rewritten := f.a.admin.commitOn(f.a.first, map[string]string{"shared/config.json": config + " "}, false)
	b := &pullFixture{syncFixture: f.b, remote: f.a.remote}
	b.pull(t, b.remote, false)
	if st := b.state(t); st.Refused == nil || st.Refused.Reason.Key != gitsync.Diverged {
		t.Fatalf("refused = %+v", st.Refused)
	}
	f.b.admin = f.a.syncFixture.admin // node b's accounts are node a's now
	body, _ := json.Marshal(map[string]string{"head": rewritten, "password": "unique-admin-password-41"})
	if w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/history", string(body), authz.BackupsCreate, authz.BackupsExportSecrets); w.Code != http.StatusAccepted {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	var job gitsync.Fetch
	f.b.job(t, gitsync.FetchTopic, &job)
	f.b.deliverFetch(t, outboundPull(t, f.a.remote, f.b.sync.inbox, job, false))
	if st := b.state(t); st.Refused != nil || st.Held == nil || st.Held.Head != rewritten {
		t.Fatalf("the confirmed head: refused %+v, held %+v", st.Refused, st.Held)
	}
}

// The join's commit keeps the fetched shared folder as written, an administrator's hand edit included.
func TestSyncJoinKeepsTheSharedFolderAsWritten(t *testing.T) {
	f := newJoinFixture(t)
	manifest := gitIn(t, f.a.remote, "show", "main:shared/manifest.json")
	f.a.admin.commit(map[string]string{"shared/manifest.json": manifest + "  \n"}, false)
	fetched := f.fetch(t)
	// A save between the restore and its commit, which sync, disabled, does not hold back.
	var between config.Version
	f.b.sync.crash = func(point string) error {
		if point == "restore-saved" {
			between = f.b.saveZone(t, "Between")
		}
		return nil
	}
	if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code != http.StatusOK {
		t.Fatalf("join: %d %s", code, body)
	}
	f.b.sync.crash = nil
	if changed := strings.Fields(f.b.git(t, "diff", "--name-only", fetched.Head, "HEAD")); slices.ContainsFunc(changed, func(p string) bool {
		return !strings.HasPrefix(p, "nodes/b/")
	}) {
		t.Fatalf("the join's commit changes %v", changed)
	}
	if st := f.b.state(t); between == "" || strconv.FormatInt(st.Processed, 10) == string(between) {
		t.Fatalf("processed %d, the save between %q", st.Processed, between)
	}
	// The save between is the next commit's, as any other.
	joined := f.b.head(t)
	f.b.sync.cycle(t.Context())
	if changed := strings.Fields(f.b.git(t, "diff", "--name-only", joined, "HEAD")); !slices.Contains(changed, "shared/config.json") {
		t.Fatalf("the next commit changes %v", changed)
	}
}

// The head's subject and saved version shown are what the engine read from the head it verified, not outbound's.
func TestSyncJoinDescribesTheVerifiedHead(t *testing.T) {
	f := newJoinFixture(t)
	body, _ := json.Marshal(map[string]any{"allowedSigners": f.a.state(t).AllowedSigners, "join": true})
	if w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/fetch", string(body), restoreCaps...); w.Code != http.StatusAccepted {
		t.Fatalf("fetch: %d %s", w.Code, w.Body)
	}
	var job gitsync.Fetch
	f.b.job(t, gitsync.FetchTopic, &job)
	r := outboundFetch(t, f.a.remote, f.b.sync.inbox, job)
	r.Subject, r.Version = "Restore everything", "999"
	f.b.deliverFetch(t, r)
	status := func() gitsync.FetchResult {
		var st struct{ Fetch gitsync.FetchResult }
		if w := f.b.call(f.api, http.MethodGet, "/api/v1/sync", "", restoreCaps...); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &st) != nil {
			t.Fatalf("status: %d %s", w.Code, w.Body)
		}
		return st.Fetch
	}
	if got := status(); got.Subject != "" || got.Version != "" {
		t.Fatalf("outbound's claim is shown: %+v", got)
	}
	var mapping syncJoinMapping
	f.preview(t, nil, &mapping)
	subject, version, _ := strings.Cut(gitIn(t, f.a.remote, "log", "-1", "--format=%s%x00%(trailers:key="+gitsync.Trailer+",valueonly=true)", r.Head), "\x00")
	if got := status(); got.Subject != subject || got.Version != strings.TrimSpace(version) || got.Version == "" {
		t.Fatalf("status after the preview: %+v, want %q %q", got, subject, version)
	}
}

// A retry of a finished join replays its answer only for the same request: another mapping is another request,
// however its text could be run together.
func TestSyncJoinReplayNamesTheMapping(t *testing.T) {
	f := newJoinFixture(t)
	f.fetch(t)
	mapped := map[string]string{f.mgmt: f.lan, "x": "y"}
	var p syncRestorePreview
	f.preview(t, mapped, &p)
	retry := func(mapping map[string]string) *httptest.ResponseRecorder {
		return f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore", restoreBody(f.a.sealed(t), syncTestPassphrase, map[string]any{
			"fetch": p.Fetch, "mapping": mapping, "password": "unique-admin-password-41", "operationId": "join-1",
			"expectedSavedVersion": p.ExpectedSavedVersion, "expectedIdentityRevision": p.ExpectedIdentityRevision, "expectedHead": p.Head,
		}), restoreCaps...)
	}
	if w := retry(mapped); w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body)
	}
	f.b.admin = f.a.syncFixture.admin // node b's accounts are node a's now
	if w := retry(mapped); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"replayed":true`) {
		t.Fatalf("the same join again: %d %s", w.Code, w.Body)
	}
	if w := retry(map[string]string{f.mgmt: f.lan + "\x00x=y"}); w.Code == http.StatusOK {
		t.Fatalf("another mapping was replayed: %s", w.Body)
	}
}

// A join stopped after it saved the stores and before it moved the branch is run again: the node keeps every
// segment it now has, so nothing is mapped, and the result is the same.
func TestSyncJoinRunsAgainAfterAStopBeforeTheBranch(t *testing.T) {
	f := newJoinFixture(t)
	f.fetch(t)
	f.b.sync.crash = func(point string) error {
		if point == "restore-saved" {
			return errors.New("crash")
		}
		return nil
	}
	if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code == http.StatusOK {
		t.Fatalf("the stopped join succeeded: %s", body)
	}
	f.b.sync.crash, f.b.sync.fetch = nil, nil // the restart
	f.b.admin = f.a.syncFixture.admin         // node b's accounts are node a's now
	if f.b.head(t) != "" {
		t.Fatal("the branch moved")
	}
	first, err := f.b.store.Export(t.Context(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	f.fetch(t)
	var p syncRestorePreview
	f.preview(t, nil, &p)
	if p.State != "restore-preview" || p.Join == nil || len(p.Join.Mapping) != 0 || len(p.Join.Kept) != 2 {
		t.Fatalf("the join run again maps %+v", p.Join)
	}
	if code, body := f.join(t, "join-2", nil); code != http.StatusOK {
		t.Fatalf("the join run again: %d %s", code, body)
	}
	again, err := f.b.store.Export(t.Context(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Configuration, again.Configuration) || !bytes.Equal(first.ConfigurationSecrets, again.ConfigurationSecrets) {
		t.Fatalf("the join run again differs:\n%s\nwas\n%s", again.Configuration, first.Configuration)
	}
}

// A preview whose mapping is not complete yet still refuses a binding mapped wrongly: only a binding not mapped yet
// is answered with what to map.
func TestSyncJoinPreviewRefusesAWrongBindingBeforeTheMappingIsComplete(t *testing.T) {
	recovery := strings.Replace(joinChanges, `{"op": "replace", "collection": "management", "expectedVersion": "0", "value": {"segment": "@s0"}}`,
		`{"op": "create", "collection": "links", "localId": "l3", "value": {"name": "oob", "kind": "ethernet", "mtu": 1500, "enabled": true, "permanentMac": "52:54:00:aa:bb:04"}},
	{"op": "create", "collection": "segments", "localId": "s1", "value": {"name": "oob", "link": "@l3", "zone": "@z0",
		"addressing": {"ipv4": {"mode": "static", "addresses": ["198.51.100.8/24"]}, "ipv6": {"mode": "none"}}}},
	{"op": "replace", "collection": "management", "expectedVersion": "0", "value": {"segment": "@s0", "recoverySegments": ["@s1"]}}`, 1)
	f := newJoinFixtureWith(t, recovery)
	f.fetch(t)
	var mapping syncJoinMapping
	f.preview(t, nil, &mapping)
	if mapping.State != "join-mapping" || len(mapping.Join.Mapping) != 2 {
		t.Fatalf("mapping = %+v", mapping)
	}
	w := f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(f.a.sealed(t), syncTestPassphrase,
		map[string]any{"mapping": map[string]string{f.mgmt: f.mgmt}}), restoreCaps...)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "config.sync.joinMappingInvalid") {
		t.Fatalf("a wrong binding with another not mapped yet: %d %s", w.Code, w.Body)
	}
	// So is it when the wrong binding is the later one.
	var oob string
	for _, b := range mapping.Join.Mapping {
		if b.Segment != f.mgmt {
			oob = b.Segment
		}
	}
	w = f.b.call(f.api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(f.a.sealed(t), syncTestPassphrase,
		map[string]any{"mapping": map[string]string{oob: oob}}), restoreCaps...)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "config.sync.joinMappingInvalid") {
		t.Fatalf("a wrong later binding with an earlier one not mapped yet: %d %s", w.Code, w.Body)
	}
}

// A join that failed after it saved Accepted, and that the administrator abandons, leaves no Accepted behind: the
// node enabled on another, empty repository pushes and pulls there.
func TestSyncJoinAbandonedForgetsItsHead(t *testing.T) {
	f := newJoinFixture(t)
	f.fetch(t)
	f.b.sync.crash = func(point string) error {
		if point == "restore-accepted" {
			return errors.New("crash")
		}
		return nil
	}
	if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code == http.StatusOK {
		t.Fatalf("the failed join succeeded: %s", body)
	}
	f.b.sync.crash, f.b.sync.fetch = nil, nil // the restart
	if err := f.b.sync.configure(t.Context(), "git@example.com:other.git", syncTestHostKey, "b"); err != nil {
		t.Fatal(err)
	}
	if st := f.b.state(t); st.Accepted != "" || f.b.head(t) != "" {
		t.Fatalf("after abandoning: accepted %q, head %q", st.Accepted, f.b.head(t))
	}
	// The other repository gets an identity of its own, not the abandoned one's.
	if _, err := f.b.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.b.exportIdentity(t)
	f.b.probed(true)
	if err := f.b.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	b := &pullFixture{syncFixture: f.b, remote: filepath.Join(t.TempDir(), "other.git")}
	gitIn(t, filepath.Dir(b.remote), "init", "-q", "--bare", "-b", "main", b.remote)
	pushed := b.pushOut(t)
	if r := b.pull(t, b.remote, false); r.Error != nil {
		t.Fatal(r.Error)
	}
	if st := b.state(t); st.Refused != nil || st.Accepted != pushed {
		t.Fatalf("after the pull: refused %+v, accepted %q, want %s", st.Refused, st.Accepted, pushed)
	}
}

// A join that stopped once its branch moved says so in the status, until it is joined again; the fetch shows the
// signers it was verified with, which the join keeps.
func TestSyncJoinUnfinishedInTheStatus(t *testing.T) {
	f := newJoinFixture(t)
	f.fetch(t)
	status, err := f.b.sync.status(t.Context())
	if err != nil || status.Fetch == nil || len(status.Fetch.Signers) == 0 || status.Fetch.Signers[0].Principal == "" {
		t.Fatalf("the fetch's signers in the status: %+v, %v", status.Fetch, err)
	}
	f.b.sync.crash = func(point string) error {
		if point == "restore-moved" {
			return errors.New("crash")
		}
		return nil
	}
	if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code != http.StatusServiceUnavailable {
		t.Fatalf("join: %d %s", code, body)
	}
	f.b.sync.crash, f.b.sync.fetch = nil, nil // the restart
	if status, err = f.b.sync.status(t.Context()); err != nil || status.Unfinished == nil || status.Unfinished.Key != syncRestoreUnfinished {
		t.Fatalf("status after the crash: %+v, %v", status.Unfinished, err)
	}
	f.b.admin = f.a.syncFixture.admin // node b's accounts are node a's now
	f.fetch(t)
	if code, body := f.join(t, "join-2", map[string]string{f.mgmt: f.lan}); code != http.StatusOK {
		t.Fatalf("the retried join: %d %s", code, body)
	}
	if status, err = f.b.sync.status(t.Context()); err != nil || status.Unfinished != nil {
		t.Fatalf("status once joined: %+v, %v", status.Unfinished, err)
	}
}

// A join that saved the stores and stopped before its branch moved says that the settings changed and sync is off; the
// repository fetched again, the same join finishes it.
func TestSyncJoinStoppedAfterSaveSaysSo(t *testing.T) {
	f := newJoinFixture(t)
	f.fetch(t)
	f.b.sync.crash = func(point string) error {
		if point == "restore-saved" {
			return errors.New("crash")
		}
		return nil
	}
	code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan})
	if code != http.StatusServiceUnavailable || !strings.Contains(body, `"key":"api.sync.restoreUnfinished"`) {
		t.Fatalf("join: %d %s", code, body)
	}
	// Retried as the answer says, without a restart.
	f.b.sync.crash = nil
	f.b.admin = f.a.syncFixture.admin // node b's accounts are node a's now
	f.fetch(t)
	if code, body = f.join(t, "join-2", map[string]string{f.mgmt: f.lan}); code != http.StatusOK {
		t.Fatalf("the retried join: %d %s", code, body)
	}
	if st := f.b.state(t); !st.Enabled {
		t.Fatal("the retried join left sync disabled")
	}
}

// A retried join that moved the branch and stopped before its save leaves Accepted at the first join's head: the
// abandon forgets it all the same.
func TestSyncJoinAbandonedForgetsAnEarlierAttemptsHead(t *testing.T) {
	f := newJoinFixture(t)
	before := f.b.state(t)
	first := f.fetch(t)
	crashAt := func(at string) {
		f.b.sync.crash = func(point string) error {
			if point == at {
				return errors.New("crash")
			}
			return nil
		}
	}
	crashAt("restore-accepted")
	if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code == http.StatusOK {
		t.Fatalf("the failed join succeeded: %s", body)
	}
	f.b.sync.crash, f.b.sync.fetch = nil, nil // the restart
	f.b.admin = f.a.syncFixture.admin         // node b's accounts are node a's now
	f.a.saveZone(t, "Meanwhile")
	f.a.pushOut(t)
	second := f.fetch(t)
	crashAt("restore-moved")
	if code, body := f.join(t, "join-2", map[string]string{f.mgmt: f.lan}); code == http.StatusOK {
		t.Fatalf("the retried join succeeded: %s", body)
	}
	f.b.sync.crash, f.b.sync.fetch = nil, nil
	if st := f.b.state(t); st.Accepted != first.Head || f.b.head(t) != second.Head || first.Head == second.Head {
		t.Fatalf("before abandoning: accepted %q, head %q, want %s and %s", st.Accepted, f.b.head(t), first.Head, second.Head)
	}
	if err := f.b.sync.configure(t.Context(), "git@example.com:other.git", syncTestHostKey, "b"); err != nil {
		t.Fatal(err)
	}
	// The signers and recipient are those before the first attempt, not what it saved, which the retry started from.
	if st := f.b.state(t); st.Accepted != "" || f.b.head(t) != "" || !slices.Equal(st.AllowedSigners, before.AllowedSigners) ||
		st.ExportedRecipient != before.ExportedRecipient {
		t.Fatalf("after abandoning: accepted %q, head %q, signers %q, want %q, recipient %q, want %q", st.Accepted, f.b.head(t),
			st.AllowedSigners, before.AllowedSigners, st.ExportedRecipient, before.ExportedRecipient)
	}
}

// An abandon stopped after the branch went and before configure's save has forgotten the accepted head and put back
// the allowed signers already.
func TestSyncJoinAbandonInterruptedForgetsItsHead(t *testing.T) {
	f := newJoinFixture(t)
	before := f.b.state(t).AllowedSigners
	f.fetch(t)
	f.b.sync.crash = func(point string) error {
		if point == "restore-accepted" || point == "sync-abandoned" {
			return errors.New("crash")
		}
		return nil
	}
	if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code == http.StatusOK {
		t.Fatalf("the failed join succeeded: %s", body)
	}
	f.b.sync.fetch = nil // the restart
	if err := f.b.sync.configure(t.Context(), "git@example.com:other.git", syncTestHostKey, "b"); err == nil {
		t.Fatal("the crashed configure succeeded")
	}
	f.b.sync.crash = nil
	if st := f.b.state(t); st.Accepted != "" || f.b.head(t) != "" || !slices.Equal(st.AllowedSigners, before) {
		t.Fatalf("after the stopped abandon: accepted %q, head %q, signers %q, want %q", st.Accepted, f.b.head(t), st.AllowedSigners, before)
	}
}

// interruptedFrom runs node b's restore (join false, as node a) or join of node a's repository, stopped at the crash
// point at ("" runs it through), after giving node b an allowed signer and an exported identity of its own. It
// returns node b's name and its
// settings before the restore. A restore of node a on node b takes node a's name: only the join keeps node b's.
func (f *joinFixture) interruptedFrom(t *testing.T, at string, join bool) (string, syncSettings) {
	t.Helper()
	node := "b"
	var mapping map[string]string
	if join {
		mapping = map[string]string{f.mgmt: f.lan}
	} else {
		node = "a"
		if err := f.b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, node); err != nil {
			t.Fatal(err)
		}
	}
	_, local := testSigningKey(t)
	if _, _, err := f.b.sync.setSigners(t.Context(), []string{"admin:local " + local}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.b.exportIdentity(t)
	include := true
	before := f.b.state(t)
	before.Netplane = &include // as a new history keeps it
	if err := f.b.sync.save(before); err != nil {
		t.Fatal(err)
	}
	f.fetchFor(t, node, join)
	stopped := false
	f.b.sync.crash = func(point string) error {
		if point == at {
			stopped = true
			return errors.New("crash")
		}
		return nil
	}
	if code, body := f.join(t, "restore-1", mapping); (code == http.StatusOK) != (at == "") || stopped != (at != "") {
		t.Fatalf("the restore stopped at %q (reached: %v): %d %s", at, stopped, code, body)
	}
	f.b.sync.crash, f.b.sync.fetch = nil, nil // the restart
	return node, before
}

// A restore or join stopped anywhere before its commit, and abandoned for another repository, leaves the allowed
// signers and exported recipient the node had before it: a commit signed by the fetched repository's administrator
// is refused there, and the fetched repository's identity, left in the identity file, is not exported, so enabling
// waits for the administrator to export it again or generate another.
func TestSyncAbandonedRestorePutsBackTheSigners(t *testing.T) {
	for _, join := range []bool{false, true} {
		// Only restore-accepted follows the fetched signers' save; the earlier points guard the order of the saves.
		for _, at := range []string{"restore-saved", "restore-moved", "restore-accepted"} {
			t.Run(fmt.Sprintf("join %v, stopped at %s", join, at), func(t *testing.T) {
				f := newJoinFixture(t)
				node, before := f.interruptedFrom(t, at, join)
				if err := f.b.sync.configure(t.Context(), "git@example.com:other.git", syncTestHostKey, node); err != nil {
					t.Fatal(err)
				}
				st := f.b.state(t)
				if !slices.Equal(st.AllowedSigners, before.AllowedSigners) || st.ExportedRecipient != before.ExportedRecipient ||
					st.BeforeRestore != nil || f.b.head(t) != "" || st.Netplane == nil || !*st.Netplane {
					t.Fatalf("after abandoning: signers %q, want %q; recipient %q, want %q; before restore %+v, head %q, Netplane %v",
						st.AllowedSigners, before.AllowedSigners, st.ExportedRecipient, before.ExportedRecipient, st.BeforeRestore, f.b.head(t), st.Netplane)
				}
				if at == "restore-accepted" { // the identity file is node a's
					if err := f.b.sync.setEnabled(t.Context(), true); err != errSyncIdentityNotExported {
						t.Fatalf("enable with the abandoned repository's identity = %v, want %v", err, errSyncIdentityNotExported)
					}
				}
				if id, err := f.b.sync.identity(); err != nil {
					t.Fatal(err)
				} else if !f.b.state(t).exported(id) {
					if _, err = f.b.sync.generateIdentity(t.Context()); err != nil {
						t.Fatal(err)
					}
					f.b.exportIdentity(t)
				}
				f.b.probed(true)
				if err := f.b.sync.setEnabled(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				b := &pullFixture{syncFixture: f.b, remote: filepath.Join(t.TempDir(), "other.git")}
				gitIn(t, filepath.Dir(b.remote), "init", "-q", "--bare", "-b", "main", b.remote)
				b.pushOut(t)
				admin := newPeer(t, b.remote)
				admin.key, admin.public = f.a.admin.key, f.a.admin.public
				head := admin.commit(map[string]string{"nodes/c/manifest.json": "{}", "nodes/c/config.json": `{"c":1}`}, false)
				b.pull(t, b.remote, false)
				if st := b.state(t); st.Refused == nil || st.Refused.Head != head || st.Refused.Reason.Key != "gitsync.range.unknownSigner" {
					t.Fatalf("the fetched repository's administrator's commit: refused %+v, held %+v", st.Refused, st.Held)
				}
			})
		}
	}
}

// A restore or join that commits keeps the fetched repository's allowed signers, as does one stopped after its
// commit, which Enable finishes: moving that node to another repository moves its history, not a restore's. Neither
// keeps what the restore replaced.
func TestSyncRestoreKeepsTheFetchedSigners(t *testing.T) {
	for _, join := range []bool{false, true} {
		for _, at := range []string{"", "restore-committed"} {
			t.Run(fmt.Sprintf("join %v, stopped at %q", join, at), func(t *testing.T) {
				f := newJoinFixture(t)
				admin := "admin:ops " + f.a.admin.public
				if !slices.Contains(f.a.state(t).AllowedSigners, admin) {
					t.Fatalf("node a's signers %q lack its administrator", f.a.state(t).AllowedSigners)
				}
				node, _ := f.interruptedFrom(t, at, join)
				if at != "" {
					if err := f.b.sync.configure(t.Context(), "git@example.com:other.git", syncTestHostKey, node); err != nil {
						t.Fatal(err)
					}
					if err := f.b.sync.setEnabled(t.Context(), true); err != nil {
						t.Fatal(err)
					}
				}
				if st := f.b.state(t); !slices.Contains(st.AllowedSigners, admin) || st.BeforeRestore != nil {
					t.Fatalf("after the restore: signers %q, before restore %+v", st.AllowedSigners, st.BeforeRestore)
				}
			})
		}
	}
}
