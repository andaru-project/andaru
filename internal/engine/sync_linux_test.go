package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
)

const syncTestHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

type syncFixture struct {
	sync       *syncCoordinator
	store      *config.Store
	identities interface {
		syncIdentities
		SetPassword(context.Context, string, int64, []byte, []byte) (int64, error)
		VerifyPassword(context.Context, string, []byte) (bool, error)
	}
	stateDir  string
	admin     identity.Account
	revision  int64
	mu        sync.Mutex
	published map[string][][]byte
}

// newSyncFixture is an engine's stores with an administrator, and the settings repository in a temporary directory.
func newSyncFixture(t *testing.T) *syncFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the stores require root")
	}
	for _, tool := range []string{"git", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("ANDARU_TEST_REQUIRE_TOOLS") == "1" {
				t.Fatalf("%s is required", tool)
			}
			t.Skipf("%s is not installed", tool)
		}
	}
	ctx := t.Context()
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	identities, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { identities.Close() })
	f := &syncFixture{stateDir: stateDir, store: store, identities: identities, published: map[string][][]byte{}}
	if f.admin, f.revision, err = identities.BootstrapAdmin(ctx, "operator", "Operator", []byte("unique-admin-password-41")); err != nil {
		t.Fatal(err)
	}
	f.sync = newSyncCoordinator(stateDir, store, identities, func(topic string, payload []byte, durable bool) error {
		if durable != strings.HasPrefix(topic, "notification/") {
			t.Errorf("%s published with durable %v", topic, durable)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.published[topic] = append(f.published[topic], payload)
		return nil
	})
	f.sync.repo = filepath.Join(t.TempDir(), "repo")
	f.sync.inbox = t.TempDir() // never the host's, whose restore bundle dropRestore removes
	if err = os.Mkdir(f.sync.repo, 0o750); err != nil {
		t.Fatal(err)
	}
	return f
}

// providerAdministrator is an Administrator who signs in through the provider, and so has no password.
func (f *syncFixture) providerAdministrator(t *testing.T) identity.Account {
	t.Helper()
	account, err := f.identities.(identity.Store).SyncProviderAccount(t.Context(), identity.ProviderSignIn{
		External:          identity.ExternalIdentity{Issuer: "https://auth.example.net", Subject: "alice"},
		PreferredUsername: "alice", RoleIDs: []string{authz.AdministratorRoleID},
	})
	if err != nil {
		t.Fatal(err)
	}
	return account
}

// enable sets the repository up as the API does and enables it.
func (f *syncFixture) enable(t *testing.T) {
	t.Helper()
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.exportIdentity(t)
	f.probed(true)
	if err := f.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
}

// probed records the answer of a probe made under the pinned key: whether the repository is empty.
func (f *syncFixture) probed(empty bool) {
	f.sync.mu.Lock()
	defer f.sync.mu.Unlock()
	f.sync.probe = &syncProbeState{ProbeResult: gitsync.ProbeResult{ID: "probe", HostKey: syncTestHostKey, Empty: &empty}}
}

// exportIdentity exports the identity file, as the API does once it sent it.
func (f *syncFixture) exportIdentity(t *testing.T) []byte {
	t.Helper()
	sealed, recipient, err := f.sync.exportIdentity(t.Context(), syncTestPassphrase)
	if err == nil {
		err = f.sync.markExported(recipient)
	}
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func (f *syncFixture) saveZone(t *testing.T, name string) config.Version {
	t.Helper()
	result, err := f.store.Save(t.Context(), authz.Actor{Kind: authz.ActorAccount, ID: f.admin.ID}, config.Changes{Operations: []config.Operation{{
		Op: "create", Collection: "zones", Value: json.RawMessage(`{"name":"` + name + `"}`),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return result.SavedVersion
}

// TestSyncCommitNamesADeletedObject: a deleted object is named from the version before it.
func TestSyncCommitNamesADeletedObject(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	v := f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	view, err := f.store.Version(t.Context(), v)
	if err != nil || len(view.Changes) != 1 {
		t.Fatalf("version %s: %+v, %v", v, view.Changes, err)
	}
	id := view.Changes[0].ID
	if _, err = f.store.Save(t.Context(), authz.Actor{Kind: authz.ActorAccount, ID: f.admin.ID}, config.Changes{Operations: []config.Operation{{
		Op: "delete", Collection: "zones", ID: id, ExpectedVersion: &v,
	}}}); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if subject := strings.TrimSpace(f.git(t, "log", "-1", "--format=%s")); subject != `Change zones "Guests"` {
		t.Errorf("subject = %q", subject)
	}
	if body := f.git(t, "log", "-1", "--format=%b"); !strings.Contains(body, "D zones/"+id+` "Guests"`) {
		t.Errorf("body:\n%s", body)
	}
}

// A version saved while an update is on trial, as a migration at the engine's start saves one, reaches the repository only
// once the update has passed: this box may take it back.
func TestSyncWaitsForATrial(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	before, published := f.head(t), len(f.published)
	onTrial := true
	f.sync.onTrial = func() bool { return onTrial }
	f.saveZone(t, "Guests")
	if next := f.sync.cycle(t.Context()); next != syncTrialEvery || f.head(t) != before || len(f.published) != published {
		t.Fatalf("next look in %s, head %s, was %s", next, f.head(t), before)
	}
	onTrial = false
	f.sync.cycle(t.Context())
	if f.head(t) == before {
		t.Fatal("the version was not committed after the trial")
	}
}

func (f *syncFixture) git(t *testing.T, args ...string) string {
	t.Helper()
	out, err := f.sync.git(t.Context(), "", args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// deliver hands a result to the coordinator as the bus does, and has the run loop take it.
func (f *syncFixture) deliver(t *testing.T, topic string, payload []byte) {
	t.Helper()
	f.sync.receive(topic, payload)
	select {
	case m := <-f.sync.results:
		f.sync.handle(t.Context(), m)
	default:
		t.Fatal("the result was not queued")
	}
}

// head is the local repository's HEAD commit, "" before the first.
func (f *syncFixture) head(t *testing.T) string {
	t.Helper()
	head, err := f.sync.head(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// result delivers outbound's result of the push last asked for, for commit.
func (f *syncFixture) result(t *testing.T, commit, state string) {
	t.Helper()
	f.resultOf(t, f.sync.askID, commit, state)
}

// resultOf delivers outbound's result of the push ask id.
func (f *syncFixture) resultOf(t *testing.T, id, commit, state string) {
	t.Helper()
	payload, err := bus.NewEvent(gitsync.ResultType, "andaru-outbound", gitsync.Result{ID: id, Commit: commit, State: state, Error: msg.New(syncUnavailable)})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(t, gitsync.ResultTopic, payload)
}

// notices are the sync notifications published, decoded, in order.
func (f *syncFixture) notices(t *testing.T) []notify.Raise {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []notify.Raise
	for _, payload := range f.published["notification/"+syncSource] {
		var e struct{ Data notify.Raise }
		if err := json.Unmarshal(payload, &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e.Data)
	}
	return out
}

// lastNotice is the last sync notification published.
func (f *syncFixture) lastNotice(t *testing.T) notify.Raise {
	t.Helper()
	notices := f.notices(t)
	if len(notices) == 0 {
		t.Fatal("no notification")
	}
	return notices[len(notices)-1]
}

// changePassword changes the administrator's password, which changes the users documents.
func (f *syncFixture) changePassword(t *testing.T) {
	t.Helper()
	if _, err := f.identities.SetPassword(t.Context(), f.admin.ID, f.revision, []byte("another-unique-password-42"), nil); err != nil {
		t.Fatal(err)
	}
}

// pushed records a push result as one delivered while sync was enabled, with its notification raised.
func (f *syncFixture) pushed(t *testing.T, state string) {
	t.Helper()
	st, err := f.sync.load()
	if err != nil {
		t.Fatal(err)
	}
	st.LastPush = &syncPushState{Result: gitsync.Result{Commit: f.head(t), State: state}}
	if err = f.sync.save(st); err != nil {
		t.Fatal(err)
	}
	f.sync.tell(state, true, gitsync.Result{})
}

// call serves one API request as an administrator with caps, or as root over the socket when caps is nil.
func (f *syncFixture) call(api *syncAPI, method, path, body string, caps ...authz.Capability) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(withFetch(api, path, body)))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	ctx := context.WithValue(r.Context(), peerKey{}, peerIdentity{verified: true})
	if caps != nil {
		actor := requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: f.admin.ID}, AccountID: f.admin.ID, Source: "127.0.0.1", Capabilities: caps}
		ctx = context.WithValue(r.Context(), authenticatedActorKey{}, actor)
	}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r.WithContext(ctx))
	return w
}

// withFetch names the last fetch in a restore's preview or restore whose body names none, as the web UI names the
// fetch it shows.
func withFetch(api *syncAPI, path, body string) string {
	if path != "/api/v1/sync/restore" && path != "/api/v1/sync/restore/preview" {
		return body
	}
	api.sync.mu.Lock()
	fetch := api.sync.fetch
	api.sync.mu.Unlock()
	var m map[string]any
	if fetch == nil || json.Unmarshal([]byte(body), &m) != nil {
		return body
	}
	if _, named := m["fetch"]; !named {
		m["fetch"] = fetch.ID
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

// api is the settings repository's API over the fixture, auditing to audits when it is not nil.
func (f *syncFixture) api(audits *audit.Store) *syncAPI {
	return &syncAPI{sync: f.sync, audits: audits, backups: &backupHandler{security: newSecurityCoordinator(f.identities.(identity.Store), audits, f.stateDir)}, locked: func(_ context.Context, fn func() error) error { return fn() },
		reconcile: func(context.Context) error { return nil }}
}

// pulls counts the pulls asked for.
func (f *syncFixture) pulls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.published[gitsync.FetchTopic])
}

// pushes counts the pushes asked for.
func (f *syncFixture) pushes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.published[gitsync.PushTopic])
}

// commits are the local repository's commits, oldest first, as their saved-version trailers.
func (f *syncFixture) commits(t *testing.T) []string {
	t.Helper()
	if f.head(t) == "" {
		return nil
	}
	return strings.Fields(f.git(t, "log", "--reverse", "--format=%(trailers:key="+syncTrailer+",valueonly=true)"))
}

// A save makes exactly one commit, signed by the node's signing key, and an equal export makes none.
func TestSyncCommitsEachSaveOnceSigned(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	first := f.commits(t)
	if len(first) != 1 {
		t.Fatalf("commits after enabling = %v, want the saved head", first)
	}
	v := f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	f.sync.cycle(t.Context())
	if got := f.commits(t); len(got) != 2 || got[1] != string(v) {
		t.Fatalf("commits = %v, want %v then %s", got, first, v)
	}
	if f.sync.commitErr != nil {
		t.Fatalf("commit error after an equal export: %v", f.sync.commitErr)
	}
	if shared := strings.TrimSpace(f.git(t, "config", "core.sharedRepository")); shared != "0640" {
		t.Errorf("core.sharedRepository = %q", shared)
	}
	signers := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(signers, []byte("node:a "+f.sync.publicKey("signing")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.git(t, "-c", "gpg.ssh.allowedSignersFile="+signers, "verify-commit", "HEAD")
	message := f.git(t, "log", "-1", "--format=%B")
	if first := f.git(t, "log", "-1", "--format=%B", "HEAD~"); !strings.Contains(first, "Save settings version") || !strings.Contains(first, "Saved by root") {
		t.Errorf("a version without changes lacks its subject or actor:\n%s", first)
	}
	if subject := strings.TrimSpace(f.git(t, "log", "-1", "--format=%s")); subject != `Change zones "Guests"` {
		t.Errorf("subject = %q", subject)
	}
	for _, want := range []string{"\nA zones/zon_", " \"Guests\"\n", "Saved by operator", syncTrailer + ": " + string(v)} {
		if !strings.Contains(message, want) {
			t.Errorf("message lacks %q:\n%s", want, message)
		}
	}
	if author := strings.TrimSpace(f.git(t, "log", "-1", "--format=%an <%ae>")); author != "Andaru <a>" {
		t.Errorf("author = %q", author)
	}
	if out := f.git(t, "ls-tree", "-r", "--name-only", "HEAD"); !strings.Contains(out, "nodes/a/config.json") || !strings.Contains(out, syncCredentialsPath) {
		t.Errorf("tree:\n%s", out)
	}
	if strings.Contains(f.git(t, "show", "HEAD:"+syncCredentialsPath), "argon2") {
		t.Error("a password hash is in the repository in plain text")
	}
	// The head waits for its push: the job names it, and leaves the bus's log alone (checked by the publisher).
	pushes := f.published[gitsync.PushTopic]
	var job struct{ Data gitsync.Push }
	if len(pushes) == 0 || json.Unmarshal(pushes[len(pushes)-1], &job) != nil || job.Data.Commit != f.head(t) || !strings.Contains(string(job.Data.DeployKey.SecretValue), "OPENSSH PRIVATE KEY") {
		t.Fatalf("push job = %+v", job.Data)
	}
}

// Versions saved while the engine did not commit are committed in order after a restart, each with HEAD's users;
// only the newest takes the users' change.
func TestSyncCatchUpCommitsEveryMissedVersionInOrder(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	first := f.commits(t)
	missed := []string{string(f.saveZone(t, "One")), string(f.saveZone(t, "Two")), string(f.saveZone(t, "Three"))}
	f.changePassword(t)
	restarted := newSyncCoordinator(filepath.Dir(f.sync.dir), f.store, f.identities, f.sync.publish)
	restarted.repo = f.sync.repo
	restarted.cycle(t.Context())
	if got, want := f.commits(t), append(first, missed...); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("commits = %v, want %v", got, want)
	}
	for i, want := range []bool{false, false, true} {
		changed := strings.Contains(f.git(t, "diff", "--name-only", "HEAD~"+string(rune('3'-i)), "HEAD~"+string(rune('2'-i))), syncCredentialsPath)
		if changed != want {
			t.Errorf("version %s changed the credentials: %v, want %v", missed[i], changed, want)
		}
	}
}

// A change of the users alone makes a commit with the head's trailer.
func TestSyncCommitsAUserChange(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	f.changePassword(t)
	f.sync.cycle(t.Context())
	got := f.commits(t)
	if len(got) != 2 || got[0] != got[1] {
		t.Fatalf("commits = %v, want two of the same version", got)
	}
	if subject := strings.TrimSpace(f.git(t, "log", "-1", "--format=%s")); subject != "Change users" {
		t.Errorf("subject = %q", subject)
	}
}

// A push result is recorded, stops the job being asked for again, and raises or clears its notification.
func TestSyncPushResults(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	if wait := f.sync.cycle(t.Context()); wait <= syncPushEvery-time.Second || wait > syncPushEvery {
		t.Fatalf("wait with a push out = %v", wait)
	}
	head := f.head(t)
	result := func(state string) { f.result(t, head, state) }
	result(gitsync.StateUnreachable)
	if raised := f.lastNotice(t); raised.Key != "sync/unreachable" || raised.Severity == "" {
		t.Fatalf("notification = %+v", raised)
	}
	pushes := f.pushes()
	// The wait is the pull's, which comes sooner than the next ask.
	if wait := f.sync.cycle(t.Context()); wait > syncPullEvery || f.pushes() != pushes {
		t.Fatalf("a reported head was asked for again: wait %v", wait)
	}
	result(gitsync.StatePushed)
	st, _ := f.sync.load()
	if st.LastPush == nil || st.LastPush.State != gitsync.StatePushed || st.LastPush.Commit != head {
		t.Fatalf("last push = %+v", st.LastPush)
	}
	if cleared := f.lastNotice(t); cleared.Key != "sync/unreachable" || cleared.Severity != "" {
		t.Fatalf("not cleared: %+v", cleared)
	}
}

// The API refuses enabling before the identity is exported and the host key pinned, and refuses the identity and
// its export without the password or backups.exportSecrets.
func TestSyncAPIRefusals(t *testing.T) {
	f := newSyncFixture(t)
	api, _ := f.restoreAPI(t)
	call := func(method, path, body string, caps ...authz.Capability) *httptest.ResponseRecorder {
		return f.call(api, method, path, body, caps...)
	}
	all := []authz.Capability{authz.BackupsCreate, authz.BackupsExportSecrets}
	password := `{"password":"unique-admin-password-41"}`
	expect := func(w *httptest.ResponseRecorder, code int, key string) {
		t.Helper()
		if w.Code != code || key != "" && !strings.Contains(w.Body.String(), `"key":"`+key+`"`) {
			t.Fatalf("answer %d %s, want %d %s", w.Code, w.Body.String(), code, key)
		}
	}
	expect(call(http.MethodPost, "/api/v1/sync/identity", password, authz.BackupsCreate), http.StatusForbidden, string(backupSecretExportForbidden))
	expect(call(http.MethodPost, "/api/v1/sync/identity", `{"password":"wrong-password"}`, all...), http.StatusForbidden, string(backupPasswordIncorrect))
	expect(call(http.MethodPost, "/api/v1/sync/identity", `{}`, all...), http.StatusForbidden, string(backupSecretExportForbidden))
	export := `{"password":"unique-admin-password-41","passphrase":"correct horse battery staple"}`
	expect(call(http.MethodPost, "/api/v1/sync/identity/export", export, all...), http.StatusConflict, string(syncIdentityRequired))
	expect(call(http.MethodPost, "/api/v1/sync/identity", password, all...), http.StatusOK, "")
	expect(call(http.MethodPost, "/api/v1/sync/identity/export", export, authz.BackupsCreate), http.StatusForbidden, string(backupSecretExportForbidden))
	expect(call(http.MethodPost, "/api/v1/sync/identity/export", `{"passphrase":"correct horse battery staple"}`, all...), http.StatusForbidden, string(backupSecretExportForbidden))
	expect(call(http.MethodPut, "/api/v1/sync/settings", `{"repositoryUrl":" git@example.com:settings.git\n","nodeName":"a "}`, all...), http.StatusOK, "")
	expect(call(http.MethodPost, "/api/v1/sync/enable", password, all...), http.StatusConflict, string(syncHostKeyRequired))
	expect(call(http.MethodPut, "/api/v1/sync/settings", `{"repositoryUrl":"git@example.com:settings.git","nodeName":"a","hostKey":"`+syncTestHostKey+`"}`, all...), http.StatusOK, "")
	expect(call(http.MethodPost, "/api/v1/sync/enable", password, all...), http.StatusConflict, string(syncIdentityNotExported))
	w := call(http.MethodPost, "/api/v1/sync/identity/export", export, all...)
	expect(w, http.StatusOK, "")
	if !bytes.HasPrefix(w.Body.Bytes(), []byte("age-encryption.org/v1\n-> scrypt ")) {
		t.Fatalf("export is not an age scrypt file: %q", w.Body.Bytes()[:min(40, w.Body.Len())])
	}
	if w := call(http.MethodPost, "/api/v1/sync/identity/export", `{"passphrase":"correct horse battery staple"}`); w.Code != http.StatusOK {
		t.Fatalf("root's export without a password: %d %s", w.Code, w.Body.String())
	}
	expect(call(http.MethodPost, "/api/v1/sync/enable", `{}`, all...), http.StatusForbidden, string(backupSecretExportForbidden))
	expect(call(http.MethodPost, "/api/v1/sync/enable", password, all...), http.StatusConflict, string(syncProbePending))
	f.probed(true)
	expect(call(http.MethodPost, "/api/v1/sync/enable", password, all...), http.StatusOK, "")
	expect(call(http.MethodPost, "/api/v1/sync/identity", password, all...), http.StatusConflict, string(syncEnabled))
	if status := call(http.MethodGet, "/api/v1/sync", "", authz.BackupsCreate); !strings.Contains(status.Body.String(), `"enabled":true`) || strings.Contains(status.Body.String(), "PRIVATE") {
		t.Fatalf("status: %s", status.Body.String())
	}
}

// A rejected push raises its own notification, is not asked for again on a timer, and a pushed result clears it.
func TestSyncRejectedPush(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	head := f.head(t)
	f.result(t, head, gitsync.StateRejected)
	last := f.lastNotice(t)
	if last.Key != "sync/rejected" || last.Severity == "" || last.Subject.Key != noticeSyncRejectedSubject || last.Detail.Key != noticeSyncRefusedDetail || len(last.Lines) != 1 {
		t.Fatalf("notification = %+v", last)
	}
	// Refused as not a fast-forward, it says the repository holds commits this node lacks.
	payload, err := bus.NewEvent(gitsync.ResultType, "andaru-outbound", gitsync.Result{ID: f.sync.askID, Commit: head, State: gitsync.StateRejected, Behind: true})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(t, gitsync.ResultTopic, payload)
	if last = f.lastNotice(t); last.Detail.Key != noticeSyncRejectedDetail {
		t.Fatalf("behind: notification = %+v", last)
	}
	pushes, pulls := f.pushes(), f.pulls()
	f.sync.askedAt = f.sync.askedAt.Add(-2 * syncUnreachableEvery)
	if wait := f.sync.cycle(t.Context()); wait > syncPullEvery || f.pushes() != pushes {
		t.Fatalf("a rejected head was asked for again: wait %v", wait)
	}
	if f.pulls() != pulls+1 {
		t.Fatal("a push rejected as behind asked for no pull")
	}
	f.result(t, head, gitsync.StatePushed)
	if last = f.lastNotice(t); last.Key != "sync/rejected" || last.Severity != "" {
		t.Fatalf("not cleared: %+v", last)
	}
}

// A push outbound reported unreachable is asked for again every syncUnreachableEvery.
func TestSyncRepublishesUnreachable(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	f.result(t, f.head(t), gitsync.StateUnreachable)
	pushes := f.pushes()
	f.sync.cycle(t.Context())
	if f.pushes() != pushes {
		t.Fatal("asked again before syncUnreachableEvery")
	}
	f.sync.askedAt = f.sync.askedAt.Add(-syncUnreachableEvery - time.Minute)
	f.sync.cycle(t.Context())
	if f.pushes() != pushes+1 {
		t.Fatalf("pushes = %d, want %d", f.pushes(), pushes+1)
	}
}

// Results that are not a commit of this repository, and probe answers to another probe, are dropped.
func TestSyncDropsForeignResults(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	for _, commit := range []string{"HEAD", "--all", strings.Repeat("0", 40)} {
		f.result(t, commit, gitsync.StatePushed)
	}
	if st, _ := f.sync.load(); st.LastPush != nil {
		t.Fatalf("last push = %+v", st.LastPush)
	}
	id, err := f.sync.askProbe()
	if err != nil {
		t.Fatal(err)
	}
	probe := func(id string) {
		payload, err := bus.NewEvent(gitsync.ProbeResultType, "andaru-outbound", gitsync.ProbeResult{ID: id, HostKey: syncTestHostKey})
		if err != nil {
			t.Fatal(err)
		}
		f.deliver(t, gitsync.ProbeResultTopic, payload)
	}
	probe("another")
	if !f.sync.probe.Pending {
		t.Fatalf("a result for another probe was taken: %+v", f.sync.probe)
	}
	probe(id)
	if f.sync.probe.Pending || f.sync.probe.HostKey != syncTestHostKey || f.sync.probe.Fingerprint == "" {
		t.Fatalf("probe = %+v", f.sync.probe)
	}
}

// receive never waits for the coordinator, which may be busy committing.
func TestSyncReceiveDoesNotBlock(t *testing.T) {
	f := newSyncFixture(t)
	f.sync.mu.Lock()
	defer f.sync.mu.Unlock()
	done := make(chan struct{})
	go func() {
		for range cap(f.sync.results) + 1 {
			f.sync.receive(gitsync.ResultTopic, []byte("{}"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("receive blocked")
	}
}

// A failed commit is tried again after syncPushEvery, not after syncIdle.
func TestSyncRetriesAFailedCommit(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	if err := os.Remove(filepath.Join(f.sync.dir, "identity")); err != nil {
		t.Fatal(err)
	}
	if wait := f.sync.cycle(t.Context()); wait != syncPushEvery || f.sync.commitErr == nil || f.sync.commitErr.Key != syncIdentityMissing {
		t.Fatalf("wait %v, commit error %#v", wait, f.sync.commitErr)
	}
	if err := f.sync.setEnabled(t.Context(), false); err != nil || f.sync.commitErr != nil {
		t.Fatalf("disabling kept the commit error %v: %v", f.sync.commitErr, err)
	}
}

// A failed commit stops the push: its Processed may be stale, and a pushed head becomes Accepted.
func TestSyncNoPushAfterAFailedCommit(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	f.sync.asked = "" // the head is asked for again, as after a move
	pushes := f.pushes()
	if err := os.Remove(filepath.Join(f.sync.dir, "identity")); err != nil {
		t.Fatal(err)
	}
	f.saveZone(t, "Guests")
	if f.sync.cycle(t.Context()); f.sync.commitErr == nil || f.pushes() != pushes {
		t.Fatalf("commit error %v, pushes %d (were %d)", f.sync.commitErr, f.pushes(), pushes)
	}
}

// A commit without the saved-version trailer is a keyed commit error, not git's text.
func TestSyncTrailerMissing(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	// The node's own commit, which names its version: a damaged one fails.
	if _, err := f.sync.git(t.Context(), "No trailer\n", "-c", "user.name=t", "-c", "user.email=a", "commit", "--amend", "--no-verify", "-F", "-"); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if e := f.sync.commitErr; e == nil || e.Key != syncTrailerMissing || e.Params["commit"] != f.head(t) {
		t.Fatalf("commit error %#v", e)
	}
	// Another committer's, such as an administrator's, names none: catch-up goes on from Processed.
	if _, err := f.sync.git(t.Context(), "No trailer\n", "-c", "user.name=t", "-c", "user.email=t", "commit", "--amend", "--no-verify", "-F", "-"); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if e := f.sync.commitErr; e != nil {
		t.Fatalf("commit error %#v", e)
	}
}

// The identity cannot be replaced, nor the node renamed, once the local repository holds commits.
func TestSyncRefusesChangesTheRepositoryHolds(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sync.generateIdentity(t.Context()); err != errSyncIdentityInUse {
		t.Fatalf("generate identity: %v", err)
	}
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", "", "b"); err != errSyncNodeInUse {
		t.Fatalf("rename: %v", err)
	}
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", "", "a"); err != nil {
		t.Fatal(err)
	}
}

// Another repository or host key, enabling and disabling forget the last push and clear its notifications; settings
// without a host key keep the pin unless the repository changes.
func TestSyncSettingsForgetThePush(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	head := f.head(t)
	// forgotten checks the step forgot the push and cleared the notification raised before it.
	forgotten := func(step string) {
		t.Helper()
		st, _ := f.sync.load()
		notices := f.notices(t)
		state := map[string]string{}
		for _, n := range notices {
			state[n.Key] = n.Severity
		}
		if st.LastPush != nil || notices[len(notices)-1].Severity != "" || state["sync/unreachable"] != "" || state["sync/rejected"] != "" {
			t.Fatalf("%s: last push %+v, notifications %+v", step, st.LastPush, notices)
		}
	}
	f.result(t, head, gitsync.StateUnreachable)
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	forgotten("disable")
	f.pushed(t, gitsync.StateRejected)
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", "", "a"); err != nil {
		t.Fatal(err)
	}
	if st, _ := f.sync.load(); st.HostKey != syncTestHostKey || st.LastPush == nil {
		t.Fatalf("the same settings dropped the pin or the push: %+v", st)
	}
	if err := f.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	forgotten("enable")
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	f.pushed(t, gitsync.StateRejected)
	if err := f.sync.configure(t.Context(), "git@example.com:other.git", "", "a"); err != nil {
		t.Fatal(err)
	}
	forgotten("another repository")
	if st, _ := f.sync.load(); st.HostKey != "" {
		t.Fatalf("another repository kept the pin %q", st.HostKey)
	}
}

// The last version processed counts as written even when HEAD's trailer is older, so a users' change after it is
// committed as one.
func TestSyncRemembersTheProcessedVersion(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	older := f.commits(t)[0]
	f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	// HEAD's trailer names the older version, as when the newer one's export equalled it.
	if _, err := f.sync.git(t.Context(), "Older\n\n"+syncTrailer+": "+older+"\n", "-c", "user.name=t", "-c", "user.email=t",
		"commit", "--amend", "--no-verify", "-F", "-"); err != nil {
		t.Fatal(err)
	}
	f.changePassword(t)
	f.sync.cycle(t.Context())
	if subject := strings.TrimSpace(f.git(t, "log", "-1", "--format=%s")); subject != "Change users" {
		t.Errorf("subject = %q", subject)
	}
}

// Git neither runs the repository's hooks nor finds a repository above it.
func TestSyncGitIsConfined(t *testing.T) {
	f := newSyncFixture(t)
	parent := filepath.Dir(f.sync.repo)
	for _, args := range [][]string{{"init", "-q", parent}, {"-C", parent, "-c", "user.name=t", "-c", "user.email=t", "commit", "-q", "--allow-empty", "-m", "parent"}} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if out, err := f.sync.git(t.Context(), "", "rev-parse", "--git-dir"); err == nil {
		t.Fatalf("git found the parent repository: %s", out)
	}
	f.enable(t)
	f.sync.cycle(t.Context())
	marker := filepath.Join(t.TempDir(), "ran")
	if err := os.WriteFile(filepath.Join(f.sync.repo, ".git", "hooks", "post-commit"), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	if len(f.commits(t)) != 2 {
		t.Fatalf("commits = %v", f.commits(t))
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the repository's post-commit hook ran")
	}
}

// Each change through the API is audited as succeeded, the identity's export with its target.
func TestSyncAPIAudits(t *testing.T) {
	f := newSyncFixture(t)
	audits, err := audit.Open(t.Context(), f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	api := f.api(audits)
	all := []authz.Capability{authz.BackupsCreate, authz.BackupsExportSecrets}
	password := `{"password":"unique-admin-password-41"}`
	for _, step := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/sync/settings", `{"repositoryUrl":"git@example.com:settings.git","nodeName":"a","hostKey":"` + syncTestHostKey + `"}`},
		{http.MethodPost, "/api/v1/sync/identity", password},
		{http.MethodPost, "/api/v1/sync/identity/export", `{"password":"unique-admin-password-41","passphrase":"correct horse battery staple"}`},
		{http.MethodPost, "/api/v1/sync/enable", password},
		{http.MethodPost, "/api/v1/sync/disable", ""},
	} {
		if step.path == "/api/v1/sync/enable" {
			f.probed(true) // the settings' new pin dropped any probe
		}
		if w := f.call(api, step.method, step.path, step.body, all...); w.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", step.method, step.path, w.Code, w.Body.String())
		}
	}
	events, err := audits.ListEvents(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		if e.Result == audit.ResultPending {
			continue
		}
		got = append(got, string(e.Action)+" "+e.Target+" "+string(e.Result))
	}
	var want []string
	for _, e := range []struct {
		action audit.Action
		target string
	}{{audit.ActionSyncSettingsChanged, ""}, {audit.ActionSyncIdentityGenerated, ""}, {audit.ActionSecretExported, syncIdentityTarget},
		{audit.ActionSyncEnabled, ""}, {audit.ActionSyncDisabled, ""}} {
		want = append(want, string(e.action)+" "+e.target+" "+string(audit.ResultSuccess))
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("audit events = %q, want %q", got, want)
	}
}

func TestValidRepositoryURL(t *testing.T) {
	for s, want := range map[string]bool{
		"git@example.com:settings.git":            true,
		"ssh://git@example.com/settings.git":      true,
		"ssh://git@example.com:2222/settings.git": true,
		"ssh://example.com/settings.git":          true,
		"ssh://-oProxyCommand=x/settings.git":     false,
		"ssh://-git@example.com/settings.git":     false,
		"ssh://git:secret@example.com/s.git":      false,
		"ssh://git@example.com:0/settings.git":    false,
		"ssh://git@example.com:65536/s.git":       false,
		"ssh://git@example.com:x/settings.git":    false,
		"git@example.com:-upload-pack=x":          false,
		"git@-example.com:settings.git":           false,
		"-oProxyCommand=x@host:p":                 false,
		"https://example.com/settings.git":        false,
		"example.com:settings.git":                false,
	} {
		if got := validRepositoryURL(s); got != want {
			t.Errorf("validRepositoryURL(%q) = %v, want %v", s, got, want)
		}
	}
}

// A result of an earlier ask, which may name the repository before a change, is dropped, and so is any result while
// sync is disabled.
func TestSyncDropsStaleResults(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	head, old := f.head(t), f.sync.askID
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	notices := len(f.notices(t))
	f.result(t, head, gitsync.StateRejected)
	if st, _ := f.sync.load(); st.LastPush != nil || len(f.notices(t)) != notices {
		t.Fatalf("a result while disabled was taken: %+v, %+v", st.LastPush, f.notices(t))
	}
	if err := f.sync.configure(t.Context(), "git@example.com:other.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if f.sync.askID == old || f.sync.asked != head {
		t.Fatalf("ask %s for %s, want a new ask for %s", f.sync.askID, f.sync.asked, head)
	}
	f.resultOf(t, old, head, gitsync.StatePushed)
	if st, _ := f.sync.load(); st.LastPush != nil {
		t.Fatalf("the old repository's result was taken: %+v", st.LastPush)
	}
	pushes := f.pushes()
	f.sync.askedAt = f.sync.askedAt.Add(-syncPushEvery)
	f.sync.cycle(t.Context())
	if f.pushes() != pushes+1 {
		t.Fatal("the new repository was not asked again")
	}
	f.result(t, head, gitsync.StatePushed)
	if st, _ := f.sync.load(); st.LastPush == nil || st.LastPush.State != gitsync.StatePushed {
		t.Fatalf("the current ask's result was dropped: %+v", st.LastPush)
	}
}

// Another repository drops the probe: its answer is the old repository's host key.
func TestSyncAnotherRepositoryDropsTheProbe(t *testing.T) {
	f := newSyncFixture(t)
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", "", "a"); err != nil {
		t.Fatal(err)
	}
	id, err := f.sync.askProbe()
	if err != nil {
		t.Fatal(err)
	}
	if err = f.sync.configure(t.Context(), "git@example.com:other.git", "", "a"); err != nil {
		t.Fatal(err)
	}
	payload, err := bus.NewEvent(gitsync.ProbeResultType, "andaru-outbound", gitsync.ProbeResult{ID: id, HostKey: syncTestHostKey})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(t, gitsync.ProbeResultTopic, payload)
	if f.sync.probe != nil {
		t.Fatalf("probe = %+v", f.sync.probe)
	}
}

// A new pin drops the probe: whether the repository is empty was learned under the old one.
func TestSyncAnotherHostKeyDropsTheProbe(t *testing.T) {
	f := newSyncFixture(t)
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", "", "a"); err != nil {
		t.Fatal(err)
	}
	empty := true
	f.sync.probe = &syncProbeState{ProbeResult: gitsync.ProbeResult{ID: "1", HostKey: syncTestHostKey, Empty: &empty}}
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	if f.sync.probe != nil {
		t.Fatalf("probe = %+v", f.sync.probe)
	}
}

// A local repository git cannot read is not taken for an empty one: the changes it guards are refused, and the
// status, still answered, shows why.
func TestSyncDamagedRepositoryFailsClosed(t *testing.T) {
	for name, damage := range map[string]struct{ file, data string }{
		"garbage HEAD":   {"HEAD", "garbage\n"},
		"garbage branch": {"refs/heads/main", "garbage\n"},
		"missing commit": {"refs/heads/main", strings.Repeat("1", 40) + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSyncFixture(t)
			f.enable(t)
			f.sync.cycle(t.Context())
			if err := f.sync.setEnabled(t.Context(), false); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.sync.repo, ".git", damage.file), []byte(damage.data), 0o640); err != nil {
				t.Fatal(err)
			}
			if _, err := f.sync.head(t.Context()); err == nil {
				t.Fatal("head of a damaged repository")
			}
			if _, err := f.sync.generateIdentity(t.Context()); err == nil {
				t.Fatal("a new identity over a damaged repository")
			}
			if err := f.sync.configure(t.Context(), "git@example.com:settings.git", "", "b"); err == nil {
				t.Fatal("a rename over a damaged repository")
			}
			w := f.call(f.api(nil), http.MethodPost, "/api/v1/sync/disable", "", authz.BackupsCreate)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"commitError":{`) || !strings.Contains(w.Body.String(), `"key":"`+string(syncCommitFailed)+`"`) {
				t.Fatalf("disable answered %d %s", w.Code, w.Body.String())
			}
		})
	}
}

// The node name is taken as ValidateHostname normalizes it.
func TestSyncAPINormalizesTheNodeName(t *testing.T) {
	f := newSyncFixture(t)
	w := f.call(f.api(nil), http.MethodPut, "/api/v1/sync/settings", `{"repositoryUrl":"git@example.com:settings.git","nodeName":"Router1"}`, authz.BackupsCreate)
	if st, _ := f.sync.load(); w.Code != http.StatusOK || st.NodeName != "router1" {
		t.Fatalf("answer %d %s, node %q", w.Code, w.Body.String(), st.NodeName)
	}
}

// TestObjectNames: names are keyed by collection path and ID, nested lists included, and an item whose name is not
// text costs only its own name.
func TestObjectNames(t *testing.T) {
	names := map[string]string{}
	objectNames(json.RawMessage(`{"zones":[{"id":"z1","name":"LAN"},{"id":"z2","name":5},{"id":"z3"}],"aliases":{"addresses":[{"id":"a1","name":"Home"}]},"addons":[{"id":"org.x"}]}`), "", names)
	if want := map[string]string{"zones/z1": "LAN", "aliases.addresses/a1": "Home"}; !maps.Equal(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
}

// A lost index does not drop another node's folder: each commit run starts from HEAD's tree.
func TestSyncKeepsOtherFoldersWithoutAnIndex(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	other := filepath.Join(f.sync.repo, "nodes", "other", "config.json")
	if err := os.MkdirAll(filepath.Dir(other), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	f.git(t, "add", "nodes/other")
	if _, err := f.sync.git(t.Context(), "Other node\n\n"+syncTrailer+": "+f.commits(t)[0]+"\n", "-c", "user.name=t", "-c", "user.email=t",
		"commit", "-q", "--no-verify", "-F", "-"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.sync.repo, ".git", "index")); err != nil {
		t.Fatal(err)
	}
	f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	if f.sync.commitErr != nil {
		t.Fatal(f.sync.commitErr)
	}
	if subject := strings.TrimSpace(f.git(t, "log", "-1", "--format=%s")); subject != `Change zones "Guests"` {
		t.Fatalf("subject = %q, want the save's commit", subject)
	}
	if out := f.git(t, "ls-tree", "-r", "--name-only", "HEAD", "nodes/other"); strings.TrimSpace(out) != "nodes/other/config.json" {
		t.Fatalf("another node's folder after a commit without an index: %q", out)
	}
}

// Git writes the local repository durably.
func TestSyncGitIsDurable(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	if got := strings.TrimSpace(f.git(t, "config", "core.fsync")); got != "all" {
		t.Errorf("core.fsync = %q, want all", got)
	}
}

// A start removes the lock files a git process killed with the engine left.
func TestSyncStartRemovesStaleLocks(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	git := filepath.Join(f.sync.repo, ".git")
	locks := []string{"index.lock", "refs/heads/main.lock", "packed-refs.lock", "HEAD.lock", "refs/andaru/restore.lock"}
	for _, lock := range locks {
		p := filepath.Join(git, filepath.FromSlash(lock))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	f.sync.removeStaleLocks()
	for _, lock := range locks {
		if _, err := os.Stat(filepath.Join(git, filepath.FromSlash(lock))); !os.IsNotExist(err) {
			t.Errorf("%s is left: %v", lock, err)
		}
	}
	f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	if f.sync.commitErr != nil {
		t.Fatal(f.sync.commitErr)
	}
}

// A failed commit raises a notification once, without the error's text; the next commit clears it.
func TestSyncCommitFailureNotifies(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	identityFile := filepath.Join(f.sync.dir, "identity")
	saved, err := os.ReadFile(identityFile)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(identityFile); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	n := f.lastNotice(t)
	if n.Key != syncCommitNotice || n.Severity != notify.Warning || n.Subject == nil || n.Subject.Key != noticeSyncCommitSubject || n.Detail == nil || n.Detail.Key != noticeSyncCommitDetail || len(n.Lines) != 0 {
		t.Fatalf("notice = %+v", n)
	}
	count := len(f.notices(t))
	f.sync.cycle(t.Context())
	if len(f.notices(t)) != count {
		t.Error("a failure already told was told again")
	}
	if err = os.WriteFile(identityFile, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if n = f.lastNotice(t); n.Key != syncCommitNotice || n.Severity != "" {
		t.Fatalf("notice after a commit = %+v, want it cleared", n)
	}
	// Disabling clears a raised one.
	if err = os.Remove(identityFile); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if n = f.lastNotice(t); n.Severity != notify.Warning {
		t.Fatalf("notice = %+v, want it raised", n)
	}
	if err = f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if n = f.lastNotice(t); n.Key != syncCommitNotice || n.Severity != "" {
		t.Fatalf("notice after disabling = %+v, want it cleared", n)
	}
}

// A run the engine's stop cuts short raises no commit failure.
func TestSyncStopIsNoCommitFailure(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f.sync.cycle(ctx)
	for _, n := range f.notices(t) {
		if n.Key == syncCommitNotice && n.Severity != "" {
			t.Fatalf("a stopped run raised %+v", n)
		}
	}
	if f.sync.commitErr != nil {
		t.Fatalf("commit error of a stopped run: %v", f.sync.commitErr)
	}
}

// failingWriter is a client gone before the body reached it.
type failingWriter struct{ *httptest.ResponseRecorder }

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("connection reset") }

// The identity counts as exported once its file was sent, as one expensive backup operation at a time, and only for
// the identity whose file it was.
func TestSyncIdentityExport(t *testing.T) {
	f := newSyncFixture(t)
	api := f.api(nil)
	recipient, err := f.sync.generateIdentity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	exported := func() bool {
		t.Helper()
		status, err := f.sync.status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return status.IdentityExported
	}
	body := `{"password":"unique-admin-password-41","passphrase":"` + syncTestPassphrase + `"}`
	all := []authz.Capability{authz.BackupsCreate, authz.BackupsExportSecrets}
	short := `{"password":"unique-admin-password-41","passphrase":"elevenchars"}`
	if w := f.call(api, http.MethodPost, "/api/v1/sync/identity/export", short, all...); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), string(syncPassphraseInvalid)) {
		t.Fatalf("export with a short passphrase: %d %s", w.Code, w.Body)
	}
	api.backups.expensive.Lock()
	if w := f.call(api, http.MethodPost, "/api/v1/sync/identity/export", body, all...); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), string(backupBusy)) {
		t.Fatalf("export while another backup operation runs: %d %s", w.Code, w.Body)
	}
	api.backups.expensive.Unlock()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/sync/identity/export", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	gone := httptest.NewRecorder()
	api.ServeHTTP(failingWriter{gone}, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{verified: true})))
	if gone.Code != http.StatusOK {
		t.Fatalf("export to a client that left: %d", gone.Code)
	}
	if exported() {
		t.Fatal("an export whose file was not sent counts")
	}
	if w := f.call(api, http.MethodPost, "/api/v1/sync/identity/export", body, all...); w.Code != http.StatusOK {
		t.Fatalf("export: %d %s", w.Code, w.Body)
	}
	if st, _ := f.sync.load(); !exported() || st.ExportedRecipient != recipient {
		t.Fatalf("exported %v, recipient %q, want %q", exported(), st.ExportedRecipient, recipient)
	}
	if _, err = f.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if exported() {
		t.Fatal("a regenerated identity counts as exported")
	}
}

// The status counts the commits after the accepted one: all of them before the first push.
func TestSyncStatusCountsUnpushedCommits(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	unpushed := func() int {
		t.Helper()
		status, err := f.sync.status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return status.Unpushed
	}
	if n := unpushed(); n != 0 {
		t.Fatalf("before a commit: %d", n)
	}
	f.sync.cycle(t.Context())
	f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	if n := unpushed(); n != 2 {
		t.Fatalf("before the first push: %d, want 2", n)
	}
	f.result(t, f.head(t), gitsync.StatePushed)
	if n := unpushed(); n != 0 {
		t.Fatalf("after the push: %d", n)
	}
	if status, _ := f.sync.status(t.Context()); status.AcceptedBy != "node:a" {
		t.Fatalf("the accepted commit's signer = %q, want node:a", status.AcceptedBy)
	}
	f.saveZone(t, "Lab")
	f.sync.cycle(t.Context())
	if n := unpushed(); n != 1 {
		t.Fatalf("after another save: %d, want 1", n)
	}
}

// A new identity is a post-quantum hybrid (ML-KEM-768 + X25519) one, and its exported file opens to it again.
func TestSyncIdentityIsPostQuantum(t *testing.T) {
	f := newSyncFixture(t)
	recipient, err := f.sync.generateIdentity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = age.ParseHybridRecipient(recipient); err != nil {
		t.Fatalf("recipient %q is not a hybrid one: %v", recipient, err)
	}
	sealed, exported, err := f.sync.exportIdentity(t.Context(), syncTestPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	id, err := openSyncIdentity(t.Context(), sealed, syncTestPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if exported != recipient || id.Recipient().String() != recipient {
		t.Fatalf("exported %q, opened %q, want %q", exported, id.Recipient(), recipient)
	}
}

// An X25519 identity is refused, as the node's own and as a restore's identity file.
func TestSyncIdentityRefusesX25519(t *testing.T) {
	x25519, err := age.ParseX25519Identity(syncX25519Key)
	if err != nil {
		t.Fatal(err)
	}
	file := fmt.Appendf(nil, "# public key: %s\n%s\n", x25519.Recipient(), x25519)
	sealed, err := backup.Encrypt(t.Context(), file, syncTestPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	var m *msg.Error
	if _, err = openSyncIdentity(t.Context(), sealed, syncTestPassphrase); !errors.As(err, &m) || m.Key != syncIdentityFileInvalid {
		t.Fatalf("restore from an X25519 identity file: %v", err)
	}
	c := &syncCoordinator{dir: t.TempDir()}
	if err = os.WriteFile(filepath.Join(c.dir, "identity"), file, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = c.identity(); !errors.As(err, &m) || m.Key != syncIdentityInvalid {
		t.Fatalf("an X25519 identity of the node's own: %v", err)
	}
}
