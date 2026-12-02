package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/notify"
)

const syncTestHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

type syncFixture struct {
	sync       *syncCoordinator
	store      *config.Store
	identities interface {
		syncIdentities
		SetPassword(context.Context, string, int64, []byte) (int64, error)
		VerifyPassword(context.Context, string, []byte) (bool, error)
	}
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
	f := &syncFixture{store: store, identities: identities, published: map[string][][]byte{}}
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
	if err = os.Mkdir(f.sync.repo, 0o750); err != nil {
		t.Fatal(err)
	}
	return f
}

// enable sets the repository up as the API does and enables it.
func (f *syncFixture) enable(t *testing.T) {
	t.Helper()
	if err := f.sync.configure("git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sync.generateIdentity(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sync.exportIdentity(t.Context(), "correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.setEnabled(true); err != nil {
		t.Fatal(err)
	}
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

func (f *syncFixture) git(t *testing.T, args ...string) string {
	t.Helper()
	out, err := f.sync.git(t.Context(), "", args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// commits are the local repository's commits, oldest first, as their saved-version trailers.
func (f *syncFixture) commits(t *testing.T) []string {
	t.Helper()
	if f.sync.head(t.Context()) == "" {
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
	if shared := strings.TrimSpace(f.git(t, "config", "core.sharedRepository")); shared != "0640" {
		t.Errorf("core.sharedRepository = %q", shared)
	}
	signers := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(signers, []byte("node:a "+f.sync.publicKey("signing")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.git(t, "-c", "gpg.ssh.allowedSignersFile="+signers, "verify-commit", "HEAD")
	message := f.git(t, "log", "-1", "--format=%B")
	for _, want := range []string{"Change zones/", "Saved by operator", syncTrailer + ": " + string(v)} {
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
	if len(pushes) == 0 || json.Unmarshal(pushes[len(pushes)-1], &job) != nil || job.Data.Commit != f.sync.head(t.Context()) || !strings.Contains(job.Data.DeployKey, "OPENSSH PRIVATE KEY") {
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
	if _, err := f.identities.SetPassword(t.Context(), f.admin.ID, f.revision, []byte("another-unique-password-42")); err != nil {
		t.Fatal(err)
	}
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
	if _, err := f.identities.SetPassword(t.Context(), f.admin.ID, f.revision, []byte("another-unique-password-42")); err != nil {
		t.Fatal(err)
	}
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
	if wait := f.sync.cycle(t.Context()); wait != syncPushEvery {
		t.Fatalf("wait with a push out = %v", wait)
	}
	head := f.sync.head(t.Context())
	result := func(state string) {
		payload, err := bus.NewEvent(gitsync.ResultType, "andaru-outbound", gitsync.Result{Commit: head, State: state})
		if err != nil {
			t.Fatal(err)
		}
		f.sync.onResult(gitsync.ResultTopic, payload)
	}
	result(gitsync.StateUnreachable)
	var raised struct{ Data notify.Raise }
	notices := f.published["notification/"+syncSource]
	if len(notices) != 1 || json.Unmarshal(notices[0], &raised) != nil || raised.Data.Key != "sync/unreachable" || raised.Data.Severity == "" {
		t.Fatalf("notifications = %d, last %+v", len(notices), raised.Data)
	}
	pushes := len(f.published[gitsync.PushTopic])
	if wait := f.sync.cycle(t.Context()); wait != syncIdle || len(f.published[gitsync.PushTopic]) != pushes {
		t.Fatalf("a reported head was asked for again: wait %v", wait)
	}
	result(gitsync.StatePushed)
	st, _ := f.sync.load()
	if st.LastPush == nil || st.LastPush.State != gitsync.StatePushed || st.LastPush.Commit != head {
		t.Fatalf("last push = %+v", st.LastPush)
	}
	var cleared struct{ Data notify.Raise }
	if err := json.Unmarshal(f.published["notification/"+syncSource][1], &cleared); err != nil || cleared.Data.Key != "sync/unreachable" || cleared.Data.Severity != "" {
		t.Fatalf("not cleared: %+v", cleared.Data)
	}
}

// The API refuses enabling before the identity is exported and the host key pinned, and refuses the identity and
// its export without the password or backups.exportSecrets.
func TestSyncAPIRefusals(t *testing.T) {
	f := newSyncFixture(t)
	api := &syncAPI{sync: f.sync, verify: f.identities.VerifyPassword, locked: func(_ context.Context, fn func() error) error { return fn() }}
	call := func(method, path, body string, caps ...authz.Capability) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		actor := requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: f.admin.ID}, AccountID: f.admin.ID, Source: "127.0.0.1", Capabilities: caps}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), authenticatedActorKey{}, actor)))
		return w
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
	expect(call(http.MethodPost, "/api/v1/sync/identity", `{"password":"wrong-password"}`, all...), http.StatusForbidden, string(backupSecretExportForbidden))
	expect(call(http.MethodPost, "/api/v1/sync/identity", `{}`, all...), http.StatusForbidden, string(backupSecretExportForbidden))
	expect(call(http.MethodPost, "/api/v1/sync/identity", password, all...), http.StatusOK, "")
	export := `{"password":"unique-admin-password-41","passphrase":"correct horse battery staple"}`
	expect(call(http.MethodPost, "/api/v1/sync/identity/export", export, authz.BackupsCreate), http.StatusForbidden, string(backupSecretExportForbidden))
	expect(call(http.MethodPost, "/api/v1/sync/identity/export", `{"passphrase":"correct horse battery staple"}`, all...), http.StatusForbidden, string(backupSecretExportForbidden))
	expect(call(http.MethodPut, "/api/v1/sync/settings", `{"repositoryUrl":"git@example.com:settings.git","nodeName":"a"}`, all...), http.StatusOK, "")
	expect(call(http.MethodPost, "/api/v1/sync/enable", password, all...), http.StatusConflict, string(syncHostKeyRequired))
	expect(call(http.MethodPut, "/api/v1/sync/settings", `{"repositoryUrl":"git@example.com:settings.git","nodeName":"a","hostKey":"`+syncTestHostKey+`"}`, all...), http.StatusOK, "")
	expect(call(http.MethodPost, "/api/v1/sync/enable", password, all...), http.StatusConflict, string(syncIdentityNotExported))
	w := call(http.MethodPost, "/api/v1/sync/identity/export", export, all...)
	expect(w, http.StatusOK, "")
	if !bytes.HasPrefix(w.Body.Bytes(), []byte("age-encryption.org/v1\n-> scrypt ")) {
		t.Fatalf("export is not an age scrypt file: %q", w.Body.Bytes()[:min(40, w.Body.Len())])
	}
	expect(call(http.MethodPost, "/api/v1/sync/enable", `{}`, all...), http.StatusForbidden, string(backupSecretExportForbidden))
	expect(call(http.MethodPost, "/api/v1/sync/enable", password, all...), http.StatusOK, "")
	expect(call(http.MethodPost, "/api/v1/sync/identity", password, all...), http.StatusConflict, string(syncEnabled))
	if status := call(http.MethodGet, "/api/v1/sync", "", authz.BackupsCreate); !strings.Contains(status.Body.String(), `"enabled":true`) || strings.Contains(status.Body.String(), "PRIVATE") {
		t.Fatalf("status: %s", status.Body.String())
	}
}
