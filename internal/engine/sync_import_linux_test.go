package engine

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
)

// importFixture is a pull fixture with the restore's backup handler, so it accepts imports as the engine does.
type importFixture struct {
	*pullFixture
	api *syncAPI
}

func newImportFixture(t *testing.T) *importFixture {
	t.Helper()
	f := &importFixture{pullFixture: newPullFixture(t)}
	inbox := f.sync.inbox
	f.api, _ = f.restoreAPI(t)
	f.sync.inbox = inbox
	return f
}

// otherSave commits, as node b, node a's settings with edit applied to the shared folder: what node b writes after
// changing a shared setting. Node a's folder stays as the remote holds it.
func (f *importFixture) otherSave(t *testing.T, edit func(d map[string]any)) string {
	t.Helper()
	return f.otherSaveTree(t, edit, nil)
}

// otherSaveTree is otherSave with editTree applied to the split tree, decrypted, before it is encrypted.
func (f *importFixture) otherSaveTree(t *testing.T, edit func(d map[string]any), editTree func(config.SyncTree)) string {
	t.Helper()
	ctx := t.Context()
	docs, err := f.store.Export(ctx, "", true)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err = json.Unmarshal(docs.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	edit(d)
	if docs.Configuration, err = json.Marshal(d); err != nil {
		t.Fatal(err)
	}
	catalog, err := f.store.AddonCatalogAt(ctx, docs.SavedVersion)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := config.SplitForSync(docs, catalog, "a", nil)
	if err != nil {
		t.Fatal(err)
	}
	exported, err := f.identities.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	users, err := identity.SyncDocuments(exported)
	if err != nil {
		t.Fatal(err)
	}
	tree[syncUsersPath], tree[syncCredentialsPath] = users.Users, users.UserCredentials
	if editTree != nil {
		editTree(tree)
	}
	id, err := f.sync.identity()
	if err != nil {
		t.Fatal(err)
	}
	previous, err := f.sync.headTree(ctx, f.head(t), "a")
	if err != nil {
		t.Fatal(err)
	}
	if tree, err = config.EncryptSecrets(tree, id, previous); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for p := range previous {
		if strings.HasPrefix(p, "shared/") {
			files[p] = "" // a document editTree dropped goes
		}
	}
	for p, raw := range tree {
		if strings.HasPrefix(p, "shared/") {
			files[p] = string(raw)
		}
	}
	return f.b.commit(files, false)
}

// addZone adds a zone named name to a configuration document.
func addZone(name string) func(d map[string]any) {
	return func(d map[string]any) {
		zones, _ := d["zones"].([]any)
		d["zones"] = append(zones, map[string]any{"id": "zon_00000000-0000-4000-8000-0000000000aa", "name": name})
	}
}

// zoneNames are the saved head's zone names.
func (f *importFixture) zoneNames(t *testing.T) []string {
	t.Helper()
	docs, err := f.store.Export(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	var d struct{ Zones []struct{ Name string } }
	if err = json.Unmarshal(docs.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, z := range d.Zones {
		names = append(names, z.Name)
	}
	return names
}

// preview is the held head's preview as root asks for it.
func (f *importFixture) preview(t *testing.T) syncImportPreview {
	t.Helper()
	w := f.call(f.api, http.MethodGet, "/api/v1/sync/import/preview", "")
	var p syncImportPreview
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &p) != nil {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	return p
}

// accept accepts p with operation as an administrator, extra overriding the body's fields (nil drops one).
func (f *importFixture) accept(t *testing.T, p syncImportPreview, operation string, extra map[string]any) (int, string) {
	t.Helper()
	body := map[string]any{"password": "unique-admin-password-41", "operationId": operation, "expectedSavedVersion": p.ExpectedSavedVersion,
		"expectedIdentityRevision": p.ExpectedIdentityRevision, "expectedHead": p.Head}
	for k, v := range extra {
		body[k] = v
		if v == nil {
			delete(body, k)
		}
	}
	raw, _ := json.Marshal(body)
	w := f.call(f.api, http.MethodPost, "/api/v1/sync/import", string(raw), restoreCaps...)
	return w.Code, w.Body.String()
}

// keep keeps this node's settings over head as an administrator.
func (f *importFixture) keep(t *testing.T, head string) (int, string) {
	t.Helper()
	w := f.call(f.api, http.MethodPost, "/api/v1/sync/keep", `{"password":"unique-admin-password-41","expectedHead":"`+head+`"}`, restoreCaps...)
	return w.Code, w.Body.String()
}

// A change on node b becomes a pending import on node a, with a notification and a field-level preview; accepting
// saves it, the branch moves to the head, and a save of the imported version makes no commit.
func TestSyncImportAccept(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	st := f.state(t)
	if st.Held == nil || st.Held.Head != theirs || st.Held.Kind != syncKindImport || f.head(t) != f.first {
		t.Fatalf("held %+v, head %s", st.Held, f.head(t))
	}
	if raised, _ := f.noticeOf(t, syncImportNotice); !raised {
		t.Fatal("no import notification")
	}
	if raised, _ := f.noticeOf(t, syncHeldNotice); raised {
		t.Fatal("an earlier build's held notice was not cleared")
	}
	p := f.preview(t)
	if len(p.Errors) != 0 || p.Kind != syncKindImport || p.SignsOut || p.ConfigurationChanges.Created == 0 {
		t.Fatalf("preview %+v", p)
	}
	if i := slices.IndexFunc(p.Changes, func(c config.RestoreChange) bool { return c.Collection == "zones" && c.Name == "Remote" }); i < 0 || p.Changes[i].Change != "created" {
		t.Fatalf("changes %+v", p.Changes)
	}
	f.signIn(t)
	if code, body := f.accept(t, p, "accept-1", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	if n := f.sessions(t); n != 1 {
		t.Fatalf("an accept that changes no user left %d sessions, want 1", n)
	}
	if !slices.Contains(f.zoneNames(t), "Remote") {
		t.Fatalf("zones %v", f.zoneNames(t))
	}
	st = f.state(t)
	if st.Held != nil || st.Accepted != theirs || f.head(t) != theirs || st.Processed != mustInt(t, f.saved(t)) {
		t.Fatalf("after accept: held %+v, accepted %s, head %s, processed %d", st.Held, st.Accepted, f.head(t), st.Processed)
	}
	if raised, _ := f.noticeOf(t, syncImportNotice); raised {
		t.Fatal("the import notification stayed")
	}
	f.sync.cycle(t.Context())
	if f.head(t) != theirs {
		t.Fatalf("the imported version was committed again: %s", f.git(t, "show", "--stat", "HEAD"))
	}
	if w := f.call(f.api, http.MethodGet, "/api/v1/sync/import/preview", ""); w.Code != http.StatusConflict {
		t.Fatalf("preview after accept: %d %s", w.Code, w.Body)
	}
}

// syncChanges is a copy of internal/config/testdata/changes.json, embedded because root integration runs carry no
// source tree.
//
//go:embed testdata/sync-changes.json
var syncChanges []byte

// saveChanges saves the configuration test data, which changes the shared folder and the node's.
func (f *importFixture) saveChanges(t *testing.T) {
	t.Helper()
	changes, err := config.DecodeChanges(syncChanges)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.Save(t.Context(), authz.Actor{Kind: authz.ActorSystem, ID: "root"}, changes); err != nil {
		t.Fatal(err)
	}
}

// signIn opens a session for the administrator, with whichever of the fixture's two passwords is current.
func (f *importFixture) signIn(t *testing.T) {
	t.Helper()
	for _, password := range []string{"unique-admin-password-41", "another-unique-password-42"} {
		if _, err := f.identities.(interface {
			AuthenticatePassword(context.Context, string, string, string, uint64) (identity.LoginResult, error)
		}).AuthenticatePassword(t.Context(), f.syncFixture.admin.Login, password, "127.0.0.1", 0); err == nil {
			return
		}
	}
	t.Fatal("no password signs the administrator in")
}

// sessions counts the administrator's sessions.
func (f *importFixture) sessions(t *testing.T) int {
	t.Helper()
	list, err := f.identities.(interface {
		ListSessions(context.Context, string, uint64) ([]identity.Session, error)
	}).ListSessions(t.Context(), f.syncFixture.admin.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

func mustInt(t *testing.T, v config.Version) int64 {
	t.Helper()
	n, err := strconv.ParseInt(string(v), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Simultaneous changes are a conflict; a save while an import waits makes it one. Taking the repository's settings
// accepts the head, the local commits leaving the branch while their versions stay in the history.
func TestSyncImportConflictTakesTheRepository(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	f.saveZone(t, "Local")
	f.sync.cycle(t.Context())
	st := f.state(t)
	if st.Held == nil || st.Held.Kind != syncKindConflict || f.head(t) == f.first {
		t.Fatalf("held %+v, head %s", st.Held, f.head(t))
	}
	if raised, _ := f.noticeOf(t, syncConflictNotice); !raised {
		t.Fatal("no conflict notification")
	}
	if raised, _ := f.noticeOf(t, syncImportNotice); raised {
		t.Fatal("the import notification stayed beside the conflict's")
	}
	local := f.saved(t)
	p := f.preview(t)
	if p.Kind != syncKindConflict {
		t.Fatalf("kind %s", p.Kind)
	}
	if code, body := f.accept(t, p, "accept-2", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	if names := f.zoneNames(t); !slices.Contains(names, "Remote") || slices.Contains(names, "Local") {
		t.Fatalf("zones %v", names)
	}
	if _, err := f.store.Export(t.Context(), local, false); err != nil {
		t.Fatalf("the local version left the history: %v", err)
	}
	if st = f.state(t); f.head(t) != theirs || st.Accepted != theirs {
		t.Fatalf("head %s, accepted %s", f.head(t), st.Accepted)
	}
}

// Keeping this node's settings writes the saved version on top of the head and pushes it; Accepted stays at the
// head it built on until the push lands.
func TestSyncImportKeep(t *testing.T) {
	f := newImportFixture(t)
	f.saveZone(t, "Local")
	f.sync.cycle(t.Context())
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Held == nil || st.Held.Kind != syncKindConflict {
		t.Fatalf("held %+v", st.Held)
	}
	if code, body := f.keep(t, f.first); code != http.StatusUnprocessableEntity {
		t.Fatalf("keep of another head: %d %s", code, body)
	}
	if code, body := f.keep(t, theirs); code != http.StatusOK {
		t.Fatalf("keep: %d %s", code, body)
	}
	kept := f.head(t)
	if parent := f.git(t, "rev-parse", kept+"^"); strings.TrimSpace(parent) != theirs {
		t.Fatalf("the kept commit's parent %s, want %s", parent, theirs)
	}
	if st := f.state(t); st.Held != nil || st.Accepted != theirs {
		t.Fatalf("held %+v, accepted %s", st.Held, st.Accepted)
	}
	if names := f.zoneNames(t); slices.Contains(names, "Remote") || !slices.Contains(names, "Local") {
		t.Fatalf("zones %v", names)
	}
	// A failed push leaves Accepted at the head; a pushed one moves it to the kept commit.
	f.sync.cycle(t.Context())
	f.result(t, kept, gitsync.StateUnreachable)
	if st := f.state(t); st.Accepted != theirs {
		t.Fatalf("accepted %s after a failed push", st.Accepted)
	}
	if got := f.pushOut(t); got != kept || f.state(t).Accepted != kept {
		t.Fatalf("pushed %s, accepted %s", got, f.state(t).Accepted)
	}
}

// A pushed rejected because node b wrote only its folder is replayed on top of it and pushed; a local save then
// leaves node b's folder as it is.
func TestSyncImportReplays(t *testing.T) {
	f := newImportFixture(t)
	f.saveChanges(t) // writes both folders, so the replay must carry node a's as well as the shared one
	f.sync.cycle(t.Context())
	unpushed := f.head(t)
	if got := f.git(t, "diff", "--name-only", f.first, unpushed); !strings.Contains(got, "nodes/a/config.json") {
		t.Fatalf("the unpushed commit changed %q", got)
	}
	message := f.git(t, "log", "-1", "--format=%B", unpushed)
	theirs := f.b.commit(otherFolders, false)
	f.pull(t, f.remote, false)
	st := f.state(t)
	replayed := f.head(t)
	if st.Held != nil || st.Accepted != theirs || replayed == unpushed {
		t.Fatalf("held %+v, accepted %s, head %s", st.Held, st.Accepted, replayed)
	}
	if parent := strings.TrimSpace(f.git(t, "rev-parse", replayed+"^")); parent != theirs {
		t.Fatalf("replayed onto %s, want %s", parent, theirs)
	}
	if f.git(t, "log", "-1", "--format=%B", replayed) != message {
		t.Errorf("the replayed commit's message changed: %q, was %q", f.git(t, "log", "-1", "--format=%B", replayed), message)
	}
	if got := f.git(t, "diff", "--name-only", unpushed, replayed); strings.TrimSpace(got) != "nodes/b/config.json\nnodes/b/manifest.json" {
		t.Errorf("the replay changed %q", got)
	}
	if _, err := gitsync.Verify(f.sync.gitFunc(t.Context()), replayed, "a", f.signersFile(t), false); err != nil {
		t.Fatalf("the replayed commit does not verify: %v", err)
	}
	if got := f.pushOut(t); got != replayed {
		t.Fatalf("pushed %s, want the replayed head", got)
	}
	f.saveZone(t, "Lab")
	f.pushOut(t)
	if got := gitIn(t, f.remote, "cat-file", "-p", "main:nodes/b/config.json"); got != `{"b":1}` {
		t.Errorf("node b's folder after a local save = %q", got)
	}
}

// signersFile writes the allowed signers to a file, for a verification.
func (f *syncFixture) signersFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(p, []byte(strings.Join(f.state(t).AllowedSigners, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A pulled head that only acknowledges the first of two unpushed commits leaves the second to push as it is.
func TestSyncImportAcknowledgesWithoutReplay(t *testing.T) {
	f := newImportFixture(t)
	f.saveZone(t, "One")
	f.sync.cycle(t.Context())
	first := f.head(t)
	f.saveZone(t, "Two")
	f.sync.cycle(t.Context())
	second := f.head(t)
	gitIn(t, f.sync.repo, "push", "-q", f.remote, first+":refs/heads/main")
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Accepted != first || f.head(t) != second || st.Held != nil {
		t.Fatalf("accepted %s, head %s, held %+v", st.Accepted, f.head(t), st.Held)
	}
}

// A refused accept changes nothing; a reservation holds off what would move the state it finishes; a failure after
// the journal is completed by the retry with the same operation.
func TestSyncImportReservation(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if code, _ := f.accept(t, p, "accept-3", map[string]any{"expectedSavedVersion": "1"}); code != http.StatusPreconditionFailed {
		t.Fatalf("a moved saved version: %d", code)
	}
	if st := f.state(t); st.Held == nil || st.Held.Reservation != nil || st.Accepted != f.first || f.head(t) != f.first {
		t.Fatalf("after a refused accept: held %+v, accepted %s", st.Held, st.Accepted)
	}
	// While a reservation stands: no commit, the pull leaves the held head, and the rest is refused.
	if _, err := f.sync.reserveImport(theirs, syncReservation{OperationID: "held"}); err != nil {
		t.Fatal(err)
	}
	if p2 := f.preview(t); p2.OperationID != "held" {
		t.Fatalf("the preview does not name the reserved accept: %q", p2.OperationID)
	}
	f.saveZone(t, "Meanwhile")
	f.sync.cycle(t.Context())
	if f.head(t) != f.first {
		t.Fatal("a commit was made under a reservation")
	}
	newer := f.otherSave(t, addZone("Newer"))
	f.pull(t, f.remote, false)
	st := f.state(t)
	if st.Held.Head != theirs {
		t.Fatalf("a pull replaced the reserved head with %s", st.Held.Head)
	}
	if code, body := f.keep(t, theirs); code != http.StatusConflict || !strings.Contains(body, string(syncAcceptInProgress)) {
		t.Fatalf("keep: %d %s", code, body)
	}
	if code, body := f.accept(t, p, "accept-5", nil); code != http.StatusConflict || !strings.Contains(body, string(syncAcceptInProgress)) {
		t.Fatalf("another accept: %d %s", code, body)
	}
	if err := f.sync.setEnabled(t.Context(), false); !errors.Is(err, errSyncAcceptInProgress) {
		t.Fatalf("disable: %v", err)
	}
	if err := f.sync.configure(t.Context(), "git@example.com:other.git", syncTestHostKey, "a"); !errors.Is(err, errSyncAcceptInProgress) {
		t.Fatalf("configure: %v", err)
	}
	// Released, the save is committed: the import is now a conflict.
	f.sync.releaseImport("held")
	f.sync.cycle(t.Context())
	if st = f.state(t); f.head(t) == f.first || st.Held == nil || st.Held.Kind != syncKindConflict {
		t.Fatalf("after the release: head %s, held %+v", f.head(t), st.Held)
	}
	// A failure once the journal is prepared keeps the reservation; the next start finishes it from the journal, and
	// the client's retry with the same operation is answered from it.
	p = f.preview(t)
	f.api.backups.restores.crash = func(point string) error {
		if point == "after-config-publication" {
			return errors.New("crash")
		}
		return nil
	}
	if code, _ := f.accept(t, p, "accept-4", nil); code == http.StatusOK {
		t.Fatal("the crashed accept succeeded")
	}
	f.api.backups.restores.crash = nil
	if st = f.state(t); !st.reserved() || st.Held.Reservation.OperationID != "accept-4" {
		t.Fatalf("held %+v", st.Held)
	}
	if err := f.api.backups.restores.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.settleReservation(t.Context(), f.api.backups.restores); err != nil {
		t.Fatal(err)
	}
	if code, body := f.accept(t, p, "accept-4", nil); code != http.StatusOK || !strings.Contains(body, `"replayed":true`) {
		t.Fatalf("retry: %d %s", code, body)
	}
	if code, _ := f.accept(t, p, "accept-other", nil); code == http.StatusOK {
		t.Fatal("another operation replayed the finished accept")
	}
	if st = f.state(t); st.Held != nil || st.Accepted != theirs || f.head(t) != theirs {
		t.Fatalf("after the retry: held %+v, accepted %s", st.Held, st.Accepted)
	}
	// A save after the accept is committed on the new branch; the next pull takes the newer head as a conflict.
	f.saveZone(t, "After")
	f.sync.cycle(t.Context())
	if parent := strings.TrimSpace(f.git(t, "rev-parse", "HEAD^")); parent != theirs {
		t.Fatalf("the save after the accept is on %s, not the accepted head", parent)
	}
	f.pull(t, f.remote, false)
	if st = f.state(t); st.Held == nil || st.Held.Head != newer || st.Held.Kind != syncKindConflict {
		t.Fatalf("held %+v, want %s", st.Held, newer)
	}
}

// At start, a reservation whose journal committed is finished, and one with no journal is cleared.
func TestSyncImportSettlesAtStart(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if _, err := f.sync.reserveImport(theirs, syncReservation{OperationID: "gone", ExpectedSavedVersion: string(p.ExpectedSavedVersion)}); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.settleReservation(t.Context(), f.api.backups.restores); err != nil {
		t.Fatal(err)
	}
	if st := f.state(t); st.Held == nil || st.reserved() {
		t.Fatalf("an absent journal kept the reservation: %+v", st.Held)
	}
	f.api.backups.restores.crash = func(point string) error {
		if point == "after-config-publication" {
			return errors.New("crash")
		}
		return nil
	}
	f.accept(t, p, "accept-6", nil)
	f.api.backups.restores.crash = nil
	if err := f.api.backups.restores.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.settleReservation(t.Context(), f.api.backups.restores); err != nil {
		t.Fatal(err)
	}
	if st := f.state(t); st.Held != nil || st.Accepted != theirs || f.head(t) != theirs {
		t.Fatalf("a committed journal was not finished: held %+v, accepted %s", st.Held, st.Accepted)
	}
}

// An accept that changes a password restores the users half and says it signs everyone out; one whose account moved
// after the preview is refused.
func TestSyncImportUsers(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	p := f.preview(t)
	f.changePassword(t) // after the preview: the identity revision moved
	if code, body := f.accept(t, p, "accept-7", map[string]any{"password": "another-unique-password-42"}); code != http.StatusPreconditionFailed {
		t.Fatalf("an account changed after the preview: %d %s", code, body)
	}
	if st := f.state(t); st.reserved() || st.Accepted == theirs {
		t.Fatalf("held %+v", st.Held)
	}
	// Now the head's users differ from the node's: the import changes a password.
	p = f.preview(t)
	if !p.SignsOut || len(p.Accounts) != 1 || !slices.Contains(p.Accounts[0].Fields, "password") {
		t.Fatalf("preview accounts %+v, signs out %v", p.Accounts, p.SignsOut)
	}
	f.signIn(t)
	if code, body := f.accept(t, p, "accept-8", map[string]any{"password": "another-unique-password-42"}); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	if n := f.sessions(t); n != 0 {
		t.Fatalf("an accept that changes a password left %d sessions", n)
	}
	if ok, err := f.identities.VerifyPassword(t.Context(), f.syncFixture.admin.ID, []byte("unique-admin-password-41")); err != nil || !ok {
		t.Fatalf("the repository's password was not restored: %v %v", ok, err)
	}
}

// An import that does not join stays pending with its reason and cannot be accepted; Keep refuses an add-on property
// this node does not know in the shared folder. Neither the state nor an answer holds a secret value.
func TestSyncImportRefusals(t *testing.T) {
	f := newImportFixture(t)
	head := f.b.commit(map[string]string{"shared/config.json": "{\n  \"schemaVersion\": 99\n}\n"}, false)
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if len(p.Errors) == 0 || p.Head != head {
		t.Fatalf("preview %+v", p)
	}
	if code, body := f.accept(t, p, "accept-9", map[string]any{"expectedSavedVersion": string(f.saved(t)), "expectedIdentityRevision": f.revision}); code != http.StatusUnprocessableEntity {
		t.Fatalf("accept: %d %s", code, body)
	}
	if code, body := f.keep(t, head); code != http.StatusUnprocessableEntity {
		t.Fatalf("keep of a newer schema: %d %s", code, body)
	}
	// Node b's catalog declares the property shared; node a does not know the add-on.
	unknown := f.otherSaveTree(t, func(d map[string]any) {
		addons, _ := d["addons"].([]any)
		d["addons"] = append(addons, map[string]any{"id": "org.example.unknown", "enabled": false})
	}, func(tree config.SyncTree) {
		tree["shared/config.json"] = []byte(strings.Replace(string(tree["shared/config.json"]), `"id": "org.example.unknown"`, `"id": "org.example.unknown",
      "settings": {"mode": "x"}`, 1))
	})
	f.pull(t, f.remote, false)
	if code, body := f.keep(t, unknown); code != http.StatusUnprocessableEntity || !strings.Contains(body, "addonPropertyNodeSide") {
		t.Fatalf("keep of an unknown add-on property: %d %s", code, body)
	}
	settings, err := os.ReadFile(filepath.Join(f.sync.dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	preview := f.call(f.api, http.MethodGet, "/api/v1/sync/import/preview", "")
	status := f.call(f.api, http.MethodGet, "/api/v1/sync", "")
	for _, value := range []string{"unique-admin-password-41"} {
		for name, raw := range map[string]string{"settings": string(settings), "preview": preview.Body.String(), "status": status.Body.String()} {
			if strings.Contains(raw, value) {
				t.Errorf("%s holds a secret value", name)
			}
		}
	}
}

// Accepting and keeping take the restore's authorization: an account without backups.exportSecrets is refused, as is
// an API token whose account lacks the Administrator role or whose scope lacks a capability; one with both accepts.
func TestSyncImportAuthorization(t *testing.T) {
	f := newImportFixture(t)
	f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	p := f.preview(t)
	body, _ := json.Marshal(map[string]any{"operationId": "accept-10", "expectedSavedVersion": p.ExpectedSavedVersion,
		"expectedIdentityRevision": p.ExpectedIdentityRevision, "expectedHead": p.Head, "password": ""})
	call := func(actor requestActor) int {
		return f.callAs(f.api, actor, http.MethodPost, "/api/v1/sync/import", string(body)).Code
	}
	account := requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: f.syncFixture.admin.ID}, AccountID: f.syncFixture.admin.ID, Source: "127.0.0.1",
		Capabilities: []authz.Capability{authz.BackupsCreate, authz.BackupsRestore}}
	if code := call(account); code != http.StatusForbidden {
		t.Errorf("an account without backups.exportSecrets: %d", code)
	}
	token := requestActor{Actor: authz.Actor{Kind: authz.ActorToken, ID: "AAAAAAAAAAAAAAAAAAAAAA"}, AccountID: f.syncFixture.admin.ID, Source: "127.0.0.1",
		Capabilities: authz.Catalog(), TokenScope: authz.Catalog()}
	if code := call(token); code != http.StatusForbidden {
		t.Errorf("a token of an account without the Administrator role: %d", code)
	}
	token.RoleIDs = []string{authz.AdministratorRoleID}
	token.TokenScope = token.TokenScope[1:]
	if code := call(token); code != http.StatusForbidden {
		t.Errorf("a token without the full scope: %d", code)
	}
	token.TokenScope = authz.Catalog()
	if w := f.callAs(f.api, token, http.MethodPost, "/api/v1/sync/import", string(body)); w.Code != http.StatusOK {
		t.Errorf("an administrator's token with every capability: %d %s", w.Code, w.Body)
	}
}

// callAs serves one API request as actor.
func (f *syncFixture) callAs(api *syncAPI, actor requestActor, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	ctx := context.WithValue(r.Context(), authenticatedActorKey{}, actor)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r.WithContext(ctx))
	return w
}

// An import whose shared folder no longer holds a segment this node's folder binds drops the binding, and the run
// after the accept commits and pushes this node's folder alone.
func TestSyncImportOrphanPushesTheOwnFolder(t *testing.T) {
	f := newImportFixture(t)
	f.saveChanges(t)
	f.pushOut(t)
	theirs := f.otherSave(t, func(d map[string]any) {
		d["segments"] = slices.DeleteFunc(d["segments"].([]any), func(s any) bool { return s.(map[string]any)["name"] == "lan" })
	})
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if len(p.Errors) != 0 || len(p.Join.Dropped) != 1 || !strings.HasPrefix(p.Join.Dropped[0], "segments/seg_") {
		t.Fatalf("preview errors %v, join %+v", p.Errors, p.Join)
	}
	if code, body := f.accept(t, p, "accept-11", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	pushed := f.pushOut(t)
	if parent := strings.TrimSpace(f.git(t, "rev-parse", pushed+"^")); parent != theirs {
		t.Fatalf("the own folder's commit is on %s, not the accepted head", parent)
	}
	if got := strings.TrimSpace(f.git(t, "diff", "--name-only", theirs, pushed)); got != "nodes/a/config.json" {
		t.Errorf("the commit after the accept changed %q", got)
	}
	if subject := strings.TrimSpace(f.git(t, "log", "-1", "--format=%s", pushed)); subject != msg.New(syncCommitVersion).With(map[string]any{"version": "2"}).Error() {
		t.Errorf("the commit of the node's folder is labelled %q", subject)
	}
}

// An Accept and a signer change, which takes the authorization lock and then the coordinator's, both complete:
// Accept never holds the coordinator's lock while it waits for the authorization lock.
func TestSyncImportLockOrder(t *testing.T) {
	f := newImportFixture(t)
	f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	p := f.preview(t)
	signers := f.state(t).AllowedSigners
	done := make(chan error, 1)
	go func() {
		for range 20 {
			if err := f.api.backups.security.withAuthorizationLock(t.Context(), func() error {
				_, _, err := f.sync.setSigners(t.Context(), signers)
				return err
			}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if code, body := f.accept(t, p, "accept-12", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// An accept's operation ID names one restore: a retry after a later pull held another head is answered from its
// journal, and the ID reused for another head is refused without a reservation that the start would finish with the
// first restore's journal. An ID the journals cannot hold is refused before anything is reserved.
func TestSyncImportOperationOfAnotherAccept(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if code, body := f.accept(t, p, "bad id", nil); code != http.StatusBadRequest {
		t.Fatalf("an invalid operation ID: %d %s", code, body)
	}
	if st := f.state(t); st.reserved() {
		t.Fatalf("an invalid operation ID was reserved: %+v", st.Held)
	}
	if code, body := f.accept(t, p, "accept-11", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	newer := f.otherSave(t, addZone("Newer"))
	f.pull(t, f.remote, false)
	if code, body := f.accept(t, p, "accept-11", nil); code != http.StatusOK || !strings.Contains(body, `"replayed":true`) {
		t.Fatalf("a retry after a newer head was held: %d %s", code, body)
	}
	if code, _ := f.accept(t, f.preview(t), "accept-11", nil); code == http.StatusOK {
		t.Fatal("the operation ID of another accept accepted the newer head")
	}
	if st := f.state(t); st.reserved() || st.Held == nil || st.Held.Head != newer {
		t.Fatalf("after the reused operation ID: held %+v", st.Held)
	}
	if err := f.sync.settleReservation(t.Context(), f.api.backups.restores); err != nil {
		t.Fatal(err)
	}
	if st := f.state(t); st.Held == nil || st.Accepted != theirs || slices.Contains(f.zoneNames(t), "Newer") {
		t.Fatalf("the start finished the newer head with another restore: held %+v, accepted %s", st.Held, st.Accepted)
	}
}

// Keep refuses a head whose users' document is of a newer schema, which writing this node's would drop; a malformed
// head is refused, not an audit outage; and a keep whose commit fails leaves the processed version and the branch
// as they were.
func TestSyncImportKeepGuards(t *testing.T) {
	f := newImportFixture(t)
	if code, body := f.keep(t, "ABC123"); code != http.StatusBadRequest {
		t.Fatalf("keep of a malformed head: %d %s", code, body)
	}
	newer := f.otherSaveTree(t, addZone("Remote"), func(tree config.SyncTree) {
		tree[syncUsersPath] = regexp.MustCompile(`"schemaVersion":\s*1`).ReplaceAll(tree[syncUsersPath], []byte(`"schemaVersion": 2`))
	})
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Held == nil || st.Held.Head != newer {
		t.Fatalf("held %+v", st.Held)
	}
	if code, body := f.keep(t, newer); code != http.StatusUnprocessableEntity || !strings.Contains(body, "schemaNewer") {
		t.Fatalf("keep over newer users: %d %s", code, body)
	}
	theirs := f.otherSave(t, addZone("Other"))
	f.pull(t, f.remote, false)
	f.saveZone(t, "Local")
	before, head := f.state(t), f.head(t)
	signing := filepath.Join(f.sync.dir, "signing")
	key, err := os.ReadFile(signing)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(signing, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.keep(t, theirs); code == http.StatusOK {
		t.Fatal("keep succeeded without a signing key")
	}
	if err = os.WriteFile(signing, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if st := f.state(t); st.Processed != before.Processed || f.head(t) != head || st.Held == nil {
		t.Fatalf("after a failed keep: processed %d (was %d), head %s (was %s)", st.Processed, before.Processed, f.head(t), head)
	}
	// A failure after the branch moved but before its index did (a lock left by a crash) moves it back too.
	lock := filepath.Join(f.sync.repo, ".git", "index.lock")
	if err = os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.keep(t, theirs); code == http.StatusOK {
		t.Fatal("keep succeeded with the index locked")
	}
	if err = os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if st := f.state(t); st.Processed != before.Processed || f.head(t) != head || st.Held == nil {
		t.Fatalf("after a keep that could not read the tree: processed %d (was %d), head %s (was %s)", st.Processed, before.Processed, f.head(t), head)
	}
}

// An accept that restores no user still checks the identity revision the preview showed: an account changed after
// it (here a token issued, which the repository's users do not hold) refuses the accept.
func TestSyncImportChecksTheIdentityRevision(t *testing.T) {
	f := newImportFixture(t)
	f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	p := f.preview(t)
	read := []authz.Capability{authz.Catalog()[0]}
	if _, err := f.identities.(interface {
		IssueToken(context.Context, authz.Actor, []authz.Capability, []authz.Capability, identity.TokenIssue) (identity.IssuedToken, error)
	}).IssueToken(t.Context(), authz.Actor{Kind: authz.ActorSystem, ID: "root"}, read, read, identity.TokenIssue{AccountID: f.syncFixture.admin.ID, Name: "t", Scope: read, NoExpiry: true}); err != nil {
		t.Fatal(err)
	}
	if again := f.preview(t); again.SignsOut || again.ExpectedIdentityRevision == p.ExpectedIdentityRevision {
		t.Fatalf("the token changed the import's users (signs out %v) or not the revision", again.SignsOut)
	}
	if code, body := f.accept(t, p, "accept-12", nil); code != http.StatusPreconditionFailed {
		t.Fatalf("an accept after the identity revision moved: %d %s", code, body)
	}
	if st := f.state(t); st.reserved() || slices.Contains(f.zoneNames(t), "Remote") {
		t.Fatalf("a refused accept left %+v", st.Held)
	}
}

// A client that reloaded during an accept resumes it with the same operation ID, which restores what the first
// attempt reserved.
func TestSyncImportResumesAReservedAccept(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if _, err := f.sync.reserveImport(theirs, syncReservation{OperationID: "accept-13", ExpectedSavedVersion: string(p.ExpectedSavedVersion),
		ExpectedIdentityRevision: p.ExpectedIdentityRevision}); err != nil {
		t.Fatal(err)
	}
	if code, body := f.accept(t, p, "accept-13", nil); code != http.StatusOK {
		t.Fatalf("resume: %d %s", code, body)
	}
	if st := f.state(t); st.Held != nil || st.Accepted != theirs || !slices.Contains(f.zoneNames(t), "Remote") {
		t.Fatalf("after the resumed accept: held %+v, accepted %s", st.Held, st.Accepted)
	}
}

// An import whose accepted commit cannot be read is refused: joined without it, a property another node moved to
// its own folder would be dropped.
func TestSyncImportRefusesAnUnreadableBaseline(t *testing.T) {
	f := newImportFixture(t)
	f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	st := f.state(t)
	if st.Accepted == "" {
		t.Fatal("no accepted commit")
	}
	st.Accepted = strings.Repeat("0", len(st.Accepted))
	if err := f.sync.save(st); err != nil {
		t.Fatal(err)
	}
	if p := f.preview(t); len(p.Errors) == 0 {
		t.Fatalf("an import joined without its accepted commit: %+v", p.Join)
	}
}

// A finish that stopped after the branch moved to the held head, before the index did, reads the head's tree.
func TestSyncImportFinishReadsTheHeldTree(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	if _, err := f.sync.reserveImport(theirs, syncReservation{OperationID: "accept-14"}); err != nil {
		t.Fatal(err)
	}
	f.git(t, "update-ref", "refs/heads/main", theirs)
	if err := f.sync.finishImport(t.Context(), "accept-14", f.saved(t)); err != nil {
		t.Fatal(err)
	}
	if index, want := f.git(t, "write-tree"), f.git(t, "rev-parse", theirs+"^{tree}"); strings.TrimSpace(index) != strings.TrimSpace(want) {
		t.Fatalf("the index holds %s, want the held head's tree %s", index, want)
	}
}

// lateIdentities runs after once ExportBackup has read the users: a change landing while a preview is made.
type lateIdentities struct {
	syncIdentities
	after func()
}

func (l lateIdentities) ExportBackup(ctx context.Context, credentials bool) (identity.BackupDocuments, error) {
	docs, err := l.syncIdentities.ExportBackup(ctx, credentials)
	if l.after != nil {
		l.after()
	}
	return docs, err
}

// A preview whose diff would not be of the settings and users its documents were joined with is refused: its
// preconditions would accept something else than it showed.
func TestSyncImportPreviewOfOneSnapshot(t *testing.T) {
	f := newImportFixture(t)
	f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	read := []authz.Capability{authz.Catalog()[0]}
	for _, c := range []struct {
		name   string
		change func()
	}{
		{"settings", func() { f.saveZone(t, "Late") }},
		{"users", func() {
			if _, err := f.identities.(interface {
				IssueToken(context.Context, authz.Actor, []authz.Capability, []authz.Capability, identity.TokenIssue) (identity.IssuedToken, error)
			}).IssueToken(t.Context(), authz.Actor{Kind: authz.ActorSystem, ID: "root"}, read, read, identity.TokenIssue{AccountID: f.syncFixture.admin.ID, Name: "late", Scope: read, NoExpiry: true}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		name := c.name
		identities := f.sync.identities
		f.sync.identities = lateIdentities{syncIdentities: identities, after: c.change}
		w := f.call(f.api, http.MethodGet, "/api/v1/sync/import/preview", "")
		f.sync.identities = identities
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), string(syncPreviewChanged)) {
			t.Fatalf("%s changed during the preview: %d %s", name, w.Code, w.Body)
		}
		if p := f.preview(t); len(p.Errors) != 0 {
			t.Fatalf("%s: the preview made again %+v", name, p.Errors)
		}
	}
}

// A deleted account this node never had is recorded on accept, as a restore of the users, which ends every session.
func TestSyncImportRecordsATombstone(t *testing.T) {
	const deleted = "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b"
	f := newImportFixture(t)
	f.otherSaveTree(t, func(map[string]any) {}, func(tree config.SyncTree) {
		tree[syncUsersPath] = regexp.MustCompile(`"tombstones":\s*\[\]`).ReplaceAll(tree[syncUsersPath], []byte(`"tombstones": [{"accountId": "`+deleted+`", "deletedAt": 1}]`))
	})
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if len(p.Errors) != 0 || !p.SignsOut || p.UserChanges != (restoreCounts{}) {
		t.Fatalf("preview %+v, errors %+v, signs out %v", p.UserChanges, p.Errors, p.SignsOut)
	}
	f.signIn(t)
	if code, body := f.accept(t, p, "accept-15", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	docs, err := f.identities.ExportBackup(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(docs.Users), deleted) || f.sessions(t) != 0 {
		t.Fatalf("users %s, %d sessions", docs.Users, f.sessions(t))
	}
}

// An import whose head holds no users' documents restores the configuration alone, against the identity revision
// its preview names.
func TestSyncImportWithoutUsers(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSaveTree(t, addZone("Remote"), func(tree config.SyncTree) { delete(tree, syncUsersPath); delete(tree, syncCredentialsPath) })
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if p.Head != theirs || len(p.Errors) != 0 || p.SignsOut || p.ExpectedIdentityRevision != f.revision {
		t.Fatalf("preview of %s: %+v, signs out %v, identity revision %d (want %d)", p.Head, p.Errors, p.SignsOut, p.ExpectedIdentityRevision, f.revision)
	}
	f.signIn(t)
	if code, body := f.accept(t, p, "accept-20", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	if n := f.sessions(t); n != 1 {
		t.Fatalf("an accept without users' documents left %d sessions, want 1", n)
	}
	if st := f.state(t); st.Held != nil || st.Accepted != theirs || !slices.Contains(f.zoneNames(t), "Remote") {
		t.Fatalf("after the accept: held %+v, accepted %s", st.Held, st.Accepted)
	}
}

// A resumed accept is refused as a first one is when the join refuses the head, and, its restore having prepared
// nothing, releases the reservation.
func TestSyncImportResumeHonoursARefusal(t *testing.T) {
	f := newImportFixture(t)
	head := f.b.commit(map[string]string{"shared/config.json": "{\n  \"schemaVersion\": 99\n}\n"}, false)
	f.pull(t, f.remote, false)
	saved := f.saved(t)
	if _, err := f.sync.reserveImport(head, syncReservation{OperationID: "accept-21", ExpectedSavedVersion: string(saved), ExpectedIdentityRevision: f.revision}); err != nil {
		t.Fatal(err)
	}
	p := f.preview(t)
	if code, body := f.accept(t, p, "accept-21", map[string]any{"expectedSavedVersion": string(saved), "expectedIdentityRevision": f.revision}); code != http.StatusUnprocessableEntity {
		t.Fatalf("resumed accept of a refused head: %d %s", code, body)
	}
	if st := f.state(t); st.reserved() || st.Held == nil || f.saved(t) != saved {
		t.Fatalf("after the refused resume: held %+v, saved %s", st.Held, f.saved(t))
	}
}

// A resume whose restore is journaled is settled by its journal, whatever the join says now: a committed one is
// finished, and a prepared one is in flight.
func TestSyncImportResumeFollowsItsJournal(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSave(t, addZone("Remote"))
	f.pull(t, f.remote, false)
	p := f.preview(t)
	// The restore commits; the finish cannot move the branch.
	lock := filepath.Join(f.sync.repo, ".git", "index.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.accept(t, p, "accept-22", nil); code == http.StatusOK {
		t.Fatal("the accept finished with the index locked")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	refuseJoin := func() {
		st := f.state(t)
		st.Accepted = strings.Repeat("0", len(theirs)) // an unreadable baseline: the join refuses the head
		if err := f.sync.save(st); err != nil {
			t.Fatal(err)
		}
		if again := f.preview(t); len(again.Errors) == 0 {
			t.Fatal("the join does not refuse the head")
		}
	}
	refuseJoin()
	if code, body := f.accept(t, p, "accept-22", nil); code != http.StatusOK || !strings.Contains(body, `"replayed":true`) {
		t.Fatalf("resume of a committed accept: %d %s", code, body)
	}
	if st := f.state(t); st.Held != nil || st.Accepted != theirs {
		t.Fatalf("after the resume: held %+v, accepted %s", st.Held, st.Accepted)
	}

	// A prepared journal: the operation is in flight, not refused for the join.
	other := f.otherSave(t, func(d map[string]any) {
		for _, z := range d["zones"].([]any) {
			if z := z.(map[string]any); z["name"] == "Remote" {
				z["name"] = "Other"
			}
		}
	})
	f.pull(t, f.remote, false)
	p = f.preview(t)
	f.api.backups.restores.crash = func(point string) error {
		if point == "after-journal" {
			return errors.New("crash")
		}
		return nil
	}
	if code, body := f.accept(t, p, "accept-23", nil); code == http.StatusOK || !f.state(t).reserved() {
		t.Fatalf("the crashed accept: %d %s", code, body)
	}
	f.api.backups.restores.crash = nil
	refuseJoin()
	if code, body := f.accept(t, p, "accept-23", nil); code != http.StatusConflict || !strings.Contains(body, "OPERATION_IN_FLIGHT") {
		t.Fatalf("resume of a prepared accept: %d %s", code, body)
	}
	if st := f.state(t); !st.reserved() || st.Held.Head != other {
		t.Fatalf("a prepared accept's reservation went: %+v", st.Held)
	}
}
