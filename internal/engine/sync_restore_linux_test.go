package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
)

const syncTestPassphrase = "correct horse battery staple"

// Fixed identities, as tests use no random values: another node's, and a classical one sync no longer takes.
const (
	syncOtherKey  = "AGE-SECRET-KEY-PQ-1W3M07ZH0MS6FYXCZJA4M4VJ53M2T4HRPHSQR5WE4A6CVLN3RRPUSSHNZQ4"
	syncX25519Key = "AGE-SECRET-KEY-1Y859NKMM0AWWX5Z3C0G0LDQUM8H90L6R6GUH9FUNWJSTCHL5V43SJPL2L8"
)

var restoreCaps = []authz.Capability{authz.BackupsCreate, authz.BackupsRestore, authz.BackupsExportSecrets}

// gitIn runs git for a test in dir, away from the user's configuration.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
	cmd.Env = append(testGitEnv(), "HOME="+t.TempDir(), "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// testGitEnv is the environment without git's own variables, so a run from a git hook (GIT_DIR, GIT_INDEX_FILE and
// the like) never reaches the repository the tests run in.
func testGitEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "GIT_") })
}

// testKeys counts the signing keys each test made, so each key is fixed by the test's name and its place.
var testKeys sync.Map

// testSigningKey is an SSH signing key file and its public half, an authorized_keys line: the same for a test's
// n-th key on every run.
func testSigningKey(t *testing.T) (string, string) {
	t.Helper()
	n, _ := testKeys.LoadOrStore(t, new(atomic.Int64))
	seed := sha256.Sum256(fmt.Appendf(nil, "%s/%d", t.Name(), n.(*atomic.Int64).Add(1)))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "signing")
	if err = os.WriteFile(key, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	return key, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// restoreSource is an engine whose settings, committed by sync as node a, are in a bare remote, and its identity
// file.
type restoreSource struct {
	*syncFixture
	bare   string
	sealed []byte
}

func newRestoreSource(t *testing.T) *restoreSource {
	t.Helper()
	a := newSyncFixture(t)
	a.enable(t)
	a.saveZone(t, "Guests")
	a.sync.cycle(t.Context())
	src := &restoreSource{syncFixture: a, bare: filepath.Join(t.TempDir(), "remote.git"), sealed: a.exportIdentity(t)}
	gitIn(t, filepath.Dir(src.bare), "init", "-q", "--bare", "-b", "main", src.bare)
	gitIn(t, a.sync.repo, "push", "-q", src.bare, "main:main")
	return src
}

// signer is the source's allowed_signers line, as node a.
func (s *restoreSource) signer() string { return "node:a " + s.sync.publicKey("signing") }

// restoreAPI is the settings repository's API with the restore's backup handler, auditing to a new store.
func (f *syncFixture) restoreAPI(t *testing.T) (*syncAPI, *audit.Store) {
	t.Helper()
	audits, err := audit.Open(t.Context(), f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	api := f.api(audits)
	identities := f.identities.(coordinatedIdentityStore)
	api.backups = newBackupHandler(f.store, identities, newSecurityCoordinator(identities, audits, f.stateDir), f.stateDir,
		func(context.Context) ([]host.LinkStatus, error) { return []host.LinkStatus{}, nil })
	f.sync.inbox = t.TempDir()
	return api, audits
}

// newRestoreTarget is a fresh engine set up to restore node a from src's remote.
func newRestoreTarget(t *testing.T) (*syncFixture, *syncAPI, *audit.Store) {
	t.Helper()
	b := newSyncFixture(t)
	api, audits := b.restoreAPI(t)
	if err := b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	return b, api, audits
}

// askFetch asks for a fetch through the API and returns the job outbound gets.
func (f *syncFixture) askFetch(t *testing.T, api *syncAPI, signers ...string) gitsync.Fetch {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"allowedSigners": signers})
	if w := f.call(api, http.MethodPost, "/api/v1/sync/restore/fetch", string(body), restoreCaps...); w.Code != http.StatusAccepted {
		t.Fatalf("fetch: %d %s", w.Code, w.Body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	jobs := f.published[gitsync.FetchTopic]
	var e struct{ Data gitsync.Fetch }
	if len(jobs) == 0 || json.Unmarshal(jobs[len(jobs)-1], &e) != nil {
		t.Fatal("no fetch job")
	}
	return e.Data
}

// outboundFetch does what andaru-outbound's fetch does, without SSH: it clones the remote's main branch, verifies
// its head as job asks, and bundles it into inbox. It returns the result outbound publishes.
func outboundFetch(t *testing.T, remote, inbox string, job gitsync.Fetch) gitsync.FetchResult {
	t.Helper()
	clone := filepath.Join(t.TempDir(), "clone.git")
	gitIn(t, filepath.Dir(clone), "clone", "-q", "--bare", "--single-branch", "--branch", "main", "--no-tags", remote, clone)
	head := gitIn(t, clone, "rev-parse", "HEAD")
	signers := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(signers, []byte(strings.Join(job.AllowedSigners, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := gitsync.Verify(func(args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-C", clone}, args...)...)
		cmd.Env = testGitEnv()
		out, err := cmd.Output()
		return string(out), err
	}, head, job.Node, signers, job.Join)
	if err != nil {
		return gitsync.FetchResult{ID: job.ID, Error: msg.Keep(msg.Detail, err)}
	}
	bundle(t, clone, head, inbox)
	return gitsync.FetchResult{ID: job.ID, Head: head, Principal: v.Principal, Date: v.Date}
}

// bundle writes commit's bundle into inbox, as outbound does, without checking it: what a compromised outbound could.
func bundle(t *testing.T, repo, commit, inbox string) {
	t.Helper()
	gitIn(t, repo, "update-ref", gitsync.BundleRef, commit)
	gitIn(t, repo, "bundle", "create", "-q", filepath.Join(inbox, gitsync.InboxBundle), gitsync.BundleRef)
}

// deliverFetch hands outbound's fetch result to the coordinator.
func (f *syncFixture) deliverFetch(t *testing.T, r gitsync.FetchResult) {
	t.Helper()
	payload, err := bus.NewEvent(gitsync.FetchResultType, "andaru-outbound", r)
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(t, gitsync.FetchResultTopic, payload)
}

func restoreBody(sealed []byte, passphrase string, extra map[string]any) string {
	body := map[string]any{"identity": base64.StdEncoding.EncodeToString(sealed), "passphrase": passphrase}
	for k, v := range extra {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	return string(raw)
}

// A node restored from the repository holds the source's settings and users, keeps the remote's history, and its next
// commit is a signed fast-forward of the fetched head naming its own saved version.
func TestSyncRestoreRoundTrip(t *testing.T) {
	src := newRestoreSource(t)
	b, api, audits := newRestoreTarget(t)
	job := b.askFetch(t, api, src.signer())
	// The restore verifies with the signers given and the node's own key, and keeps them.
	signers := []string{src.signer(), b.ownSigner("a")}
	if job.Node != "a" || !slices.Equal(job.AllowedSigners, signers) || !strings.Contains(string(job.DeployKey.SecretValue), "OPENSSH PRIVATE KEY") {
		t.Fatalf("fetch job = %+v", job)
	}
	fetched := outboundFetch(t, src.bare, b.sync.inbox, job)
	if fetched.Error != nil {
		t.Fatal(fetched.Error)
	}
	b.deliverFetch(t, fetched)
	var status syncStatus
	if w := b.call(api, http.MethodGet, "/api/v1/sync", "", restoreCaps...); json.Unmarshal(w.Body.Bytes(), &status) != nil ||
		status.Fetch == nil || status.Fetch.Pending || status.Fetch.Head != fetched.Head || status.Fetch.Principal != "node:a" {
		t.Fatalf("status = %s", w.Body)
	}

	w := b.call(api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(src.sealed, syncTestPassphrase, nil), restoreCaps...)
	var preview syncRestorePreview
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &preview) != nil {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	if preview.Head != fetched.Head || preview.Principal != "node:a" || preview.ConfigurationChanges.Created == 0 || preview.RequiresRootAdministrator ||
		preview.HistoryCount != 0 || preview.History == nil {
		t.Fatalf("preview = %s", w.Body)
	}

	w = b.call(api, http.MethodPost, "/api/v1/sync/restore", restoreBody(src.sealed, syncTestPassphrase, map[string]any{
		"password": "unique-admin-password-41", "operationId": "sync-restore-1",
		"expectedSavedVersion": preview.ExpectedSavedVersion, "expectedIdentityRevision": preview.ExpectedIdentityRevision,
		"expectedHead": preview.Head,
	}), restoreCaps...)
	var saved restoreSavedResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &saved) != nil || saved.SavedVersion == "" {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	// Its journal is format 2, which an Andaru from before restores from the repository leaves alone.
	raw, err := os.ReadFile(api.backups.restores.journalPath("sync-restore-1"))
	if err != nil || !strings.Contains(string(raw), `"schemaVersion":2`) {
		t.Fatalf("restore journal: %v\n%s", err, raw)
	}
	// Committed, it keeps its record alone: no documents, no secrets.
	if strings.Contains(string(raw), `"configuration"`) || strings.Contains(string(raw), `"identity"`) || strings.Contains(string(raw), "argon2") {
		t.Fatalf("committed journal keeps its payload:\n%s", raw)
	}
	exported, err := b.store.Export(t.Context(), "", false)
	if err != nil || !strings.Contains(string(exported.Configuration), `"Guests"`) {
		t.Fatalf("restored configuration lacks the source's zone: %v\n%s", err, exported.Configuration)
	}
	if ok, err := b.identities.VerifyPassword(t.Context(), src.admin.ID, []byte("unique-admin-password-41")); err != nil || !ok {
		t.Fatalf("the source's administrator did not come back: %v %v", ok, err)
	}

	// The new head is one signed commit on the fetched one, naming the restored version.
	head := b.head(t)
	if parent := strings.TrimSpace(b.git(t, "rev-parse", "HEAD~")); parent != fetched.Head {
		t.Fatalf("head's parent = %s, want the fetched head %s", parent, fetched.Head)
	}
	if got := b.commits(t); got[len(got)-1] != string(saved.SavedVersion) {
		t.Fatalf("trailers = %v, want the last to be %s", got, saved.SavedVersion)
	}
	// It changes no file, and says so rather than listing the version's changes against this node's own history.
	if subject := strings.TrimSpace(b.git(t, "log", "-1", "--format=%s")); subject != "Restore this node from commit "+fetched.Head[:12] {
		t.Fatalf("subject = %q", subject)
	}
	if diff := b.git(t, "diff", "--name-only", "HEAD~", "HEAD"); diff != "" {
		t.Fatalf("the restore's commit changes %s", diff)
	}
	own := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(own, []byte(b.ownSigner("a")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.git(t, "-c", "gpg.ssh.allowedSignersFile="+own, "verify-commit", "HEAD")
	if out := b.git(t, "status", "--porcelain", "--", "shared", "nodes/a"); out != "" {
		t.Errorf("the work tree differs from the head:\n%s", out)
	}
	st, err := b.sync.load()
	sourceID, _ := src.sync.identity()
	// The lost node's key, node a's on the source, is no longer allowed: whoever holds that disk signs as node a no more.
	if err != nil || !st.Enabled || st.ExportedRecipient != sourceID.Recipient().String() || !slices.Equal(st.AllowedSigners, []string{b.ownSigner("a")}) {
		t.Fatalf("settings after the restore = %+v, %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(b.sync.inbox, gitsync.InboxBundle)); !os.IsNotExist(err) {
		t.Errorf("the bundle is still in the inbox: %v", err)
	}
	if out := b.git(t, "for-each-ref", syncRestoreRef); out != "" {
		t.Errorf("the restore's ref is left: %s", out)
	}
	// Catch-up has nothing more to commit, and asks for the push.
	b.sync.cycle(t.Context())
	if b.head(t) != head {
		t.Fatalf("catch-up committed again: %v", b.commits(t))
	}
	if b.pushes() == 0 {
		t.Error("no push asked for after the restore")
	}
	// The push fast-forwards the remote.
	gitIn(t, b.sync.repo, "push", "-q", src.bare, "main:main")
	if got := gitIn(t, src.bare, "rev-parse", "main"); got != head {
		t.Fatalf("remote main = %s, want %s", got, head)
	}
	events, err := audits.ListEvents(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	restored := false
	for _, e := range events {
		restored = restored || e.Action == audit.ActionBackupRestored && e.Target == "sync:"+fetched.Head && e.Result == audit.ResultSuccess
	}
	if !restored {
		t.Errorf("no audited restore of sync:%s in %+v", fetched.Head, events)
	}
	// Restoring again is refused: sync is enabled, and the local repository holds commits.
	if w := b.call(api, http.MethodPost, "/api/v1/sync/restore/fetch", `{"allowedSigners":["`+src.signer()+`"]}`, restoreCaps...); w.Code != http.StatusConflict {
		t.Fatalf("fetch while enabled: %d %s", w.Code, w.Body)
	}
	if err := b.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if w := b.call(api, http.MethodPost, "/api/v1/sync/restore/fetch", `{"allowedSigners":["`+src.signer()+`"]}`, restoreCaps...); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), string(syncRestoreCommits)) {
		t.Fatalf("fetch with local commits: %d %s", w.Code, w.Body)
	}
}

// A commit below the head that fails its checks is a warning, not a refusal: the preview names it, and the restore
// raises a notification of it.
func TestSyncRestoreWarnsOfUncheckedHistory(t *testing.T) {
	src := newRestoreSource(t)
	admin, adminPub := testSigningKey(t)
	b, api, _ := newRestoreTarget(t)
	job := b.askFetch(t, api, src.signer(), "admin:ops "+adminPub)
	work := filepath.Join(t.TempDir(), "work")
	gitIn(t, filepath.Dir(work), "clone", "-q", src.bare, work)
	gitIn(t, work, "commit", "-q", "--allow-empty", "-m", "unsigned")
	unsigned := gitIn(t, work, "rev-parse", "HEAD")
	gitIn(t, work, "-c", "gpg.format=ssh", "-c", "user.signingKey="+admin, "commit", "-q", "--allow-empty", "-S", "-m", "signed")
	head := gitIn(t, work, "rev-parse", "HEAD")
	bundle(t, work, head, b.sync.inbox)
	b.deliverFetch(t, gitsync.FetchResult{ID: job.ID, Head: head, Principal: "admin:ops", Date: "2026-12-03T00:00:00Z"})

	w := b.call(api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(src.sealed, syncTestPassphrase, nil), restoreCaps...)
	var preview syncRestorePreview
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &preview) != nil {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	if preview.HistoryCount != 1 || len(preview.History) != 1 || preview.History[0].Key != "gitsync.history.unsigned" ||
		preview.History[0].Params["commit"] != unsigned[:12] {
		t.Fatalf("preview history = %d %s", preview.HistoryCount, w.Body)
	}
	w = b.call(api, http.MethodPost, "/api/v1/sync/restore", restoreBody(src.sealed, syncTestPassphrase, map[string]any{
		"password": "unique-admin-password-41", "operationId": "sync-restore-1",
		"expectedSavedVersion": preview.ExpectedSavedVersion, "expectedIdentityRevision": preview.ExpectedIdentityRevision,
		"expectedHead": preview.Head,
	}), restoreCaps...)
	if w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if last := b.lastNotice(t); last.Key != syncHistoryNotice || last.Severity == "" || last.Subject.Key != noticeSyncHistorySubject ||
		len(last.Lines) != 1 || last.Lines[0].Key != "gitsync.history.unsigned" {
		t.Fatalf("notification = %+v", last)
	}
}

// unsignedBelow commits, on top of base in work, an unsigned commit and one admin signs, and returns both.
func unsignedBelow(t *testing.T, work, admin, base string) (string, string) {
	t.Helper()
	gitIn(t, work, "checkout", "-q", "--detach", base)
	gitIn(t, work, "commit", "-q", "--allow-empty", "-m", "unsigned")
	unsigned := gitIn(t, work, "rev-parse", "HEAD")
	gitIn(t, work, "-c", "gpg.format=ssh", "-c", "user.signingKey="+admin, "commit", "-q", "--allow-empty", "-S", "-m", "signed")
	return unsigned, gitIn(t, work, "rev-parse", "HEAD")
}

// previewHead fetches head from work, as a fetch of the repository would, and previews its restore.
func (f *syncFixture) previewHead(t *testing.T, api *syncAPI, src *restoreSource, work, head string, signers ...string) syncRestorePreview {
	t.Helper()
	job := f.askFetch(t, api, signers...)
	bundle(t, work, head, f.sync.inbox)
	f.deliverFetch(t, gitsync.FetchResult{ID: job.ID, Head: head, Principal: "admin:ops", Date: "2026-12-03T00:00:00Z"})
	w := f.call(api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(src.sealed, syncTestPassphrase, nil), restoreCaps...)
	var preview syncRestorePreview
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &preview) != nil || preview.Head != head {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	return preview
}

// A node on an interrupted restore's head is warned only of the commits between it and a head that descends from it:
// it already took the ones below.
func TestSyncRestoreHistorySinceTheCurrentHead(t *testing.T) {
	src := newRestoreSource(t)
	admin, adminPub := testSigningKey(t)
	signers := []string{src.signer(), "admin:ops " + adminPub}
	b, api, _ := newRestoreTarget(t)
	work := filepath.Join(t.TempDir(), "work")
	gitIn(t, filepath.Dir(work), "clone", "-q", src.bare, work)
	_, first := unsignedBelow(t, work, admin, "HEAD")
	if p := b.previewHead(t, api, src, work, first, signers...); p.HistoryCount != 1 {
		t.Fatalf("first preview history = %d, want 1", p.HistoryCount)
	}
	b.interruptRestore(t, first)
	unsigned, head := unsignedBelow(t, work, admin, first)
	p := b.previewHead(t, api, src, work, head, signers...)
	if p.HistoryCount != 1 || p.History[0].Params["commit"] != unsigned[:12] {
		t.Fatalf("preview history = %d %v, want only %s", p.HistoryCount, p.History, unsigned[:12])
	}
}

// A head that does not descend from the interrupted restore's head is checked through its whole history.
func TestSyncRestoreHistoryOfAnotherLine(t *testing.T) {
	src := newRestoreSource(t)
	admin, adminPub := testSigningKey(t)
	signers := []string{src.signer(), "admin:ops " + adminPub}
	b, api, _ := newRestoreTarget(t)
	work := filepath.Join(t.TempDir(), "work")
	gitIn(t, filepath.Dir(work), "clone", "-q", src.bare, work)
	unsigned, first := unsignedBelow(t, work, admin, "HEAD")
	b.previewHead(t, api, src, work, first, signers...)
	b.interruptRestore(t, first)
	// Another line from the unsigned commit, which the interrupted head also holds.
	gitIn(t, work, "checkout", "-q", "--detach", unsigned)
	gitIn(t, work, "-c", "gpg.format=ssh", "-c", "user.signingKey="+admin, "commit", "-q", "--allow-empty", "-S", "-m", "rewritten")
	head := gitIn(t, work, "rev-parse", "HEAD")
	p := b.previewHead(t, api, src, work, head, signers...)
	if p.HistoryCount != 1 || p.History[0].Params["commit"] != unsigned[:12] {
		t.Fatalf("preview history = %d %v, want %s", p.HistoryCount, p.History, unsigned[:12])
	}
}

// The engine checks the fetched head itself: a bundle outbound should have refused is refused again.
func TestSyncRestoreReverifiesTheHead(t *testing.T) {
	src := newRestoreSource(t)
	admin, adminPub := testSigningKey(t)
	other, otherPub := testSigningKey(t)
	for _, tc := range []struct {
		name    string
		signers []string
		key     string // signs the commit on top of the source's head; "" leaves it unsigned, "-" makes none
		files   map[string]string
		want    msg.Key
	}{
		{"unknown signer", []string{"node:a " + otherPub}, "-", nil, "gitsync.unknownSigner"},
		{"unsigned", []string{src.signer()}, "", map[string]string{"shared/extra": "x"}, "gitsync.unsigned"},
		{"another node's folder", []string{src.signer(), "node:b " + otherPub}, other, map[string]string{"nodes/a/config.json": "{}"}, "gitsync.unauthorized"},
		{"symbolic link", []string{"admin:ops " + adminPub}, admin, map[string]string{"nodes/a/config.json": "->/etc/shadow"}, "gitsync.notADocument"},
		{"oversized", []string{"admin:ops " + adminPub}, admin, map[string]string{"shared/config.json": strings.Repeat(" ", gitsync.DocumentMax+1)}, "gitsync.tooLarge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, api, _ := newRestoreTarget(t)
			job := b.askFetch(t, api, tc.signers...)
			work := filepath.Join(t.TempDir(), "work")
			gitIn(t, filepath.Dir(work), "clone", "-q", src.bare, work)
			if tc.key != "-" {
				for p, content := range tc.files {
					file := filepath.Join(work, filepath.FromSlash(p))
					_ = os.Remove(file)
					var err error
					if target, link := strings.CutPrefix(content, "->"); link {
						err = os.Symlink(target, file)
					} else {
						err = os.WriteFile(file, []byte(content), 0o644)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				gitIn(t, work, "add", "-A")
				args := []string{"commit", "-q", "-m", "change"}
				if tc.key != "" {
					args = append([]string{"-c", "gpg.format=ssh", "-c", "user.signingKey=" + tc.key}, append(args, "-S")...)
				}
				gitIn(t, work, args...)
			}
			head := gitIn(t, work, "rev-parse", "HEAD")
			bundle(t, work, head, b.sync.inbox)
			b.deliverFetch(t, gitsync.FetchResult{ID: job.ID, Head: head, Principal: "node:a", Date: "2026-12-03T00:00:00Z"})
			w := b.call(api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(src.sealed, syncTestPassphrase, nil), restoreCaps...)
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"key":"`+string(tc.want)+`"`) {
				t.Fatalf("preview: %d %s, want %s", w.Code, w.Body, tc.want)
			}
		})
	}
}

// A restore needs a verified fetch, the identity file's passphrase, both capabilities and, to restore, the password.
func TestSyncRestoreRefusals(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	preview := func(body string, caps ...authz.Capability) (int, string) {
		w := b.call(api, http.MethodPost, "/api/v1/sync/restore/preview", body, caps...)
		return w.Code, w.Body.String()
	}
	good := restoreBody(src.sealed, syncTestPassphrase, nil)
	if code, body := preview(good, restoreCaps...); code != http.StatusConflict || !strings.Contains(body, string(syncFetchRequired)) {
		t.Fatalf("preview naming no fetch: %d %s", code, body)
	}
	if code, body := preview(restoreBody(src.sealed, syncTestPassphrase, map[string]any{"fetch": "f0"}), restoreCaps...); code != http.StatusConflict ||
		!strings.Contains(body, string(syncFetchRequired)) {
		t.Fatalf("preview before a fetch: %d %s", code, body)
	}
	if w := b.call(api, http.MethodPost, "/api/v1/sync/restore/fetch", `{"allowedSigners":["node:a,admin:x `+src.sync.publicKey("signing")+`"]}`, restoreCaps...); w.Code != http.StatusBadRequest {
		t.Fatalf("fetch with an invalid signer: %d %s", w.Code, w.Body)
	}
	job := b.askFetch(t, api, src.signer())
	b.deliverFetch(t, outboundFetch(t, src.bare, b.sync.inbox, job))
	// backups.restore is the route's to ask for, backups.exportSecrets the handler's.
	for _, path := range []string{"/api/v1/sync/restore/fetch", "/api/v1/sync/restore/preview", "/api/v1/sync/restore"} {
		if route, ok := routeForRequest(http.MethodPost, path); !ok || route.Capability != authz.BackupsRestore {
			t.Fatalf("POST %s asks for %+v", path, route)
		}
	}
	if code, body := preview(restoreBody(src.sealed, syncTestPassphrase, map[string]any{"fetch": ""}), restoreCaps...); code != http.StatusConflict ||
		!strings.Contains(body, string(syncFetchRequired)) {
		t.Fatalf("preview naming no fetch after one: %d %s", code, body)
	}
	if code, body := preview(good, authz.BackupsCreate, authz.BackupsRestore); code != http.StatusForbidden {
		t.Fatalf("preview without backups.exportSecrets: %d %s", code, body)
	}
	if code, body := preview(restoreBody(src.sealed, "a wrong passphrase", nil), restoreCaps...); code != http.StatusUnprocessableEntity || !strings.Contains(body, string(backupPassphraseInvalid)) {
		t.Fatalf("preview with a wrong passphrase: %d %s", code, body)
	}
	if code, body := preview(restoreBody([]byte("not an identity file"), syncTestPassphrase, nil), restoreCaps...); code != http.StatusUnprocessableEntity {
		t.Fatalf("preview of a file that is not an identity file: %d %s", code, body)
	}
	if code, body := preview(good, restoreCaps...); code != http.StatusOK {
		t.Fatalf("preview: %d %s", code, body)
	}
	restore := func(password string) (int, string) {
		w := b.call(api, http.MethodPost, "/api/v1/sync/restore", restoreBody(src.sealed, syncTestPassphrase, map[string]any{
			"password": password, "operationId": "sync-restore-1", "expectedSavedVersion": "1", "expectedIdentityRevision": 1, "expectedHead": strings.Repeat("0", 40),
		}), restoreCaps...)
		return w.Code, w.Body.String()
	}
	for _, password := range []string{"", "not the password"} {
		if code, body := restore(password); code != http.StatusForbidden {
			t.Fatalf("restore with password %q: %d %s", password, code, body)
		}
	}
	// A symbolic link in the inbox is not followed.
	bundlePath := filepath.Join(b.sync.inbox, gitsync.InboxBundle)
	if err := os.Rename(bundlePath, bundlePath+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bundlePath+".real", bundlePath); err != nil {
		t.Fatal(err)
	}
	if code, body := preview(good, restoreCaps...); code != http.StatusUnprocessableEntity || !strings.Contains(body, string(syncBundleUnreadable)) {
		t.Fatalf("preview of a linked bundle: %d %s", code, body)
	}
	// Enabled, nothing is restored.
	if err := b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	b.enable(t)
	if code, body := preview(restoreBody(src.sealed, syncTestPassphrase, map[string]any{"fetch": "f0"}), restoreCaps...); code != http.StatusConflict ||
		!strings.Contains(body, string(syncEnabled)) {
		t.Fatalf("preview while enabled: %d %s", code, body)
	}
}

// fetchAndPreview fetches src's remote through the API, as outbound would, and previews the restore.
func (f *syncFixture) fetchAndPreview(t *testing.T, api *syncAPI, src *restoreSource) syncRestorePreview {
	t.Helper()
	job := f.askFetch(t, api, src.signer())
	fetched := outboundFetch(t, src.bare, f.sync.inbox, job)
	if fetched.Error != nil {
		t.Fatal(fetched.Error)
	}
	f.deliverFetch(t, fetched)
	w := f.call(api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(src.sealed, syncTestPassphrase, nil), restoreCaps...)
	var preview syncRestorePreview
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &preview) != nil || preview.Head != fetched.Head {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	return preview
}

// restore restores preview through the API; a nil in extra leaves its field out.
func (f *syncFixture) restore(api *syncAPI, src *restoreSource, preview syncRestorePreview, extra map[string]any) *httptest.ResponseRecorder {
	body := map[string]any{"password": "unique-admin-password-41", "operationId": "sync-restore-" + preview.Head[:8],
		"expectedSavedVersion": preview.ExpectedSavedVersion, "expectedIdentityRevision": preview.ExpectedIdentityRevision,
		"expectedHead": preview.Head, "fetch": preview.Fetch}
	for k, v := range extra {
		body[k] = v
		if v == nil {
			delete(body, k)
		}
	}
	return f.call(api, http.MethodPost, "/api/v1/sync/restore", restoreBody(src.sealed, syncTestPassphrase, body), restoreCaps...)
}

// A restore interrupted once the local branch took the fetched head, and the engine restarted, starts over: the
// branch is no commit of this node's, and a newer head fetched then is the one restored.
func TestSyncRestoreAfterAnInterruption(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	first := b.fetchAndPreview(t, api, src)
	b.interruptRestore(t, first.Head)
	var status syncStatus
	if w := b.call(api, http.MethodGet, "/api/v1/sync", "", restoreCaps...); json.Unmarshal(w.Body.Bytes(), &status) != nil || status.Head != "" {
		t.Fatalf("status of an interrupted restore = %s, want no head", w.Body)
	}
	// The source moved on meanwhile.
	src.saveZone(t, "Lab")
	src.sync.cycle(t.Context())
	gitIn(t, src.sync.repo, "push", "-q", src.bare, "main:main")
	preview := b.fetchAndPreview(t, api, src)
	if preview.Head == first.Head {
		t.Fatal("the source's new head was not fetched")
	}
	if w := b.restore(api, src, preview, nil); w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if parent := strings.TrimSpace(b.git(t, "rev-parse", "HEAD~")); parent != preview.Head {
		t.Fatalf("head's parent = %s, want the newer fetched head %s", parent, preview.Head)
	}
	if out := b.git(t, "for-each-ref", "refs/andaru/"); out != "" {
		t.Errorf("the restore's refs are left: %s", out)
	}
}

// interruptRestore leaves what finishRestore leaves when it fails after moving the branch to head, and a restart,
// which forgets the fetch.
func (f *syncFixture) interruptRestore(t *testing.T, head string) {
	t.Helper()
	gitIn(t, f.sync.repo, "update-ref", syncRestoreRef, head)
	gitIn(t, f.sync.repo, "update-ref", "refs/heads/main", head)
	gitIn(t, f.sync.repo, "read-tree", head)
	f.sync.fetch = nil
}

// Sync is not enabled on an interrupted restore's branch: it would continue another node's history, and push it
// to whatever repository is set next. The identity can still be replaced.
func TestSyncRestoreInterruptedRefusesEnable(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	b.interruptRestore(t, b.fetchAndPreview(t, api, src).Head)
	if _, err := b.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.exportIdentity(t)
	if err := b.sync.setEnabled(t.Context(), true); err != errSyncRestoreInterrupted {
		t.Fatalf("enable = %v, want %v", err, errSyncRestoreInterrupted)
	}
	if _, _, err := b.sync.setSigners(t.Context(), []string{src.signer()}); err != errSyncRestoreInterrupted {
		t.Fatalf("signers = %v, want %v", err, errSyncRestoreInterrupted)
	}
	if st, _ := b.sync.load(); st.Enabled {
		t.Fatal("sync was enabled")
	}
}

// Another node name abandons an interrupted restore: the node is fresh again, and its first commit is its own root,
// holding its own folder only.
func TestSyncRestoreInterruptedIsAbandoned(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	b.interruptRestore(t, b.fetchAndPreview(t, api, src).Head)
	gitIn(t, b.sync.repo, "update-ref", gitsync.BundleRef, "HEAD")
	if err := b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "b"); err != nil {
		t.Fatalf("configure another node: %v", err)
	}
	if b.head(t) != "" || b.sync.fetch != nil {
		t.Fatalf("the restore was not abandoned: head %q, fetch %+v", b.head(t), b.sync.fetch)
	}
	if out := b.git(t, "for-each-ref", "refs/andaru/"); out != "" {
		t.Errorf("the restore's refs are left: %s", out)
	}
	if _, err := b.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.exportIdentity(t)
	b.probed(true)
	if err := b.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	b.sync.cycle(t.Context())
	if parents := strings.Fields(b.git(t, "rev-list", "--parents", "-n", "1", "HEAD")); len(parents) != 1 {
		t.Fatalf("first commit's parents = %v, want none", parents[1:])
	}
	if folders := strings.Fields(b.git(t, "ls-tree", "-d", "--name-only", "HEAD", "nodes/")); len(folders) != 1 || folders[0] != "nodes/b" {
		t.Fatalf("node folders = %v, want nodes/b only", folders)
	}
}

// A restore that cannot move the branch marks no identity exported, so Enable cannot start a history of its own.
func TestSyncRestoreBranchBeforeIdentity(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	preview := b.fetchAndPreview(t, api, src)
	lock := filepath.Join(b.sync.repo, ".git", "refs", "heads", "main.lock")
	if err := os.MkdirAll(filepath.Dir(lock), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if w := b.restore(api, src, preview, nil); w.Code == http.StatusOK {
		t.Fatalf("restore with a locked branch: %d %s", w.Code, w.Body)
	}
	if err := b.sync.setEnabled(t.Context(), true); err == nil {
		t.Fatal("enabled with no restored branch")
	}
}

// An abandon that cannot empty the index leaves the restore interrupted, so no fresh branch is built on the fetched tree.
func TestSyncRestoreAbandonFailsWhole(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	head := b.fetchAndPreview(t, api, src).Head
	b.interruptRestore(t, head)
	lock := filepath.Join(b.sync.repo, ".git", "index.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "b"); err == nil {
		t.Fatal("configure abandoned a restore with a locked index")
	}
	os.Remove(lock)
	if got := strings.TrimSpace(b.git(t, "rev-parse", "HEAD")); got != head {
		t.Fatalf("HEAD = %s, want the fetched head %s", got, head)
	}
	if _, interrupted, err := b.sync.restoreHead(t.Context()); err != nil || !interrupted {
		t.Fatalf("restore interrupted = %v, %v; want true", interrupted, err)
	}
}

// A restore ref git cannot resolve is an error, not a finished restore, so setEnabled's guard refuses.
func TestSyncRestoreDamagedRefRefusesEnable(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	b.interruptRestore(t, b.fetchAndPreview(t, api, src).Head)
	if err := os.WriteFile(filepath.Join(b.sync.repo, ".git", filepath.FromSlash(syncRestoreRef)), []byte("garbage\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.sync.restoreHead(t.Context()); err == nil {
		t.Fatal("a damaged restore ref passed for no restore")
	}
}

// Enabling after a restore whose commit exists but whose last save failed drops what the restore left: its refs,
// the inbox's bundle and the fetch.
func TestSyncRestoreEnableDropsItsLeftovers(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	preview := b.fetchAndPreview(t, api, src)
	if w := b.restore(api, src, preview, nil); w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if err := b.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	gitIn(t, b.sync.repo, "update-ref", syncRestoreRef, preview.Head)
	gitIn(t, b.sync.repo, "update-ref", gitsync.BundleRef, preview.Head)
	bundle(t, b.sync.repo, preview.Head, b.sync.inbox)
	b.sync.fetch = &syncFetchState{FetchResult: gitsync.FetchResult{ID: "f", Head: preview.Head}}
	if err := b.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if out := b.git(t, "for-each-ref", "refs/andaru/"); out != "" {
		t.Errorf("the restore's refs are left: %s", out)
	}
	if _, err := os.Stat(filepath.Join(b.sync.inbox, gitsync.InboxBundle)); !os.IsNotExist(err) {
		t.Errorf("the bundle is still in the inbox: %v", err)
	}
	if b.sync.fetch != nil {
		t.Errorf("the fetch is left: %+v", b.sync.fetch)
	}
}

// A restore restores the head its preview showed: once a fetch brought another, it is refused and nothing restored.
func TestSyncRestoreBindsTheShownHead(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	shown := b.fetchAndPreview(t, api, src)
	src.saveZone(t, "Lab")
	src.sync.cycle(t.Context())
	gitIn(t, src.sync.repo, "push", "-q", src.bare, "main:main")
	b.deliverFetch(t, outboundFetch(t, src.bare, b.sync.inbox, b.askFetch(t, api, src.signer())))
	if w := b.restore(api, src, shown, map[string]any{"expectedHead": nil}); w.Code != http.StatusPreconditionRequired {
		t.Fatalf("restore without the shown head: %d %s", w.Code, w.Body)
	}
	if w := b.restore(api, src, shown, nil); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), string(syncFetchChanged)) {
		t.Fatalf("restore of another head than shown: %d %s", w.Code, w.Body)
	}
	if exported, err := b.store.Export(t.Context(), "", false); err != nil || strings.Contains(string(exported.Configuration), `"Guests"`) {
		t.Fatalf("a refused restore restored: %v", err)
	}
	if head := b.head(t); head != "" {
		t.Fatalf("a refused restore moved the branch to %s", head)
	}
}

// Settings changed between reading the head and finishing the restore: sync does not continue for another node,
// repository or pin than the head was verified for.
func TestSyncRestoreFinishRefusesChangedSettings(t *testing.T) {
	src := newRestoreSource(t)
	for name, change := range map[string][3]string{
		"node":       {"git@example.com:settings.git", syncTestHostKey, "b"},
		"repository": {"git@example.com:other.git", syncTestHostKey, "a"},
		"host key":   {"git@example.com:settings.git", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJm", "a"},
	} {
		t.Run(name, func(t *testing.T) {
			b, api, _ := newRestoreTarget(t)
			b.fetchAndPreview(t, api, src)
			read, err := b.sync.readRestore(t.Context(), src.sealed, syncTestPassphrase, b.sync.fetch.ID, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			if err = b.sync.configure(t.Context(), change[0], change[1], change[2]); err != nil {
				t.Fatal(err)
			}
			var refusal *msg.Error
			if err = b.sync.finishRestore(t.Context(), read, ""); !errors.As(err, &refusal) || refusal.Key != syncFetchChanged {
				t.Fatalf("finishRestore = %v, want %s", err, syncFetchChanged)
			}
			if st, _ := b.sync.load(); st.Enabled || b.head(t) != "" {
				t.Fatalf("sync went on: enabled %v, head %q", st.Enabled, b.head(t))
			}
		})
	}
	// The allowed signers changed meanwhile, with or without a fetch of the same head after the change: the restore
	// would save the list it verified with over them.
	for name, refetch := range map[string]bool{"signers": false, "signers and a new fetch": true} {
		t.Run(name, func(t *testing.T) {
			b, api, _ := newRestoreTarget(t)
			b.fetchAndPreview(t, api, src)
			read, err := b.sync.readRestore(t.Context(), src.sealed, syncTestPassphrase, b.sync.fetch.ID, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = b.sync.setSigners(t.Context(), []string{b.ownSigner("a")}); err != nil {
				t.Fatal(err)
			}
			if refetch {
				b.fetchAndPreview(t, api, src)
			}
			var refusal *msg.Error
			if err = b.sync.finishRestore(t.Context(), read, ""); !errors.As(err, &refusal) || refusal.Key != syncFetchReplaced {
				t.Fatalf("finishRestore = %v, want %s", err, syncFetchReplaced)
			}
			if st, _ := b.sync.load(); st.Enabled || b.head(t) != "" || !slices.Equal(st.AllowedSigners, []string{b.ownSigner("a")}) {
				t.Fatalf("sync went on: enabled %v, head %q, signers %q", st.Enabled, b.head(t), st.AllowedSigners)
			}
		})
	}
}

// The engine refuses an inbox outbound should not have left: a bundle of another head than it reported, a FIFO or a
// directory in the bundle's place, a merge head, and an object git's checks refuse.
func TestSyncRestoreRefusesTheBundle(t *testing.T) {
	src := newRestoreSource(t)
	adminKey, adminPub := testSigningKey(t)
	signed := []string{"-c", "gpg.format=ssh", "-c", "user.signingKey=" + adminKey}
	for _, tc := range []struct {
		name string
		// prepare leaves the inbox's entry from work, a clone of the source's remote, and returns the head reported.
		prepare func(t *testing.T, work, inbox string) string
		want    msg.Key
	}{
		{"another head than reported", func(t *testing.T, work, inbox string) string {
			bundle(t, work, gitIn(t, work, "rev-parse", "HEAD"), inbox)
			return gitIn(t, work, "commit-tree", "-p", "HEAD", "-m", "other", "HEAD^{tree}")
		}, syncFetchChanged},
		{"FIFO", func(t *testing.T, work, inbox string) string {
			if err := unix.Mkfifo(filepath.Join(inbox, gitsync.InboxBundle), 0o600); err != nil {
				t.Fatal(err)
			}
			return gitIn(t, work, "rev-parse", "HEAD")
		}, syncBundleUnreadable},
		{"directory", func(t *testing.T, work, inbox string) string {
			if err := os.Mkdir(filepath.Join(inbox, gitsync.InboxBundle), 0o700); err != nil {
				t.Fatal(err)
			}
			return gitIn(t, work, "rev-parse", "HEAD")
		}, syncBundleUnreadable},
		{"merge", func(t *testing.T, work, inbox string) string {
			side := gitIn(t, work, "commit-tree", "-p", "HEAD", "-m", "side", "HEAD^{tree}")
			merge := gitIn(t, work, append(signed, "commit-tree", "-S", "-p", "HEAD", "-p", side, "-m", "merge", "HEAD^{tree}")...)
			bundle(t, work, merge, inbox)
			return merge
		}, "gitsync.merge"},
		{"malformed object", func(t *testing.T, work, inbox string) string {
			raw := "tree " + gitIn(t, work, "rev-parse", "HEAD^{tree}") + "\nparent " + gitIn(t, work, "rev-parse", "HEAD") +
				"\nauthor A <a@a> notadate +0000\ncommitter C <c@c> 1 +0000\n\nbad\n"
			file := filepath.Join(t.TempDir(), "commit")
			if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			bad := gitIn(t, work, "hash-object", "-t", "commit", "-w", "--literally", file)
			bundle(t, work, bad, inbox)
			return bad
		}, syncBundleUnreadable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, api, _ := newRestoreTarget(t)
			job := b.askFetch(t, api, src.signer(), "admin:ops "+adminPub)
			work := filepath.Join(t.TempDir(), "work")
			gitIn(t, filepath.Dir(work), "clone", "-q", src.bare, work)
			head := tc.prepare(t, work, b.sync.inbox)
			b.deliverFetch(t, gitsync.FetchResult{ID: job.ID, Head: head, Principal: "admin:ops", Date: "2026-12-03T00:00:00Z"})
			w := b.call(api, http.MethodPost, "/api/v1/sync/restore/preview", restoreBody(src.sealed, syncTestPassphrase, nil), restoreCaps...)
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"key":"`+string(tc.want)+`"`) {
				t.Fatalf("preview: %d %s, want %s", w.Code, w.Body, tc.want)
			}
		})
	}
}

// Once the stores are restored, sync is enabled even when the client left: the restore no longer runs on the
// request's context.
func TestSyncRestoreFinishesAfterTheClientLeft(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	preview := b.fetchAndPreview(t, api, src)
	ctx, cancel := context.WithCancel(t.Context())
	api.backups.restores.crash = func(point string) error {
		if point == "after-config-publication" {
			cancel()
		}
		return nil
	}
	body := restoreBody(src.sealed, syncTestPassphrase, map[string]any{"password": "unique-admin-password-41", "operationId": "sync-restore-left",
		"expectedSavedVersion": preview.ExpectedSavedVersion, "expectedIdentityRevision": preview.ExpectedIdentityRevision, "expectedHead": preview.Head,
		"fetch": preview.Fetch})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/sync/restore", strings.NewReader(body)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	actor := requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: b.admin.ID}, AccountID: b.admin.ID, Source: "127.0.0.1", Capabilities: restoreCaps}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r.WithContext(context.WithValue(ctx, authenticatedActorKey{}, actor)))
	if w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if st, _ := b.sync.load(); !st.Enabled || b.head(t) == "" {
		t.Fatalf("stores restored but sync not enabled: enabled %v, head %q", st.Enabled, b.head(t))
	}
}

// Between saving the stores and enabling sync, the settings, the allowed signers and the fetch cannot change; a retry
// of the finished restore answers as the restore did.
func TestSyncRestoreHoldsOffChangesUntilItFinishes(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	preview := b.fetchAndPreview(t, api, src)
	var refusals []error
	api.backups.restores.crash = func(point string) error {
		if point == "after-config-publication" {
			refusals = append(refusals, b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "b"))
			_, _, err := b.sync.setSigners(t.Context(), []string{b.ownSigner("a")})
			refusals = append(refusals, err)
			_, err = b.sync.askFetch(t.Context(), []string{src.signer()}, false)
			refusals = append(refusals, err)
			refusals = append(refusals, b.sync.setEnabled(t.Context(), true))
			_, err = b.sync.generateIdentity(t.Context())
			refusals = append(refusals, err)
		}
		return nil
	}
	w := b.restore(api, src, preview, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if len(refusals) != 5 {
		t.Fatalf("refusals = %v", refusals)
	}
	for i, err := range refusals {
		if err != errSyncRestoreRunning {
			t.Errorf("change %d during the restore = %v, want %v", i, err, errSyncRestoreRunning)
		}
	}
	if st, _ := b.sync.load(); !st.Enabled || st.NodeName != "a" {
		t.Fatalf("sync after the restore: enabled %v, node %q", st.Enabled, st.NodeName)
	}
	var first, again restoreSavedResponse
	_ = json.Unmarshal(w.Body.Bytes(), &first)
	b.admin = src.admin // the restored accounts are the source's
	retry := b.restore(api, src, preview, nil)
	if retry.Code != http.StatusOK || json.Unmarshal(retry.Body.Bytes(), &again) != nil || !again.Replayed || again.SavedVersion != first.SavedVersion {
		t.Fatalf("retry of the finished restore: %d %s", retry.Code, retry.Body)
	}
	if other := b.restore(api, src, preview, map[string]any{"operationId": "another-operation"}); other.Code != http.StatusConflict {
		t.Fatalf("another restore once sync is enabled: %d %s", other.Code, other.Body)
	}
	// Once sync is disabled, a retry no longer answers that the restore enabled it.
	if err := b.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if retry := b.restore(api, src, preview, nil); retry.Code == http.StatusOK {
		t.Fatalf("retry after disabling: %d %s", retry.Code, retry.Body)
	}
}

// A restore the stores refuse releases its hold: the settings can change again.
func TestSyncRestoreRefusedReleasesItsHold(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	preview := b.fetchAndPreview(t, api, src)
	b.saveZone(t, "Moved on")
	if w := b.restore(api, src, preview, nil); w.Code == http.StatusOK {
		t.Fatalf("restore against a stale saved version: %d %s", w.Code, w.Body)
	}
	if b.sync.restoring {
		t.Fatal("a refused restore holds off changes")
	}
	if err := b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
}

// A restore whose settings or fetch changed after it read the head is refused before it saves anything.
func TestSyncRestoreRechecksBeforeSaving(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	b.fetchAndPreview(t, api, src)
	read, err := b.sync.readRestore(t.Context(), src.sealed, syncTestPassphrase, b.sync.fetch.ID, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.sync.configure(t.Context(), "git@example.com:other.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	var refusal *msg.Error
	if err = b.sync.reserveRestore(t.Context(), read); !errors.As(err, &refusal) || refusal.Key != syncFetchChanged {
		t.Fatalf("reserveRestore = %v, want %s", err, syncFetchChanged)
	}
	if b.sync.restoring {
		t.Fatal("a refused restore holds off changes")
	}
}

// A retry of a finished restore replays only for the identity file it restored with.
func TestSyncRestoreReplayNeedsTheIdentityFile(t *testing.T) {
	src := newRestoreSource(t)
	b, api, _ := newRestoreTarget(t)
	preview := b.fetchAndPreview(t, api, src)
	if w := b.restore(api, src, preview, nil); w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	b.admin = src.admin
	body := map[string]any{"password": "unique-admin-password-41", "operationId": "sync-restore-" + preview.Head[:8],
		"expectedSavedVersion": preview.ExpectedSavedVersion, "expectedIdentityRevision": preview.ExpectedIdentityRevision, "expectedHead": preview.Head,
		"fetch": preview.Fetch}
	if w := b.call(api, http.MethodPost, "/api/v1/sync/restore", restoreBody(src.sealed, "a wrong passphrase", body), restoreCaps...); w.Code == http.StatusOK {
		t.Fatalf("replay with a wrong passphrase: %d %s", w.Code, w.Body)
	}
	other, err := age.ParseHybridIdentity(syncOtherKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := backup.Encrypt(t.Context(), identityFile(other), syncTestPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if w := b.call(api, http.MethodPost, "/api/v1/sync/restore", restoreBody(sealed, syncTestPassphrase, body), restoreCaps...); w.Code == http.StatusOK {
		t.Fatalf("replay with another identity file: %d %s", w.Code, w.Body)
	}
	if w := b.call(api, http.MethodPost, "/api/v1/sync/restore", restoreBody(src.sealed, syncTestPassphrase, body), restoreCaps...); w.Code != http.StatusOK {
		t.Fatalf("replay with the restored identity file: %d %s", w.Code, w.Body)
	}
}

// The settings repository has room for the documents of the largest backup, as they grow there.
func TestSyncLimitFollowsTheArchives(t *testing.T) {
	if gitsync.DocumentsMax != 4*backup.MaxExpandedSize+16<<20 {
		t.Fatalf("gitsync.DocumentsMax %d, backup.MaxExpandedSize %d", gitsync.DocumentsMax, backup.MaxExpandedSize)
	}
}
