package engine

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/msg"
)

// peer writes to the settings repository from a work clone of its remote, signing as one key: another node, or an
// administrator.
type peer struct {
	t      *testing.T
	work   string
	key    string
	public string
}

func newPeer(t *testing.T, remote string) *peer {
	t.Helper()
	p := &peer{t: t, work: filepath.Join(t.TempDir(), "work")}
	gitIn(t, filepath.Dir(p.work), "clone", "-q", remote, p.work)
	p.key, p.public = testSigningKey(t)
	return p
}

// commit writes files (an empty content removes the file; a "->" prefix makes a symbolic link to the rest) on top
// of the remote's main, commits them, signed unless unsigned, and pushes them; with force, on top of base instead.
func (p *peer) commit(files map[string]string, unsigned bool) string {
	p.t.Helper()
	gitIn(p.t, p.work, "fetch", "-q", "origin")
	gitIn(p.t, p.work, "reset", "-q", "--hard", "origin/main")
	return p.commitOn("", files, unsigned)
}

// commitOn commits files on top of base ("" the work tree as it is) and force-pushes the commit to the remote.
func (p *peer) commitOn(base string, files map[string]string, unsigned bool) string {
	p.t.Helper()
	if base != "" {
		gitIn(p.t, p.work, "reset", "-q", "--hard", base)
	}
	for name, content := range files {
		file := filepath.Join(p.work, filepath.FromSlash(name))
		_ = os.Remove(file)
		if content == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			p.t.Fatal(err)
		}
		var err error
		if target, link := strings.CutPrefix(content, "->"); link {
			err = os.Symlink(target, file)
		} else {
			err = os.WriteFile(file, []byte(content), 0o644)
		}
		if err != nil {
			p.t.Fatal(err)
		}
	}
	gitIn(p.t, p.work, "add", "-A")
	args := []string{"commit", "-q", "--allow-empty", "-m", "change"}
	if !unsigned {
		args = append([]string{"-c", "gpg.format=ssh", "-c", "user.signingKey=" + p.key}, append(args, "-S")...)
	}
	gitIn(p.t, p.work, args...)
	gitIn(p.t, p.work, "push", "-q", "-f", "origin", "HEAD:main")
	return gitIn(p.t, p.work, "rev-parse", "HEAD")
}

// pullFixture is node a, enabled, whose first commit is pushed to a bare remote, with node b and an administrator
// writing to that remote.
type pullFixture struct {
	*syncFixture
	remote string
	b      *peer
	admin  *peer
	first  string
}

func newPullFixture(t *testing.T) *pullFixture {
	t.Helper()
	f := &pullFixture{syncFixture: newSyncFixture(t), remote: filepath.Join(t.TempDir(), "remote.git")}
	f.enable(t)
	f.sync.inbox = t.TempDir()
	gitIn(t, filepath.Dir(f.remote), "init", "-q", "--bare", "-b", "main", f.remote)
	f.first = f.pushOut(t)
	f.b, f.admin = newPeer(t, f.remote), newPeer(t, f.remote)
	if _, _, err := f.sync.setSigners(t.Context(), []string{"node:a " + f.sync.publicKey("signing"), "node:b " + f.b.public, "admin:ops " + f.admin.public}); err != nil {
		t.Fatal(err)
	}
	return f
}

// job is the last job of topic published, decoded into v.
func (f *syncFixture) job(t *testing.T, topic string, v any) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	jobs := f.published[topic]
	if len(jobs) == 0 || json.Unmarshal(jobs[len(jobs)-1], &struct{ Data any }{v}) != nil {
		t.Fatalf("no %s job", topic)
	}
}

// pushOut runs a cycle, pushes the head it asked for, then or before, to the remote as outbound does, and delivers
// the result.
func (f *pullFixture) pushOut(t *testing.T) string {
	t.Helper()
	f.sync.cycle(t.Context())
	var job gitsync.Push
	if f.job(t, gitsync.PushTopic, &job); job.Commit != f.head(t) {
		t.Fatalf("the push asked for is of %s, not the head", job.Commit)
	}
	gitIn(t, f.sync.repo, "push", "-q", f.remote, job.Commit+":refs/heads/main")
	f.resultOf(t, job.ID, job.Commit, gitsync.StatePushed)
	return job.Commit
}

// pull asks for a pull, as Sync now does, answers it as outbound does from remote, delivers the result, and returns
// it. A lying outbound bundles the head unverified.
func (f *pullFixture) pull(t *testing.T, remote string, lie bool) gitsync.FetchResult {
	t.Helper()
	pulls := f.pulls()
	if err := f.sync.requestPull(); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if f.pulls() == pulls {
		t.Fatal("no pull asked for")
	}
	var job gitsync.Fetch
	f.job(t, gitsync.FetchTopic, &job)
	r := outboundPull(t, remote, f.sync.inbox, job, lie)
	f.deliverFetch(t, r)
	return r
}

// outboundPull does what andaru-outbound's pull does, without SSH: it clones the remote's main branch, verifies its
// head as job asks, as gitsync.Pulled does, and bundles it into inbox. lie skips the verification, as a compromised
// outbound could.
func outboundPull(t *testing.T, remote, inbox string, job gitsync.Fetch, lie bool) gitsync.FetchResult {
	t.Helper()
	clone := filepath.Join(t.TempDir(), "clone.git")
	gitIn(t, filepath.Dir(clone), "clone", "-q", "--bare", "--single-branch", "--branch", "main", "--no-tags", remote, clone)
	head := gitIn(t, clone, "rev-parse", "HEAD")
	switch {
	case job.Head != "" && head != job.Head:
		return gitsync.FetchResult{ID: job.ID, Error: msg.Keep(msg.Detail, errors.New("moved"))}
	case head == job.Since:
		return gitsync.FetchResult{ID: job.ID, Head: head}
	}
	signers := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(signers, []byte(strings.Join(job.AllowedSigners, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := gitsync.FetchResult{ID: job.ID, Head: head, Principal: "node:b", Date: "2026-12-06T00:00:00Z"}
	if !lie {
		v, err := gitsync.Pulled(func(args ...string) (string, error) {
			cmd := exec.Command("git", append([]string{"-C", clone}, args...)...)
			cmd.Env = testGitEnv()
			out, err := cmd.Output()
			return string(out), err
		}, job.Root, job.Since, head, job.Node, signers)
		if refusal, ok := gitsync.Refused(err); ok {
			return gitsync.FetchResult{ID: job.ID, Head: head, Error: refusal}
		} else if err != nil {
			t.Fatal(err)
		}
		r.Principal, r.Date = v.Principal, v.Date
	}
	gitIn(t, clone, "update-ref", gitsync.BundleRef, head)
	args := []string{"bundle", "create", "-q", filepath.Join(inbox, gitsync.PullBundle), gitsync.BundleRef}
	if job.Since != "" {
		args = append(args, "^"+job.Since)
	}
	gitIn(t, clone, args...)
	return r
}

// state is the sync settings.
func (f *syncFixture) state(t *testing.T) syncSettings {
	t.Helper()
	st, err := f.sync.load()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// saved is the saved head's version.
func (f *syncFixture) saved(t *testing.T) config.Version {
	t.Helper()
	docs, err := f.store.Export(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	return docs.SavedVersion
}

// noticeOf is the last notification published under key.
func (f *syncFixture) noticeOf(t *testing.T, key string) (raised bool, lines []*msg.Error) {
	t.Helper()
	found := false
	for _, n := range f.notices(t) {
		if n.Key == key {
			found, raised, lines = true, n.Severity != "", n.Lines
		}
	}
	if !found {
		t.Fatalf("no %s notification", key)
	}
	return raised, lines
}

// otherFolders is node b's folder, which node a takes without asking.
var otherFolders = map[string]string{"nodes/b/manifest.json": "{}", "nodes/b/config.json": `{"b":1}`}

// Node a's own push, then a pull, takes nothing and saves nothing; another node's folder change is taken, the
// branch fast-forwarding, with nothing saved; an administrator's commit with no trailer is taken too, and the next
// local save still commits on top of it.
func TestSyncPullTakesOtherNodesFolders(t *testing.T) {
	f := newPullFixture(t)
	saved := f.saved(t)
	if r := f.pull(t, f.remote, false); r.Head != f.first || r.Error != nil {
		t.Fatalf("pull = %+v", r)
	}
	if st := f.state(t); st.Accepted != f.first || st.Held != nil || st.Refused != nil || f.head(t) != f.first {
		t.Fatalf("after its own push: accepted %s, held %+v, refused %+v", st.Accepted, st.Held, st.Refused)
	}
	theirs := f.b.commit(otherFolders, false)
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Accepted != theirs || st.Held != nil || f.head(t) != theirs {
		t.Fatalf("another node's folder: accepted %s, head %s, held %+v", st.Accepted, f.head(t), st.Held)
	}
	// Committed under node a's name, with no trailer: only a commit of its own after Accepted names its version.
	gitIn(t, f.admin.work, "config", "user.email", "a")
	admin := f.admin.commit(map[string]string{"README.md": "settings\n"}, false)
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Accepted != admin || f.head(t) != admin || f.saved(t) != saved {
		t.Fatalf("an administrator's commit: accepted %s, saved %s (was %s)", st.Accepted, f.saved(t), saved)
	}
	v := f.saveZone(t, "Guests")
	ours := f.pushOut(t)
	if parent := gitIn(t, f.sync.repo, "rev-parse", ours+"^"); parent != admin {
		t.Errorf("the next commit's parent = %s, want %s", parent, admin)
	}
	if trailer := f.git(t, "log", "-1", "--format=%(trailers:key="+syncTrailer+",valueonly=true)", ours); strings.TrimSpace(trailer) != string(v) {
		t.Errorf("the next commit's trailer = %q, want %s", trailer, v)
	}
	if got := gitIn(t, f.remote, "cat-file", "-p", ours+":nodes/b/config.json"); got != `{"b":1}` {
		t.Errorf("node b's folder in node a's commit = %q", got)
	}
}

// A change to the shared folder, or a change of another node's folder over unpushed commits, is held: nothing taken,
// nothing saved, a notification, and no push until a later pull settles it.
func TestSyncPullHolds(t *testing.T) {
	f := newPullFixture(t)
	saved := f.saved(t)
	shared := f.b.commit(map[string]string{"shared/config.json": `{"changed":true}`}, false)
	f.pull(t, f.remote, false)
	st := f.state(t)
	if st.Held == nil || st.Held.Head != shared || st.Held.Principal != "node:b" || st.Accepted != f.first || f.head(t) != f.first || f.saved(t) != saved {
		t.Fatalf("held %+v, accepted %s, head %s", st.Held, st.Accepted, f.head(t))
	}
	if raised, _ := f.noticeOf(t, syncImportNotice); !raised {
		t.Fatal("the held head raised no notification")
	}
	// Disabling clears the notification, re-enabling raises it again: the head is still held.
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if raised, _ := f.noticeOf(t, syncImportNotice); raised {
		t.Fatal("disabling kept the held notification")
	}
	if err := f.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if raised, _ := f.noticeOf(t, syncImportNotice); !raised {
		t.Fatal("re-enabling did not raise the held notification again")
	}
	f.saveZone(t, "Guests")
	pushes := f.pushes()
	f.sync.cycle(t.Context())
	if f.pushes() != pushes {
		t.Fatal("a held head did not stop pushing")
	}
	// The remote goes back to what node a took: nothing is held any more, and the push resumes.
	gitIn(t, f.remote, "update-ref", "refs/heads/main", f.first)
	f.pull(t, f.remote, false)
	if st = f.state(t); st.Held != nil {
		t.Fatalf("held %+v after the remote went back", st.Held)
	}
	if raised, _ := f.noticeOf(t, syncImportNotice); raised {
		t.Fatal("the held notification was not cleared")
	}
	f.pushOut(t)
	// An administrator's change to this node's own folder is held, though its signer may change anything.
	own := f.admin.commit(map[string]string{"nodes/a/config.json": `{"changed":true}`}, false)
	f.pull(t, f.remote, false)
	if st = f.state(t); st.Held == nil || st.Held.Head != own || f.head(t) == own {
		t.Fatalf("this node's folder: held %+v, head %s", st.Held, f.head(t))
	}
	gitIn(t, f.remote, "update-ref", "refs/heads/main", f.head(t))
	f.pull(t, f.remote, false)
	// Another node's folder over an unpushed commit is not held: the commit is replayed on it (TestSyncImportReplays).
	f.saveZone(t, "Lab")
	f.sync.cycle(t.Context())
	theirs := f.b.commit(otherFolders, false)
	f.pull(t, f.remote, false)
	if st = f.state(t); st.Held != nil || st.Accepted != theirs {
		t.Fatalf("over an unpushed commit: held %+v, accepted %s", st.Held, st.Accepted)
	}
}

// Each refusal is recorded with its reason, nothing taken or saved, pushing stops, and a notification names it. The
// engine refuses a head its outbound bundled unverified too.
func TestSyncPullRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  msg.Key
		lie  bool
		head func(f *pullFixture) string
	}{
		{"unsigned", "gitsync.range.unsigned", false, func(f *pullFixture) string { return f.b.commit(otherFolders, true) }},
		{"unsigned, bundled anyway", "gitsync.range.unsigned", true, func(f *pullFixture) string { return f.b.commit(otherFolders, true) }},
		{"unknown signer", "gitsync.range.unknownSigner", false, func(f *pullFixture) string {
			return newPeer(f.b.t, f.remote).commit(otherFolders, false)
		}},
		{"merge", "gitsync.range.merge", false, func(f *pullFixture) string {
			side := f.b.commit(otherFolders, false)
			gitIn(f.b.t, f.b.work, "reset", "-q", "--hard", f.first)
			merge := gitIn(f.b.t, f.b.work, "-c", "gpg.format=ssh", "-c", "user.signingKey="+f.admin.key, "commit-tree", "-S",
				"-p", f.first, "-p", side, "-m", "merge", side+"^{tree}")
			gitIn(f.b.t, f.b.work, "push", "-q", "-f", "origin", merge+":refs/heads/main")
			return merge
		}},
		{"this node's folder by another node", "gitsync.range.unauthorized", false, func(f *pullFixture) string {
			return f.b.commit(map[string]string{"nodes/a/config.json": `{"taken":true}`}, false)
		}},
		{"a symbolic link", "gitsync.notADocument", false, func(f *pullFixture) string {
			return f.b.commit(map[string]string{"shared/config.json": "->/etc/shadow"}, false)
		}},
		{"an oversized document", "gitsync.tooLarge", false, func(f *pullFixture) string {
			return f.b.commit(map[string]string{"shared/config.json": strings.Repeat(" ", gitsync.DocumentMax+1)}, false)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPullFixture(t)
			saved := f.saved(t)
			head := tc.head(f)
			f.pull(t, f.remote, tc.lie)
			st := f.state(t)
			if st.Refused == nil || st.Refused.Head != head || st.Refused.Reason == nil || st.Refused.Reason.Key != tc.key {
				t.Fatalf("refused = %+v, want %s of %s", st.Refused, tc.key, head)
			}
			if st.Accepted != f.first || f.head(t) != f.first || st.Held != nil || f.saved(t) != saved {
				t.Fatalf("taken: accepted %s, head %s, held %+v", st.Accepted, f.head(t), st.Held)
			}
			if raised, lines := f.noticeOf(t, syncRefusedNotice); !raised || len(lines) != 1 || lines[0].Key != tc.key {
				t.Fatalf("notification raised %v, lines %v", raised, lines)
			}
			f.saveZone(t, "Guests")
			pushes := f.pushes()
			f.sync.cycle(t.Context())
			if f.pushes() != pushes {
				t.Fatal("a refused head did not stop pushing")
			}
		})
	}
}

// A newer commit on top of a refused one does not clear the refusal; a rewritten head on top of Accepted does,
// without a confirmation; so does adding the missing signer, which pulls again.
func TestSyncPullRefusalClears(t *testing.T) {
	f := newPullFixture(t)
	unsigned := f.b.commit(otherFolders, true)
	f.pull(t, f.remote, false)
	f.b.commit(map[string]string{"nodes/b/config.json": `{"b":2}`}, false)
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Refused == nil || st.Refused.Reason.Params["commit"] != unsigned[:12] {
		t.Fatalf("a newer commit cleared the refusal: %+v", st.Refused)
	}
	// The remote put back on Accepted clears it.
	gitIn(t, f.remote, "update-ref", "refs/heads/main", f.first)
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Refused != nil {
		t.Fatalf("a head equal to Accepted kept the refusal: %+v", st.Refused)
	}
	f.b.commit(otherFolders, true)
	f.pull(t, f.remote, false)
	rewritten := f.b.commitOn(f.first, otherFolders, false)
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Refused != nil || st.Accepted != rewritten {
		t.Fatalf("a rewritten head on top of Accepted: refused %+v, accepted %s", st.Refused, st.Accepted)
	}
	if raised, _ := f.noticeOf(t, syncRefusedNotice); raised {
		t.Fatal("the refusal's notification was not cleared")
	}
	stranger := newPeer(t, f.remote)
	strangers := stranger.commit(map[string]string{"nodes/b/config.json": `{"b":3}`}, false)
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Refused == nil || st.Refused.Reason.Key != "gitsync.range.unknownSigner" {
		t.Fatalf("refused = %+v", st.Refused)
	}
	signers := append(f.state(t).AllowedSigners, "admin:other "+stranger.public)
	if _, _, err := f.sync.setSigners(t.Context(), signers); err != nil || !f.sync.pullNow {
		t.Fatalf("set signers: %v, pull asked %v", err, f.sync.pullNow)
	}
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Refused != nil || st.Accepted != strangers {
		t.Fatalf("after adding the signer: refused %+v, accepted %s", st.Refused, st.Accepted)
	}
}

// A force-push is diverged: no periodic pull and no push until an administrator confirms the head, which is read
// from a full bundle of that head; a remote that moved again meanwhile is refused. A confirmed head is held, and
// later pulls verify from it.
func TestSyncPullDiverged(t *testing.T) {
	f := newPullFixture(t)
	api, _ := f.restoreAPI(t)
	f.saveZone(t, "Guests")
	accepted := f.pushOut(t)
	rewritten := f.admin.commitOn(f.first, map[string]string{"shared/config.json": `{"rewritten":true}`}, false)
	f.pull(t, f.remote, false)
	st := f.state(t)
	if st.Refused == nil || st.Refused.Head != rewritten || st.Refused.Reason.Key != gitsync.Diverged {
		t.Fatalf("refused = %+v", st.Refused)
	}
	if due, _ := f.sync.pullDue(st); due {
		t.Fatal("a diverged head did not stop the periodic pull")
	}
	confirm := func(head string, caps ...authz.Capability) int {
		body, _ := json.Marshal(map[string]string{"head": head, "password": "unique-admin-password-41"})
		return f.call(api, http.MethodPost, "/api/v1/sync/history", string(body), caps...).Code
	}
	confirmCaps := []authz.Capability{authz.BackupsCreate, authz.BackupsExportSecrets}
	if code := confirm(rewritten, authz.BackupsCreate); code != http.StatusForbidden {
		t.Fatalf("confirmed without backups.exportSecrets: %d", code)
	}
	if code := confirm(f.first, confirmCaps...); code != http.StatusConflict {
		t.Fatalf("confirmed another head: %d", code)
	}
	// The remote moves on before the confirmed head is fetched: refused, still diverged.
	if code := confirm(rewritten, confirmCaps...); code != http.StatusAccepted {
		t.Fatalf("confirm: %d", code)
	}
	var job gitsync.Fetch
	f.job(t, gitsync.FetchTopic, &job)
	if job.Head != rewritten || job.Since != "" {
		t.Fatalf("confirmation's fetch = head %s since %q", job.Head, job.Since)
	}
	moved := f.admin.commit(map[string]string{"shared/config.json": `{"moved":true}`}, false)
	f.deliverFetch(t, outboundPull(t, f.remote, f.sync.inbox, job, false))
	if st = f.state(t); st.Refused == nil || st.Refused.Head != rewritten || st.Held != nil {
		t.Fatalf("after the remote moved: refused %+v, held %+v", st.Refused, st.Held)
	}
	// A lying outbound bundles the moved head under the confirmed one's name: the engine refuses the bundle.
	gitIn(t, f.remote, "update-ref", "refs/heads/main", rewritten)
	if code := confirm(rewritten, confirmCaps...); code != http.StatusAccepted {
		t.Fatalf("confirm: %d", code)
	}
	f.job(t, gitsync.FetchTopic, &job)
	gitIn(t, f.remote, "update-ref", "refs/heads/main", moved)
	lied := outboundPull(t, f.remote, f.sync.inbox, gitsync.Fetch{ID: job.ID, Root: job.Root, Node: "a", AllowedSigners: job.AllowedSigners}, true)
	lied.Head = rewritten
	f.deliverFetch(t, lied)
	if st = f.state(t); st.Held != nil || st.Refused == nil || f.sync.pull.Error == nil {
		t.Fatalf("a bundle of another head: held %+v, pull %+v", st.Held, f.sync.pull)
	}
	// An outbound that answers with another head, bundled under its own name, is refused too.
	if code := confirm(rewritten, confirmCaps...); code != http.StatusAccepted {
		t.Fatalf("confirm: %d", code)
	}
	f.job(t, gitsync.FetchTopic, &job)
	gitIn(t, f.remote, "update-ref", "refs/heads/main", moved)
	f.deliverFetch(t, outboundPull(t, f.remote, f.sync.inbox, gitsync.Fetch{ID: job.ID, Root: job.Root, Node: "a", AllowedSigners: job.AllowedSigners}, false))
	if st = f.state(t); st.Held != nil || st.Refused == nil || st.Refused.Head != rewritten || f.sync.pull.Error == nil {
		t.Fatalf("another head than the confirmed one: held %+v, refused %+v", st.Held, st.Refused)
	}
	// The confirmed head, from a full bundle of it: held, confirmed, as its shared folder changed.
	gitIn(t, f.remote, "update-ref", "refs/heads/main", rewritten)
	if code := confirm(rewritten, confirmCaps...); code != http.StatusAccepted {
		t.Fatalf("confirm: %d", code)
	}
	// Sync now waits for the confirmation's answer rather than dropping it.
	pulls := f.pulls()
	if err := f.sync.requestPull(); err != nil {
		t.Fatal(err)
	}
	if f.sync.cycle(t.Context()); f.pulls() != pulls {
		t.Fatal("Sync now replaced a pending confirmation")
	}
	f.job(t, gitsync.FetchTopic, &job)
	f.deliverFetch(t, outboundPull(t, f.remote, f.sync.inbox, job, false))
	st = f.state(t)
	if st.Refused != nil || st.Held == nil || st.Held.Head != rewritten || !st.Held.Confirmed || st.Accepted != accepted || f.head(t) != accepted {
		t.Fatalf("confirmed: refused %+v, held %+v, accepted %s", st.Refused, st.Held, st.Accepted)
	}
	// Later pulls verify from the confirmed head.
	next := f.b.commit(otherFolders, false)
	f.pull(t, f.remote, false)
	if st = f.state(t); st.Held == nil || st.Held.Head != next || !st.Held.Confirmed {
		t.Fatalf("after the confirmed head: held %+v", st.Held)
	}
	// The remote put back on Accepted: diverged from the confirmed head, so the node pulls again from Accepted, and
	// nothing is held or refused.
	gitIn(t, f.remote, "update-ref", "refs/heads/main", accepted)
	f.pull(t, f.remote, false)
	if st = f.state(t); st.Held != nil || !f.sync.pullNow {
		t.Fatalf("back on Accepted: held %+v, pull asked again %v", st.Held, f.sync.pullNow)
	}
	f.pull(t, f.remote, false)
	if st = f.state(t); st.Held != nil || st.Refused != nil || st.Accepted != accepted {
		t.Fatalf("pulled from Accepted: held %+v, refused %+v", st.Held, st.Refused)
	}
}

// A confirmed head whose tree is this node's is taken: nothing was to be reviewed.
func TestSyncPullConfirmedSameTree(t *testing.T) {
	f := newPullFixture(t)
	f.saveZone(t, "Guests")
	accepted := f.pushOut(t)
	// The same settings as a rewritten history: a commit on the root with the accepted head's tree.
	same := gitIn(t, f.sync.repo, "-c", "gpg.format=ssh", "-c", "user.signingKey="+f.admin.key, "commit-tree", "-S", "-p", f.first, "-m", "squashed", accepted+"^{tree}")
	gitIn(t, f.sync.repo, "push", "-q", "-f", f.remote, same+":refs/heads/main")
	gitIn(t, f.admin.work, "push", "-q", "-f", "origin", same+":refs/heads/main")
	f.pull(t, f.remote, false)
	if err := f.sync.confirmHistory(t.Context(), same); err != nil {
		t.Fatal(err)
	}
	var job gitsync.Fetch
	f.job(t, gitsync.FetchTopic, &job)
	f.deliverFetch(t, outboundPull(t, f.remote, f.sync.inbox, job, false))
	if st := f.state(t); st.Accepted != same || f.head(t) != same || st.Held != nil || st.Refused != nil {
		t.Fatalf("accepted %s, head %s, held %+v, refused %+v", st.Accepted, f.head(t), st.Held, st.Refused)
	}
}

// After moving to a repository with another history, the pull is unrelated, and confirming it is refused; after
// moving to a copy of the same repository, the pull continues from Accepted.
func TestSyncPullAfterAMove(t *testing.T) {
	f := newPullFixture(t)
	api := f.api(nil)
	other := newPullFixture(t)
	f.move(t, "git@example.com:other.git")
	f.pull(t, other.remote, false)
	st := f.state(t)
	if st.Refused == nil || st.Refused.Reason.Key != gitsync.Unrelated || st.Accepted != f.first {
		t.Fatalf("refused %+v, accepted %s", st.Refused, st.Accepted)
	}
	body, _ := json.Marshal(map[string]string{"head": st.Refused.Head, "password": "unique-admin-password-41"})
	if w := f.call(api, http.MethodPost, "/api/v1/sync/history", string(body), authz.BackupsCreate, authz.BackupsExportSecrets); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), string(syncHistoryUnrelated)) {
		t.Fatalf("confirm an unrelated head: %d %s", w.Code, w.Body)
	}
	f.move(t, "git@example.com:copy.git")
	if st = f.state(t); st.Refused != nil || st.Accepted != f.first {
		t.Fatalf("a move kept the refusal %+v, or dropped Accepted %s", st.Refused, st.Accepted)
	}
	copied := filepath.Join(t.TempDir(), "copy.git")
	gitIn(t, filepath.Dir(copied), "clone", "-q", "--bare", f.remote, copied)
	if r := f.pull(t, copied, false); r.Head != f.first || r.Error != nil {
		t.Fatalf("pull from the copy = %+v", r)
	}
	if st = f.state(t); st.Refused != nil || st.Held != nil || st.Accepted != f.first {
		t.Fatalf("from the copy: refused %+v, held %+v", st.Refused, st.Held)
	}
}

// move points node a at another repository, as an administrator does: disable, configure, enable.
func (f *pullFixture) move(t *testing.T, repository string) {
	t.Helper()
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.configure(t.Context(), repository, syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
}

// A push that landed while its result was lost is acknowledged by the next pull: Accepted moves to it, and it is
// neither held nor a conflict. A remote head made of the first of two unpushed commits acknowledges that one, and
// the second is pushed as it is.
func TestSyncPullAcknowledgesLostPushes(t *testing.T) {
	f := newPullFixture(t)
	f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	lost := f.head(t)
	gitIn(t, f.sync.repo, "push", "-q", f.remote, lost+":refs/heads/main") // its result never comes
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Accepted != lost || st.Held != nil || st.Refused != nil {
		t.Fatalf("lost result: accepted %s, held %+v, refused %+v", st.Accepted, st.Held, st.Refused)
	}
	f.saveZone(t, "Lab")
	f.sync.cycle(t.Context())
	first := f.head(t)
	f.saveZone(t, "Office")
	f.sync.cycle(t.Context())
	second := f.head(t)
	gitIn(t, f.sync.repo, "push", "-q", f.remote, first+":refs/heads/main")
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Accepted != first || st.Held != nil || f.head(t) != second {
		t.Fatalf("first of two: accepted %s, head %s, held %+v", st.Accepted, f.head(t), st.Held)
	}
	if pushed := f.pushOut(t); pushed != second {
		t.Fatalf("pushed %s, want the second commit %s", pushed, second)
	}
}

// A crash after a pull moved the branch and before it wrote Accepted is finished by the first pull after the start.
func TestSyncPullFinishesAnInterruptedMove(t *testing.T) {
	f := newPullFixture(t)
	theirs := f.b.commit(otherFolders, false)
	gitIn(t, f.sync.repo, "fetch", "-q", f.remote, "main")
	if err := f.sync.moveBranch(t.Context(), f.first, theirs); err != nil {
		t.Fatal(err)
	}
	// The engine starts again: a new coordinator, whose first run pulls.
	restarted := newSyncCoordinator(f.stateDir, f.store, f.identities, f.sync.publish)
	restarted.repo, restarted.inbox = f.sync.repo, f.sync.inbox
	f.sync = restarted
	if f.state(t).Accepted != f.first {
		t.Fatal("the crash left Accepted moved")
	}
	f.sync.cycle(t.Context()) // the first run after the start pulls on its own
	var job gitsync.Fetch
	f.job(t, gitsync.FetchTopic, &job)
	if job.Since != f.first {
		t.Fatalf("the first run's pull is from %q", job.Since)
	}
	f.deliverFetch(t, outboundPull(t, f.remote, f.sync.inbox, job, false))
	if st := f.state(t); st.Accepted != theirs || st.Held != nil || f.head(t) != theirs {
		t.Fatalf("accepted %s, head %s, held %+v", st.Accepted, f.head(t), st.Held)
	}
}

// Sync now needs sync enabled; the history's confirmation needs a diverged head.
func TestSyncPullAPI(t *testing.T) {
	f := newSyncFixture(t)
	api := f.api(nil)
	if w := f.call(api, http.MethodPost, "/api/v1/sync/pull", "", authz.BackupsCreate); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), string(syncDisabled)) {
		t.Fatalf("pull while disabled: %d %s", w.Code, w.Body)
	}
	f.enable(t)
	f.sync.cycle(t.Context())
	if w := f.call(api, http.MethodPost, "/api/v1/sync/pull", "", authz.BackupsCreate); w.Code != http.StatusAccepted || !f.sync.pullNow {
		t.Fatalf("pull: %d %s", w.Code, w.Body)
	}
	body := `{"head":"` + f.head(t) + `","password":"unique-admin-password-41"}`
	if w := f.call(api, http.MethodPost, "/api/v1/sync/history", body, authz.BackupsCreate, authz.BackupsExportSecrets); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), string(syncHistoryNotDiverged)) {
		t.Fatalf("confirm without a diverged head: %d %s", w.Code, w.Body)
	}
}

// A node from before Accepted takes its last landed push as Accepted; without one, its next pull is a first fetch.
func TestSyncPullAdoptsTheLastPush(t *testing.T) {
	f := newPullFixture(t)
	st := f.state(t)
	st.Accepted = ""
	if err := f.sync.save(st); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if st = f.state(t); st.Accepted != f.first {
		t.Fatalf("accepted %q, want the last push %s", st.Accepted, f.first)
	}
	st.Accepted, st.LastPush = "", nil
	if err := f.sync.save(st); err != nil {
		t.Fatal(err)
	}
	theirs := f.b.commit(otherFolders, false)
	f.pull(t, f.remote, false)
	var job gitsync.Fetch
	f.job(t, gitsync.FetchTopic, &job)
	if job.Since != "" {
		t.Fatalf("first fetch from %q", job.Since)
	}
	if st = f.state(t); st.Accepted != theirs || f.head(t) != theirs {
		t.Fatalf("after a first fetch: accepted %s, head %s", st.Accepted, f.head(t))
	}
}

// Moving to an empty repository pushes the node's history there, though the node pushed it all before.
func TestSyncPullMoveToAnEmptyRepository(t *testing.T) {
	f := newPullFixture(t)
	f.move(t, "git@example.com:empty.git")
	empty := filepath.Join(t.TempDir(), "empty.git")
	gitIn(t, filepath.Dir(empty), "init", "-q", "--bare", "-b", "main", empty)
	f.remote = empty
	if pushed := f.pushOut(t); pushed != f.first {
		t.Fatalf("pushed %s, want %s", pushed, f.first)
	}
}

// A push rejected as behind is asked for again once a pull finds nothing in the way, as when the repository was put
// back on what the node took.
func TestSyncPullResumesABehindPush(t *testing.T) {
	f := newPullFixture(t)
	f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	ours := f.head(t)
	f.b.commit(map[string]string{"shared/config.json": `{"changed":true}`}, false)
	payload, err := bus.NewEvent(gitsync.ResultType, "andaru-outbound", gitsync.Result{ID: f.sync.askID, Commit: ours, State: gitsync.StateRejected, Behind: true})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(t, gitsync.ResultTopic, payload)
	f.pull(t, f.remote, false) // held: a shared change over an unpushed commit, a conflict
	gitIn(t, f.remote, "update-ref", "refs/heads/main", f.first)
	f.pull(t, f.remote, false)
	pushes := f.pushes()
	f.sync.cycle(t.Context())
	if st := f.state(t); st.Held != nil || st.LastPush != nil || f.pushes() == pushes {
		t.Fatalf("held %+v, last push %+v, pushes %d (were %d)", st.Held, st.LastPush, f.pushes(), pushes)
	}
	if raised, _ := f.noticeOf(t, "sync/rejected"); raised {
		t.Fatal("the rejection's notification was not cleared")
	}
}

// A pull asked for before a push moved Accepted is not settled against the newer Accepted: it is asked for again.
func TestSyncPullAfterItsBaselineMoved(t *testing.T) {
	f := newPullFixture(t)
	f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	first := f.head(t)
	f.saveZone(t, "Lab")
	if err := f.sync.requestPull(); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	var job gitsync.Fetch
	f.job(t, gitsync.FetchTopic, &job)
	gitIn(t, f.sync.repo, "push", "-q", f.remote, first+":refs/heads/main")
	late := outboundPull(t, f.remote, f.sync.inbox, job, false)
	f.pushOut(t) // the second commit lands, and its result moves Accepted
	f.deliverFetch(t, late)
	if st := f.state(t); st.Held != nil || st.Accepted != f.head(t) || !f.sync.pullNow {
		t.Fatalf("held %+v, accepted %s, pull asked again %v", st.Held, st.Accepted, f.sync.pullNow)
	}
}

// A node without Accepted checks every commit after the newest of its own the head holds, not only the head.
func TestSyncPullFirstFetchChecksTheRange(t *testing.T) {
	f := newPullFixture(t)
	st := f.state(t)
	st.Accepted, st.LastPush = "", nil
	if err := f.sync.save(st); err != nil {
		t.Fatal(err)
	}
	unsigned := f.b.commit(otherFolders, true)
	head := f.b.commit(map[string]string{"nodes/b/config.json": `{"b":2}`}, false)
	f.pull(t, f.remote, false)
	if st = f.state(t); st.Refused == nil || st.Refused.Head != head || st.Refused.Reason.Params["commit"] != unsigned[:12] || f.head(t) != f.first {
		t.Fatalf("refused %+v, head %s", st.Refused, f.head(t))
	}
}

// A restart between a confirmed head's branch move and its Accepted leaves the branch on the refused head: the next
// run takes it, though the refusal stops the periodic pull.
func TestSyncPullFinishesAConfirmedMove(t *testing.T) {
	f := newPullFixture(t)
	f.saveZone(t, "Guests")
	accepted := f.pushOut(t)
	// The same settings as a rewritten history, which the administrator confirmed and the node took.
	rewritten := gitIn(t, f.sync.repo, "-c", "gpg.format=ssh", "-c", "user.signingKey="+f.admin.key, "commit-tree", "-S", "-p", f.first, "-m", "squashed", accepted+"^{tree}")
	gitIn(t, f.sync.repo, "push", "-q", "-f", f.remote, rewritten+":refs/heads/main")
	// A head refused for another reason, equal to the local head, is no confirmed move.
	st := f.state(t)
	st.Refused = &syncHead{Head: accepted, Reason: msg.New(gitsync.Unrelated)}
	f.sync.mu.Lock()
	f.sync.finishConfirmed(&st, accepted)
	f.sync.mu.Unlock()
	if st.Refused == nil {
		t.Fatal("a head refused as unrelated was taken as a confirmed move")
	}
	f.pull(t, f.remote, false)
	if st := f.state(t); st.Refused == nil || st.Refused.Reason.Key != gitsync.Diverged {
		t.Fatalf("refused %+v", st.Refused)
	}
	gitIn(t, f.sync.repo, "fetch", "-q", f.remote, "main")
	if err := f.sync.moveBranch(t.Context(), f.head(t), rewritten); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if st := f.state(t); st.Refused != nil || st.Accepted != rewritten {
		t.Fatalf("refused %+v, accepted %s", st.Refused, st.Accepted)
	}
}
