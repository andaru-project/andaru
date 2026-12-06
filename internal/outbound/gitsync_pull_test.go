package outbound

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/msg"
)

// pullBench is a fetch bench whose remote holds a node's history: root, by an administrator, then one commit by node
// a; signers allow both.
type pullBench struct {
	*fetchBench
	node, admin signer
	root, head  string
	signers     []string
}

func newPullBench(t *testing.T, s *Service) *pullBench {
	b := &pullBench{fetchBench: newFetchBenchOf(t, s), node: newSigner(t), admin: newSigner(t)}
	b.signers = []string{b.node.line("node:a"), b.admin.line("admin:ops")}
	b.root = b.commit(&b.admin, folders)
	b.head = b.commit(&b.node, map[string]string{"shared/config.json": `{"a":1}`})
	return b
}

// pull asks for a pull from since, or with confirm, of the confirmed head, and returns its result.
func (b *pullBench) pull(id, since, confirm string) gitsync.FetchResult {
	b.t.Helper()
	return b.exchange(gitsync.Fetch{ID: id, Node: "a", AllowedSigners: b.signers, Root: b.root, Since: since, Head: confirm})
}

// bundleHeads is the pull bundle's heads, "" when there is none; the bundle is removed, so the next pull's is new.
func (b *pullBench) bundleHeads() string {
	b.t.Helper()
	bundle := filepath.Join(b.inbox, gitsync.PullBundle)
	if _, err := os.Stat(bundle); err != nil {
		return ""
	}
	heads := testGit(b.t, b.work, "bundle", "list-heads", bundle)
	if err := os.Remove(bundle); err != nil {
		b.t.Fatal(err)
	}
	return heads
}

// rewrite force-pushes a commit by s of files on top of base, or with base "" of another history, to the remote.
func (b *pullBench) rewrite(s *signer, base string, files map[string]string) string {
	b.t.Helper()
	if base == "" {
		testGit(b.t, b.work, "checkout", "-q", "--orphan", "other")
	} else {
		testGit(b.t, b.work, "reset", "-q", "--hard", base)
	}
	for p, content := range files {
		if err := os.WriteFile(filepath.Join(b.work, filepath.FromSlash(p)), []byte(content), 0o644); err != nil {
			b.t.Fatal(err)
		}
	}
	testGit(b.t, b.work, "add", "-A")
	testGit(b.t, b.work, "-c", "gpg.format=ssh", "-c", "user.signingKey="+s.key, "commit", "-q", "-S", "--allow-empty", "-m", "rewritten")
	testGit(b.t, b.work, "push", "-q", "-f", b.remote.repo, "HEAD:main")
	return testGit(b.t, b.work, "rev-parse", "HEAD")
}

// testGitErr runs git as testGit does, and returns its output and error.
func testGitErr(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// refused checks a pull's result is the refusal key, naming the remote's head, with no bundle.
func (b *pullBench) refused(r gitsync.FetchResult, key msg.Key, head string) {
	b.t.Helper()
	if r.Error == nil || r.Error.Key != key || r.Head != head {
		b.t.Fatalf("pull = %+v, want %s of %s", r, key, head)
	}
	if heads := b.bundleHeads(); heads != "" {
		b.t.Fatalf("a refused pull left a bundle of %s", heads)
	}
	b.noCredentials()
}

// A pull bundles only the commits after Since, into the clone pushes use but not its main, beside a restore's
// bundle; a remote at Since answers no change, with no bundle; a confirmed head comes whole.
func TestSyncPullBundlesTheRange(t *testing.T) {
	b := newPullBench(t, &Service{})
	restore := filepath.Join(b.inbox, gitsync.InboxBundle)
	if err := os.WriteFile(restore, []byte("a restore's"), 0o640); err != nil {
		t.Fatal(err)
	}
	r := b.pull("p-1", b.root, "")
	if r.Error != nil || r.Head != b.head || r.Principal != "node:a" || r.Date == "" {
		t.Fatalf("pull = %+v, want %s", r, b.head)
	}
	bundle := filepath.Join(b.inbox, gitsync.PullBundle)
	info, err := os.Stat(bundle)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("bundle %v: %v", info, err)
	}
	// Incremental: it needs the root, which an empty repository lacks.
	empty := filepath.Join(t.TempDir(), "empty")
	testGit(t, filepath.Dir(empty), "init", "-q", empty)
	if out, err := testGitErr(empty, "bundle", "verify", bundle); err == nil || !strings.Contains(out, b.root) {
		t.Errorf("an incremental bundle verified without its prerequisite: %s", out)
	}
	if heads := b.bundleHeads(); heads != b.head+" "+gitsync.BundleRef {
		t.Errorf("bundle heads = %q", heads)
	}
	if data, err := os.ReadFile(restore); err != nil || string(data) != "a restore's" {
		t.Errorf("the restore's bundle = %q, %v", data, err)
	}
	clone := filepath.Join(b.cache, "sync", "repo")
	if got := testGit(t, clone, "rev-parse", "refs/remotes/origin/main"); got != b.head {
		t.Errorf("the clone's origin/main = %s", got)
	}
	if out, err := testGitErr(clone, "rev-parse", "-q", "--verify", "refs/heads/main"); err == nil {
		t.Errorf("the pull wrote the clone's main, which pushes take from the local repository: %s", out)
	}
	if r = b.pull("p-2", b.head, ""); r.Error != nil || r.Head != b.head || b.bundleHeads() != "" {
		t.Fatalf("pull at Since = %+v, want no change and no bundle", r)
	}
	if r = b.pull("p-3", "", b.head); r.Error != nil || r.Head != b.head {
		t.Fatalf("confirmed pull = %+v", r)
	}
	testGit(t, empty, "bundle", "verify", "-q", bundle) // whole
	b.noCredentials()
}

// A missing clone is made again: the pull is then a full clone.
func TestSyncPullWithoutAClone(t *testing.T) {
	b := newPullBench(t, &Service{})
	if r := b.pull("p-1", b.root, ""); r.Error != nil {
		t.Fatal(r.Error)
	}
	if err := os.RemoveAll(filepath.Join(b.cache, "sync", "repo")); err != nil {
		t.Fatal(err)
	}
	next := b.commit(&b.node, map[string]string{"shared/config.json": `{"a":2}`})
	if r := b.pull("p-2", b.head, ""); r.Error != nil || r.Head != next {
		t.Fatalf("pull = %+v, want %s", r, next)
	}
}

func TestSyncPullRefusals(t *testing.T) {
	t.Run("diverged", func(t *testing.T) {
		b := newPullBench(t, &Service{})
		rewritten := b.rewrite(&b.admin, b.root, map[string]string{"shared/config.json": `{"b":1}`})
		b.refused(b.pull("p-1", b.head, ""), gitsync.Diverged, rewritten)
	})
	t.Run("unrelated", func(t *testing.T) {
		b := newPullBench(t, &Service{})
		other := b.rewrite(&b.admin, "", folders)
		// Checked before diverged: the clone lacks Since too.
		b.refused(b.pull("p-1", b.head, ""), gitsync.Unrelated, other)
		b.refused(b.pull("p-2", "", other), gitsync.Unrelated, other)
	})
	t.Run("unsigned below a signed head", func(t *testing.T) {
		b := newPullBench(t, &Service{})
		unsigned := b.commit(nil, map[string]string{"shared/config.json": `{"a":2}`})
		head := b.commit(&b.node, map[string]string{"shared/config.json": `{"a":3}`})
		r := b.pull("p-1", b.head, "")
		b.refused(r, "gitsync.range.unsigned", head)
		if r.Error.Params["commit"] != unsigned[:12] {
			t.Errorf("refusal names %v, want %s", r.Error.Params["commit"], unsigned[:12])
		}
	})
	t.Run("another node's folder", func(t *testing.T) {
		b := newPullBench(t, &Service{})
		head := b.commit(&b.node, map[string]string{"nodes/b/manifest.json": "{}"})
		b.refused(b.pull("p-1", b.head, ""), "gitsync.range.unauthorized", head)
	})
	t.Run("moved after the confirmation", func(t *testing.T) {
		b := newPullBench(t, &Service{})
		next := b.commit(&b.node, map[string]string{"shared/config.json": `{"a":2}`})
		r := b.pull("p-1", "", b.head)
		if r.Error == nil || r.Error.Key != syncFetchMoved || r.Head != "" || r.Error.Params["commit"] != next[:12] {
			t.Fatalf("pull = %+v, want %s", r, syncFetchMoved)
		}
	})
	t.Run("a pull without the root", func(t *testing.T) {
		b := newPullBench(t, &Service{})
		r := b.exchange(gitsync.Fetch{ID: "p-1", Node: "a", AllowedSigners: b.signers, Since: b.root})
		if r.Error == nil || r.Error.Key != syncFetchInvalid {
			t.Fatalf("pull = %+v, want %s", r, syncFetchInvalid)
		}
	})
}

// A pull and a push at once both complete, and two pulls at once run one after the other, as does every job that
// runs git on the clone, the inbox or the remote: the other jobs wait at the lock until the first releases it.
func TestSyncJobsRunOneAtATime(t *testing.T) {
	var mu sync.Mutex
	inside, most := 0, 0
	waits, held, release := make(chan struct{}, 8), make(chan struct{}, 8), make(chan struct{})
	first := true
	s := &Service{syncLocked: func(phase string) {
		mu.Lock()
		blocks := false
		switch phase {
		case "wait":
			waits <- struct{}{}
		case "held":
			inside++
			most = max(most, inside)
			blocks, first = first, false
			held <- struct{}{}
		case "release":
			inside--
		}
		mu.Unlock()
		if blocks {
			<-release // the first job holds the lock until the others wait for it
		}
	}}
	b := newPullBench(t, s)
	b.send(gitsync.Fetch{ID: "p-1", Node: "a", AllowedSigners: b.signers, Root: b.root, Since: b.root})
	<-waits
	<-held
	b.send(gitsync.Fetch{ID: "p-2", Node: "a", AllowedSigners: b.signers, Root: b.root, Since: b.root})
	testGit(t, b.local, "fetch", "-q", b.remote.repo, "main")
	testGit(t, b.local, "reset", "-q", "--hard", "FETCH_HEAD")
	testGit(t, b.local, "-c", "gpg.format=ssh", "-c", "user.signingKey="+b.node.key, "commit", "-q", "-S", "--allow-empty", "-m", "local")
	pushed := testGit(t, b.local, "rev-parse", "HEAD")
	b.push(b.remote, "push-1", pushed)
	for range 2 { // p-2 and the push reach the lock
		select {
		case <-waits:
		case <-time.After(30 * time.Second):
			t.Fatal("a job never reached the lock")
		}
	}
	mu.Lock()
	if inside != 1 {
		t.Errorf("%d jobs hold the lock while the first does", inside)
	}
	mu.Unlock()
	close(release)
	answers := map[string]gitsync.FetchResult{}
	for range 2 {
		select {
		case r := <-b.fetches:
			answers[r.ID] = r
		case <-time.After(30 * time.Second):
			t.Fatal("no fetch result")
		}
	}
	for _, id := range []string{"p-1", "p-2"} {
		if r := answers[id]; r.Error != nil || (r.Head != b.head && r.Head != pushed) {
			t.Errorf("%s = %+v", id, r)
		}
	}
	if r := b.result(); r.State != gitsync.StatePushed || r.Commit != pushed {
		t.Errorf("push = %+v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	if most != 1 {
		t.Errorf("%d jobs held the lock at once", most)
	}
}
