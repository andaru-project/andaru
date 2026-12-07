package outbound

import (
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// signer is an SSH signing key of a test's commits: its private key file and its allowed_signers line for a principal.
type signer struct{ key, public string }

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "signing")
	if err = os.WriteFile(key, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	return signer{key: key, public: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))}
}

func (s signer) line(principal string) string { return principal + " " + s.public }

// fetchBench is a sync bench with a work repository whose commits are pushed to an SSH remote, and the fetch results.
type fetchBench struct {
	*syncBench
	remote  *sshRemote
	work    string
	inbox   string
	fetches chan gitsync.FetchResult
}

func newFetchBench(t *testing.T) *fetchBench { return newFetchBenchOf(t, &Service{}) }

// newFetchBenchOf is a fetch bench running s.
func newFetchBenchOf(t *testing.T, s *Service) *fetchBench {
	b := &fetchBench{syncBench: newSyncBench(t), remote: newSSHRemote(t), work: filepath.Join(t.TempDir(), "work"),
		inbox: t.TempDir(), fetches: make(chan gitsync.FetchResult, 8)}
	testGit(t, filepath.Dir(b.work), "init", "-q", "-b", "main", b.work)
	if _, err := b.bus.Subscribe(gitsync.FetchResultTopic, func(_ string, payload []byte) {
		var r gitsync.FetchResult
		_ = json.Unmarshal(payload, &bus.Event{Data: &r})
		b.fetches <- r
	}); err != nil {
		t.Fatal(err)
	}
	s.syncLocal, s.syncInbox = b.local, b.inbox
	b.run(s)
	return b
}

// commit writes files (a "->" prefix makes a symbolic link to the rest) into the work repository, commits them
// signed by s (unsigned when s is nil), and pushes the commit to the remote.
func (b *fetchBench) commit(s *signer, files map[string]string) string {
	b.t.Helper()
	for p, content := range files {
		file := filepath.Join(b.work, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			b.t.Fatal(err)
		}
		_ = os.Remove(file)
		var err error
		if target, link := strings.CutPrefix(content, "->"); link {
			err = os.Symlink(target, file)
		} else {
			err = os.WriteFile(file, []byte(content), 0o644)
		}
		if err != nil {
			b.t.Fatal(err)
		}
	}
	testGit(b.t, b.work, "add", "-A")
	args := []string{"commit", "-q", "--allow-empty", "-m", "change"}
	if s != nil {
		args = append([]string{"-c", "gpg.format=ssh", "-c", "user.signingKey=" + s.key}, append(args, "-S")...)
	}
	testGit(b.t, b.work, args...)
	testGit(b.t, b.work, "push", "-q", b.remote.repo, "HEAD:main")
	return testGit(b.t, b.work, "rev-parse", "HEAD")
}

func (b *fetchBench) fetch(node string, signers ...string) gitsync.FetchResult {
	b.t.Helper()
	return b.exchange(gitsync.Fetch{ID: "f-1", Node: node, AllowedSigners: signers})
}

// exchange asks for job, for the bench's remote, and returns its result.
func (b *fetchBench) exchange(job gitsync.Fetch) gitsync.FetchResult {
	b.t.Helper()
	b.send(job)
	return b.answer(job.ID)
}

// send asks for job, for the bench's remote.
func (b *fetchBench) send(job gitsync.Fetch) {
	b.t.Helper()
	job.Remote = gitsync.Remote{Repository: b.remote.url(), HostKey: b.remote.hostKey, DeployKey: gitsync.Key{SecretValue: secret.SecretValue(b.remote.deploy)}}
	b.ask(gitsync.FetchTopic, gitsync.FetchType, job)
}

// answer is the next fetch result, which must be id's.
func (b *fetchBench) answer(id string) gitsync.FetchResult {
	b.t.Helper()
	select {
	case r := <-b.fetches:
		if r.ID != id {
			b.t.Fatalf("fetch ID %q, want %q", r.ID, id)
		}
		return r
	case <-time.After(30 * time.Second):
		b.t.Fatal("no fetch result")
	}
	return gitsync.FetchResult{}
}

// refused fetches for node and checks the result is the message key, with no bundle left.
func (b *fetchBench) refused(key msg.Key, node string, signers ...string) {
	b.t.Helper()
	r := b.fetch(node, signers...)
	if r.Error == nil || r.Error.Key != key || r.Head != "" {
		b.t.Fatalf("fetch = %+v, want %s", r, key)
	}
	if _, err := os.Stat(filepath.Join(b.inbox, gitsync.InboxBundle)); err == nil {
		b.t.Fatal("a refused fetch left a bundle")
	}
	b.noCredentials()
}

var folders = map[string]string{"shared/manifest.json": "{}", "shared/config.json": "{}", "nodes/a/manifest.json": "{}", "nodes/a/config.json": "{}"}

// A head signed by an allowed signer is bundled, whole history, into the inbox for the engine's group.
func TestSyncFetchBundlesAVerifiedHead(t *testing.T) {
	b := newFetchBench(t)
	node, admin := newSigner(t), newSigner(t)
	b.commit(&admin, folders)
	head := b.commit(&node, map[string]string{"shared/config.json": `{"a":1}`, "nodes/a/config.json": `{"b":2}`})
	r := b.fetch("a", node.line("node:a"), admin.line("admin:ops"))
	if r.Error != nil || r.Head != head || r.Principal != "node:a" || r.Date == "" {
		t.Fatalf("fetch = %+v, want head %s", r, head)
	}
	bundle := filepath.Join(b.inbox, gitsync.InboxBundle)
	info, err := os.Stat(bundle)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("bundle %v: %v", info, err)
	}
	heads := testGit(t, b.work, "bundle", "list-heads", bundle)
	if heads != head+" "+gitsync.BundleRef {
		t.Errorf("bundle heads = %q", heads)
	}
	// The whole history: its root commit too.
	testGit(t, b.work, "bundle", "verify", "-q", bundle)
	if left, _ := filepath.Glob(filepath.Join(b.inbox, ".fetch-*")); len(left) > 0 {
		t.Errorf("temporary bundles left: %v", left)
	}
	b.noCredentials()
}

// The answer carries the head's subject and the saved version its trailer names: what the administrator confirms.
func TestSyncFetchDescribesTheHead(t *testing.T) {
	b := newFetchBench(t)
	node := newSigner(t)
	b.commit(&node, folders)
	testGit(t, b.work, "-c", "gpg.format=ssh", "-c", "user.signingKey="+node.key, "commit", "-q", "-S", "--allow-empty",
		"-m", "Change zone \"Guests\"\n\n"+gitsync.Trailer+": 42")
	testGit(t, b.work, "push", "-q", b.remote.repo, "HEAD:main")
	r := b.fetch("a", node.line("node:a"))
	if r.Error != nil || r.Subject != `Change zone "Guests"` || r.Version != "42" {
		t.Fatalf("fetch = %+v", r)
	}
	// Another writer's commit names no version; a long subject is cut.
	b.commit(&node, map[string]string{"shared/config.json": `{"a":2}`})
	testGit(t, b.work, "-c", "gpg.format=ssh", "-c", "user.signingKey="+node.key, "commit", "-q", "-S", "--allow-empty", "-m", strings.Repeat("x", 300))
	testGit(t, b.work, "push", "-q", b.remote.repo, "HEAD:main")
	if r = b.fetch("a", node.line("node:a")); r.Error != nil || r.Subject != strings.Repeat("x", gitsync.SubjectMax) || r.Version != "" {
		t.Fatalf("fetch = %+v", r)
	}
}

// A join's fetch takes the shared folder alone, and refuses a name whose folder the repository holds.
func TestSyncFetchJoin(t *testing.T) {
	b := newFetchBench(t)
	node := newSigner(t)
	head := b.commit(&node, folders)
	if r := b.exchange(gitsync.Fetch{ID: "j-1", Node: "b", AllowedSigners: []string{node.line("node:a")}, Join: true}); r.Error != nil || r.Head != head {
		t.Fatalf("join fetch = %+v", r)
	}
	if r := b.exchange(gitsync.Fetch{ID: "j-2", Node: "a", AllowedSigners: []string{node.line("node:a")}, Join: true}); r.Error == nil || r.Error.Key != "gitsync.nodeExists" {
		t.Fatalf("join under a taken name = %+v", r)
	}
	// A restore of a name the repository lacks is refused as before.
	if err := os.Remove(filepath.Join(b.inbox, gitsync.InboxBundle)); err != nil {
		t.Fatal(err)
	}
	b.refused("gitsync.manifestMissing", "b", node.line("node:a"))
}

// The fetch takes the branch sync pushes to, main, whatever branch the remote's HEAD names.
// A pull, which carries the local root commit, is never a join: a joining node has no history of its own yet.
func TestValidSyncFetchRefusesAJoiningPull(t *testing.T) {
	job := gitsync.Fetch{Remote: gitsync.Remote{Repository: "git@example.com:settings.git", HostKey: "ssh-ed25519 AAAA"}, Node: "a",
		AllowedSigners: []string{newSigner(t).line("node:a")}, Root: strings.Repeat("a", 40)}
	if err := validSyncFetch(job); err != nil {
		t.Fatalf("a pull = %v", err)
	}
	if job.Join = true; validSyncFetch(job) == nil {
		t.Fatal("a joining pull was taken")
	}
}

func TestSyncFetchTakesMainNotTheRemoteHead(t *testing.T) {
	b := newFetchBench(t)
	testGit(t, b.remote.repo, "symbolic-ref", "HEAD", "refs/heads/master")
	admin := newSigner(t)
	head := b.commit(&admin, folders)
	if r := b.fetch("a", admin.line("admin:ops")); r.Error != nil || r.Head != head {
		t.Fatalf("fetch = %+v, want head %s", r, head)
	}
}

func TestSyncFetchRefusals(t *testing.T) {
	node, other, admin := newSigner(t), newSigner(t), newSigner(t)
	allowed := []string{node.line("node:a"), other.line("node:b"), admin.line("admin:ops")}
	t.Run("empty", func(t *testing.T) {
		b := newFetchBench(t)
		b.refused(syncFetchEmpty, "a", allowed...)
	})
	t.Run("commits but no main", func(t *testing.T) {
		b := newFetchBench(t)
		b.commit(&admin, folders)
		testGit(t, b.remote.repo, "branch", "-m", "main", "master")
		b.refused(syncFetchEmpty, "a", allowed...)
	})
	t.Run("unsigned", func(t *testing.T) {
		b := newFetchBench(t)
		b.commit(nil, folders)
		b.refused("gitsync.unsigned", "a", allowed...)
	})
	t.Run("unknown signer", func(t *testing.T) {
		b := newFetchBench(t)
		stranger := newSigner(t)
		b.commit(&stranger, folders)
		b.refused("gitsync.unknownSigner", "a", allowed...)
	})
	t.Run("another node's folder", func(t *testing.T) {
		b := newFetchBench(t)
		b.commit(&admin, folders)
		b.commit(&other, map[string]string{"nodes/a/config.json": `{"taken":true}`})
		b.refused("gitsync.unauthorized", "a", allowed...)
	})
	t.Run("merge", func(t *testing.T) {
		b := newFetchBench(t)
		b.commit(&admin, folders)
		side := testGit(t, b.work, "commit-tree", "-p", "HEAD", "-m", "side", "HEAD^{tree}")
		merge := testGit(t, b.work, "-c", "gpg.format=ssh", "-c", "user.signingKey="+admin.key, "commit-tree", "-S", "-p", "HEAD", "-p", side, "-m", "merge", "HEAD^{tree}")
		testGit(t, b.work, "push", "-q", b.remote.repo, merge+":refs/heads/main")
		b.refused("gitsync.merge", "a", allowed...)
	})
	t.Run("symbolic link", func(t *testing.T) {
		b := newFetchBench(t)
		b.commit(&admin, folders)
		b.commit(&node, map[string]string{"nodes/a/config.json": "->/etc/shadow"})
		b.refused("gitsync.notADocument", "a", allowed...)
	})
	t.Run("oversized", func(t *testing.T) {
		b := newFetchBench(t)
		b.commit(&admin, folders)
		b.commit(&node, map[string]string{"shared/config.json": strings.Repeat(" ", gitsync.DocumentMax+1)})
		b.refused("gitsync.tooLarge", "a", allowed...)
	})
	t.Run("no manifest", func(t *testing.T) {
		b := newFetchBench(t)
		b.commit(&admin, map[string]string{"shared/manifest.json": "{}", "nodes/b/manifest.json": "{}"})
		b.refused("gitsync.manifestMissing", "a", allowed...)
	})
	t.Run("invalid signer", func(t *testing.T) {
		b := newFetchBench(t)
		b.commit(&admin, folders)
		b.refused(syncFetchInvalid, "a", `admin:* `+admin.public)
		b.refused(syncFetchInvalid, "a", `admin:ops cert-authority `+admin.public)
		b.refused(syncFetchInvalid, "../a", allowed...)
		// Only the form ParseSigner writes: no comment, one space.
		b.refused(syncFetchInvalid, "a", admin.line("admin:ops")+" comment")
		b.refused(syncFetchInvalid, "a", "admin:ops  "+admin.public)
	})
}

func TestParseSigner(t *testing.T) {
	key := newSigner(t).public
	for in, want := range map[string]string{
		"node:a " + key + " comment":      "node:a " + key,
		"  admin:ops@x " + key + "  ":     "admin:ops@x " + key,
		"node:A " + key:                   "",
		"node:a,admin:x " + key:           "",
		"admin:* " + key:                  "",
		"node:a no-touch-required " + key: "",
		"node:a":                          "",
		"node:a " + key + "\n" + key:      "",
	} {
		got, err := gitsync.ParseSigner(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("ParseSigner(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
