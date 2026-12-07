package outbound

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/secret"
)

// The production argument lists, as data.
func TestSyncArgumentLists(t *testing.T) {
	bin := t.TempDir() // a git that prints its arguments
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nprintf '%s\\n' \"$GIT_CEILING_DIRECTORIES\" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	s := &Service{CacheDir: t.TempDir()}
	s.Sync = &syncQueue{dir: SyncCache(s.CacheDir)}
	if err := os.Mkdir(s.Sync.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	want := []string{s.CacheDir, "-c", "core.hooksPath=/dev/null", "-c", "transfer.fsckObjects=true", "-c", "protocol.file.allow=never",
		"-c", "submodule.recurse=false", "push", "--porcelain"}
	if got, err := s.git(t.Context(), nil, false, "push", "--porcelain"); err != nil || !slices.Equal(strings.Fields(got), want) {
		t.Errorf("remote git = %q: %v", got, err)
	}
	want[6] = "protocol.file.allow=always"
	if got, err := s.git(t.Context(), nil, true, "push", "--porcelain"); err != nil || !slices.Equal(strings.Fields(got), want) {
		t.Errorf("local git = %q: %v", got, err)
	}
	if got := sshCommand("/c/sync/ssh-1/deploy", "/c/sync/ssh-1/known_hosts"); got != "ssh -F /dev/null -i '/c/sync/ssh-1/deploy' "+
		`-o IdentitiesOnly=yes -o 'UserKnownHostsFile=/c/sync/ssh-1/known_hosts' -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes`+
		" -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4" {
		t.Errorf("GIT_SSH_COMMAND = %q", got)
	}
	if got := probeArgs("ssh://git@x/-r.git"); !slices.Equal(got, []string{"ls-remote", "--heads", "--", "ssh://git@x/-r.git", "refs/heads/main"}) {
		t.Errorf("probe = %q", got)
	}
	if got := keyscanArgs("git.example", "2222"); !slices.Equal(got, []string{"-T", "10", "-t", "ed25519", "-p", "2222", "--", "git.example"}) {
		t.Errorf("ssh-keyscan = %q", got)
	}
}

func TestSyncSSHHost(t *testing.T) {
	for in, want := range map[string]string{
		"ssh://git@git.example:2222/a/b.git": "git.example:2222",
		"ssh://git.example/a.git":            "git.example:22",
		"ssh://[::1]/a.git":                  "::1:22",
		"git@git.example:a/b.git":            "git.example:22",
		"git@[2001:db8::1]:repo":             "2001:db8::1:22",
		"git@[::1]:a.git":                    "::1:22",
		"git@[::1:a.git":                     "",
		"https://git.example/a.git":          "",
		"git.example:a.git":                  "",
		"-oProxyCommand=x":                   "",
		"git@-oProxyCommand=x:a":             "",
		"ssh://-oProxyCommand=x/a":           "",
	} {
		host, port, err := sshHost(in)
		if got := host + ":" + port; err != nil && want != "" || err == nil && got != want {
			t.Errorf("sshHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func needSyncTools(t *testing.T) {
	for _, tool := range []string{"git", "ssh", "ssh-keyscan"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
}

// testGit runs git for a test, away from the user's configuration.
func testGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// sshRemote is a Git server over SSH: it accepts the deploy key and runs git's commands on this host.
type sshRemote struct {
	addr    string
	hostKey string // authorized_keys line
	repo    string // a bare repository
	deploy  string // the deploy key, OpenSSH private key
}

func (r *sshRemote) url() string { return "ssh://git@" + r.addr + r.repo }

func newSSHRemote(t *testing.T) *sshRemote {
	_, hostPriv, _ := ed25519.GenerateKey(nil)
	host, _ := ssh.NewSignerFromKey(hostPriv)
	deployPub, deployPriv, _ := ed25519.GenerateKey(nil)
	block, err := ssh.MarshalPrivateKey(deployPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	authorized, _ := ssh.NewPublicKey(deployPub)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), authorized.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("unknown key")
	}}
	cfg.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serveSSH(conn, cfg)
		}
	}()
	r := &sshRemote{addr: l.Addr().String(), hostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey()))),
		repo: filepath.Join(t.TempDir(), "remote.git"), deploy: string(pem.EncodeToMemory(block))}
	testGit(t, filepath.Dir(r.repo), "init", "-q", "--bare", "-b", "main", r.repo)
	return r
}

func serveSSH(conn net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		conn.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range reqs {
				var exe struct{ Command string }
				if req.Type != "exec" || ssh.Unmarshal(req.Payload, &exe) != nil {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				cmd := exec.Command("sh", "-c", exe.Command)
				cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
				in, _ := cmd.StdinPipe()
				status := uint32(0)
				if err := cmd.Start(); err != nil {
					status = 127
				} else {
					go func() { _, _ = io.Copy(in, ch); in.Close() }()
					if err := cmd.Wait(); err != nil {
						status = 1
					}
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				return
			}
		}()
	}
}

// syncBench is a bench with a local repository and the results outbound publishes about it.
type syncBench struct {
	*bench
	local   string
	results chan gitsync.Result
	probes  chan gitsync.ProbeResult
}

func newSyncBench(t *testing.T) *syncBench {
	needSyncTools(t)
	b := &syncBench{bench: newBench(t), local: filepath.Join(t.TempDir(), "repo"),
		results: make(chan gitsync.Result, 64), probes: make(chan gitsync.ProbeResult, 8)}
	testGit(t, filepath.Dir(b.local), "init", "-q", "-b", "main", b.local)
	for topic, data := range map[string]any{gitsync.ResultTopic: b.results, gitsync.ProbeResultTopic: b.probes} {
		if _, err := b.bus.Subscribe(topic, func(_ string, payload []byte) {
			switch ch := data.(type) {
			case chan gitsync.Result:
				var r gitsync.Result
				_ = json.Unmarshal(payload, &bus.Event{Data: &r})
				ch <- r
			case chan gitsync.ProbeResult:
				var r gitsync.ProbeResult
				_ = json.Unmarshal(payload, &bus.Event{Data: &r})
				ch <- r
			}
		}); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func (b *syncBench) start() *Service {
	s := &Service{syncLocal: b.local, syncBackoff: func(int) time.Duration { return 20 * time.Millisecond }}
	b.run(s)
	return s
}

// idle waits until s holds no push: none runs, and none will, until the engine asks for another. What the last
// attempt published is on its way to the bench by then.
func (b *syncBench) idle(s *Service) {
	b.t.Helper()
	eventually(b.t, "a push is still held", func() bool {
		s.Sync.mu.Lock()
		defer s.Sync.mu.Unlock()
		return s.Sync.Push == nil
	})
	b.bus.Settle()
}

// commit makes a commit in the local repository, as the engine does, and returns it.
func (b *syncBench) commit(message string) string {
	testGit(b.t, b.local, "commit", "-q", "--allow-empty", "-m", message)
	return testGit(b.t, b.local, "rev-parse", "HEAD")
}

func (b *syncBench) ask(topic, typ string, job any) {
	b.t.Helper()
	payload, err := bus.NewEvent(typ, "engine", job)
	if err == nil {
		err = b.bus.Publish(topic, payload, false)
	}
	if err != nil {
		b.t.Fatal(err)
	}
}

func (b *syncBench) push(r *sshRemote, id, commit string) {
	b.ask(gitsync.PushTopic, gitsync.PushType, gitsync.Push{Remote: gitsync.Remote{Repository: r.url(), HostKey: r.hostKey,
		DeployKey: gitsync.Key{SecretValue: secret.SecretValue(r.deploy)}}, ID: id, Commit: commit})
}

func (b *syncBench) result() gitsync.Result {
	b.t.Helper()
	select {
	case r := <-b.results:
		return r
	case <-time.After(30 * time.Second):
		b.t.Fatal("no push result")
	}
	return gitsync.Result{}
}

func (b *syncBench) probe(r *sshRemote, hostKey string) gitsync.ProbeResult {
	b.t.Helper()
	b.ask(gitsync.ProbeTopic, gitsync.ProbeType, gitsync.Probe{Remote: gitsync.Remote{Repository: r.url(), HostKey: hostKey,
		DeployKey: gitsync.Key{SecretValue: secret.SecretValue(r.deploy)}}, ID: "p-" + hostKey})
	select {
	case p := <-b.probes:
		if p.ID != "p-"+hostKey {
			b.t.Fatalf("probe ID %q", p.ID)
		}
		return p
	case <-time.After(30 * time.Second):
		b.t.Fatal("no probe result")
	}
	return gitsync.ProbeResult{}
}

// noCredentials checks no deploy key is left in the cache.
func (b *syncBench) noCredentials() {
	b.t.Helper()
	if left, _ := filepath.Glob(filepath.Join(b.cache, "sync", "*")); slices.ContainsFunc(left, func(p string) bool {
		return filepath.Base(p) != "repo"
	}) {
		b.t.Errorf("credentials left in the cache: %v", left)
	}
}

// A probe learns the host key; with it pinned it lists the repository; a push lands fast-forward on its branch.
func TestSyncProbeAndPush(t *testing.T) {
	b := newSyncBench(t)
	remote := newSSHRemote(t)
	b.start()
	if p := b.probe(remote, ""); p.Error != nil || p.HostKey != remote.hostKey || p.Empty != nil {
		t.Fatalf("unpinned probe = %+v", p)
	}
	if p := b.probe(remote, remote.hostKey); p.Error != nil || p.Empty == nil || !*p.Empty {
		t.Fatalf("pinned probe of an empty repository = %+v", p)
	}
	first := b.commit("one")
	if os.Geteuid() == 0 { // the engine owns the local repository, not outbound
		if out, err := exec.Command("chown", "-R", "65534", b.local).CombinedOutput(); err != nil {
			t.Fatalf("chown: %v: %s", err, out)
		}
	}
	b.push(remote, "a", first)
	if r := b.result(); r != (gitsync.Result{ID: "a", Commit: first, State: gitsync.StatePushed}) {
		t.Fatalf("result = %+v", r)
	}
	if got := testGit(t, remote.repo, "rev-parse", "main"); got != first {
		t.Fatalf("remote main = %s, want %s", got, first)
	}
	if os.Geteuid() == 0 {
		_ = exec.Command("chown", "-R", "0", b.local).Run()
	}
	second := b.commit("two")
	b.push(remote, "b", second)
	if r := b.result(); r.ID != "b" || r.State != gitsync.StatePushed || testGit(t, remote.repo, "rev-parse", "main") != second {
		t.Fatalf("second result = %+v", r)
	}
	if p := b.probe(remote, remote.hostKey); p.Error != nil || p.Empty == nil || *p.Empty {
		t.Fatalf("pinned probe of a repository with commits = %+v", p)
	}
	b.noCredentials()
}

// A probe looks at main only: a remote whose commits are on another branch is empty to sync, and refs past
// syncOutputMax elsewhere do not fail it.
func TestSyncProbeLooksAtMainOnly(t *testing.T) {
	b := newSyncBench(t)
	remote := newSSHRemote(t)
	b.start()
	commit := b.commit("one")
	testGit(t, b.local, "push", "-q", remote.repo, commit+":refs/heads/master", commit+":refs/heads/x/refs/heads/main")
	var refs strings.Builder
	for i := range syncOutputMax / 40 { // 58-byte lines in ls-remote
		fmt.Fprintf(&refs, "create refs/tags/t%05d %s\n", i, commit)
	}
	update := exec.Command("git", "-C", remote.repo, "update-ref", "--stdin")
	update.Stdin = strings.NewReader(refs.String())
	if out, err := update.CombinedOutput(); err != nil {
		t.Fatalf("update-ref: %v: %s", err, out)
	}
	if p := b.probe(remote, remote.hostKey); p.Error != nil || p.Empty == nil || !*p.Empty {
		t.Fatalf("probe of a remote without main = %+v", p)
	}
}

// A push a hook refused is rejected, and not marked behind.
func TestSyncHookRefusalIsNotBehind(t *testing.T) {
	b := newSyncBench(t)
	remote := newSSHRemote(t)
	if err := os.WriteFile(filepath.Join(remote.repo, "hooks", "pre-receive"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	b.start()
	b.push(remote, "a", b.commit("ours"))
	if r := b.result(); r.State != gitsync.StateRejected || r.Behind || r.Error == nil || !strings.Contains(r.Error.Error(), "hook declined") {
		t.Fatalf("result = %+v", r)
	}
}

// A remote that moved on is not overwritten: the push is reported rejected, and not tried again.
func TestSyncRejectedPushIsReported(t *testing.T) {
	b := newSyncBench(t)
	remote := newSSHRemote(t)
	other := filepath.Join(t.TempDir(), "other")
	testGit(t, filepath.Dir(other), "init", "-q", "-b", "main", other)
	testGit(t, other, "commit", "-q", "--allow-empty", "-m", "theirs")
	testGit(t, other, "push", "-q", remote.repo, "main")
	theirs := testGit(t, remote.repo, "rev-parse", "main")
	s := b.start()
	b.push(remote, "a", b.commit("ours"))
	r := b.result()
	if r.State != gitsync.StateRejected || r.ID != "a" || r.Error == nil || r.Error.Key != syncPushRejected || !r.Behind {
		t.Fatalf("result = %+v", r)
	}
	if got := testGit(t, remote.repo, "rev-parse", "main"); got != theirs {
		t.Fatalf("remote main = %s, want %s", got, theirs)
	}
	b.idle(s) // a push tried again would still be held
	select {
	case r := <-b.results:
		t.Fatalf("a rejected push was tried again: %+v", r)
	default:
	}
	b.noCredentials()
}

// A remote offering another host key than the pinned one is not pushed to, nor listed.
func TestSyncWrongHostKeyIsRefused(t *testing.T) {
	b := newSyncBench(t)
	remote, impostor := newSSHRemote(t), newSSHRemote(t)
	b.start()
	if p := b.probe(remote, impostor.hostKey); p.Error == nil || p.Empty != nil || p.HostKey != remote.hostKey {
		t.Fatalf("probe with another pin = %+v", p)
	}
	remote.hostKey = impostor.hostKey
	b.push(remote, "a", b.commit("one"))
	r := b.result()
	if r.State != gitsync.StateUnreachable || r.Error == nil || !strings.Contains(r.Error.Error(), "Host key verification failed") {
		t.Fatalf("result = %+v", r)
	}
	if out, err := exec.Command("git", "-C", remote.repo, "rev-parse", "-q", "--verify", "main").Output(); err == nil {
		t.Fatalf("pushed despite the host key: %s", out)
	}
}

// unreachable is the remote with nothing listening on its port.
func unreachable(t *testing.T, remote *sshRemote) *sshRemote {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := *remote
	gone.addr = l.Addr().String()
	l.Close()
	return &gone
}

// An unreachable remote is tried again; the engine's re-ask after its restart, under a new ID, replaces the push.
func TestSyncUnreachablePushIsRetried(t *testing.T) {
	b := newSyncBench(t)
	remote := newSSHRemote(t)
	gone := unreachable(t, remote)
	commit := b.commit("one")
	s := b.start()
	b.push(gone, "a", commit)
	for range 2 {
		if r := b.result(); r.ID != "a" || r.Commit != commit || r.State != gitsync.StateUnreachable || r.Error == nil {
			t.Fatalf("result = %+v", r)
		}
	}
	b.noCredentials()
	b.push(gone, "b", commit) // the engine restarted
	for r := b.result(); r.ID != "b"; r = b.result() {
	}
	b.push(remote, "c", commit)
	for {
		if r := b.result(); r.ID == "c" {
			if r.State != gitsync.StatePushed {
				t.Fatalf("replacing push = %+v", r)
			}
			break
		}
	}
	b.idle(s)
	select {
	case r := <-b.results:
		t.Fatalf("a replaced push was tried again: %+v", r)
	default:
	}
	b.noCredentials()
}

// A push the engine stops asking for, as when sync is disabled, is given up once its lease runs out.
func TestSyncPushEndsWithItsLease(t *testing.T) {
	b := newSyncBench(t)
	s := &Service{syncLocal: b.local, syncBackoff: func(int) time.Duration { return 20 * time.Millisecond },
		syncLease: 300 * time.Millisecond}
	b.run(s)
	b.push(unreachable(t, newSSHRemote(t)), "a", b.commit("one"))
	b.result()
	// Let go, it is tried no more: the push loop runs only the push held. Its results are drained meanwhile, or a
	// regression that kept trying would block the bench's subscription instead of failing.
	eventually(t, "the push outlived its lease", func() bool {
		for len(b.results) > 0 {
			<-b.results
		}
		s.Sync.mu.Lock()
		defer s.Sync.mu.Unlock()
		return s.Sync.Push == nil
	})
}

// The engine asking again for the push held renews its lease and keeps its backoff; another ID starts over.
func TestSyncQueueSameAskKeepsTheBackoff(t *testing.T) {
	q := &syncQueue{lease: time.Hour, backoff: func(int) time.Duration { return time.Minute }, wake: make(chan struct{}, 1)}
	job := gitsync.Push{ID: "a", Commit: strings.Repeat("a", 40)}
	q.offer(job)
	q.done(q.current(), true)
	held := q.current()
	q.Push.asked = time.Now().Add(-time.Minute)
	q.offer(job)
	if p := q.current(); p.attempts != 1 || !p.next.Equal(held.next) || time.Since(p.asked) > time.Second {
		t.Fatalf("after the same ask: %+v, was %+v", p, held)
	}
	q.offer(gitsync.Push{ID: "b", Commit: job.Commit})
	if p := q.current(); p.Job.ID != "b" || p.attempts != 0 || !p.next.IsZero() {
		t.Fatalf("after another ask: %+v", p)
	}
}

// A damaged clone is removed after the attempt it failed, and the next attempt rebuilds it.
func TestSyncDamagedCloneIsRebuilt(t *testing.T) {
	b := newSyncBench(t)
	remote := newSSHRemote(t)
	if err := os.MkdirAll(filepath.Join(b.cache, "sync", "repo", "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.cache, "sync", "repo", "HEAD"), []byte("damaged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commit := b.commit("one")
	b.start()
	b.push(remote, "a", commit)
	if r := b.result(); r.State != gitsync.StateUnreachable || r.Error == nil || r.Error.Key != syncPushFailed {
		t.Fatalf("first result = %+v", r)
	}
	if r := b.result(); r.State != gitsync.StatePushed || testGit(t, remote.repo, "rev-parse", "main") != commit {
		t.Fatalf("second result = %+v", r)
	}
}

// A remote that fails to take the push, here because the pack is too large for it, is tried again, not rejected.
func TestSyncRemoteFailureIsRetried(t *testing.T) {
	b := newSyncBench(t)
	remote := newSSHRemote(t)
	testGit(t, remote.repo, "config", "receive.maxInputSize", "1")
	b.start()
	b.push(remote, "a", b.commit("one"))
	for range 2 {
		if r := b.result(); r.State != gitsync.StateUnreachable || r.Error == nil || r.Error.Key != syncPushFailed {
			t.Fatalf("result = %+v", r)
		}
	}
}

func TestSyncRefusal(t *testing.T) {
	c := strings.Repeat("a", 40)
	for why, refused := range map[string]bool{
		"[rejected] (non-fast-forward)":                                       true,
		"[rejected] (fetch first)":                                            true,
		"[remote rejected] (pre-receive hook declined)":                       true,
		"[remote rejected] (protected branch hook declined)":                  true,
		"[remote rejected] (permission denied)":                               true,
		"[remote rejected] (push declined due to repository rule violations)": true,
		"[remote rejected] (prohibited by Gerrit: not permitted: update)":     true,
		"[remote rejected] (deny updating a hidden ref)":                      true,
		"[remote rejected] (shallow update not allowed)":                      true,
		"[remote rejected] (branch is currently checked out)":                 true,
		"[remote rejected] (unpacker error)":                                  false,
		"[remote rejected] (n/a (unpacker error))":                            false,
		"[remote rejected] (failed to lock)":                                  false,
		"[remote rejected] (failed to update ref)":                            false,
		"[remote rejected] (failed to write object)":                          false,
		"[remote rejected] (Internal Server Error)":                           false,
		"[remote rejected] (operation timed out)":                             false,
		"[remote rejected] (temporarily unavailable, try again later)":        false,
		"[remote failure] (remote failed to report status)":                   false,
	} {
		out := "To ssh://x/y\n!\t" + c + ":refs/heads/main\t" + why + "\nDone\n"
		if got, ok := refusal(out, c); ok != refused || got != why {
			t.Errorf("refusal(%q) = %q, %v", why, got, ok)
		}
	}
	long := "[remote rejected] (denied: " + strings.Repeat("x", 1000) + ")"
	if why, ok := refusal("!\t"+c+":refs/heads/main\t"+long+"\n", c); !ok || why != long[:300] {
		t.Errorf("long refusal = %d bytes, %v", len(why), ok)
	}
	if _, ok := refusal("", c); ok {
		t.Error("no output is a refusal")
	}
}

// A probe of a remote that does not answer says so, naming where it looked.
func TestSyncProbeOfASilentRemote(t *testing.T) {
	b := newSyncBench(t)
	gone := unreachable(t, newSSHRemote(t))
	b.start()
	p := b.probe(gone, "")
	if p.Error == nil || p.Error.Key != syncNoHostKey || p.Error.Params["address"] != gone.addr || p.HostKey != "" || p.Empty != nil {
		t.Fatalf("probe = %+v", p)
	}
}

// A local repository's path with characters sh reads reaches upload-pack whole.
func TestSyncOddPaths(t *testing.T) {
	b := newSyncBench(t)
	remote := newSSHRemote(t)
	b.local = filepath.Join(t.TempDir(), `repo 'o"\ ;$x`)
	testGit(t, filepath.Dir(b.local), "init", "-q", "-b", "main", b.local)
	commit := b.commit("one")
	b.start()
	if p := b.probe(remote, remote.hostKey); p.Error != nil || p.Empty == nil || !*p.Empty {
		t.Fatalf("probe = %+v", p)
	}
	b.push(remote, "a", commit)
	if r := b.result(); r.State != gitsync.StatePushed {
		t.Fatalf("result = %+v", r)
	}
}

// A run printing more than syncOutputMax fails, its output cut: a list read from it would miss its end. Its
// diagnostics are cut silently.
func TestSyncRunOutputIsCapped(t *testing.T) {
	s := &Service{CacheDir: t.TempDir(), Sync: &syncQueue{dir: t.TempDir()}}
	out, err := s.run(t.Context(), nil, "head", []string{"-c", strconv.Itoa(syncOutputMax + 1), "/dev/zero"})
	if err == nil || len(out) != syncOutputMax {
		t.Fatalf("kept %d bytes: %v", len(out), err)
	}
	if out, err = s.run(t.Context(), nil, "head", []string{"-c", strconv.Itoa(syncOutputMax), "/dev/zero"}); err != nil || len(out) != syncOutputMax {
		t.Fatalf("output of exactly the cap: %d bytes, %v", len(out), err)
	}
	if _, err = s.run(t.Context(), nil, "sh", []string{"-c", "head -c 3000000 /dev/zero >&2"}); err != nil {
		t.Fatalf("long diagnostics: %v", err)
	}
}

func TestSyncBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{0: 5 * time.Second, 1: 10 * time.Second, 7: 640 * time.Second,
		8: 15 * time.Minute, 100: 15 * time.Minute} {
		if got := syncBackoff(n); got != want {
			t.Errorf("syncBackoff(%d) = %v, want %v", n, got, want)
		}
	}
}

// Credentials a crash left in the cache go at the start.
func TestSyncStartSweepsCredentials(t *testing.T) {
	b := newSyncBench(t)
	stale := filepath.Join(b.cache, "sync", "ssh-123", "deploy")
	if err := os.MkdirAll(filepath.Dir(stale), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.start()
	if _, err := os.Stat(filepath.Dir(stale)); !os.IsNotExist(err) {
		t.Fatalf("left: %v", err)
	}
}

func TestSyncValidPush(t *testing.T) {
	good := gitsync.Push{ID: "a", Commit: strings.Repeat("0f", 20), Remote: gitsync.Remote{Repository: "git@git.example:a.git"}}
	if err := validSyncPush(good); err != nil {
		t.Fatal(err)
	}
	sha256 := good
	sha256.Commit = strings.Repeat("0f", 32)
	if err := validSyncPush(sha256); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*gitsync.Push){
		"no ID":          func(p *gitsync.Push) { p.ID = "" },
		"short commit":   func(p *gitsync.Push) { p.Commit = p.Commit[:12] },
		"named commit":   func(p *gitsync.Push) { p.Commit = "main" },
		"upper case":     func(p *gitsync.Push) { p.Commit = strings.ToUpper(p.Commit) },
		"option":         func(p *gitsync.Push) { p.Repository = "--upload-pack=x" },
		"not SSH":        func(p *gitsync.Push) { p.Repository = "https://git.example/a.git" },
		"option as host": func(p *gitsync.Push) { p.Repository = "ssh://-oProxyCommand=x/a" },
	} {
		p := good
		change(&p)
		if validSyncPush(p) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A remote that never answers does not hold a run past its time: ssh, which outlives git's kill and keeps its output
// open, is not waited for. The ssh here stands for one stuck on a silent server: it stays until the test lets it go,
// which is only once the run has returned.
func TestSyncSilentRemoteDoesNotHang(t *testing.T) {
	needSyncTools(t)
	bin := t.TempDir()
	started, release := filepath.Join(bin, "started"), filepath.Join(bin, "release")
	if err := syscall.Mkfifo(release, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := "#!/bin/sh\n: > " + shellQuote(started) + "\nread _ < " + shellQuote(release) + "\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(fake), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	released := false
	letGo := func() {
		if !released {
			released = true
			// Non-blocking: with no reader (ssh never started, or left) there is nothing to release, and this must not wait.
			if f, err := os.OpenFile(release, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				f.Close()
			}
		}
	}
	defer letGo()
	s := &Service{CacheDir: t.TempDir(), Sync: &syncQueue{dir: t.TempDir()}, syncWaitDelay: time.Second}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := s.remoteGit(ctx, gitsync.Remote{HostKey: "ssh-ed25519 AAAA", DeployKey: gitsync.Key{SecretValue: secret.SecretValue("key")}}, "ls-remote", "ssh://git@192.0.2.1/x.git")
		done <- err
	}()
	// The run's time ends once ssh is up and stuck, however long the machine took to get there.
	for guard := time.After(30 * time.Second); ; {
		if _, err := os.Stat(started); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the run ended before ssh started: %v", err)
		case <-guard: // a hang guard: git starts ssh at once
			t.Fatal("git never ran ssh")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a cancelled run against a silent remote succeeded")
		}
	case <-time.After(30 * time.Second): // a hang guard: the ssh never leaves before the run returns
		letGo()
		t.Fatalf("the run waited for ssh: %v", <-done)
	}
}

// A push outbound cannot take but can name is answered rejected, so the engine records it instead of asking again.
func TestSyncInvalidPushIsRejected(t *testing.T) {
	b := newSyncBench(t)
	b.start()
	commit := b.commit("one")
	b.ask(gitsync.PushTopic, gitsync.PushType, gitsync.Push{Remote: gitsync.Remote{Repository: "https://git.example/a.git"}, ID: "a", Commit: commit})
	if r := b.result(); r.ID != "a" || r.Commit != commit || r.State != gitsync.StateRejected || r.Error == nil || r.Error.Key != syncPushInvalid {
		t.Fatalf("result = %+v", r)
	}
	// Another type, or a payload that does not decode, is not answered: the service answers what handleSyncPush returns.
	newer, err := bus.NewEvent("sync.push.v2", "engine", gitsync.Push{ID: "b", Commit: commit})
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Log: slog.New(slog.DiscardHandler), Sync: &syncQueue{wake: make(chan struct{}, 1)}}
	for i, payload := range []string{string(newer), `{"type":"sync.push.v1","data":{"id":"c","commit":7}}`} {
		if r := s.handleSyncPush(bus.Message{Topic: gitsync.PushTopic, Payload: []byte(payload)}); r != nil || s.Sync.Push != nil {
			t.Fatalf("push %d answered or queued", i) // never the payload: a push's carries its deploy key
		}
	}
}

// A push replaced while it runs stays replaced, whatever the attempt's outcome.
func TestSyncQueueReplacedWhileRunning(t *testing.T) {
	for _, again := range []bool{false, true} {
		q := &syncQueue{lease: time.Hour, backoff: func(int) time.Duration { return time.Minute }, wake: make(chan struct{}, 1)}
		commit := strings.Repeat("a", 40)
		q.offer(gitsync.Push{ID: "a", Commit: commit})
		p := q.current()
		q.offer(gitsync.Push{ID: "b", Commit: commit})
		q.done(p, again)
		if held := q.current(); held == nil || held.Job.ID != "b" || held.attempts != 0 || !held.next.IsZero() {
			t.Fatalf("again %v: held %+v", again, held)
		}
	}
}

// A cache directory holding what sh or ssh would parse is refused at the start, not at each push.
func TestSyncOddCacheDirIsRefused(t *testing.T) {
	for _, dir := range []string{"/var/cache/a b", "/var/cache/a%b", "/var/cache/a${b}", `/var/cache/a"b`, "/var/cache/a'b"} {
		if err := (&Service{CacheDir: dir}).Run(t.Context()); err == nil || !strings.Contains(err.Error(), "may hold only") {
			t.Errorf("%q: %v", dir, err)
		}
	}
}

// The push held, and its job on the bus, print the deploy key as ***; only its JSON carries it.
func TestSyncPushPrintsNoKey(t *testing.T) {
	job := gitsync.Push{Remote: gitsync.Remote{DeployKey: gitsync.Key{SecretValue: "PRIVATE-KEY"}}}
	raw, err := json.Marshal(job)
	var back gitsync.Push
	if err != nil || json.Unmarshal(raw, &back) != nil || back != job {
		t.Fatalf("round trip %s: %+v %v", raw, back, err)
	}
	for _, v := range []any{job, &syncPush{Job: job}, &syncQueue{Push: &syncPush{Job: job}}} {
		if out := fmt.Sprintf("%v %+v %#v", v, v, v); strings.Contains(out, "PRIVATE") {
			t.Errorf("%s", out)
		}
	}
}

// A relative cache directory reaches the remote: git and ssh, started under the cache, find the paths given them.
func TestSyncRelativeCacheDir(t *testing.T) {
	b := newSyncBench(t)
	remote := newSSHRemote(t)
	t.Chdir(filepath.Dir(b.cache))
	b.cache = filepath.Base(b.cache)
	b.start()
	if p := b.probe(remote, remote.hostKey); p.Error != nil || p.Empty == nil {
		t.Fatalf("pinned probe = %+v", p)
	}
}

// A push waiting for its next attempt is let go when its lease ends, not at that attempt.
func TestSyncWaitingPushLeavesWithItsLease(t *testing.T) {
	b := newSyncBench(t)
	s := &Service{syncLocal: b.local, syncBackoff: func(int) time.Duration { return time.Hour }, syncLease: 300 * time.Millisecond}
	b.run(s)
	b.push(unreachable(t, newSSHRemote(t)), "a", b.commit("one"))
	b.result()
	b.idle(s) // within the hour its next attempt waits
}
