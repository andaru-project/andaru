package outbound

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the settings repository's results.
const (
	syncPushFailed   msg.Key = "outbound.sync.pushFailed"
	syncPushRejected msg.Key = "outbound.sync.pushRejected"
	syncProbeFailed  msg.Key = "outbound.sync.probeFailed"
	syncNoHostKey    msg.Key = "outbound.sync.noHostKey"
	syncPushInvalid  msg.Key = "outbound.sync.pushInvalid"
	syncFetchFailed  msg.Key = "outbound.sync.fetchFailed"
	syncFetchEmpty   msg.Key = "outbound.sync.fetchEmpty"
	syncFetchInvalid msg.Key = "outbound.sync.fetchInvalid"
	syncFetchMoved   msg.Key = "outbound.sync.fetchMoved"
)

const (
	// syncBranch is the local repository's branch, and the remote's.
	syncBranch = "refs/heads/main"
	// syncOutputMax bounds what is kept of a git or ssh-keyscan run's output, a remote's listing being its own; a run
	// printing more fails.
	syncOutputMax = 1 << 20
	// syncGitTimeout bounds one git or ssh-keyscan run.
	syncGitTimeout = 5 * time.Minute
)

var syncCommit = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// syncPush is the push held, in memory only, so the deploy key never reaches the disk. It lasts while the engine asks
// for it again: an engine that stopped asking, because sync was disabled or the engine is gone, lets its lease run out.
type syncPush struct {
	Job      gitsync.Push
	attempts int
	next     time.Time // when it is due
	asked    time.Time // when the engine last asked for it
}

// syncQueue holds the one push waiting or running. A push with another ID replaces it; the engine asking again for
// the same one renews its lease and changes nothing else.
type syncQueue struct {
	// git serializes what runs git on the clone, the inbox or the remote: a push, each fetch and each probe.
	git     sync.Mutex
	mu      sync.Mutex
	dir     string // <cache>/sync
	lease   time.Duration
	backoff func(n int) time.Duration // the wait before the nth retry
	Push    *syncPush                 // exported, as are its fields, so fmt prints the deploy key through its methods
	wake    chan struct{}
}

// plainPath holds only characters neither sh nor ssh parse in a path.
var plainPath = regexp.MustCompile(`^[A-Za-z0-9/._+-]+$`)

// SyncCache is the settings repository's part of the cache directory: the clone, and each run's credentials.
func SyncCache(cache string) string { return filepath.Join(cache, "sync") }

// openSyncQueue makes the sync cache and sweeps it; a nil backoff is syncBackoff.
func openSyncQueue(cache string, lease time.Duration, backoff func(int) time.Duration) (*syncQueue, error) {
	if backoff == nil {
		backoff = syncBackoff
	}
	q := &syncQueue{dir: SyncCache(cache), lease: lease, backoff: backoff, wake: make(chan struct{}, 1)}
	if err := os.MkdirAll(q.dir, 0o700); err != nil {
		return nil, err
	}
	// Credentials and fetches a crash left behind.
	for _, pattern := range []string{"ssh-*", "fetch-*"} {
		stale, _ := filepath.Glob(filepath.Join(q.dir, pattern))
		for _, dir := range stale {
			_ = os.RemoveAll(dir)
		}
	}
	return q, nil
}

// syncBackoff is the wait before a push's nth retry: doubling from 5 s up to 15 minutes.
func syncBackoff(n int) time.Duration { return min(5*time.Second<<min(n, 8), 15*time.Minute) }

func same(a, b gitsync.Push) bool { return a.ID == b.ID && a.Commit == b.Commit }

// offer takes job, or renews the lease of the push held when it is the same.
func (q *syncQueue) offer(job gitsync.Push) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Push != nil && same(q.Push.Job, job) {
		q.Push.asked = time.Now()
		return
	}
	q.Push = &syncPush{Job: job, asked: time.Now()}
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// current is a copy of the push held, or nil; one whose lease ran out is dropped.
func (q *syncQueue) current() *syncPush {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Push == nil || time.Since(q.Push.asked) >= q.lease {
		q.Push = nil
		return nil
	}
	p := *q.Push
	return &p
}

// done records an attempt at p: kept for another one after its backoff, or dropped. A push that replaced p stays.
func (q *syncQueue) done(p *syncPush, again bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case q.Push == nil || !same(q.Push.Job, p.Job):
	case again:
		q.Push.next = time.Now().Add(q.backoff(q.Push.attempts))
		q.Push.attempts++
	default:
		q.Push = nil
	}
}

// validSyncPush checks what a push puts on git's and ssh's command lines.
func validSyncPush(job gitsync.Push) error {
	if job.ID == "" || !syncCommit.MatchString(job.Commit) {
		return fmt.Errorf("job %q, commit %q", job.ID, cut(job.Commit, 100))
	}
	_, _, err := sshHost(job.Repository)
	return err
}

// sshHost is the host and port of an SSH repository: ssh://[user@]host[:port]/path or user@host:path, with an IPv6
// host in brackets. No part may read as an option.
func sshHost(repository string) (host, port string, err error) {
	if strings.HasPrefix(repository, "-") {
		return "", "", errors.New("not an SSH repository")
	}
	if u, perr := url.Parse(repository); perr == nil && u.Scheme != "" {
		host, port = u.Hostname(), cmp.Or(u.Port(), "22")
		if u.Scheme != "ssh" {
			host = ""
		}
	} else if _, rest, ok := strings.Cut(repository, "@"); ok {
		host, _, _ = strings.Cut(rest, ":")
		if inner, after, ok := strings.Cut(strings.TrimPrefix(rest, "["), "]"); strings.HasPrefix(rest, "[") {
			host = "" // an IPv6 address, in brackets
			if ok && strings.HasPrefix(after, ":") {
				host = inner
			}
		}
		port = "22"
	}
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, "/ ") {
		return "", "", errors.New("not an SSH repository")
	}
	return host, port, nil
}

// lockSync takes the lock a push, a fetch and a probe run under, one at a time, and returns its release: outbound
// starts a goroutine per job, and two fetches would otherwise write the inbox's bundle, or the clone, at once.
func (s *Service) lockSync() func() {
	hook := s.syncLocked
	if hook == nil {
		hook = func(string) {}
	}
	hook("wait")
	s.Sync.git.Lock()
	hook("held")
	return func() {
		hook("release")
		s.Sync.git.Unlock()
	}
}

// handleSyncPush queues a push from the bus; the push loop runs it. A push it reads but cannot take comes back as its
// rejected result, for the engine to record rather than ask again.
func (s *Service) handleSyncPush(m bus.Message) *gitsync.Result {
	var job gitsync.Push
	e := bus.Event{Data: &job}
	err := json.Unmarshal(m.Payload, &e)
	readable := err == nil && e.Type == gitsync.PushType
	switch {
	case err != nil:
	case !readable:
		err = fmt.Errorf("type %q", e.Type)
	default:
		err = validSyncPush(job)
	}
	if err == nil {
		s.Sync.offer(job)
		return nil
	}
	s.Log.Error("settings repository push unreadable; skipped", "error", err) // never the payload: it holds the deploy key
	if !readable || job.ID == "" {
		return nil // not a push this outbound reads: one from a newer engine is no rejection
	}
	return &gitsync.Result{ID: job.ID, Commit: cut(job.Commit, 100), State: gitsync.StateRejected, Error: msg.Wrap(syncPushInvalid, err)}
}

// syncLoop runs the waiting push, one at a time, and reports each attempt. An unreachable remote is tried again with
// a backoff up to 15 minutes while the push's lease holds; a result the bus did not take is pushed and reported again.
func (s *Service) syncLoop(ctx context.Context, c *bus.Client) {
	for {
		wait := time.Hour
		if p := s.Sync.current(); p != nil {
			if !time.Now().Before(p.next) {
				s.syncOnce(ctx, c, p)
				if ctx.Err() != nil {
					return // the push stays, for the next session
				}
				continue
			}
			// Woken when the lease ends too, so the job, deploy key included, leaves memory then.
			wait = min(time.Until(p.next), time.Until(p.asked.Add(s.Sync.lease)))
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-s.Sync.wake:
		case <-t.C:
		}
		t.Stop()
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Service) syncOnce(ctx context.Context, c *bus.Client, p *syncPush) {
	r := s.push(ctx, p.Job)
	if ctx.Err() != nil {
		return
	}
	if r.State == gitsync.StatePushed {
		s.Log.Info("settings repository pushed", "commit", r.Commit)
	} else {
		s.Log.Warn("settings repository not pushed", "commit", r.Commit, "state", r.State, "error", r.Error)
	}
	err := s.publishSync(ctx, c, gitsync.ResultTopic, gitsync.ResultType, r)
	if err != nil {
		s.Log.Warn("settings repository result not published; the push runs again", "error", err)
	}
	s.Sync.done(p, r.State == gitsync.StateUnreachable || err != nil)
}

// publishSync publishes a result, never durable, as the job was not.
func (s *Service) publishSync(ctx context.Context, c *bus.Client, topic, typ string, data any) error {
	ctx, cancel := context.WithTimeout(ctx, publishTimeout)
	defer cancel()
	payload, err := bus.NewEvent(typ, User, data)
	if err == nil {
		err = c.Publish(ctx, topic, payload, false)
	}
	return err
}

// push fetches the commit from the local repository into the cache clone, then pushes it to the remote's branch,
// fast-forward only.
func (s *Service) push(ctx context.Context, job gitsync.Push) gitsync.Result {
	defer s.lockSync()()
	r := gitsync.Result{ID: job.ID, Commit: job.Commit, State: gitsync.StatePushed}
	clone := filepath.Join(s.Sync.dir, "repo")
	var out string
	err := s.fetchLocal(ctx, clone, job.Commit)
	if err == nil {
		out, err = s.remoteGit(ctx, job.Remote, "-C", clone, "push", "--porcelain", job.Repository, job.Commit+":"+syncBranch)
	}
	why, refused := refusal(out, job.Commit)
	switch {
	case err == nil:
	case refused:
		r.State, r.Error = gitsync.StateRejected, msg.Wrap(syncPushRejected, errors.New(why))
		r.Behind = strings.HasPrefix(why, "[rejected]") // git's own refusal: non-fast-forward, fetch first, stale info
	default:
		r.State, r.Error = gitsync.StateUnreachable, msg.Wrap(syncPushFailed, err)
	}
	return r
}

// refusal is why the remote refused the ref in push's porcelain output, and whether it is a refusal to keep. A remote
// failure, or a refusal whose reason names a known passing cause, is retried; any other refusal stands, as servers
// word their rules too many ways to list.
func refusal(out, commit string) (string, bool) {
	for line := range strings.Lines(out) {
		if !strings.HasPrefix(line, "!") {
			continue
		}
		_, why, _ := strings.Cut(strings.TrimSpace(line), "\t"+commit+":"+syncBranch+"\t")
		why = cmp.Or(why, strings.TrimSpace(line))
		lower := strings.ToLower(why)
		passing := strings.HasPrefix(why, "[remote failure]") || (strings.HasPrefix(why, "[remote rejected]") && slices.ContainsFunc(
			[]string{"unpacker error", "failed to lock", "failed to update ref", "failed to write", "internal server error", "timed out", "try again"},
			func(cause string) bool { return strings.Contains(lower, cause) }))
		return cut(why, 300), !passing // a result stays within the bus's payload limit
	}
	return "", false
}

// fetchLocal brings commit from the local repository into the clone, made first when it is missing. A clone that
// fails is removed, so the next attempt rebuilds it.
func (s *Service) fetchLocal(ctx context.Context, clone, commit string) error {
	_, err := os.Stat(filepath.Join(clone, "HEAD"))
	if err != nil {
		if err = os.RemoveAll(clone); err == nil {
			_, err = s.git(ctx, nil, false, "init", "-q", "--bare", clone)
		}
	}
	local := cmp.Or(s.syncLocal, gitsync.LocalRepository)
	if err == nil {
		// The local repository is the engine's: upload-pack runs in it with only what --upload-pack passes, so its
		// ownership is accepted there.
		_, err = s.git(ctx, nil, true, "-C", clone, "fetch", "-q", "--no-tags",
			"--upload-pack=git -c "+shellQuote("safe.directory="+filepath.Join(local, ".git"))+" upload-pack", local, "+"+syncBranch+":"+syncBranch)
	}
	if err == nil {
		_, err = s.git(ctx, nil, false, "-C", clone, "cat-file", "-e", commit+"^{commit}")
	}
	if err != nil {
		_ = os.RemoveAll(clone)
	}
	return err
}

// handleSyncProbe answers a probe: the remote's ed25519 host key, and, once one is pinned, whether the repository
// has no main branch. The pin, not the key just learned, guards the listing.
func (s *Service) handleSyncProbe(ctx context.Context, c *bus.Client, m bus.Message) {
	var job gitsync.Probe
	e := bus.Event{Data: &job}
	err := json.Unmarshal(m.Payload, &e)
	host, port := "", ""
	switch {
	case err != nil:
	case e.Type != gitsync.ProbeType || job.ID == "":
		err = fmt.Errorf("type %q, probe %q", e.Type, job.ID)
	default:
		host, port, err = sshHost(job.Repository)
	}
	if err != nil {
		s.Log.Error("settings repository probe unreadable; skipped", "error", err) // never the payload: it holds the deploy key
		return
	}
	r := gitsync.ProbeResult{ID: job.ID}
	unlock := s.lockSync()
	r.HostKey, err = s.hostKey(ctx, host, port)
	if err == nil && job.HostKey != "" {
		var out string
		out, err = s.remoteGit(ctx, job.Remote, probeArgs(job.Repository)...)
		if err == nil {
			// ls-remote matches a pattern at any slash: refs/heads/x/refs/heads/main is not main.
			empty := !slices.ContainsFunc(strings.Split(out, "\n"), func(line string) bool {
				_, ref, _ := strings.Cut(line, "\t")
				return ref == syncBranch
			})
			r.Empty = &empty
		}
	}
	unlock()
	if err != nil {
		r.Error = msg.Keep(syncProbeFailed, err)
		s.Log.Warn("settings repository probe failed", "error", err)
	}
	if ctx.Err() != nil {
		return
	}
	if err := s.publishSync(ctx, c, gitsync.ProbeResultTopic, gitsync.ProbeResultType, r); err != nil {
		s.Log.Warn("settings repository probe result not published", "error", err)
	}
}

// probeArgs lists the remote's sync branch only: a remote without it is empty, to pushes and a restore's fetch
// alike, and its other refs, however many, are not read.
func probeArgs(repository string) []string {
	return []string{"ls-remote", "--heads", "--", repository, syncBranch}
}

// handleSyncFetch answers a fetch, a restore's or a pull: it fetches the remote's main branch, verifies its head for
// the node, and leaves a bundle of it in the inbox.
func (s *Service) handleSyncFetch(ctx context.Context, c *bus.Client, m bus.Message) {
	var job gitsync.Fetch
	e := bus.Event{Data: &job}
	err := json.Unmarshal(m.Payload, &e)
	if err == nil && (e.Type != gitsync.FetchType || job.ID == "") {
		err = fmt.Errorf("type %q, fetch %q", e.Type, job.ID)
	}
	if err != nil {
		s.Log.Error("settings repository fetch unreadable; skipped", "error", err) // never the payload: it holds the deploy key
		return
	}
	r := s.fetchSync(ctx, job)
	if ctx.Err() != nil {
		return
	}
	if r.Error != nil {
		s.Log.Warn("settings repository fetch failed", "head", r.Head, "error", r.Error)
	} else {
		s.Log.Info("settings repository fetched", "pull", job.Root != "", "head", r.Head, "principal", r.Principal)
	}
	if err := s.publishSync(ctx, c, gitsync.FetchResultTopic, gitsync.FetchResultType, r); err != nil {
		s.Log.Warn("settings repository fetch result not published", "error", err)
	}
}

// validSyncFetch checks what a fetch puts on git's and ssh's command lines and in allowed_signers.
func validSyncFetch(job gitsync.Fetch) error {
	if _, _, err := sshHost(job.Repository); err != nil {
		return err
	}
	if job.HostKey == "" {
		return errors.New("no pinned host key")
	}
	if !gitsync.ValidNode(job.Node) {
		return fmt.Errorf("node %q", cut(job.Node, 100))
	}
	// Each line as ParseSigner writes it: nothing else reaches allowed_signers.
	if parsed, bad := gitsync.ParseSigners(job.AllowedSigners); bad > 0 || !slices.Equal(parsed, job.AllowedSigners) {
		return errors.New("allowed signers")
	}
	for _, commit := range []string{job.Root, job.Since, job.Head} {
		if commit != "" && !syncCommit.MatchString(commit) {
			return fmt.Errorf("commit %q", cut(commit, 100))
		}
	}
	if job.Root == "" && job.Since+job.Head != "" {
		return errors.New("a pull without the local root commit")
	}
	if job.Root != "" && job.Join {
		return errors.New("a pull is no join")
	}
	return nil
}

// fetchSync clones the remote's main branch into a scratch directory, verifies its head, and writes a bundle of its
// history to the inbox, mode 0640 for the engine's group. A pull is pull's.
func (s *Service) fetchSync(ctx context.Context, job gitsync.Fetch) gitsync.FetchResult {
	defer s.lockSync()()
	r := gitsync.FetchResult{ID: job.ID}
	if err := validSyncFetch(job); err != nil {
		r.Error = msg.Wrap(syncFetchInvalid, err)
		return r
	}
	if job.Root != "" {
		return s.pull(ctx, job)
	}
	dir, err := os.MkdirTemp(s.Sync.dir, "fetch-")
	if err != nil {
		r.Error = msg.Wrap(syncFetchFailed, err)
		return r
	}
	defer os.RemoveAll(dir)
	clone, signers := filepath.Join(dir, "repo.git"), filepath.Join(dir, "allowed_signers")
	git := func(args ...string) (string, error) {
		return s.git(ctx, nil, false, append([]string{"-C", clone}, args...)...)
	}
	// The branch sync pushes to, not the one the remote's HEAD names: master on a plain git init --bare.
	branch := strings.TrimPrefix(syncBranch, "refs/heads/")
	err = os.WriteFile(signers, []byte(strings.Join(job.AllowedSigners, "\n")+"\n"), 0o600)
	if err == nil {
		_, err = s.remoteGit(ctx, job.Remote, "clone", "-q", "--bare", "--single-branch", "--branch", branch, "--no-tags", "--", job.Repository, clone)
	}
	switch {
	// git's message under LC_ALL=C: "fatal: Remote branch main not found", after, when the remote holds other
	// branches, "warning: Could not find remote branch main to clone.", the line run keeps.
	case err != nil && strings.Contains(strings.ToLower(err.Error()), "remote branch "+branch+" "):
		r.Error = msg.New(syncFetchEmpty)
		return r
	case err != nil:
		r.Error = msg.Wrap(syncFetchFailed, err)
		return r
	}
	head, err := git("rev-parse", "-q", "--verify", "HEAD^{commit}")
	if err != nil {
		r.Error = msg.New(syncFetchEmpty)
		return r
	}
	head = strings.TrimSpace(head)
	v, err := gitsync.Verify(git, head, job.Node, signers, job.Join)
	var described string
	if err == nil {
		described, err = git("log", "-1", "--format=%s%x00%(trailers:key="+gitsync.Trailer+",valueonly=true)", head)
	}
	if err == nil {
		_, err = git("update-ref", gitsync.BundleRef, head)
	}
	if err == nil {
		err = s.writeBundle(git, gitsync.InboxBundle, "")
	}
	if err != nil {
		r.Error = msg.Keep(syncFetchFailed, err)
		return r
	}
	subject, version, _ := strings.Cut(described, "\x00")
	r.Head, r.Principal, r.Date, r.Subject = head, v.Principal, v.Date, cut(subject, gitsync.SubjectMax)
	if _, err := strconv.ParseInt(strings.TrimSpace(version), 10, 64); err == nil {
		r.Version = strings.TrimSpace(version) // another node's, an administrator's commit names none
	}
	return r
}

// pull fetches the remote's main branch into the clone pushes use, under refs/remotes/origin/main and never into
// the main that pushes take from the local repository, then verifies its head as gitsync.Pulled does and writes its
// bundle to the inbox as gitsync.PullBundle: since..head with job.Since, the head's whole history without. A missing
// clone is made first, so its fetch is a full clone. A head equal to job.Since has no bundle: git refuses an empty
// one. A head the verification refuses comes back with its refusal, for the engine to record.
func (s *Service) pull(ctx context.Context, job gitsync.Fetch) gitsync.FetchResult {
	r := gitsync.FetchResult{ID: job.ID}
	clone, tracking := filepath.Join(s.Sync.dir, "repo"), "refs/remotes/origin/main"
	git := func(args ...string) (string, error) {
		return s.git(ctx, nil, false, append([]string{"-C", clone}, args...)...)
	}
	dir, err := os.MkdirTemp(s.Sync.dir, "fetch-")
	if err != nil {
		r.Error = msg.Wrap(syncFetchFailed, err)
		return r
	}
	defer os.RemoveAll(dir)
	signers := filepath.Join(dir, "allowed_signers")
	err = os.WriteFile(signers, []byte(strings.Join(job.AllowedSigners, "\n")+"\n"), 0o600)
	if err == nil {
		if _, statErr := os.Stat(filepath.Join(clone, "HEAD")); statErr != nil { // no clone yet: the fetch is a full clone
			if err = os.RemoveAll(clone); err == nil {
				_, err = s.git(ctx, nil, false, "init", "-q", "--bare", clone)
			}
		}
	}
	if err == nil {
		_, err = s.remoteGit(ctx, job.Remote, "-C", clone, "fetch", "-q", "--no-tags", "--no-write-fetch-head", "--", job.Repository, "+"+syncBranch+":"+tracking)
	}
	switch {
	// git's message under LC_ALL=C: "fatal: couldn't find remote ref refs/heads/main".
	case err != nil && strings.Contains(err.Error(), "couldn't find remote ref "+syncBranch):
		r.Error = msg.New(syncFetchEmpty)
		return r
	case err != nil:
		r.Error = msg.Wrap(syncFetchFailed, err)
		return r
	}
	head, err := git("rev-parse", "-q", "--verify", tracking+"^{commit}")
	if err != nil {
		r.Error = msg.Wrap(syncFetchFailed, err)
		return r
	}
	head = strings.TrimSpace(head)
	switch {
	case job.Head != "" && head != job.Head:
		r.Error = msg.New(syncFetchMoved).With(map[string]any{"commit": head[:12]})
		return r
	case head == job.Since:
		r.Head = head
		return r
	}
	v, err := gitsync.Pulled(git, job.Root, job.Since, head, job.Node, signers)
	if refusal, ok := gitsync.Refused(err); ok {
		r.Head, r.Error = head, refusal
		return r
	}
	if err == nil {
		_, err = git("update-ref", gitsync.BundleRef, head)
	}
	if err == nil {
		err = s.writeBundle(git, gitsync.PullBundle, job.Since)
	}
	if err != nil {
		r.Error = msg.Keep(syncFetchFailed, err)
		return r
	}
	r.Head, r.Principal, r.Date = head, v.Principal, v.Date
	return r
}

// writeBundle writes the bundle of gitsync.BundleRef to the inbox as name, replacing the last one whole: the commits
// after since, or with since "" the whole history.
func (s *Service) writeBundle(git func(args ...string) (string, error), name, since string) error {
	inbox := cmp.Or(s.syncInbox, gitsync.Inbox)
	f, err := os.CreateTemp(inbox, ".fetch-*.bundle")
	if err != nil {
		return err
	}
	tmp := f.Name()
	f.Close()
	defer os.Remove(tmp)
	args := []string{"bundle", "create", "-q", tmp, gitsync.BundleRef}
	if since != "" {
		args = append(args, "^"+since)
	}
	if _, err = git(args...); err != nil {
		return err
	}
	info, err := os.Stat(tmp)
	switch {
	case err != nil:
		return err
	case info.Size() > gitsync.BundleMax:
		return fmt.Errorf("the repository's history is larger than %d bytes", gitsync.BundleMax)
	}
	if err = os.Chmod(tmp, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(inbox, name))
}

// hostKey is the remote's ed25519 host key, an authorized_keys line. ssh-keyscan fails the same way when the remote
// does not answer and when it offers no such key, so both are one message.
func (s *Service) hostKey(ctx context.Context, host, port string) (string, error) {
	out, err := s.run(ctx, nil, "ssh-keyscan", keyscanArgs(host, port))
	if err != nil {
		s.Log.Warn("ssh-keyscan failed", "error", err)
	}
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) < 3 || strings.HasPrefix(fields[0], "#") || fields[1] != ssh.KeyAlgoED25519 {
			continue
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fields[1] + " " + fields[2]))
		if err == nil {
			return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), nil
		}
	}
	return "", msg.New(syncNoHostKey).With(map[string]any{"address": net.JoinHostPort(host, port)})
}

// remoteGit runs git with GIT_SSH_COMMAND set to reach the remote: the deploy key and the pinned host key, written
// 0600 for the run only.
func (s *Service) remoteGit(ctx context.Context, remote gitsync.Remote, args ...string) (string, error) {
	dir, err := os.MkdirTemp(s.Sync.dir, "ssh-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	key, hosts := filepath.Join(dir, "deploy"), filepath.Join(dir, "known_hosts")
	err = os.WriteFile(key, []byte(strings.TrimSpace(string(remote.DeployKey.SecretValue))+"\n"), 0o600)
	if err == nil {
		// Any host: the file serves this one remote, and the pin is its key, not its name.
		err = os.WriteFile(hosts, []byte("* "+strings.TrimSpace(remote.HostKey)+"\n"), 0o600)
	}
	if err != nil {
		return "", err
	}
	return s.git(ctx, []string{"GIT_SSH_COMMAND=" + sshCommand(key, hosts)}, false, args...)
}

// sshCommand is GIT_SSH_COMMAND, which git runs through sh. Its paths are under the cache directory, which ssh reads
// too: Run refuses one holding anything ssh or sh would parse.
func sshCommand(key, knownHosts string) string {
	return "ssh -F /dev/null -i " + shellQuote(key) + " -o IdentitiesOnly=yes -o " + shellQuote("UserKnownHostsFile="+knownHosts) +
		" -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes" +
		" -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4"
}

// shellQuote is s as one word for sh.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func keyscanArgs(host, port string) []string {
	return []string{"-T", "10", "-t", "ed25519", "-p", port, "--", host}
}

// git runs git: no hooks, objects checked, no submodules, and the file protocol only when local, for the fetch from
// the local repository.
func (s *Service) git(ctx context.Context, env []string, local bool, args ...string) (string, error) {
	file := "never"
	if local {
		file = "always"
	}
	return s.run(ctx, env, "git", append([]string{"-c", "core.hooksPath=/dev/null", "-c", "transfer.fsckObjects=true",
		"-c", "protocol.file.allow=" + file, "-c", "submodule.recurse=false"}, args...))
}

// run runs name in the sync cache with HOME in the cache directory, no repository found above it, no system
// configuration and no prompt. Its output comes back with
// its error too.
func (s *Service) run(ctx context.Context, env []string, name string, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, syncGitTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = cmp.Or(s.syncWaitDelay, 10*time.Second)
	cmd.Dir = s.Sync.dir
	// The ceiling is the cache, a proper ancestor of every place git starts in: ls-remote, which takes no -C, never
	// reads a repository around the cache, nor its url.*.insteadOf.
	cmd.Env = append([]string{"HOME=" + s.CacheDir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CEILING_DIRECTORIES=" + s.CacheDir,
		"GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
		"PATH=" + cmp.Or(os.Getenv("PATH"), "/usr/bin:/bin")}, env...)
	stdout, stderr := capped{max: syncOutputMax}, capped{max: syncOutputMax}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// Why is git's first line, or, when ssh failed, ssh's last, just before git's advice.
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		why := lines[0]
		if i := slices.Index(lines, "fatal: Could not read from remote repository."); i > 0 {
			why = lines[i-1]
		}
		return stdout.String(), fmt.Errorf("%s: %w: %s", name, err, cut(strings.TrimSpace(why), 300))
	}
	if stdout.over {
		// Fail closed: a list cut short would go unchecked past its cut.
		return stdout.String(), fmt.Errorf("%s: output larger than %d bytes", name, syncOutputMax)
	}
	return stdout.String(), nil
}

// capped keeps the first max bytes written to it and drops the rest, noting it dropped some. It embeds no
// bytes.Buffer, whose ReadFrom io.Copy would use instead of Write.
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	c.buf.Write(p[:min(len(p), max(room, 0))])
	c.over = c.over || len(p) > room
	return len(p), nil
}

func (c *capped) String() string { return c.buf.String() }
