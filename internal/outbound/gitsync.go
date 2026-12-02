package outbound

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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
)

const (
	// syncBranch is the local repository's branch, and the remote's.
	syncBranch = "refs/heads/main"
	// syncGitTimeout bounds one git or ssh-keyscan run.
	syncGitTimeout = 5 * time.Minute
	// syncPublishTimeout bounds the publish of a result.
	syncPublishTimeout = 15 * time.Second
)

var syncCommit = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// syncPush is the push waiting in <cache>/sync/push.json, deploy key included, 0600 in the 0700 cache: it survives a
// restart, and goes once the push is reported pushed or rejected.
type syncPush struct {
	Job      gitsync.Push `json:"job"`
	Attempts int          `json:"attempts"`
	next     time.Time
}

// syncQueue holds the one push waiting or running. A push with another ID replaces it; the engine asking again for
// the same one changes nothing.
type syncQueue struct {
	mu   sync.Mutex
	dir  string // <cache>/sync
	push *syncPush
	wake chan struct{}
}

func openSyncQueue(cache string) (*syncQueue, error) {
	q := &syncQueue{dir: filepath.Join(cache, "sync"), wake: make(chan struct{}, 1)}
	if err := os.MkdirAll(q.dir, 0o700); err != nil {
		return nil, err
	}
	// Credentials a crash left behind.
	stale, _ := filepath.Glob(filepath.Join(q.dir, "ssh-*"))
	for _, dir := range stale {
		_ = os.RemoveAll(dir)
	}
	data, err := os.ReadFile(q.file())
	if errors.Is(err, fs.ErrNotExist) {
		return q, nil
	}
	if err != nil {
		return nil, err
	}
	var p syncPush
	if json.Unmarshal(data, &p) != nil || validSyncPush(p.Job) != nil {
		return q, os.Remove(q.file()) // a damaged entry cannot be pushed; the engine asks again
	}
	q.push = &p // tried at once
	return q, nil
}

func (q *syncQueue) file() string { return filepath.Join(q.dir, "push.json") }

// offer takes job unless it is the one already held.
func (q *syncQueue) offer(job gitsync.Push) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.push != nil && q.push.Job.ID == job.ID && q.push.Job.Commit == job.Commit {
		return nil
	}
	q.push = &syncPush{Job: job}
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return q.save()
}

// current is the push held and when it is due, or nil.
func (q *syncQueue) current() *syncPush {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.push == nil {
		return nil
	}
	p := *q.push
	return &p
}

// done records an attempt at p: kept for another one after wait, or dropped. A push that replaced p stays.
func (q *syncQueue) done(p *syncPush, again bool, wait func(int) time.Duration) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.push == nil || q.push.Job.ID != p.Job.ID || q.push.Job.Commit != p.Job.Commit {
		return nil
	}
	if again {
		q.push.next = time.Now().Add(wait(q.push.Attempts))
		q.push.Attempts++
		return q.save()
	}
	q.push = nil
	if err := os.Remove(q.file()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(q.dir)
}

func (q *syncQueue) save() error {
	data, err := json.Marshal(q.push)
	if err != nil {
		return err
	}
	return writeFile(q.file(), data)
}

// validSyncPush checks what a push puts on git's and ssh's command lines.
func validSyncPush(job gitsync.Push) error {
	if job.ID == "" || !syncCommit.MatchString(job.Commit) {
		return fmt.Errorf("job %q, commit %q", job.ID, cut(job.Commit, 100))
	}
	_, _, err := sshHost(job.Repository)
	return err
}

// sshHost is the host and port of an SSH repository: ssh://[user@]host[:port]/path or user@host:path, as the engine
// accepts them. No part may read as an option.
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
		port = "22"
	}
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, "/ ") {
		return "", "", errors.New("not an SSH repository")
	}
	return host, port, nil
}

// handleSyncPush queues a push from the bus; the push loop runs it.
func (s *Service) handleSyncPush(m bus.Message) {
	var job gitsync.Push
	e := bus.Event{Data: &job}
	err := json.Unmarshal(m.Payload, &e)
	if err == nil && e.Type != gitsync.PushType {
		err = fmt.Errorf("type %q", e.Type)
	}
	if err == nil {
		err = validSyncPush(job)
	}
	if err != nil {
		s.Log.Error("settings repository push unreadable; skipped", "error", err) // never the payload: it holds the deploy key
		return
	}
	if err := s.syncq.offer(job); err != nil {
		// Kept in memory: the push still runs, and only a restart before it ends loses it; the engine then asks again.
		s.Log.Error("write the waiting settings repository push", "error", err)
	}
}

// syncLoop runs the waiting push, one at a time, and reports each attempt. An unreachable remote is tried again with
// a backoff up to 15 minutes, for as long as it takes; a result the bus did not take is pushed and reported again.
func (s *Service) syncLoop(ctx context.Context, c *bus.Client) {
	for {
		p := s.syncq.current()
		if p == nil || time.Now().Before(p.next) {
			wait := time.Hour
			if p != nil {
				wait = time.Until(p.next)
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
			case <-s.syncq.wake:
			case <-t.C:
			}
			t.Stop()
			if ctx.Err() != nil {
				return
			}
			continue
		}
		r := s.push(ctx, p.Job)
		if ctx.Err() != nil {
			return // the push stays, for the next session
		}
		if r.State == gitsync.StatePushed {
			s.Log.Info("settings repository pushed", "commit", r.Commit)
		} else {
			s.Log.Warn("settings repository not pushed", "commit", r.Commit, "state", r.State, "error", r.Error)
		}
		err := s.publishSync(ctx, gitsync.ResultTopic, gitsync.ResultType, c, r)
		if err != nil {
			s.Log.Warn("settings repository result not published; the push runs again", "error", err)
		}
		if err = s.syncq.done(p, r.State == gitsync.StateUnreachable || err != nil, s.syncBackoff); err != nil {
			s.Log.Error("write the waiting settings repository push", "error", err)
		}
	}
}

// publishSync publishes a result, never durable, as the job was not.
func (s *Service) publishSync(ctx context.Context, topic, typ string, c *bus.Client, data any) error {
	ctx, cancel := context.WithTimeout(ctx, syncPublishTimeout)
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
	r := gitsync.Result{ID: job.ID, Commit: job.Commit, State: gitsync.StateUnreachable}
	clone := filepath.Join(s.syncq.dir, "repo")
	if _, err := os.Stat(filepath.Join(clone, "HEAD")); err != nil {
		// Lost or never made: rebuilt from the local repository.
		if err = os.RemoveAll(clone); err == nil {
			_, err = s.git(ctx, nil, syncGit(false, "init", "-q", "--bare", clone))
		}
		if err != nil {
			r.Error = msg.Wrap(syncPushFailed, err)
			return r
		}
	}
	local := cmp.Or(s.syncLocal, gitsync.LocalRepository)
	// The local repository is the engine's: upload-pack runs in it with only what --upload-pack passes, so its
	// ownership is accepted there.
	_, err := s.git(ctx, nil, syncGit(true, "-C", clone, "fetch", "-q", "--no-tags",
		"--upload-pack=git -c safe.directory="+filepath.Join(local, ".git")+" upload-pack", local, "+"+syncBranch+":"+syncBranch))
	if err == nil {
		_, err = s.git(ctx, nil, syncGit(false, "-C", clone, "cat-file", "-e", job.Commit+"^{commit}"))
	}
	if err != nil {
		r.Error = msg.Wrap(syncPushFailed, err)
		return r
	}
	out, err := s.withRemote(ctx, job.Remote, func(env []string) (string, error) {
		return s.git(ctx, env, syncGit(false, "-C", clone, "push", "--porcelain", job.Repository, job.Commit+":"+syncBranch))
	})
	if err == nil {
		r.State = gitsync.StatePushed
		return r
	}
	for line := range strings.Lines(out) {
		if strings.HasPrefix(line, "!") { // the remote refused the ref: not fast-forward, or a hook declined it
			_, why, _ := strings.Cut(strings.TrimSpace(line), "\t"+job.Commit+":"+syncBranch+"\t")
			r.State, r.Error = gitsync.StateRejected, msg.Wrap(syncPushRejected, errors.New(cmp.Or(why, strings.TrimSpace(line))))
			return r
		}
	}
	r.Error = msg.Wrap(syncPushFailed, err)
	return r
}

// handleSyncProbe answers a probe: the remote's ed25519 host key, and, once one is pinned, whether the repository
// is empty. The pin, not the key just learned, guards the listing.
func (s *Service) handleSyncProbe(ctx context.Context, c *bus.Client, m bus.Message) {
	var job gitsync.Probe
	e := bus.Event{Data: &job}
	err := json.Unmarshal(m.Payload, &e)
	if err == nil && (e.Type != gitsync.ProbeType || job.ID == "") {
		err = fmt.Errorf("type %q, probe %q", e.Type, job.ID)
	}
	host, port := "", ""
	if err == nil {
		host, port, err = sshHost(job.Repository)
	}
	if err != nil {
		s.Log.Error("settings repository probe unreadable; skipped", "error", err) // never the payload: it holds the deploy key
		return
	}
	r := gitsync.ProbeResult{ID: job.ID}
	r.HostKey, err = s.hostKey(ctx, host, port)
	if err == nil && job.HostKey != "" {
		var out string
		out, err = s.withRemote(ctx, job.Remote, func(env []string) (string, error) {
			return s.git(ctx, env, syncGit(false, "ls-remote", job.Repository))
		})
		if err == nil {
			empty := strings.TrimSpace(out) == ""
			r.Empty = &empty
		}
	}
	if err != nil {
		r.Error = msg.Keep(syncProbeFailed, err)
		s.Log.Warn("settings repository probe failed", "error", err)
	}
	if ctx.Err() != nil {
		return
	}
	if err := s.publishSync(ctx, gitsync.ProbeResultTopic, gitsync.ProbeResultType, c, r); err != nil {
		s.Log.Warn("settings repository probe result not published", "error", err)
	}
}

// hostKey is the remote's ed25519 host key, an authorized_keys line.
func (s *Service) hostKey(ctx context.Context, host, port string) (string, error) {
	out, err := s.run(ctx, nil, "ssh-keyscan", keyscanArgs(host, port))
	if err != nil {
		return "", err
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
	return "", msg.New(syncNoHostKey)
}

// withRemote runs f with GIT_SSH_COMMAND set to reach the remote: the deploy key and the pinned host key, written
// 0600 for the run only.
func (s *Service) withRemote(ctx context.Context, remote gitsync.Remote, f func(env []string) (string, error)) (string, error) {
	dir, err := os.MkdirTemp(s.syncq.dir, "ssh-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	key, hosts := filepath.Join(dir, "deploy"), filepath.Join(dir, "known_hosts")
	err = os.WriteFile(key, []byte(strings.TrimSpace(remote.DeployKey)+"\n"), 0o600)
	if err == nil {
		// Any host: the file serves this one remote, and the pin is its key, not its name.
		err = os.WriteFile(hosts, []byte("* "+strings.TrimSpace(remote.HostKey)+"\n"), 0o600)
	}
	if err != nil {
		return "", err
	}
	return f([]string{"GIT_SSH_COMMAND=" + sshCommand(key, hosts)})
}

// syncGit is git's argument list: no hooks, objects checked, no submodules, and the file protocol only for the fetch
// from the local repository.
func syncGit(local bool, args ...string) []string {
	file := "never"
	if local {
		file = "always"
	}
	return append([]string{"-c", "core.hooksPath=/dev/null", "-c", "transfer.fsckObjects=true",
		"-c", "protocol.file.allow=" + file, "-c", "submodule.recurse=false"}, args...)
}

// sshCommand is GIT_SSH_COMMAND. The paths are in the cache directory, which systemd names with no shell character.
func sshCommand(key, knownHosts string) string {
	return "ssh -F /dev/null -i " + key + " -o IdentitiesOnly=yes -o UserKnownHostsFile=" + knownHosts +
		" -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes"
}

func keyscanArgs(host, port string) []string {
	return []string{"-T", "10", "-t", "ed25519", "-p", port, "--", host}
}

func (s *Service) git(ctx context.Context, env, args []string) (string, error) {
	return s.run(ctx, env, "git", args)
}

// run runs name with HOME in the cache directory, no system configuration and no prompt. Its output comes back with
// its error too.
func (s *Service) run(ctx context.Context, env []string, name string, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, syncGitTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = s.syncq.dir
	cmd.Env = append([]string{"HOME=" + s.CacheDir, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
		"PATH=" + cmp.Or(os.Getenv("PATH"), "/usr/bin:/bin")}, env...)
	var stdout, stderr bytes.Buffer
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
	return stdout.String(), nil
}
