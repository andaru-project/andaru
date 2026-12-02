package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
)

// Message keys of the settings repository: its commit messages, as logs read them, and its notifications.
const (
	syncCommitActor              msg.Key = "sync.commitActor"
	syncCommitFailed             msg.Key = "sync.commitFailed"
	syncCommitMessage            msg.Key = "sync.commitMessage"
	syncCommitUsers              msg.Key = "sync.commitUsers"
	syncCommitVersion            msg.Key = "sync.commitVersion"
	noticeSyncRejectedDetail     msg.Key = "notify.sync.rejected.detail"
	noticeSyncRejectedSubject    msg.Key = "notify.sync.rejected.subject"
	noticeSyncUnreachableDetail  msg.Key = "notify.sync.unreachable.detail"
	noticeSyncUnreachableSubject msg.Key = "notify.sync.unreachable.subject"
)

const (
	syncSource = "sync"
	syncPage   = "/system/backups"
	// syncPushEvery is how often a push without its result is asked for again.
	syncPushEvery = time.Minute
	// syncIdle is how long the loop sleeps with nothing to push; saves and identity changes nudge it.
	syncIdle    = time.Hour
	syncTrailer = "Andaru-Saved-Version"
	// The users documents of the shared folder (config.SplitForSync leaves them to its caller).
	syncUsersPath       = "shared/users.json"
	syncCredentialsPath = "shared/user-credentials.json"
)

var (
	errSyncEnabled          = errors.New("settings sync is enabled")
	errSyncSettingsRequired = errors.New("no repository URL and node name")
)

// gitCommit is an object name as git prints it: SHA-1 or SHA-256.
var gitCommit = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// syncSettings are <stateDir>/sync/settings.json.
type syncSettings struct {
	Enabled       bool   `json:"enabled"`
	RepositoryURL string `json:"repositoryUrl,omitempty"`
	// HostKey is the remote's pinned ed25519 host key, an authorized_keys line.
	HostKey          string         `json:"hostKey,omitempty"`
	NodeName         string         `json:"nodeName,omitempty"`
	IdentityExported bool           `json:"identityExported"`
	LastPush         *syncPushState `json:"lastPush,omitempty"`
}

// syncPushState is the last push result outbound reported.
type syncPushState struct {
	Commit string     `json:"commit"`
	State  string     `json:"state"`
	Error  *msg.Error `json:"error,omitempty"`
	At     time.Time  `json:"at"`
}

// syncProbeState is the last probe this engine asked for, and its answer once it came.
type syncProbeState struct {
	ID          string     `json:"id"`
	Pending     bool       `json:"pending"`
	HostKey     string     `json:"hostKey,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	Empty       *bool      `json:"empty,omitempty"`
	Error       *msg.Error `json:"error,omitempty"`
	At          time.Time  `json:"at"`
}

// syncIdentities is what the settings repository reads of the identity store.
type syncIdentities interface {
	ExportBackup(context.Context, bool) (identity.BackupDocuments, error)
	GetAccount(context.Context, string) (identity.Account, error)
	GetToken(context.Context, string) (identity.Token, error)
}

// syncCoordinator keeps the settings repository: it commits each saved version, signed, to the local repository, and
// asks andaru-outbound to push it.
type syncCoordinator struct {
	// mu holds the state directory, the local repository and the fields below.
	mu         sync.Mutex
	dir        string // <stateDir>/sync
	repo       string
	store      *config.Store
	identities syncIdentities
	publish    func(topic string, payload []byte, durable bool) error
	now        func() time.Time
	log        *slog.Logger
	poke       chan struct{}
	probe      *syncProbeState
	// commitErr is why the last run did not commit, until one does.
	commitErr *msg.Error
	// told is each notification as this run last published it, by key.
	told map[string]bool
}

func newSyncCoordinator(stateDir string, store *config.Store, identities syncIdentities, publish func(string, []byte, bool) error) *syncCoordinator {
	return &syncCoordinator{dir: filepath.Join(stateDir, "sync"), repo: gitsync.LocalRepository, store: store, identities: identities,
		publish: publish, now: time.Now, log: slog.Default().With("component", "sync"), poke: make(chan struct{}, 1), told: map[string]bool{}}
}

// nudge asks for a run soon: a version was saved, the users changed, or a result came.
func (c *syncCoordinator) nudge() {
	select {
	case c.poke <- struct{}{}:
	default:
	}
}

// run commits at start, at each nudge, and asks for a push again while one waits for its result.
func (c *syncCoordinator) run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.poke:
		case <-timer.C:
		}
		timer.Reset(c.cycle(ctx))
	}
}

// cycle commits what is missing and asks for the push of a head no result has reported; it returns when to run again.
func (c *syncCoordinator) cycle(ctx context.Context) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		c.log.Warn("read the sync settings", "error", err)
		return syncIdle
	}
	if !st.Enabled {
		return syncIdle
	}
	if err = c.commitAll(ctx, st); err != nil {
		c.commitErr = msg.Keep(syncCommitFailed, err)
		c.log.Warn("settings not committed to the local repository", "error", err)
	} else {
		c.commitErr = nil
	}
	head := c.head(ctx)
	if head == "" || st.LastPush != nil && c.reported(ctx, head, st.LastPush.Commit) {
		return syncIdle
	}
	remote, err := c.remote(st)
	var payload []byte
	if err == nil {
		payload, err = bus.NewEvent(gitsync.PushType, "engine", gitsync.Push{Remote: remote, Commit: head})
	}
	if err == nil {
		err = c.publish(gitsync.PushTopic, payload, false) // never in the bus's log: it holds the deploy key
	}
	if err != nil {
		c.log.Warn("ask for a push of the settings repository", "commit", head, "error", err)
	}
	return syncPushEvery
}

// reported says a result for commit, or for one after it, came: no push of head is asked for again.
func (c *syncCoordinator) reported(ctx context.Context, head, commit string) bool {
	if head == commit {
		return true
	}
	_, err := c.git(ctx, "", "merge-base", "--is-ancestor", head, commit)
	return err == nil
}

func (c *syncCoordinator) load() (syncSettings, error) {
	var st syncSettings
	data, err := os.ReadFile(filepath.Join(c.dir, "settings.json"))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &st)
	}
	return st, err
}

func (c *syncCoordinator) save(st syncSettings) error {
	data, err := json.Marshal(st)
	if err == nil {
		err = c.ensureDir()
	}
	if err == nil {
		err = writeFileAtomic(filepath.Join(c.dir, "settings.json"), append(data, '\n'), 0o600)
	}
	return err
}

func (c *syncCoordinator) ensureDir() error {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(c.dir, 0o700)
}

// identity is the age identity secret values are encrypted to; nil when none was generated.
func (c *syncCoordinator) identity() (*age.X25519Identity, error) {
	f, err := os.Open(filepath.Join(c.dir, "identity"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ids, err := age.ParseIdentities(f)
	if err != nil {
		return nil, err
	}
	id, ok := ids[0].(*age.X25519Identity)
	if len(ids) != 1 || !ok {
		return nil, errors.New("the sync identity is not one X25519 identity")
	}
	return id, nil
}

// generateIdentity replaces the identity with a new one, which must be exported before sync is enabled.
func (c *syncCoordinator) generateIdentity() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return "", err
	}
	if st.Enabled {
		return "", errSyncEnabled
	}
	id, err := age.GenerateX25519Identity()
	if err == nil {
		err = c.ensureDir()
	}
	if err != nil {
		return "", err
	}
	file := fmt.Sprintf("# public key: %s\n%s\n", id.Recipient(), id)
	if err = writeFileAtomic(filepath.Join(c.dir, "identity"), []byte(file), 0o600); err != nil {
		return "", err
	}
	st.IdentityExported = false
	return id.Recipient().String(), c.save(st)
}

// exportIdentity is the identity file encrypted to passphrase, as an archive is; it counts as exported.
func (c *syncCoordinator) exportIdentity(ctx context.Context, passphrase string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(c.dir, "identity"))
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	sealed, err := backup.Encrypt(ctx, raw, passphrase)
	if err != nil {
		return nil, err
	}
	st.IdentityExported = true
	return sealed, c.save(st)
}

// key is the named ed25519 key (deploy or signing), generated in OpenSSH form when missing; its private half's path.
func (c *syncCoordinator) key(name string) (string, error) {
	p := filepath.Join(c.dir, name)
	if _, err := os.Stat(p); err == nil || !errors.Is(err, os.ErrNotExist) {
		return p, err
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(private, "andaru-sync-"+name)
	if err == nil {
		err = c.ensureDir()
	}
	if err == nil {
		err = writeFileAtomic(p, pem.EncodeToMemory(block), 0o600)
	}
	return p, err
}

// publicKey is the named key's public half as an authorized_keys line, "" while it does not exist.
func (c *syncCoordinator) publicKey(name string) string {
	raw, err := os.ReadFile(filepath.Join(c.dir, name))
	if err != nil {
		return ""
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// remote is how outbound reaches the repository.
func (c *syncCoordinator) remote(st syncSettings) (gitsync.Remote, error) {
	deploy, err := os.ReadFile(filepath.Join(c.dir, "deploy"))
	return gitsync.Remote{Repository: st.RepositoryURL, HostKey: st.HostKey, DeployKey: string(deploy)}, err
}

// git runs the system git on the local repository, with its HOME in the sync state directory, no system
// configuration and no hooks; node is the author and committer. It never reaches the network.
func (c *syncCoordinator) git(ctx context.Context, stdin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.hooksPath=/dev/null", "-C", c.repo}, args...)...)
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/bin:/bin"
	}
	cmd.Env = []string{"HOME=" + c.dir, "GIT_CONFIG_NOSYSTEM=1", "PATH=" + path, "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// head is the local repository's HEAD commit, "" before the first.
func (c *syncCoordinator) head(ctx context.Context) string {
	if _, err := os.Stat(filepath.Join(c.repo, ".git")); err != nil {
		return ""
	}
	out, err := c.git(ctx, "", "rev-parse", "-q", "--verify", "HEAD^{commit}")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// headVersion is the saved version HEAD's trailer names; false before the first commit.
func (c *syncCoordinator) headVersion(ctx context.Context) (int64, bool, error) {
	if c.head(ctx) == "" {
		return 0, false, nil
	}
	out, err := c.git(ctx, "", "log", "-1", "--format=%(trailers:key="+syncTrailer+",valueonly=true)")
	if err != nil {
		return 0, false, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("HEAD has no %s trailer: %w", syncTrailer, err)
	}
	return n, true, nil
}

// headTree is HEAD's shared folder and node's.
func (c *syncCoordinator) headTree(ctx context.Context, node string) (config.SyncTree, error) {
	tree := config.SyncTree{}
	if c.head(ctx) == "" {
		return tree, nil
	}
	out, err := c.git(ctx, "", "ls-tree", "-r", "-z", "--name-only", "HEAD", "--", "shared", "nodes/"+node)
	if err != nil {
		return nil, err
	}
	for _, p := range strings.Split(strings.TrimSuffix(out, "\x00"), "\x00") {
		if p == "" {
			continue
		}
		blob, err := c.git(ctx, "", "cat-file", "blob", "HEAD:"+p)
		if err != nil {
			return nil, err
		}
		tree[p] = []byte(blob)
	}
	return tree, nil
}

// initRepository creates the local repository once, readable by andaru-outbound's group despite the engine's umask.
func (c *syncCoordinator) initRepository(ctx context.Context) error {
	if _, err := os.Stat(filepath.Join(c.repo, ".git")); err == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, err := c.git(ctx, "", "init", "-q", "--shared=0640", "-b", "main")
	return err
}

// commitAll commits each saved version after HEAD's, oldest first, then the users of the newest. A repository without
// a commit starts at the saved head.
func (c *syncCoordinator) commitAll(ctx context.Context, st syncSettings) error {
	id, err := c.identity()
	if err == nil && id == nil {
		err = errors.New("no sync identity")
	}
	if err == nil {
		err = c.initRepository(ctx)
	}
	if err != nil {
		return err
	}
	head, err := c.store.Export(ctx, "", true)
	if err != nil {
		return err
	}
	last, committed, err := c.headVersion(ctx)
	if err != nil {
		return err
	}
	headNumber, err := strconv.ParseInt(string(head.SavedVersion), 10, 64)
	if err != nil {
		return err
	}
	var missed []config.Version
	if committed && last < headNumber {
		if missed, err = c.versionsBetween(ctx, last, head.SavedVersion); err != nil {
			return err
		}
	}
	for _, v := range missed {
		docs, err := c.store.Export(ctx, v, true)
		if err != nil {
			return err
		}
		if err = c.commitVersion(ctx, st.NodeName, id, docs, false, false); err != nil {
			return err
		}
	}
	return c.commitVersion(ctx, st.NodeName, id, head, true, committed && last == headNumber)
}

// versionsBetween are the saved versions after last and before head, oldest first.
func (c *syncCoordinator) versionsBetween(ctx context.Context, last int64, head config.Version) ([]config.Version, error) {
	var out []config.Version
	before := &head
	for before != nil {
		page, err := c.store.History(ctx, before, 100)
		if err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			n, err := strconv.ParseInt(string(item.ID), 10, 64)
			if err != nil {
				return nil, err
			}
			if n <= last {
				slices.Reverse(out)
				return out, nil
			}
			out = append(out, item.ID)
		}
		before = page.NextBefore
	}
	slices.Reverse(out)
	return out, nil
}

// commitVersion writes docs into the work tree and commits them when they change it. The newest version takes the
// identity store's users; an earlier one keeps HEAD's, since users have no history. usersOnly says HEAD already holds
// docs' version, so only the users can have changed.
func (c *syncCoordinator) commitVersion(ctx context.Context, node string, id *age.X25519Identity, docs config.BackupDocuments, newest, usersOnly bool) error {
	catalog, err := c.store.AddonCatalogAt(ctx, docs.SavedVersion)
	if err != nil {
		return err
	}
	tree, err := config.SplitForSync(docs, catalog, node)
	if err != nil {
		return err
	}
	previous, err := c.headTree(ctx, node)
	if err != nil {
		return err
	}
	var users identity.RestoreDocuments
	switch {
	case newest:
		exported, err := c.identities.ExportBackup(ctx, true)
		if err != nil {
			return err
		}
		if users, err = identity.SyncDocuments(exported); err != nil {
			return err
		}
	case previous[syncUsersPath] != nil:
		plain, err := config.DecryptSecrets(previous, id)
		if err != nil {
			return err
		}
		users.Users, users.UserCredentials = plain[syncUsersPath], plain[syncCredentialsPath]
	}
	if users.Users != nil {
		tree[syncUsersPath], tree[syncCredentialsPath] = users.Users, users.UserCredentials
	}
	if tree, err = config.EncryptSecrets(tree, id, previous); err != nil {
		return err
	}
	folders := []string{"shared", "nodes/" + node}
	for _, folder := range folders {
		if err = os.RemoveAll(filepath.Join(c.repo, folder)); err != nil {
			return err
		}
	}
	for p, data := range tree {
		file := filepath.Join(c.repo, filepath.FromSlash(p))
		if err = os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			return err
		}
		if err = os.WriteFile(file, data, 0o640); err != nil {
			return err
		}
	}
	if _, err = c.git(ctx, "", append([]string{"add", "-A", "--"}, folders...)...); err != nil {
		return err
	}
	status, err := c.git(ctx, "", append([]string{"status", "--porcelain", "--"}, folders...)...)
	if err != nil || status == "" {
		return err
	}
	signing, err := c.key("signing")
	if err != nil {
		return err
	}
	_, err = c.git(ctx, c.message(ctx, docs.SavedVersion, usersOnly),
		"-c", "user.name=Andaru", "-c", "user.email="+node, "-c", "gpg.format=ssh", "-c", "user.signingKey="+signing,
		"commit", "-q", "-S", "--no-verify", "-F", "-")
	return err
}

// message is a commit's message: what the version changed, who saved it, and the trailer naming it. It is English,
// as the engine's messages are for logs.
func (c *syncCoordinator) message(ctx context.Context, v config.Version, usersOnly bool) string {
	trailer := "\n\n" + syncTrailer + ": " + string(v) + "\n"
	if usersOnly {
		return msg.New(syncCommitUsers).Error() + trailer
	}
	view, err := c.store.Version(ctx, v)
	if err != nil {
		c.log.Warn("read a saved version's changes for its commit", "version", v, "error", err)
		return msg.New(syncCommitVersion).With(map[string]any{"version": string(v)}).Error() + trailer
	}
	subject := msg.New(syncCommitVersion).With(map[string]any{"version": string(v)})
	var body strings.Builder
	for i, change := range view.Changes {
		name := change.Collection
		if change.ID != change.Collection {
			name += "/" + change.ID
		}
		if i == 0 {
			subject = msg.New(syncCommitMessage).With(map[string]any{"count": len(view.Changes), "object": name})
		}
		mark := "M"
		if change.Created {
			mark = "A"
		} else if change.Deleted {
			mark = "D"
		}
		body.WriteString(mark + " " + name + "\n")
	}
	actor := msg.New(syncCommitActor).With(map[string]any{"actor": c.login(ctx, view.Actor)}).Error()
	return subject.Error() + "\n\n" + body.String() + "\n" + actor + trailer
}

// login is the login of the account behind an actor label, or the label when there is none.
func (c *syncCoordinator) login(ctx context.Context, label string) string {
	if label == "system.root" {
		return "root"
	}
	accountID, isAccount := strings.CutPrefix(label, "account:")
	if selector, isToken := strings.CutPrefix(label, "token:"); isToken {
		token, err := c.identities.GetToken(ctx, selector)
		accountID, isAccount = token.AccountID, err == nil
	}
	if !isAccount {
		return label
	}
	account, err := c.identities.GetAccount(ctx, accountID)
	if err != nil {
		return label
	}
	return account.Login
}

// onResult records a push result for a commit of the local repository, and raises or clears its notifications.
func (c *syncCoordinator) onResult(_ string, payload []byte) {
	var r gitsync.Result
	if e := (bus.Event{Data: &r}); json.Unmarshal(payload, &e) != nil || e.Type != gitsync.ResultType || !gitCommit.MatchString(r.Commit) ||
		!slices.Contains([]string{gitsync.StatePushed, gitsync.StateUnreachable, gitsync.StateRejected}, r.State) {
		c.log.Warn("settings repository push result dropped: not a result")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.git(ctx, "", "cat-file", "-e", r.Commit+"^{commit}"); err != nil {
		return // not this repository's
	}
	st, err := c.load()
	if err != nil {
		c.log.Warn("read the sync settings", "error", err)
		return
	}
	st.LastPush = &syncPushState{Commit: r.Commit, State: r.State, Error: r.Error, At: c.now().UTC()}
	if err = c.save(st); err != nil {
		c.log.Warn("record the settings repository push result", "error", err)
	}
	switch r.State {
	case gitsync.StatePushed:
		c.tell(gitsync.StateUnreachable, false, nil)
		c.tell(gitsync.StateRejected, false, nil)
	case gitsync.StateUnreachable:
		c.tell(gitsync.StateUnreachable, true, r.Error)
	case gitsync.StateRejected:
		c.tell(gitsync.StateUnreachable, false, nil)
		c.tell(gitsync.StateRejected, true, r.Error)
	}
	c.nudge()
}

// tell raises the notification of a push state, unreachable or rejected, with reason when outbound gave one, or
// clears it, unless this run already cleared it.
func (c *syncCoordinator) tell(state string, raise bool, reason *msg.Error) {
	key := "sync/" + state
	if was, ok := c.told[key]; ok && !was && !raise {
		return
	}
	r := notify.Raise{Key: key}
	if raise {
		r.Severity, r.Link, r.Requires = notify.Warning, syncPage, string(authz.BackupsCreate)
		r.Subject, r.Detail = msg.New(noticeSyncUnreachableSubject), msg.New(noticeSyncUnreachableDetail)
		if state == gitsync.StateRejected {
			r.Subject, r.Detail = msg.New(noticeSyncRejectedSubject), msg.New(noticeSyncRejectedDetail)
		}
		if reason != nil {
			r.Lines = []*msg.Error{notify.Clip(reason)}
		}
	}
	topic, payload, err := notify.Event(syncSource, r)
	if err == nil {
		err = c.publish(topic, payload, true)
	}
	if err != nil {
		c.log.Warn("settings repository notification not published", "key", key, "error", err)
		delete(c.told, key)
		return
	}
	c.told[key] = raise
}

// askProbe asks outbound for the remote's host key and whether the repository is empty.
func (c *syncCoordinator) askProbe() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return "", err
	}
	if st.RepositoryURL == "" {
		return "", errSyncSettingsRequired
	}
	remote, err := c.remote(st)
	if err != nil {
		return "", err
	}
	probe := gitsync.Probe{Remote: remote, ID: uuid.NewString()}
	payload, err := bus.NewEvent(gitsync.ProbeType, "engine", probe)
	if err == nil {
		err = c.publish(gitsync.ProbeTopic, payload, false) // it holds the deploy key
	}
	if err != nil {
		return "", err
	}
	c.probe = &syncProbeState{ID: probe.ID, Pending: true, At: c.now().UTC()}
	return probe.ID, nil
}

// onProbeResult records the answer to the last probe.
func (c *syncCoordinator) onProbeResult(_ string, payload []byte) {
	var r gitsync.ProbeResult
	if e := (bus.Event{Data: &r}); json.Unmarshal(payload, &e) != nil || e.Type != gitsync.ProbeResultType {
		c.log.Warn("settings repository probe result dropped: not a result")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.probe == nil || c.probe.ID != r.ID {
		return
	}
	p := &syncProbeState{ID: r.ID, Empty: r.Empty, Error: r.Error, At: c.now().UTC()}
	if r.HostKey != "" {
		key, err := parseHostKey(r.HostKey)
		if err != nil {
			c.log.Warn("settings repository probe result dropped: not an ed25519 host key")
			return
		}
		p.HostKey, p.Fingerprint = r.HostKey, ssh.FingerprintSHA256(key)
	}
	c.probe = p
}

// parseHostKey reads an ed25519 public key in authorized_keys form.
func parseHostKey(line string) (ssh.PublicKey, error) {
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(rest) != 0 || key.Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("not one ssh-ed25519 public key")
	}
	return key, nil
}
