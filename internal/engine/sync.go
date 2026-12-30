package engine

import (
	"bytes"
	"cmp"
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
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of the settings repository: its commit messages, as logs read them, and its notifications.
const (
	syncCommitActor              msg.Key = "sync.commitActor"
	syncCommitFailed             msg.Key = "sync.commitFailed"
	syncCommitMessage            msg.Key = "sync.commitMessage"
	syncCommitRestore            msg.Key = "sync.commitRestore"
	syncCommitJoin               msg.Key = "sync.commitJoin"
	syncCommitUsers              msg.Key = "sync.commitUsers"
	syncCommitVersion            msg.Key = "sync.commitVersion"
	syncIdentityInvalid          msg.Key = "sync.identityInvalid"
	syncIdentityMissing          msg.Key = "sync.identityMissing"
	syncIdentityUnreadable       msg.Key = "sync.identityUnreadable"
	syncTrailerMissing           msg.Key = "sync.trailerMissing"
	noticeSyncCommitDetail       msg.Key = "notify.sync.commit.detail"
	noticeSyncCommitSubject      msg.Key = "notify.sync.commit.subject"
	noticeSyncHistoryDetail      msg.Key = "notify.sync.history.detail"
	noticeSyncHistorySubject     msg.Key = "notify.sync.history.subject"
	noticeSyncRefusedDetail      msg.Key = "notify.sync.refused.detail"
	noticeSyncRejectedDetail     msg.Key = "notify.sync.rejected.detail"
	noticeSyncRejectedSubject    msg.Key = "notify.sync.rejected.subject"
	noticeSyncUnreachableDetail  msg.Key = "notify.sync.unreachable.detail"
	noticeSyncUnreachableSubject msg.Key = "notify.sync.unreachable.subject"
)

const (
	syncSource = "sync"
	syncPage   = "/system/backups"

	syncHistoryNotice = "sync/history"
	syncCommitNotice  = "sync/commit"
	// syncPushEvery is how often a push without its result, or a failed commit, is tried again.
	syncPushEvery = time.Minute
	// syncUnreachableEvery is how often a push outbound reported unreachable is asked for again: outbound keeps it in
	// memory only, for 30 minutes after the last ask, so this renews it, and gives it back to an outbound that restarted.
	syncUnreachableEvery = 10 * time.Minute
	// syncIdle is how long the loop sleeps with nothing to push; saves and identity changes nudge it.
	syncIdle = time.Hour
	// syncTrialEvery is how often the loop looks whether an update is still on trial.
	syncTrialEvery = 15 * time.Second
	syncTrailer    = gitsync.Trailer
	// The users documents of the shared folder (config.SplitForSync leaves them to its caller).
	syncUsersPath       = "shared/users.json"
	syncCredentialsPath = "shared/user-credentials.json"
	// syncNetplanePath is Netplane's devices with their credentials: the repository includes them while it is there.
	syncNetplanePath = "shared/netplane.json"
)

// Why a change of the settings repository is refused.
var (
	errSyncEnabled             = errors.New("settings sync is enabled")
	errSyncSettingsRequired    = errors.New("no repository URL and node name")
	errSyncHostKeyRequired     = errors.New("no pinned host key")
	errSyncIdentityRequired    = errors.New("no sync identity")
	errSyncIdentityNotExported = errors.New("the sync identity was not exported")
	errSyncIdentityInUse       = errors.New("the local repository holds commits encrypted to the sync identity")
	errSyncNodeInUse           = errors.New("the local repository holds commits of the node's folder")
	errSyncRestoreInterrupted  = errors.New("the local branch is an interrupted restore's fetched head")
	errSyncRestoreRunning      = errors.New("a restore from the repository is finishing")
	errSyncRepositoryOccupied  = errors.New("the repository holds a history this node has none of")
	errSyncProbePending        = errors.New("whether the repository is empty is not known yet")
)

// syncSettings are <stateDir>/sync/settings.json.
type syncSettings struct {
	Enabled       bool   `json:"enabled"`
	RepositoryURL string `json:"repositoryUrl,omitempty"`
	// HostKey is the remote's pinned ed25519 host key, an authorized_keys line.
	HostKey  string `json:"hostKey,omitempty"`
	NodeName string `json:"nodeName,omitempty"`
	// ExportedRecipient is the recipient of the identity whose file was last exported or restored from: a regenerated
	// identity, with another recipient, is not exported.
	ExportedRecipient string         `json:"exportedRecipient,omitempty"`
	LastPush          *syncPushState `json:"lastPush,omitempty"`
	// AllowedSigners are the allowed_signers lines (as gitsync.ParseSigner writes them) every verification takes: a
	// restore's, or PUT /api/v1/sync/signers's, with the node's own signing key as node:<name> once sync is enabled.
	AllowedSigners []string `json:"allowedSigners,omitempty"`
	// Processed is the last saved version a run wrote, committed or equal to HEAD: catch-up starts after it.
	Processed int64 `json:"processed,omitempty"`
	// Accepted is the newest remote commit this node took, its own pushed commits included: the local commits after
	// it are unpushed, and pulls verify from it. Moving the repository keeps it.
	Accepted string `json:"accepted,omitempty"`
	// Held is a verified head this node did not take, Refused one a pull refused: either stops pushing.
	Held    *syncHead `json:"held,omitempty"`
	Refused *syncHead `json:"refused,omitempty"`
	// Role is this node's role (sync_role.go): host state, never committed.
	Role string `json:"role,omitempty"`
	// Netplane is a choice to include Netplane's devices in the repository or to leave them out. Without one, the
	// repository's head says. It is stored before the branch leaves the history that says it, and goes once a commit
	// holds it or this node takes another history: an accepted import, a restore.
	Netplane *bool `json:"netplane,omitempty"`
	// RestoredBy is the operation ID of the restore from the repository that enabled sync, so its retry replays.
	RestoredBy string `json:"restoredBy,omitempty"`
	// BeforeRestore is what a restore or join replaces, kept from just before it moves the branch until it commits:
	// abandoning it puts that back.
	BeforeRestore *syncBeforeRestore `json:"beforeRestore,omitempty"`
}

// syncBeforeRestore is what a restore or join replaces that its abandon puts back: the allowed signers, which the
// fetched repository's would otherwise replace on whatever repository is set next, the exported recipient, and a choice
// about Netplane's devices that no commit holds yet. The identity file stays the restored one, which that recipient no longer marks exported: enabling on the next
// repository waits until the administrator exports it again or generates another, so no repository is encrypted to
// the abandoned one's identity unasked.
type syncBeforeRestore struct {
	AllowedSigners    []string `json:"allowedSigners"`
	ExportedRecipient string   `json:"exportedRecipient"`
	Netplane          *bool    `json:"netplane,omitempty"`
}

// exported says id's file was exported, or restored from.
func (st syncSettings) exported(id *age.HybridIdentity) bool {
	return id != nil && st.ExportedRecipient == id.Recipient().String()
}

// syncPushState is the last push result outbound reported.
type syncPushState struct {
	gitsync.Result
	At time.Time `json:"at"`
}

// syncProbeState is the last probe this engine asked for, and its answer once it came.
type syncProbeState struct {
	gitsync.ProbeResult
	Pending     bool      `json:"pending"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	At          time.Time `json:"at"`
}

// syncIdentities is what the settings repository reads of the identity store.
type syncIdentities interface {
	ExportBackup(context.Context, bool) (identity.BackupDocuments, error)
	GetAccount(context.Context, string) (identity.Account, error)
	GetToken(context.Context, string) (identity.Token, error)
}

// syncMessage is a result from outbound, waiting for the run loop.
type syncMessage struct {
	topic   string
	payload []byte
}

// syncCoordinator keeps the settings repository: it commits each saved version, signed, to the local repository, and
// asks andaru-outbound to push it.
type syncCoordinator struct {
	// mu holds the state directory, the local repository and the fields below.
	mu         sync.Mutex
	dir        string // <stateDir>/sync
	repo       string
	inbox      string // where outbound leaves a restore's bundle
	store      *config.Store
	identities syncIdentities
	publish    func(topic string, payload []byte, durable bool) error
	log        *slog.Logger
	poke       chan struct{}
	results    chan syncMessage
	probe      *syncProbeState
	fetch      *syncFetchState
	// commitErr is why the last run did not commit, until one does.
	commitErr *msg.Error
	// asked is the head whose push was last asked for, the ask's ID, which its result echoes, and when.
	asked   string
	askID   string
	askedAt time.Time
	// told is each notification as this run last published it, by key.
	told map[string]bool
	// roleChanged nudges the coordinators the role gates.
	roleChanged func()
	// onTrial says that an update is on trial; nil is never.
	onTrial func() bool
	// restoring says a restore from the repository is between its check before saving the stores and finishRestore:
	// what it checked must not change meanwhile.
	restoring bool
	// pull is the last pull asked for, and its outcome; pulledAt when it was asked for; pullNow asks for one at the
	// next run.
	pull     *syncPullState
	pulledAt time.Time
	pullNow  bool
	// crash, in tests, fails finishRestore, configure or commitVersion at the named point, as a crash there would stop it.
	crash func(point string) error
	now   func() time.Time // when a probe is asked, and how long it has waited
}

// syncProbePatience is how long an enable waits for a probe's answer before asking again: an answer may never come,
// as the bus keeps nothing and outbound may restart, but one asked again too soon drops a slow answer.
const syncProbePatience = 2 * time.Minute

// crashAt is the failure crash makes at point, nil outside tests.
func (c *syncCoordinator) crashAt(point string) error {
	if c.crash == nil {
		return nil
	}
	return c.crash(point)
}

func newSyncCoordinator(stateDir string, store *config.Store, identities syncIdentities, publish func(string, []byte, bool) error) *syncCoordinator {
	return &syncCoordinator{dir: filepath.Join(stateDir, "sync"), repo: gitsync.LocalRepository, inbox: gitsync.Inbox, store: store, identities: identities,
		publish: publish, log: slog.Default().With("component", "sync"), poke: make(chan struct{}, 1),
		results: make(chan syncMessage, 16), told: map[string]bool{}, now: time.Now}
}

// nudge asks for a run soon: a version was saved, the users changed, or the settings did.
func (c *syncCoordinator) nudge() {
	select {
	case c.poke <- struct{}{}:
	default:
	}
}

// receive hands a result from outbound to the run loop. It never blocks the bus: one that finds the queue full is
// dropped, and the push is asked for again.
func (c *syncCoordinator) receive(topic string, payload []byte) {
	select {
	case c.results <- syncMessage{topic, bytes.Clone(payload)}:
	default:
		c.log.Warn("settings repository result dropped: too many waiting", "topic", topic)
	}
}

// run commits at start, at each nudge and result, and asks for a push again while one waits for its result.
func (c *syncCoordinator) run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-c.results:
			c.handle(ctx, m)
		case <-c.poke:
		case <-timer.C:
		}
		timer.Reset(c.cycle(ctx))
	}
}

// handle records a result from outbound.
func (c *syncCoordinator) handle(ctx context.Context, m syncMessage) {
	switch m.topic {
	case gitsync.ResultTopic:
		c.pushResult(ctx, m.payload)
	case gitsync.ProbeResultTopic:
		c.probeResult(m.payload)
	case gitsync.FetchResultTopic:
		c.fetchResult(ctx, m.payload)
	}
}

// cycle commits what is missing, asks for a pull when one is due, and asks for the push of a head no result has
// reported, or of one outbound reported unreachable, unless a held or refused head stops pushing; it returns when to
// run again.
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
	if c.onTrial != nil && c.onTrial() {
		return syncTrialEvery // no repository or standby may get a version that this box then takes back
	}
	wait := syncIdle
	c.commitErr = nil
	if head, err := c.head(ctx); err == nil {
		c.finishConfirmed(&st, head) // before a commit moves the branch on from it
	}
	var commitErr error
	if !st.reserved() { // an Accept is saving the held head: a version committed now would land on the old branch
		commitErr = c.commitAll(ctx, &st)
	}
	head, headErr := c.head(ctx)
	if ctx.Err() != nil {
		return syncIdle // the engine stops: its git was killed, which is no commit failure
	}
	if commitErr != nil {
		c.commitErr = msg.Keep(syncCommitFailed, commitErr)
		c.log.Warn("settings not committed to the local repository", "error", commitErr)
		wait = syncPushEvery
	}
	if headErr != nil {
		c.commitErr = msg.Keep(syncCommitFailed, headErr)
		c.log.Warn("read the local repository's head", "error", headErr)
	}
	c.tellCommit(c.commitErr != nil)
	if headErr != nil {
		return syncPushEvery
	}
	c.adoptLastPush(ctx, &st)
	if commitErr == nil {
		c.reclassify(&st, head)
	}
	if head != "" {
		due, next := c.pullDue(st)
		if due {
			if err := c.askPull(ctx, st, head, ""); err != nil {
				c.log.Warn("ask for a pull of the settings repository", "error", err)
			}
			next = syncPullEvery
		}
		wait = min(wait, next)
	}
	every := time.Duration(0)
	switch {
	// No push after a failed commit: its Processed may be stale, and a pushed head becomes Accepted, whose trailer
	// catch-up no longer reads. A head taken from the remote is pushed back, a no-op unless the remote moved on.
	case head == "", st.Held != nil, st.Refused != nil, commitErr != nil:
	case st.LastPush == nil || !c.reported(ctx, head, st.LastPush.Commit):
		every = syncPushEvery
	case st.LastPush.State == gitsync.StateUnreachable:
		every = syncUnreachableEvery
	}
	if every == 0 {
		return wait
	}
	if head != c.asked || time.Since(c.askedAt) >= every {
		if head != c.asked {
			c.askID = uuid.NewString()
		}
		remote, err := c.remote(st)
		if err == nil {
			err = c.ask(gitsync.PushTopic, gitsync.PushType, gitsync.Push{Remote: remote, ID: c.askID, Commit: head})
		}
		if err != nil {
			c.log.Warn("ask for a push of the settings repository", "commit", head, "error", err)
		}
		c.asked, c.askedAt = head, time.Now()
	}
	return min(wait, max(time.Until(c.askedAt.Add(every)), time.Second))
}

// ask publishes a job for outbound, never to the bus's log: it holds the deploy key.
func (c *syncCoordinator) ask(topic, typ string, job any) error {
	payload, err := bus.NewEvent(typ, "engine", job)
	if err == nil {
		err = c.publish(topic, payload, false)
	}
	return err
}

// reported says a result for commit, or for one after it, came.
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
func (c *syncCoordinator) identity() (*age.HybridIdentity, error) {
	f, err := os.Open(filepath.Join(c.dir, "identity"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, msg.Wrap(syncIdentityUnreadable, err)
	}
	defer f.Close()
	ids, err := age.ParseIdentities(f)
	if err != nil {
		return nil, msg.Wrap(syncIdentityUnreadable, err)
	}
	if len(ids) != 1 {
		return nil, msg.New(syncIdentityInvalid)
	}
	id, ok := ids[0].(*age.HybridIdentity)
	if !ok {
		return nil, msg.New(syncIdentityInvalid)
	}
	return id, nil
}

// generateIdentity replaces the identity with a new one, which must be exported before sync is enabled. Once the
// local repository holds commits, their secrets are encrypted to the identity: a new one takes a new history (reset).
func (c *syncCoordinator) generateIdentity(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	head := ""
	if err == nil {
		head, err = c.ownHead(ctx)
	}
	switch {
	case err != nil:
		return "", err
	case c.restoring:
		return "", errSyncRestoreRunning
	case st.Enabled:
		return "", errSyncEnabled
	case head != "":
		return "", errSyncIdentityInUse
	}
	// The new identity is not exported: its recipient was never recorded.
	id, err := age.GenerateHybridIdentity()
	if err == nil {
		err = c.ensureDir()
	}
	if err != nil {
		return "", err
	}
	if err = writeFileAtomic(filepath.Join(c.dir, "identity"), identityFile(id), 0o600); err != nil {
		return "", err
	}
	return id.Recipient().String(), nil
}

// identityFile is id as its file holds it.
func identityFile(id *age.HybridIdentity) []byte {
	return fmt.Appendf(nil, "# public key: %s\n%s\n", id.Recipient(), id)
}

// exportIdentity is the identity file encrypted to passphrase, as an archive is, and its recipient, for markExported
// once the file was sent. Only reading the identity holds c.mu: the encryption takes seconds.
func (c *syncCoordinator) exportIdentity(ctx context.Context, passphrase string) ([]byte, string, error) {
	c.mu.Lock()
	id, err := c.identity()
	c.mu.Unlock()
	if err == nil && id == nil {
		err = errSyncIdentityRequired
	}
	if err != nil {
		return nil, "", err
	}
	raw := identityFile(id)
	defer clear(raw)
	sealed, err := backup.Encrypt(ctx, raw, passphrase)
	if err != nil {
		return nil, "", err
	}
	return sealed, id.Recipient().String(), nil
}

// markExported records the identity with recipient as exported.
func (c *syncCoordinator) markExported(recipient string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return err
	}
	st.ExportedRecipient = recipient
	return c.save(st)
}

// configure sets the repository, its pinned host key and the node name, and creates the deploy and signing keys the
// setup shows. Sync must be disabled. An empty hostKey keeps the pin unless the repository changes. Another
// repository or host key forgets the last push; the node's folder cannot move once the local repository holds it.
// Any of the three changed abandons an interrupted restore, putting back the allowed signers and exported recipient
// it replaced.
func (c *syncCoordinator) configure(ctx context.Context, repository, hostKey, node string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	head, interrupted := "", false
	if err == nil {
		head, interrupted, err = c.restoreHead(ctx)
	}
	switch {
	case err != nil:
		return err
	case c.restoring:
		return errSyncRestoreRunning
	case st.reserved():
		return errSyncAcceptInProgress
	case st.Enabled:
		return errSyncEnabled
	case st.NodeName != "" && node != st.NodeName && head != "" && !interrupted:
		return errSyncNodeInUse
	}
	for _, name := range []string{"deploy", "signing"} {
		if _, err = c.key(name); err != nil {
			return err
		}
	}
	if hostKey == "" && repository == st.RepositoryURL {
		hostKey = st.HostKey
	}
	moved := repository != st.RepositoryURL || hostKey != st.HostKey
	if interrupted && (moved || node != st.NodeName) {
		// A restore starts only on a node without commits, so whatever head was accepted is a restore's. It is
		// forgotten before the branch goes, and what it replaced comes back: a failure in between leaves the restore
		// interrupted, to abandon again.
		st.Accepted = ""
		if before := st.BeforeRestore; before != nil {
			st.AllowedSigners, st.ExportedRecipient, st.Netplane, st.BeforeRestore = before.AllowedSigners, before.ExportedRecipient, before.Netplane, nil
		}
		if err = c.save(st); err != nil {
			return err
		}
		if err = c.abandonRestore(ctx); err != nil {
			return err
		}
		if err = c.crashAt("sync-abandoned"); err != nil {
			return err
		}
	} else if head == "" && (repository != st.RepositoryURL || node != st.NodeName) {
		// A restore that stopped before its branch moved: given up for another repository or node. A new pin keeps
		// it, and so does a move once its commit exists, which enabling still finishes.
		st.BeforeRestore = nil
	}
	if moved {
		c.probe = nil // its answer is another repository's, or was learned under another pin
		c.forgetPush(&st)
	}
	if moved || node != st.NodeName {
		c.forgetPull(&st) // Accepted stays: a moved copy of the same repository continues from it
		c.fetch = nil     // verified for another repository, pin or node
	}
	// The allowed signers stay; a new node name becomes the own key's principal.
	if st.AllowedSigners, _, err = c.withOwnSigner(st.AllowedSigners, node, false); err != nil {
		return err
	}
	st.RepositoryURL, st.HostKey, st.NodeName = repository, hostKey, node
	return c.save(st)
}

// setEnabled turns committing on or off. Enabling needs the settings, the pinned host key and the exported identity,
// and no interrupted restore; it drops what a restore left, and adds the node's own signing key to the allowed
// signers. Disabling keeps them. A node with no history of its own enables only on a repository the last probe, made
// under the pinned key, found empty: an occupied one is joined or restored from, as enabling would push a second
// root history. Without such a probe, it asks for one and is refused until the answer comes.
// Either forgets the last push, which was to the repository as it was then; disabling forgets the commit error.
func (c *syncCoordinator) setEnabled(ctx context.Context, enabled bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return err
	}
	if !enabled && st.reserved() {
		return errSyncAcceptInProgress
	}
	if enabled {
		id, err := c.identity()
		switch {
		case err != nil:
			return err
		case c.restoring:
			return errSyncRestoreRunning
		case st.RepositoryURL == "" || st.NodeName == "":
			return errSyncSettingsRequired
		case st.HostKey == "":
			return errSyncHostKeyRequired
		case id == nil:
			return errSyncIdentityRequired
		case !st.exported(id):
			return errSyncIdentityNotExported
		}
		// commitAll would continue the fetched head's history, another node's, and push it whole.
		head, interrupted, err := c.restoreHead(ctx)
		if err != nil || interrupted {
			return cmp.Or(err, errSyncRestoreInterrupted)
		}
		// A node without a history of its own starts one only in an empty repository: an occupied one is joined or
		// restored from. Only a probe made under the pinned key says which.
		if head == "" {
			switch p := c.probe; {
			case p != nil && p.Pending && c.now().Sub(p.At) < syncProbePatience:
				return errSyncProbePending
			case p == nil || p.Pending || p.Error != nil || p.Empty == nil:
				// One pending past syncProbePatience is asked again, under a new ID: a late answer to it is dropped.
				if _, err = c.askProbeLocked(st); err != nil {
					return err
				}
				return errSyncProbePending
			case !*p.Empty:
				return errSyncRepositoryOccupied
			}
		}
		if st.AllowedSigners, _, err = c.withOwnSigner(st.AllowedSigners, st.NodeName, true); err != nil {
			return err
		}
	}
	st.Enabled, st.RestoredBy = enabled, "" // a restore's retry replays only while the sync it enabled runs
	if enabled {
		st.BeforeRestore = nil // a restore whose commit exists but whose last save failed is finished
	}
	c.forgetPush(&st)
	if err = c.save(st); err != nil {
		return err
	}
	if !enabled {
		c.commitErr = nil
		c.tellCommit(false)
		c.tellPull(syncSettings{}) // the heads stay for re-enabling, their notifications go with sync
	}
	if enabled {
		c.dropRestore(ctx) // a restore whose commit exists but whose last save failed
		c.tellPull(st)
	}
	c.nudge()
	return nil
}

// reset starts a new history: it removes the sync identity, forgets what the old history left (the processed
// version, the exported recipient, the accepted, held and refused heads and the last push), then empties the local
// repository. Sync must be disabled, with no restore running or interrupted and no Accept reserved. The identity goes
// first: a reset stopped after it refuses enabling and, while commits remain, generating, so the new repository is
// never encrypted to the retired identity; running it again finishes it. Keys, the allowed signers, the role, the
// node name and the repository settings stay.
func (c *syncCoordinator) reset(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	interrupted := false
	if err == nil {
		_, interrupted, err = c.restoreHead(ctx)
	}
	switch {
	case err != nil:
		return err
	case c.restoring:
		return errSyncRestoreRunning
	case st.reserved():
		return errSyncAcceptInProgress
	case st.Enabled:
		return errSyncEnabled
	case interrupted:
		return errSyncRestoreInterrupted
	}
	if err = os.Remove(filepath.Join(c.dir, "identity")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = c.crashAt("reset-identity"); err != nil {
		return err
	}
	// Disabling already forgot the push and a restore's retry.
	// A restore that stopped after its commit is not finished once its history goes.
	// The new history includes Netplane's devices if the old one did; one too damaged to say does not stop its removal.
	if head, err := c.head(ctx); err == nil && head != "" {
		if netplane, err := c.includesNetplane(ctx, st, head); err == nil {
			st.Netplane = &netplane
		}
	}
	st.Processed, st.ExportedRecipient, st.Accepted, st.BeforeRestore = 0, "", "", nil
	c.forgetPull(&st)
	if err = c.save(st); err != nil {
		return err
	}
	c.dropRestore(ctx) // a fetch not restored from, and its bundle
	c.probe = nil      // it found the repository empty before this node's old history went into it
	return c.emptyRepository()
}

// syncResetGit is where emptyRepository moves .git before removing it.
const syncResetGit = ".git.reset"

// emptyRepository removes the local repository's files, then its .git, renamed first: a removal stopped halfway
// leaves either the whole history or none.
func (c *syncCoordinator) emptyRepository() error {
	old := filepath.Join(c.repo, syncResetGit)
	entries, err := os.ReadDir(c.repo)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == ".git" {
			continue
		}
		if err = os.RemoveAll(filepath.Join(c.repo, e.Name())); err != nil {
			return err
		}
	}
	if err = os.Rename(filepath.Join(c.repo, ".git"), old); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return os.RemoveAll(old)
}

// forgetPush drops the last push result and its notifications.
func (c *syncCoordinator) forgetPush(st *syncSettings) {
	st.LastPush = nil
	c.asked, c.askID = "", ""
	c.tell(gitsync.StateUnreachable, false, gitsync.Result{})
	c.tell(gitsync.StateRejected, false, gitsync.Result{})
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
	return gitsync.Remote{Repository: st.RepositoryURL, HostKey: st.HostKey, DeployKey: gitsync.Key{SecretValue: secret.SecretValue(deploy)}}, err
}

// git runs the system git on the local repository, with its HOME in the sync state directory, no system
// configuration and no hooks, and every write synced to disk. It never looks for a repository above the local one,
// and never reaches the network.
func (c *syncCoordinator) git(ctx context.Context, stdin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsync=all", "-C", c.repo}, args...)...)
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/bin:/bin"
	}
	cmd.Env = []string{"HOME=" + c.dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CEILING_DIRECTORIES=" + filepath.Dir(c.repo), "PATH=" + path, "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// removeStaleLocks removes the lock files a git process killed with the engine left, which would fail every commit.
// The engine's start calls it before the run loop and the API: no git process of the engine's runs yet, and the
// service's control group took any left from before with it.
func (c *syncCoordinator) removeStaleLocks() {
	git := filepath.Join(c.repo, ".git")
	locks, _ := filepath.Glob(filepath.Join(git, "*.lock"))
	_ = filepath.WalkDir(filepath.Join(git, "refs"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".lock") {
			locks = append(locks, p)
		}
		return nil
	})
	for _, lock := range locks {
		if err := os.Remove(lock); err != nil {
			c.log.Warn("remove a stale lock of the local repository", "file", lock, "error", err)
		} else {
			c.log.Info("removed a stale lock of the local repository", "file", lock)
		}
	}
}

// head is the local repository's HEAD commit, "" before the first. An error says git could not tell: a damaged
// repository, such as a branch naming a missing commit, must not pass for an empty one.
func (c *syncCoordinator) head(ctx context.Context) (string, error) {
	git := filepath.Join(c.repo, ".git")
	if _, err := os.Stat(git); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	out, err := c.git(ctx, "", "rev-parse", "-q", "--verify", "HEAD^{commit}")
	if exit := (*exec.ExitError)(nil); !errors.As(err, &exit) || exit.ExitCode() != 1 {
		return strings.TrimSpace(out), err
	}
	// Unborn only when HEAD names a branch that exists neither as a loose ref nor as a packed one.
	ref, refErr := c.git(ctx, "", "symbolic-ref", "-q", "HEAD")
	ref = strings.TrimSpace(ref)
	if refErr != nil || !strings.HasPrefix(ref, "refs/heads/") {
		return "", err
	}
	if present, presentErr := c.hasRef(ref); presentErr != nil || present {
		return "", err
	}
	return "", nil
}

// hasRef says whether ref exists, as a loose ref or a packed one, whether or not it resolves.
func (c *syncCoordinator) hasRef(ref string) (bool, error) {
	git := filepath.Join(c.repo, ".git")
	if _, err := os.Lstat(filepath.Join(git, filepath.FromSlash(ref))); !errors.Is(err, os.ErrNotExist) {
		return err == nil, err
	}
	packed, err := os.ReadFile(filepath.Join(git, "packed-refs"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	for line := range strings.Lines(string(packed)) {
		if _, name, ok := strings.Cut(strings.TrimSpace(line), " "); ok && name == ref { // the object's ID and the ref's name
			return true, nil
		}
	}
	return false, nil
}

// headVersion is the saved version head's trailer names; false before the first commit.
func (c *syncCoordinator) headVersion(ctx context.Context, head string) (int64, bool, error) {
	if head == "" {
		return 0, false, nil
	}
	out, err := c.git(ctx, "", "log", "-1", "--format=%(trailers:key="+syncTrailer+",valueonly=true)", head)
	if err != nil {
		return 0, false, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return 0, false, msg.New(syncTrailerMissing).With(map[string]any{"commit": head})
	}
	return n, true, nil
}

// headTree is head's shared folder and node's, each document a regular file within its limit: the shared folder's
// alone when head holds no folder of node's, as a joined head does.
func (c *syncCoordinator) headTree(ctx context.Context, head, node string) (config.SyncTree, error) {
	if head == "" {
		return config.SyncTree{}, nil
	}
	join, err := gitsync.NodeFolderAbsent(c.gitFunc(ctx), node, head)
	if err != nil {
		return nil, err
	}
	paths, err := gitsync.Documents(c.gitFunc(ctx), head, node, join)
	if err != nil {
		return nil, err
	}
	return c.readTree(ctx, head, paths)
}

// includesNetplane says whether the repository includes Netplane's devices: as chosen and not committed yet, else as
// head does.
func (c *syncCoordinator) includesNetplane(ctx context.Context, st syncSettings, head string) (bool, error) {
	if st.Netplane != nil || head == "" {
		return st.Netplane != nil && *st.Netplane, nil
	}
	out, err := c.git(ctx, "", "ls-tree", "--name-only", "--full-tree", head, "--", syncNetplanePath)
	return out != "", err
}

// setNetplane chooses whether the repository includes Netplane's devices, which the next commit makes so.
func (c *syncCoordinator) setNetplane(include bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return err
	}
	switch {
	case !st.Enabled:
		return errSyncDisabled
	case st.reserved(): // the accepted head decides
		return errSyncAcceptInProgress
	}
	st.Netplane = &include
	if err = c.save(st); err != nil {
		return err
	}
	c.nudge()
	return nil
}

// readTree reads the documents at paths of commit, as gitsync.Documents listed them.
func (c *syncCoordinator) readTree(ctx context.Context, commit string, paths []string) (config.SyncTree, error) {
	tree := config.SyncTree{}
	for _, p := range paths {
		blob, err := c.git(ctx, "", "cat-file", "blob", commit+":"+p)
		if err != nil {
			return nil, err
		}
		tree[p] = []byte(blob)
	}
	return tree, nil
}

// gitFunc is git on the local repository, as gitsync's checks take it.
func (c *syncCoordinator) gitFunc(ctx context.Context) func(args ...string) (string, error) {
	return func(args ...string) (string, error) { return c.git(ctx, "", args...) }
}

// initRepository creates the local repository once, readable by andaru-outbound's group despite the engine's umask.
// It first removes the old history a reset stopped while removing.
func (c *syncCoordinator) initRepository(ctx context.Context) error {
	if _, err := os.Stat(filepath.Join(c.repo, ".git")); err == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.RemoveAll(filepath.Join(c.repo, syncResetGit)); err != nil {
		return err
	}
	_, err := c.git(ctx, "", "init", "-q", "--shared=0640", "-b", "main")
	return err
}

// commitAll commits each saved version after the last one written, oldest first, then the users of the newest, and
// records the newest as written. A repository without a commit starts at the saved head.
func (c *syncCoordinator) commitAll(ctx context.Context, st *syncSettings) error {
	id, err := c.identity()
	if err == nil && id == nil {
		err = msg.New(syncIdentityMissing)
	}
	if err == nil {
		err = c.initRepository(ctx)
	}
	if err != nil {
		return err
	}
	saved, err := c.store.Export(ctx, "", true)
	if err != nil {
		return err
	}
	head, err := c.head(ctx)
	if err != nil {
		return err
	}
	// Catch-up starts after Processed: HEAD may be another node's or an administrator's, with no trailer, or with
	// another node's version in it. HEAD's trailer counts only on this node's own commit (its committer is the node,
	// as commitVersion writes it), which a crash may have left newer than Processed.
	last, committed := st.Processed, head != ""
	// Its own commits are the unpushed ones, after Accepted: one taken from the remote, whoever its committer, is not.
	if head != "" && head != st.Accepted && (st.Accepted == "" || c.ancestor(ctx, st.Accepted, head)) {
		committer, err := c.git(ctx, "", "log", "-1", "--format=%ce", head)
		if err != nil {
			return err
		}
		if strings.TrimSpace(committer) == st.NodeName {
			n, _, err := c.headVersion(ctx, head)
			if err != nil {
				return err
			}
			last = max(last, n)
		}
	}
	// The index starts as HEAD's tree: a lost or stale one would drop other nodes' folders from the commit.
	tree := []string{"read-tree", "--empty"}
	if head != "" {
		tree = []string{"read-tree", head}
	}
	if _, err = c.git(ctx, "", tree...); err != nil {
		return err
	}
	savedNumber, err := strconv.ParseInt(string(saved.SavedVersion), 10, 64)
	if err != nil {
		return err
	}
	netplane, err := c.includesNetplane(ctx, *st, head)
	if err != nil {
		return err
	}
	// Versions saved before the devices were included may hold some that were removed since: only the newest adds them.
	included, err := c.includesNetplane(ctx, syncSettings{}, head)
	if err != nil {
		return err
	}
	var missed []config.Version
	if committed && last < savedNumber {
		if missed, err = c.versionsBetween(ctx, last, saved.SavedVersion); err != nil {
			return err
		}
	}
	for _, v := range missed {
		docs, err := c.store.Export(ctx, v, true)
		if err != nil {
			return err
		}
		if !netplane || !included {
			docs.Netplane = nil
		}
		if head, err = c.commitVersion(ctx, head, st.NodeName, id, docs, false, false, nil); err != nil {
			return err
		}
	}
	if !netplane {
		saved.Netplane = nil
	}
	if _, err = c.commitVersion(ctx, head, st.NodeName, id, saved, true, committed && last == savedNumber, nil); err != nil {
		return err
	}
	if st.Processed != savedNumber || st.Netplane != nil {
		st.Processed, st.Netplane = savedNumber, nil
		return c.save(*st)
	}
	return nil
}

// versionsBetween are the saved versions after last and before head, oldest first.
func (c *syncCoordinator) versionsBetween(ctx context.Context, last int64, head config.Version) ([]config.Version, error) {
	var out []config.Version
	for before := &head; before != nil; {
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
				page.NextBefore = nil
				break
			}
			out = append(out, item.ID)
		}
		before = page.NextBefore
	}
	slices.Reverse(out)
	return out, nil
}

// commitVersion writes docs into the work tree and commits them when they change it, without Netplane's devices when docs
// has none (includesNetplane). The newest version takes the identity store's users; an earlier one keeps HEAD's, since users have no history. usersOnly says docs' version was
// written already, so only the users can have changed; restored, a restore's or a join's subject naming its fetched
// head, commits even an unchanged tree. It returns the head after it, head when it made no commit.
func (c *syncCoordinator) commitVersion(ctx context.Context, head, node string, id *age.HybridIdentity, docs config.BackupDocuments, newest, usersOnly bool, restored *msg.Error) (string, error) {
	catalog, err := c.store.AddonCatalogAt(ctx, docs.SavedVersion)
	if err != nil {
		return "", err
	}
	previous, err := c.headTree(ctx, head, node)
	if err != nil {
		return "", err
	}
	tree, err := config.SplitForSync(docs, catalog, node, previous)
	if err != nil {
		return "", err
	}
	var users identity.RestoreDocuments
	switch {
	case newest:
		exported, err := c.identities.ExportBackup(ctx, true)
		if err != nil {
			return "", err
		}
		if users, err = identity.SyncDocuments(exported); err != nil {
			return "", err
		}
	case previous[syncUsersPath] != nil:
		plain, err := config.DecryptSecrets(previous, id)
		if err != nil {
			return "", err
		}
		users.Users, users.UserCredentials = plain[syncUsersPath], plain[syncCredentialsPath]
	}
	if users.Users != nil {
		tree[syncUsersPath], tree[syncCredentialsPath] = users.Users, users.UserCredentials
	}
	if docs.Netplane != nil {
		tree[syncNetplanePath] = docs.Netplane
	}
	if tree, err = config.EncryptSecrets(tree, id, previous); err != nil {
		return "", err
	}
	folders := []string{"shared", "nodes/" + node}
	for _, folder := range folders {
		if err = os.RemoveAll(filepath.Join(c.repo, folder)); err != nil {
			return "", err
		}
	}
	if restored != nil {
		// A restore or a join takes the fetched head's shared folder, which the index holds, as it is written: its
		// commit writes this node's.
		if _, err = c.git(ctx, "", "checkout", "--", "shared"); err != nil {
			return "", err
		}
		folders = folders[1:]
	}
	for p, data := range tree {
		if !slices.ContainsFunc(folders, func(folder string) bool { return strings.HasPrefix(p, folder+"/") }) {
			continue
		}
		file := filepath.Join(c.repo, filepath.FromSlash(p))
		if err = os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			return "", err
		}
		if err = os.WriteFile(file, data, 0o640); err != nil {
			return "", err
		}
	}
	if _, err = c.git(ctx, "", append([]string{"add", "-A", "--"}, folders...)...); err != nil {
		return "", err
	}
	status, err := c.git(ctx, "", append([]string{"status", "--porcelain", "--"}, folders...)...)
	if err != nil || status == "" && restored == nil {
		return head, err
	}
	message := c.message(ctx, docs.SavedVersion, usersOnly, docs.Netplane != nil && previous[syncNetplanePath] != nil, restored)
	for _, line := range strings.Split(strings.TrimSpace(status), "\n") {
		// A version already processed still writes the node's folder when an import's join changed it: its changes
		// are in history already, so the commit names the version only.
		if p := strings.TrimSpace(line[min(len(line), 3):]); usersOnly && p != syncUsersPath && p != syncCredentialsPath {
			message, usersOnly = msg.New(syncCommitVersion).With(map[string]any{"version": string(docs.SavedVersion)}).Error()+trailerOf(docs.SavedVersion), false
		}
	}
	signing, err := c.key("signing")
	if err != nil {
		return "", err
	}
	if _, err = c.git(ctx, message,
		"-c", "user.name=Andaru", "-c", "user.email="+node, "-c", "gpg.format=ssh", "-c", "user.signingKey="+signing,
		"commit", "-q", "-S", "--no-verify", "--allow-empty", "-F", "-"); err != nil {
		return "", err
	}
	err = c.crashAt("committed")
	if err == nil {
		head, err = c.head(ctx)
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", errSyncCommitted, err)
	}
	return head, nil
}

// objectNames adds the name of each object in the declaration's lists, keyed by its collection path and ID, as
// version changes name them.
func objectNames(raw json.RawMessage, path string, names map[string]string) {
	var node map[string]json.RawMessage
	if json.Unmarshal(raw, &node) == nil {
		for key, value := range node {
			objectNames(value, strings.TrimPrefix(path+"."+key, "."), names)
		}
		return
	}
	var items []map[string]any
	if path != "" && json.Unmarshal(raw, &items) == nil {
		for _, item := range items {
			id, _ := item["id"].(string)
			if name, _ := item["name"].(string); id != "" && name != "" {
				names[path+"/"+id] = name
			}
		}
	}
}

// trailerOf is the trailer naming version v, which ends a commit's message.
func trailerOf(v config.Version) string { return "\n\n" + syncTrailer + ": " + string(v) + "\n" }

// message is a commit's message: what the version changed, who saved it, and the trailer naming it. It is English,
// as the engine's messages are for logs. netplane says this commit and the one before hold Netplane's devices: else
// it names none, since a version that adds them to the repository may have removed one.
func (c *syncCoordinator) message(ctx context.Context, v config.Version, usersOnly, netplane bool, restored *msg.Error) string {
	trailer := trailerOf(v)
	if restored != nil {
		// Its files are the restored commit's: a summary of the version would describe the node's own history instead.
		return restored.Error() + trailer
	}
	if usersOnly {
		return msg.New(syncCommitUsers).Error() + trailer
	}
	view, err := c.store.Version(ctx, v)
	if err != nil {
		c.log.Warn("read a saved version's changes for its commit", "version", v, "error", err)
		return msg.New(syncCommitVersion).With(map[string]any{"version": string(v)}).Error() + trailer
	}
	if !netplane {
		kept := view.Changes[:0]
		for _, change := range view.Changes {
			if change.Collection != config.CollectionNetplaneDevices {
				kept = append(kept, change)
			}
		}
		view.Changes = kept
	}
	names := map[string]string{}
	for _, change := range view.Changes {
		// A deleted object's name is in the version before.
		if change.Deleted && view.ParentID != nil {
			if before, err := c.store.Version(ctx, *view.ParentID); err == nil {
				objectNames(before.Value, "", names)
			}
			break
		}
	}
	objectNames(view.Value, "", names)
	var body strings.Builder
	first := ""
	for _, change := range view.Changes {
		collection := string(change.Collection)
		path, label := collection, collection
		if change.ID != collection {
			path += "/" + change.ID
			label = path
			if name := names[path]; name != "" {
				quoted := " " + strconv.Quote(name) // a quote or line break in a name cannot split the message
				label, path = collection+quoted, path+quoted
			}
		}
		first = cmp.Or(first, label)
		mark := "M"
		if change.Created {
			mark = "A"
		} else if change.Deleted {
			mark = "D"
		}
		body.WriteString(mark + " " + path + "\n")
	}
	var subject *msg.Error
	if first == "" {
		subject = msg.New(syncCommitVersion).With(map[string]any{"version": string(v)})
	} else {
		subject = msg.New(syncCommitMessage).With(map[string]any{"count": len(view.Changes), "object": first})
	}
	actor := msg.New(syncCommitActor).With(map[string]any{"actor": c.login(ctx, view.Actor)})
	return subject.Error() + "\n\n" + body.String() + "\n" + actor.Error() + trailer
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

// pushResult records the result of the push last asked for, and raises or clears its notifications. A result of an
// earlier ask, which may name another repository, is dropped, and so is any while sync is disabled: disabling forgets
// the ask.
func (c *syncCoordinator) pushResult(ctx context.Context, payload []byte) {
	var r gitsync.Result
	if e := (bus.Event{Data: &r}); json.Unmarshal(payload, &e) != nil || e.Type != gitsync.ResultType ||
		!slices.Contains([]string{gitsync.StatePushed, gitsync.StateUnreachable, gitsync.StateRejected}, r.State) {
		c.log.Warn("settings repository push result dropped: not a result")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.ID == "" || r.ID != c.askID || r.Commit != c.asked {
		return
	}
	st, err := c.load()
	if err != nil {
		c.log.Warn("read the sync settings", "error", err)
		return
	}
	st.LastPush = &syncPushState{Result: r, At: time.Now().UTC()}
	// A pushed commit is taken by the remote; one a pull meanwhile moved the branch away from is not this branch's.
	if r.State == gitsync.StatePushed && r.Commit != st.Accepted &&
		(st.Accepted == "" || c.ancestor(ctx, st.Accepted, r.Commit)) && c.ancestor(ctx, r.Commit, "refs/heads/main") {
		st.Accepted = r.Commit
	}
	if r.State == gitsync.StateRejected && r.Behind {
		c.pullNow = true // the remote holds commits this node lacks: pull them now
	}
	if err = c.save(st); err != nil {
		c.log.Warn("record the settings repository push result", "error", err)
	}
	c.tell(gitsync.StateUnreachable, r.State == gitsync.StateUnreachable, r)
	c.tell(gitsync.StateRejected, r.State == gitsync.StateRejected, r)
}

// tell raises the notification of a push state, unreachable or rejected, with r's reason when outbound gave one, or
// clears it, unless this run already cleared it.
func (c *syncCoordinator) tell(state string, raise bool, r gitsync.Result) {
	key := "sync/" + state
	if was, ok := c.told[key]; ok && !was && !raise {
		return
	}
	n := notify.Raise{Key: key}
	if raise {
		n.Severity, n.Link, n.Requires = notify.Warning, syncPage, string(authz.BackupsCreate)
		switch {
		case state == gitsync.StateRejected && r.Behind:
			n.Subject, n.Detail = msg.New(noticeSyncRejectedSubject), msg.New(noticeSyncRejectedDetail)
		case state == gitsync.StateRejected:
			n.Subject, n.Detail = msg.New(noticeSyncRejectedSubject), msg.New(noticeSyncRefusedDetail)
		default:
			n.Subject, n.Detail = msg.New(noticeSyncUnreachableSubject), msg.New(noticeSyncUnreachableDetail)
		}
		if r.Error != nil {
			n.Lines = []*msg.Error{notify.Clip(r.Error)}
		}
	}
	c.notify(n, raise)
}

// tellCommit raises the notification of a failed commit, or clears it, when this run did not already. It carries no
// error text, which may come from anywhere: the status shows the commit error to who may read it.
func (c *syncCoordinator) tellCommit(failed bool) {
	if was, ok := c.told[syncCommitNotice]; ok && was == failed {
		return
	}
	n := notify.Raise{Key: syncCommitNotice}
	if failed {
		n.Severity, n.Link, n.Requires = notify.Warning, syncPage, string(authz.BackupsCreate)
		n.Subject, n.Detail = msg.New(noticeSyncCommitSubject), msg.New(noticeSyncCommitDetail)
	}
	c.notify(n, failed)
}

// notify publishes a notification of the settings repository, raised or cleared, and records it as told.
func (c *syncCoordinator) notify(n notify.Raise, raised bool) {
	topic, payload, err := notify.Event(syncSource, n)
	if err == nil {
		err = c.publish(topic, payload, true)
	}
	if err != nil {
		c.log.Warn("settings repository notification not published", "notification", n.Key, "error", err)
		delete(c.told, n.Key)
		return
	}
	c.told[n.Key] = raised
}

// askProbe asks outbound for the remote's host key and whether the repository is empty.
func (c *syncCoordinator) askProbe() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return "", err
	}
	return c.askProbeLocked(st)
}

// askProbeLocked is askProbe with c.mu held and st loaded.
func (c *syncCoordinator) askProbeLocked(st syncSettings) (string, error) {
	if st.RepositoryURL == "" {
		return "", errSyncSettingsRequired
	}
	remote, err := c.remote(st)
	if err != nil {
		return "", err
	}
	id := uuid.NewString()
	if err = c.ask(gitsync.ProbeTopic, gitsync.ProbeType, gitsync.Probe{Remote: remote, ID: id}); err != nil {
		return "", err
	}
	c.probe = &syncProbeState{ProbeResult: gitsync.ProbeResult{ID: id}, Pending: true, At: c.now().UTC()}
	return id, nil
}

// probeResult records the answer to the last probe.
func (c *syncCoordinator) probeResult(payload []byte) {
	var r gitsync.ProbeResult
	if e := (bus.Event{Data: &r}); json.Unmarshal(payload, &e) != nil || e.Type != gitsync.ProbeResultType {
		c.log.Warn("settings repository probe result dropped: not a result")
		return
	}
	p := &syncProbeState{ProbeResult: r, At: time.Now().UTC()}
	if r.HostKey != "" {
		key, err := parseHostKey(r.HostKey)
		if err != nil {
			c.log.Warn("settings repository probe result dropped: not an ed25519 host key")
			return
		}
		p.Fingerprint = ssh.FingerprintSHA256(key)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.probe != nil && c.probe.ID == r.ID {
		c.probe = p
	}
}

// parseHostKey reads an ed25519 public key in authorized_keys form.
func parseHostKey(line string) (ssh.PublicKey, error) {
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(rest) != 0 || key.Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("not one ssh-ed25519 public key")
	}
	return key, nil
}

// signer is the principal of the allowed signer whose key signed commit, "" when none did or git cannot tell.
// c.mu is held.
func (c *syncCoordinator) signer(ctx context.Context, commit string, signers []string) string {
	file := filepath.Join(c.dir, "status_allowed_signers")
	if err := os.WriteFile(file, []byte(strings.Join(signers, "\n")+"\n"), 0o600); err != nil {
		return ""
	}
	defer os.Remove(file)
	out, err := c.git(ctx, "", "-c", "gpg.ssh.allowedSignersFile="+file, "log", "-1", "--format=%G?%x00%GS", commit)
	if status, principal, _ := strings.Cut(strings.TrimSpace(out), "\x00"); err == nil && gitsync.SignatureState(status) == gitsync.SignatureGood {
		return principal
	}
	return ""
}
