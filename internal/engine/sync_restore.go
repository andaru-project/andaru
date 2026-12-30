package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
)

// Message keys of a restore from the settings repository.
const (
	syncRestoreCommits      msg.Key = "api.sync.restoreCommits"
	syncFetchRequired       msg.Key = "api.sync.fetchRequired"
	syncFetchChanged        msg.Key = "api.sync.fetchChanged"
	syncFetchReplaced       msg.Key = "api.sync.fetchReplaced"
	syncRestoreUnfinished   msg.Key = "api.sync.restoreUnfinished"
	syncRestoreEnable       msg.Key = "api.sync.restoreEnable"
	syncSignersInvalid      msg.Key = "api.sync.signersInvalid"
	syncIdentityFileInvalid msg.Key = "api.sync.identityFileInvalid"
	syncBundleUnreadable    msg.Key = "api.sync.bundleUnreadable"
)

// syncRestoreRef is the fetched head a restore moved the local branch to, set with the branch and deleted once the
// restore finished: a local HEAD equal to it is no commit of this node's, so the restore may start over. The fetched
// head is read from gitsync.BundleRef, never checked out: the work tree only ever holds files the engine wrote.
const syncRestoreRef = "refs/andaru/restore"

var (
	errSyncRestoreCommits = errors.New("the local repository holds commits")
	errSyncFetchRequired  = errors.New("no verified fetch of the repository")
	// errSyncRestoreCommitted is a restore that stopped once its commit existed: Enable finishes it, as it continues
	// any history, while a restore run again is refused for the commit.
	errSyncRestoreCommitted = errors.New("the restore's commit exists")
	// errSyncCommitted is commitVersion failing once its commit exists.
	errSyncCommitted = errors.New("the commit exists")
)

// syncFetchState is the last fetch this engine asked for, and its answer once it came, with the allowed signers it
// was verified against. Join says it was verified for this node joining the repository, not restoring from it.
type syncFetchState struct {
	gitsync.FetchResult
	Pending bool      `json:"pending"`
	Join    bool      `json:"join"`
	At      time.Time `json:"at"`
	signers []string
	// Signers are signers as the status shows them: those the fetch verifies with, which a restore or join from it keeps
	// but for other keys under this node's own name (withoutLostKeys).
	Signers []syncSigner `json:"allowedSigners,omitempty"`
}

// syncRestore is what a restore reads from the fetched head: the four stores' documents, the head, its signer and
// date, the identity and allowed signers sync continues with, and the settings the head was verified for.
type syncRestore struct {
	documents backup.Documents
	settings  [3]string // node name, repository and host key
	head      string
	principal string
	date      string
	version   string // the head's saved-version trailer, "" without one
	identity  *age.HybridIdentity
	signers   []string
	fetch     string       // the ID of the fetch it was read from
	history   []*msg.Error // the commits below the head that gitsync.History warns of
	operation string       // the restore's operation ID, which finishRestore records
	// join is what a join maps, nil for a restore; while a binding is not mapped, documents are empty.
	join *config.SyncJoin
}

// restorable refuses a restore from the repository while sync is enabled, once the local repository holds a commit
// of this node's, and before the repository is set up.
func (c *syncCoordinator) restorable(ctx context.Context, st syncSettings) error {
	head, err := c.ownHead(ctx)
	switch {
	case err != nil:
		return err
	case st.Enabled:
		return errSyncEnabled
	case head != "":
		return errSyncRestoreCommits
	case st.RepositoryURL == "" || st.NodeName == "":
		return errSyncSettingsRequired
	case st.HostKey == "":
		return errSyncHostKeyRequired
	}
	return nil
}

// ownHead is the local repository's HEAD, "" before this node's first commit: an interrupted restore's, HEAD equal to
// syncRestoreRef, is the fetched head.
func (c *syncCoordinator) ownHead(ctx context.Context) (string, error) {
	head, interrupted, err := c.restoreHead(ctx)
	if interrupted {
		return "", nil
	}
	return head, err
}

// restoreHead is the local repository's HEAD, and whether it is an interrupted restore's fetched head.
func (c *syncCoordinator) restoreHead(ctx context.Context) (string, bool, error) {
	head, err := c.head(ctx)
	if err != nil || head == "" {
		return head, false, err
	}
	restore, err := c.git(ctx, "", "rev-parse", "-q", "--verify", syncRestoreRef+"^{commit}")
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) && exit.ExitCode() == 1 {
		// git exits 1 for a missing ref and for a damaged one alike: only a missing one is no restore.
		if present, presentErr := c.hasRef(syncRestoreRef); presentErr != nil || present {
			return head, false, cmp.Or(presentErr, fmt.Errorf("%s does not name a commit", syncRestoreRef))
		}
		return head, false, nil
	}
	return head, err == nil && strings.TrimSpace(restore) == head, err
}

// abandonRestore drops an interrupted restore: the index first, so a failure leaves the restore interrupted rather
// than a fresh branch over the fetched tree, then the branch and the restore's refs in one transaction, then the
// fetch and the inbox's bundle, so the node starts fresh.
func (c *syncCoordinator) abandonRestore(ctx context.Context) error {
	_, err := c.git(ctx, "", "read-tree", "--empty")
	if err == nil {
		_, err = c.git(ctx, "start\ndelete refs/heads/main\ndelete "+syncRestoreRef+"\ndelete "+gitsync.BundleRef+"\ncommit\n", "update-ref", "--stdin")
	}
	if err == nil {
		c.dropRestore(ctx)
	}
	return err
}

// dropRestore drops what a finished or abandoned restore leaves: the fetch, the restore's refs and the inbox's
// bundle. The identity stays: the administrator supplied its file. A finished restore counts it as exported; an
// abandoned one does not (syncBeforeRestore).
func (c *syncCoordinator) dropRestore(ctx context.Context) {
	c.fetch = nil
	refs := []string{syncRestoreRef, gitsync.BundleRef}
	if _, err := os.Stat(filepath.Join(c.repo, ".git")); errors.Is(err, os.ErrNotExist) {
		refs = nil // no local repository yet, so no ref
	}
	for _, ref := range refs {
		if _, err := c.git(ctx, "", "update-ref", "-d", ref); err != nil {
			c.log.Warn("drop the restored head's ref", "ref", ref, "error", err)
		}
	}
	if err := os.Remove(filepath.Join(c.inbox, gitsync.InboxBundle)); err != nil && !errors.Is(err, os.ErrNotExist) {
		c.log.Warn("remove the restore's bundle from the inbox", "error", err)
	}
}

// askFetch asks outbound to fetch the remote's head for this node, restoring it or with join joining the repository,
// and verify it against signers, with the node's own signing key as node:<name>: the list the restore keeps.
func (c *syncCoordinator) askFetch(ctx context.Context, signers []string, join bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.restoring {
		return "", errSyncRestoreRunning
	}
	st, err := c.load()
	if err == nil {
		err = c.restorable(ctx, st)
	}
	if err == nil {
		signers, _, err = c.withOwnSigner(signers, st.NodeName, true)
	}
	if err != nil {
		return "", err
	}
	remote, err := c.remote(st)
	if err != nil {
		return "", err
	}
	id := uuid.NewString()
	if err = c.ask(gitsync.FetchTopic, gitsync.FetchType, gitsync.Fetch{Remote: remote, ID: id, Node: st.NodeName, AllowedSigners: signers, Join: join}); err != nil {
		return "", err
	}
	c.fetch = &syncFetchState{FetchResult: gitsync.FetchResult{ID: id}, Pending: true, Join: join, At: time.Now().UTC(), signers: signers, Signers: signersOf(signers)}
	return id, nil
}

// fetchResult records the answer to the last fetch, or settles the last pull's.
func (c *syncCoordinator) fetchResult(ctx context.Context, payload []byte) {
	var r gitsync.FetchResult
	if e := (bus.Event{Data: &r}); json.Unmarshal(payload, &e) != nil || e.Type != gitsync.FetchResultType {
		c.log.Warn("settings repository fetch result dropped: not a result")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.fetch != nil && c.fetch.ID == r.ID && c.fetch.Pending:
		// The head's subject and version are what readRestore reads from the head it verified, not outbound's claim.
		r.Subject, r.Version = "", ""
		c.fetch = &syncFetchState{FetchResult: r, Join: c.fetch.Join, At: time.Now().UTC(), signers: c.fetch.signers, Signers: c.fetch.Signers}
	case c.pull != nil && c.pull.ID == r.ID && c.pull.Pending:
		c.pullResult(ctx, r)
	}
}

// fetched is the head the last fetch verified, "" without one.
func (c *syncCoordinator) fetched() string {
	if c.fetch == nil || c.fetch.Pending || c.fetch.Error != nil {
		return ""
	}
	return c.fetch.Head
}

// openSyncIdentity decrypts an identity file, as exportIdentity writes it, with passphrase. A wrong passphrase or a
// work factor above the archives' is a *backup.Error.
func openSyncIdentity(ctx context.Context, sealed []byte, passphrase string) (*age.HybridIdentity, error) {
	raw, err := backup.Decrypt(ctx, sealed, passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	ids, err := age.ParseIdentities(bytes.NewReader(raw))
	if err != nil || len(ids) != 1 {
		return nil, msg.New(syncIdentityFileInvalid)
	}
	id, ok := ids[0].(*age.HybridIdentity)
	if !ok {
		return nil, msg.New(syncIdentityFileInvalid)
	}
	return id, nil
}

// restoreSettings are the settings a restore's head is verified for.
func restoreSettings(st syncSettings) [3]string {
	return [3]string{st.NodeName, st.RepositoryURL, st.HostKey}
}

// readRestore reads the fetched head for a restore, from the fetch with ID fetch, the last one: it copies outbound's
// bundle out of the inbox, fetches it into the local repository's gitsync.BundleRef, verifies the head itself against
// the allowed signers, records its subject and version as it reads them, and decrypts and joins the shared folder and
// the node's with the identity file. A join's fetch joins the shared folder with this node's saved version instead,
// its management bindings mapped by mapping (config.JoinNode); until each is mapped, a preview (execute false) reads
// only what to map.
func (c *syncCoordinator) readRestore(ctx context.Context, sealed []byte, passphrase, fetch string, mapping map[string]string, execute bool) (*syncRestore, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err == nil {
		err = c.restorable(ctx, st)
	}
	if err != nil {
		return nil, err
	}
	head := c.fetched()
	if head == "" || fetch == "" {
		return nil, errSyncFetchRequired
	}
	if c.fetch.ID != fetch {
		// What was shown was another fetch's: its node, its mode (a join or a restore) or its signers.
		return nil, msg.New(syncFetchChanged)
	}
	id, err := openSyncIdentity(ctx, sealed, passphrase)
	if err != nil {
		return nil, err
	}
	if err = c.initRepository(ctx); err != nil {
		return nil, err
	}
	if err = c.fetchBundle(ctx, gitsync.InboxBundle, gitsync.BundleRef); err != nil {
		return nil, err
	}
	if got, err := c.git(ctx, "", "rev-parse", "-q", "--verify", gitsync.BundleRef+"^{commit}"); err != nil || strings.TrimSpace(got) != head {
		return nil, msg.New(syncFetchChanged)
	}
	signers := filepath.Join(c.dir, "restore_allowed_signers") // c.mu held: one restore reads at a time
	if err = os.WriteFile(signers, []byte(strings.Join(c.fetch.signers, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(signers)
	// The root engine trusts outbound's verification no more than the repository: it checks the head again.
	join := c.fetch.Join
	v, err := gitsync.Verify(c.gitFunc(ctx), head, st.NodeName, signers, join)
	if err != nil {
		return nil, err
	}
	// restorable leaves the local branch at nothing or at an interrupted restore's head, whose settings the node took.
	on, err := c.head(ctx)
	if err != nil {
		return nil, err
	}
	history, err := gitsync.History(c.gitFunc(ctx), on, head, signers)
	if err != nil {
		return nil, err
	}
	tree, err := c.readTree(ctx, head, v.Documents)
	if err != nil {
		return nil, err
	}
	plain, err := config.DecryptSecrets(tree, id)
	if err != nil {
		return nil, err
	}
	catalog, err := c.store.AddonCatalogAt(ctx, "")
	if err != nil {
		return nil, err
	}
	if c.fetch.Subject, c.fetch.Version, err = gitsync.Describe(c.gitFunc(ctx), head); err != nil {
		return nil, err
	}
	out := &syncRestore{settings: restoreSettings(st), head: head, principal: v.Principal, date: v.Date, version: c.fetch.Version, identity: id,
		signers: c.fetch.signers, fetch: c.fetch.ID, history: history}
	var joined config.RestoreDocuments
	if join {
		var saved config.BackupDocuments
		if saved, err = c.store.Export(ctx, "", true); err != nil {
			return nil, err
		}
		out.join = &config.SyncJoin{}
		if joined, *out.join, err = config.JoinNode(plain, saved, catalog, st.NodeName, mapping); err != nil {
			if !execute && config.JoinMappingRequired(err) {
				return out, nil // a preview shows what to map
			}
			return nil, err
		}
	} else if joined, err = config.JoinFromSync(plain, catalog, st.NodeName); err != nil {
		return nil, err
	}
	current, err := c.identities.ExportBackup(ctx, true)
	if err != nil {
		return nil, err
	}
	users, err := identity.FromSyncDocuments(identity.RestoreDocuments{Users: plain[syncUsersPath], UserCredentials: plain[syncCredentialsPath]}, current)
	if err != nil {
		return nil, err
	}
	out.documents = backup.Documents{Configuration: joined.Configuration, ConfigurationSecrets: joined.ConfigurationSecrets, Users: users.Users, UserCredentials: users.UserCredentials, Netplane: joined.Netplane}
	return out, nil
}

// fetchBundle fetches outbound's bundle name, of gitsync.BundleRef, into ref. The inbox is outbound's to write: the
// bundle is opened without following a link, must be a regular file within gitsync.BundleMax, and is copied into the
// engine's own directory before git reads it, its objects checked.
func (c *syncCoordinator) fetchBundle(ctx context.Context, name, ref string) error {
	f, err := os.OpenFile(filepath.Join(c.inbox, name), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return msg.Wrap(syncBundleUnreadable, err)
	}
	defer f.Close()
	info, err := f.Stat()
	switch {
	case err != nil:
		return msg.Wrap(syncBundleUnreadable, err)
	case !info.Mode().IsRegular():
		return msg.Wrap(syncBundleUnreadable, errors.New("not a regular file"))
	case info.Size() > gitsync.BundleMax:
		return msg.Wrap(syncBundleUnreadable, fmt.Errorf("larger than %d bytes", gitsync.BundleMax))
	}
	copied, err := os.CreateTemp(c.dir, "fetch-*.bundle")
	if err != nil {
		return err
	}
	defer os.Remove(copied.Name())
	n, err := io.Copy(copied, io.LimitReader(f, gitsync.BundleMax+1))
	if closeErr := copied.Close(); err == nil {
		err = closeErr
	}
	switch {
	case err != nil:
		return msg.Wrap(syncBundleUnreadable, err)
	case n > gitsync.BundleMax:
		return msg.Wrap(syncBundleUnreadable, fmt.Errorf("larger than %d bytes", gitsync.BundleMax))
	}
	_, err = c.git(ctx, "", "-c", "transfer.fsckObjects=true", "fetch", "-q", "--no-tags", "--no-write-fetch-head",
		copied.Name(), "+"+gitsync.BundleRef+":"+ref)
	if err != nil {
		return msg.Wrap(syncBundleUnreadable, err)
	}
	return nil
}

// finishRestore continues sync from the restored stores, once the restore saved them: it keeps the identity and the
// allowed signers, points the local branch and syncRestoreRef at the fetched head with its tree in the index only,
// commits version, the restored one, on top of it, signed, even when its tree is equal, so catch-up continues from
// this node's versions, and enables sync. Before the branch moves, it keeps the allowed signers and exported recipient
// it replaces in BeforeRestore, for an abandon to put back, until the commit. The commit writes this node's folder only: the shared folder stays the
// head's, and a version saved since is the next cycle's to commit. A failure, or a restart, before that commit leaves the branch at syncRestoreRef:
// the restore starts over, from a newer head when a fetch brings one. Once the commit exists, the identity, the
// export and the allowed signers are saved and the commit names the restored version: Enable recovers from a failure
// after it, as it continues any history.
func (c *syncCoordinator) finishRestore(ctx context.Context, src *syncRestore, version config.Version) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.restoring = false
	st, err := c.load()
	if err == nil {
		err = c.restoreReady(ctx, st, src)
	}
	if err != nil {
		return err
	}
	if err = c.crashAt("restore-saved"); err != nil {
		return err
	}
	// What the restore replaces, for an abandon to put back, saved before the branch moves. A restore that starts
	// over keeps the first attempt's: the settings now may be what that attempt saved. One not interrupted takes the
	// settings as they are: one stopped before its branch moved left no restore to abandon.
	_, interrupted, err := c.restoreHead(ctx)
	if err != nil {
		return err
	}
	if !interrupted || st.BeforeRestore == nil {
		st.BeforeRestore = &syncBeforeRestore{AllowedSigners: st.AllowedSigners, ExportedRecipient: st.ExportedRecipient, Netplane: st.Netplane}
		if err = c.save(st); err != nil {
			return err
		}
	}
	// The branch first, in one transaction with syncRestoreRef: until it exists, nothing marks the identity exported,
	// so Enable cannot start a history of its own beside the fetched one; from then on, the restore is interrupted.
	if _, err = c.git(ctx, "start\nupdate refs/heads/main "+src.head+"\nupdate "+syncRestoreRef+" "+src.head+"\ncommit\n", "update-ref", "--stdin"); err != nil {
		return err
	}
	if err = c.crashAt("restore-moved"); err != nil {
		return err
	}
	if err = writeFileAtomic(filepath.Join(c.dir, "identity"), identityFile(src.identity), 0o600); err != nil {
		return err
	}
	// The restored node's lost key, which whoever holds the lost disk could sign with, is no longer allowed. Accepted
	// follows the branch: once the commit below exists, pulls verify from the fetched head, which a joined node's
	// pulls need, as their heads lack its folder until its push lands.
	st.AllowedSigners, st.ExportedRecipient = withoutLostKeys(src.signers, st.NodeName, c.publicKey("signing")), src.identity.Recipient().String()
	st.Accepted = src.head
	st.Netplane = nil // whether Netplane's devices are included is the restored repository's to say
	if err = c.save(st); err != nil {
		return err
	}
	if err = c.crashAt("restore-accepted"); err != nil {
		return err
	}
	if _, err = c.git(ctx, "", "read-tree", src.head); err != nil {
		return err
	}
	// The restored version, not a newer one saved since, which the next cycle commits as any other.
	docs, err := c.store.Export(ctx, version, true)
	if err != nil {
		return err
	}
	params := map[string]any{"commit": src.head[:12]}
	restored := msg.New(syncCommitRestore).With(params)
	if src.join != nil {
		restored = msg.New(syncCommitJoin).With(params)
	}
	if _, err = c.commitVersion(ctx, src.head, st.NodeName, src.identity, docs, true, false, restored); err != nil {
		if errors.Is(err, errSyncCommitted) {
			err = fmt.Errorf("%w: %w", errSyncRestoreCommitted, err)
		}
		return err
	}
	if err = c.crashAt("restore-committed"); err == nil {
		st.Processed, err = strconv.ParseInt(string(docs.SavedVersion), 10, 64)
	}
	if err == nil {
		st.Enabled, st.RestoredBy, st.BeforeRestore = true, src.operation, nil
		c.forgetPush(&st)
		c.forgetPull(&st)
		err = c.save(st)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errSyncRestoreCommitted, err)
	}
	c.dropRestore(ctx)
	c.warnHistory(src.history)
	c.nudge()
	return nil
}

// withoutLostKeys is signers without the keys under node's principal but own, the node's signing key.
func withoutLostKeys(signers []string, node, own string) []string {
	return slices.DeleteFunc(slices.Clone(signers), func(line string) bool {
		principal, key, _ := strings.Cut(line, " ")
		return principal == "node:"+node && key != own
	})
}

// restoreReady refuses to go on with a restore of src unless it can still finish as it was read: restorable, for the
// same node, repository and pin, from the same verified fetch.
func (c *syncCoordinator) restoreReady(ctx context.Context, st syncSettings, src *syncRestore) error {
	err := c.restorable(ctx, st)
	if err == nil && restoreSettings(st) != src.settings {
		err = msg.New(syncFetchChanged) // sync would continue for another node, repository or pin than verified
	}
	if err == nil && (c.fetched() != src.head || c.fetch.ID != src.fetch) {
		// A signer change dropped the fetch src was read from, or another fetch replaced it: src.signers would be saved
		// over the newer list.
		err = msg.New(syncFetchReplaced)
	}
	return err
}

// reserveRestore checks, before the restore saves the stores, that src can still finish, and holds off the changes
// that would stop it (settings, allowed signers, fetch, enable) until finishRestore or releaseRestore.
func (c *syncCoordinator) reserveRestore(ctx context.Context, src *syncRestore) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err == nil {
		err = c.restoreReady(ctx, st, src)
	}
	c.restoring = err == nil
	return err
}

// releaseRestore drops a reservation whose restore saved nothing.
func (c *syncCoordinator) releaseRestore() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.restoring = false
}

// finishedBy says the restore with operation ID enabled sync, which is still enabled, with the identity of recipient.
func (c *syncCoordinator) finishedBy(operation, recipient string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	return err == nil && st.Enabled && operation != "" && st.RestoredBy == operation && st.ExportedRecipient == recipient
}

// syncHistoryShown bounds the commits a preview and the notification name; the count says how many there are.
const syncHistoryShown = 20

// warnHistory raises the notification of the restored history's commits that gitsync.History warns of, or clears it.
func (c *syncCoordinator) warnHistory(history []*msg.Error) {
	r := notify.Raise{Key: syncHistoryNotice}
	if len(history) > 0 {
		r.Severity, r.Link, r.Requires = notify.Warning, syncPage, string(authz.BackupsCreate)
		r.Subject = msg.New(noticeSyncHistorySubject).With(map[string]any{"count": len(history)})
		r.Detail = msg.New(noticeSyncHistoryDetail)
		for _, m := range history[:min(len(history), syncHistoryShown)] {
			r.Lines = append(r.Lines, notify.Clip(m))
		}
	}
	topic, payload, err := notify.Event(syncSource, r)
	if err == nil {
		err = c.publish(topic, payload, true)
	}
	if err != nil {
		c.log.Warn("settings repository notification not published", "notification", syncHistoryNotice, "error", err)
	}
}

// syncRestoreBodyMax bounds a restore's request: up to gitsync.MaxSigners allowed signers, or the identity file.
const syncRestoreBodyMax = 64 << 10

// syncRestorePreview is POST /api/v1/sync/restore/preview's answer: an archive restore's preview, and the head it
// would restore, with its signer and date.
type syncRestorePreview struct {
	restorePreviewResponse
	Head      string `json:"head"`
	Principal string `json:"principal"`
	Date      string `json:"date"`
	// History is up to syncHistoryShown of the commits below the head that gitsync.History warns of, of HistoryCount.
	History      []*msg.Error `json:"history"`
	HistoryCount int          `json:"historyCount"`
	// Fetch is the ID of the fetch the preview read, which the restore must name.
	Fetch string `json:"fetch"`
	// Join is what a join mapped; absent for a restore.
	Join *config.SyncJoin `json:"join,omitempty"`
}

// syncJoinMapping is POST /api/v1/sync/restore/preview's answer for a join while a binding is not mapped: what to map.
type syncJoinMapping struct {
	State     string          `json:"state"` // "join-mapping"
	Head      string          `json:"head"`
	Principal string          `json:"principal"`
	Date      string          `json:"date"`
	Fetch     string          `json:"fetch"`
	Join      config.SyncJoin `json:"join"`
}

// restore serves a restore from the repository: the fetch of its head, the preview, and the restore. Each needs
// backups.restore and what authorizeRestore asks of an archive restore, as the restore decrypts every secret. A fetch
// with join is a join of the repository: its preview and restore join this node's saved version with the shared
// folder, its management bindings mapped by mapping (config.JoinNode), and replace its users with the repository's.
func (a *syncAPI) restore(w http.ResponseWriter, r *http.Request, actor requestActor, action string) {
	// The route asks for backups.restore (syncCapability).
	if !a.backups.authorizeRestore(w, r, actor, nil, false) {
		return
	}
	if action == "restore/fetch" {
		_, in, ok := decodeIdentityBody[struct {
			AllowedSigners []string `json:"allowedSigners"`
			Join           bool     `json:"join"`
		}](w, r, syncRestoreBodyMax, "allowedSigners", "join")
		if !ok {
			return
		}
		signers, bad := gitsync.ParseSigners(in.AllowedSigners)
		if bad > 0 {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncSignersInvalid).With(map[string]any{"line": bad}))
			return
		}
		id, err := a.sync.askFetch(r.Context(), signers, in.Join)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusAccepted, map[string]string{"id": id})
		return
	}
	execute := action == "restore"
	fields := []string{"identity", "passphrase", "fetch", "mapping"}
	if execute {
		fields = append(fields, "password", "operationId", "expectedSavedVersion", "expectedIdentityRevision", "expectedHead")
	}
	_, in, ok := decodeIdentityBody[struct {
		Identity                 string `json:"identity"` // the identity file, base64
		Passphrase               string `json:"passphrase"`
		Password                 string `json:"password"`
		OperationID              string `json:"operationId"`
		ExpectedSavedVersion     string `json:"expectedSavedVersion"`
		ExpectedIdentityRevision *int64 `json:"expectedIdentityRevision"`
		ExpectedHead             string `json:"expectedHead"` // the head the preview showed
		Fetch                    string `json:"fetch"`        // the ID of the fetch the preview read
		// Mapping maps a join's management and recovery segments the repository lacks, by ID, onto the repository's.
		Mapping map[string]string `json:"mapping"`
	}](w, r, syncRestoreBodyMax, fields...)
	if !ok {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	if execute && (in.ExpectedHead == "" || in.Fetch == "") {
		writeMessage(w, r, http.StatusPreconditionRequired, "PRECONDITION_REQUIRED", msg.New(backupRestorePreconditionRequired))
		return
	}
	sealed, err := base64.StdEncoding.DecodeString(in.Identity)
	if err != nil || len(sealed) == 0 {
		writeMessage(w, r, http.StatusUnprocessableEntity, "SYNC_RESTORE_REFUSED", msg.New(syncIdentityFileInvalid))
		return
	}
	if !a.backups.expensive.TryLock() {
		writeMessage(w, r, http.StatusConflict, "BACKUP_BUSY", msg.New(backupBusy))
		return
	}
	defer a.backups.expensive.Unlock()
	if execute && !a.backups.authorizeRestore(w, r, actor, password, true) {
		return
	}
	revision := ""
	if in.ExpectedIdentityRevision != nil {
		revision = strconv.FormatInt(*in.ExpectedIdentityRevision, 10)
	}
	// Encoded as JSON, whose maps marshal in key order: no two requests share one.
	request, err := json.Marshal(map[string]any{"kind": "sync", "head": in.ExpectedHead, "savedVersion": in.ExpectedSavedVersion,
		"identityRevision": revision, "fetch": in.Fetch, "mapping": in.Mapping})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	fingerprint := sha256.Sum256(request)
	src, err := a.sync.readRestore(r.Context(), sealed, in.Passphrase, in.Fetch, in.Mapping, execute)
	if err != nil {
		if !execute || !errors.Is(err, errSyncEnabled) || !a.replayFinished(w, r, in.OperationID, fingerprint[:], sealed, in.Passphrase) {
			a.restoreFail(w, r, err)
		}
		return
	}
	if execute && in.ExpectedHead != src.head {
		writeMessage(w, r, http.StatusUnprocessableEntity, "SYNC_RESTORE_REFUSED", msg.New(syncFetchChanged))
		return
	}
	if src.join != nil && !src.join.Mapped() {
		writeJSON(w, r, http.StatusOK, syncJoinMapping{State: "join-mapping", Head: src.head, Principal: src.principal, Date: src.date, Fetch: src.fetch, Join: *src.join})
		return
	}
	if !validRestoreDocuments(w, r, src.documents) {
		return
	}
	if !execute {
		manifest := backup.Manifest{SavedVersion: src.version, Scopes: syncScopes(src.documents),
			Payloads: map[backup.Member]backup.Payload{}, SavedButUnappliedAreas: []string{}}
		manifest.CreatedAt, _ = time.Parse(time.RFC3339, src.date)
		if preview, ok := a.backups.previewRestore(w, r, src.documents, manifest); ok {
			writeJSON(w, r, http.StatusOK, syncRestorePreview{restorePreviewResponse: preview, Head: src.head, Principal: src.principal, Date: src.date,
				History: append([]*msg.Error{}, src.history[:min(len(src.history), syncHistoryShown)]...), HistoryCount: len(src.history), Fetch: src.fetch, Join: src.join})
		}
		return
	}
	// A recovery administrator is the archive restore's, from the root console: not offered here.
	plan, err := a.backups.identities.PreviewRestore(r.Context(), identity.RestoreDocuments{Users: src.documents.Users, UserCredentials: src.documents.UserCredentials})
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	if plan.RequiresRootAdministrator {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(backupRecoveryAdminRootOnly))
		return
	}
	options := restoreOptions{OperationID: in.OperationID, ExpectedSavedVersion: in.ExpectedSavedVersion, ExpectedIdentityRevision: in.ExpectedIdentityRevision}
	if err = a.sync.reserveRestore(r.Context(), src); err != nil {
		a.restoreFail(w, r, err)
		return
	}
	// finishRestore ends the hold; this ends it for a restore that failed before.
	defer a.sync.releaseRestore()
	// From here the restore runs to its end whether or not the client stays: saved stores without sync enabled would
	// wait for a retry that may never come.
	r = r.WithContext(context.WithoutCancel(r.Context()))
	src.operation = in.OperationID
	result, ok := a.backups.executeRestore(w, r, src.documents, options, fingerprint[:], "sync:"+src.head)
	if !ok {
		return
	}
	if err = a.sync.finishRestore(r.Context(), src, result.SavedVersion); err != nil {
		// The stores are saved: whatever stopped sync's part, the answer says the settings changed and how to finish.
		slog.ErrorContext(r.Context(), "settings sync: the restored settings were saved, but sync was not enabled", "error", err)
		if errors.Is(err, errSyncRestoreCommitted) {
			writeMessage(w, r, http.StatusServiceUnavailable, "SYNC_UNAVAILABLE", msg.New(syncRestoreEnable))
			return
		}
		writeMessage(w, r, http.StatusServiceUnavailable, "SYNC_UNAVAILABLE", msg.New(syncRestoreUnfinished))
		return
	}
	writeJSON(w, r, http.StatusOK, restoreSavedResponse{State: "saved", SavedVersion: result.SavedVersion, IdentityRevision: result.IdentityRevision,
		UnresolvedSecrets: nonNil(result.UnresolvedSecrets), Replayed: result.Replayed})
}

// replayFinished answers a retry of the restore that enabled sync, which readRestore refuses since, as the restore
// answered, once the identity file opens with passphrase and is the one restored; false otherwise, when it did not
// answer.
func (a *syncAPI) replayFinished(w http.ResponseWriter, r *http.Request, operation string, fingerprint, sealed []byte, passphrase string) bool {
	id, err := openSyncIdentity(r.Context(), sealed, passphrase)
	if err != nil || !a.sync.finishedBy(operation, id.Recipient().String()) {
		return false
	}
	result, found, err := a.backups.restores.Replay(r.Context(), operation, fingerprint)
	switch {
	case err != nil:
		writeRestoreError(w, r, err)
	case !found:
		return false
	default:
		writeJSON(w, r, http.StatusOK, restoreSavedResponse{State: "saved", SavedVersion: result.SavedVersion, IdentityRevision: result.IdentityRevision,
			UnresolvedSecrets: nonNil(result.UnresolvedSecrets), Replayed: true})
	}
	return true
}

// restoreFail answers a restore from the repository that could not read or verify what it fetched.
func (a *syncAPI) restoreFail(w http.ResponseWriter, r *http.Request, err error) {
	var archive *backup.Error
	var fault *config.Fault
	var refusal *msg.Error
	switch {
	case errors.As(err, &archive):
		writeBackupError(w, r, err)
	case errors.As(err, &fault):
		writeConfigurationError(w, r, err)
	case errors.Is(err, identity.ErrInvalid):
		writeIdentityError(w, r, err)
	case errors.As(err, &refusal):
		writeMessage(w, r, http.StatusUnprocessableEntity, "SYNC_RESTORE_REFUSED", refusal)
	default:
		a.fail(w, r, err)
	}
}
