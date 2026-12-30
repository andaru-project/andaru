package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
)

// Message keys of a pending import.
const (
	syncAcceptInProgress      msg.Key = "api.sync.acceptInProgress"
	syncNoImport              msg.Key = "api.sync.noImport"
	syncImportInvalid         msg.Key = "api.sync.importInvalid"
	syncPreviewChanged        msg.Key = "api.sync.previewChanged"
	noticeSyncImportSubject   msg.Key = "notify.sync.import.subject"
	noticeSyncImportDetail    msg.Key = "notify.sync.import.detail"
	noticeSyncConflictSubject msg.Key = "notify.sync.conflict.subject"
	noticeSyncConflictDetail  msg.Key = "notify.sync.conflict.detail"
	syncImportNotice                  = "sync/import"
	syncConflictNotice                = "sync/conflict"
	syncHeldNotice                    = "sync/held" // an earlier build's notice of a held head: cleared, never raised
	// The kinds of a held head: an import waits for Accept or Keep; a conflict too, with unpushed local commits.
	syncKindImport   = "import"
	syncKindConflict = "conflict"
)

var (
	errSyncAcceptInProgress = errors.New("an accepted import is being saved")
	errSyncNoImport         = errors.New("no pending import of that head")
)

// syncReservation is an Accept between its check and its finish: the operation restoring the held head, and what it
// restores against. It keeps the held head, the branch and Accepted as they are until it is finished or cleared.
type syncReservation struct {
	OperationID              string `json:"operationId"`
	ExpectedSavedVersion     string `json:"expectedSavedVersion"`
	ExpectedIdentityRevision int64  `json:"expectedIdentityRevision"`
	// Identity says the accept restores the users half: the import changes users or credentials (importChangesUsers).
	Identity bool `json:"identity"`
}

// reserved says an Accept stands: nothing may move the state it finishes.
func (st syncSettings) reserved() bool { return st.Held != nil && st.Held.Reservation != nil }

// kindOf is a held head's kind: a conflict once the branch holds commits the remote does not.
func kindOf(st syncSettings, local string) string {
	if local != "" && local != st.Accepted {
		return syncKindConflict
	}
	return syncKindImport
}

// reclassify turns a pending import into a conflict once a local commit is made, and back when one goes; c.mu is
// held.
func (c *syncCoordinator) reclassify(st *syncSettings, local string) {
	if st.Held == nil || st.reserved() {
		return
	}
	if kind := kindOf(*st, local); kind != st.Held.Kind {
		st.Held.Kind = kind
		if err := c.savePull(*st); err != nil {
			c.log.Warn("record the pending import's kind", "error", err)
		}
	}
}

// replay rebuilds the unpushed commits after st.Accepted, up to local, on head, a commit that changed only other
// nodes' folders: oldest first, each with its own shared folder and node's, its message, re-signed. The paths do not
// overlap, so no content changes. It returns the rebuilt branch's head.
func (c *syncCoordinator) replay(ctx context.Context, st syncSettings, local, head string) (string, error) {
	out, err := c.git(ctx, "", "rev-list", "--reverse", st.Accepted+".."+local)
	if err != nil {
		return "", err
	}
	signing, err := c.key("signing")
	if err != nil {
		return "", err
	}
	folders := []string{"shared", "nodes/" + st.NodeName}
	base := head
	for _, commit := range strings.Fields(out) {
		if _, err = c.git(ctx, "", "read-tree", base); err != nil {
			return "", err
		}
		if _, err = c.git(ctx, "", append([]string{"rm", "-r", "-q", "-f", "--cached", "--ignore-unmatch", "--"}, folders...)...); err != nil {
			return "", err
		}
		entries, err := c.git(ctx, "", append([]string{"ls-tree", "-r", "-z", "--full-tree", commit, "--"}, folders...)...)
		if err != nil {
			return "", err
		}
		if _, err = c.git(ctx, entries, "update-index", "-z", "--index-info"); err != nil {
			return "", err
		}
		tree, err := c.git(ctx, "", "write-tree")
		if err != nil {
			return "", err
		}
		message, err := c.git(ctx, "", "log", "-1", "--format=%B", commit)
		if err != nil {
			return "", err
		}
		// log adds a line break after the message as stored, which commit-tree would keep.
		message = strings.TrimRight(message, "\n") + "\n"
		rebuilt, err := c.git(ctx, message, "-c", "user.name=Andaru", "-c", "user.email="+st.NodeName, "-c", "gpg.format=ssh", "-c", "user.signingKey="+signing,
			"commit-tree", "-S", "-p", base, "-F", "-", strings.TrimSpace(tree))
		if err != nil {
			return "", err
		}
		base = strings.TrimSpace(rebuilt)
	}
	return base, nil
}

// syncImport is what Accept and the import's preview read from the held head: the four stores' documents, joined
// for this node, and what the join resolved or why it refused.
type syncImport struct {
	head, principal, date, kind string
	documents                   backup.Documents
	report                      config.SyncImport
	refusal                     error // why the join or its documents refuse: the import cannot be accepted
	reservation                 *syncReservation
	version                     string // the head's saved-version trailer, "" without one
	// saved and revision are the saved version and identity revision the documents were joined with.
	saved    config.Version
	revision int64
}

// readImport reads the held head for its preview or Accept: head when not empty, else the held head whatever it is.
func (c *syncCoordinator) readImport(ctx context.Context, head string) (*syncImport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return nil, err
	}
	switch {
	case !st.Enabled:
		return nil, errSyncDisabled
	case st.Held == nil:
		return nil, errSyncNoImport
	case head != "" && head != st.Held.Head:
		return nil, msg.New(syncFetchChanged) // a pull replaced the head the preview showed
	}
	id, err := c.identity()
	if err == nil && id == nil {
		err = msg.New(syncIdentityMissing)
	}
	if err != nil {
		return nil, err
	}
	local, err := c.head(ctx)
	if err != nil {
		return nil, err
	}
	h := st.Held
	out := &syncImport{head: h.Head, principal: h.Principal, date: h.Date, kind: kindOf(st, local), reservation: h.Reservation}
	if h.Reservation != nil {
		out.kind = h.Kind
	}
	if n, ok, err := c.headVersion(ctx, h.Head); err == nil && ok {
		out.version = strconv.FormatInt(n, 10)
	}
	tree, err := c.headTree(ctx, h.Head, st.NodeName)
	if err == nil {
		tree, err = config.DecryptSecrets(tree, id)
	}
	if err != nil {
		out.refusal = err
		return out, nil
	}
	saved, err := c.store.Export(ctx, "", true)
	if err != nil {
		return nil, err
	}
	out.saved = saved.SavedVersion
	catalog, err := c.store.AddonCatalogAt(ctx, "")
	if err != nil {
		return nil, err
	}
	var accepted config.SyncTree
	if st.Accepted != "" {
		if accepted, err = c.headTree(ctx, st.Accepted, st.NodeName); err == nil {
			accepted, err = config.DecryptSecrets(accepted, id)
		}
		if err != nil {
			// Joined without it, a property another node moved to its own folder would be dropped, not kept.
			out.refusal = err
			return out, nil
		}
	}
	// Based on the accepted commit, not the held head: a setting the head took out of the shared folder does not come
	// back as this node's own.
	current, err := config.SplitForSync(saved, catalog, st.NodeName, accepted)
	if err != nil {
		return nil, err
	}
	joined, report, err := config.JoinImport(tree, catalog, st.NodeName, current, accepted)
	out.report = report
	if err != nil {
		out.refusal = err
		return out, nil
	}
	known, err := c.identities.ExportBackup(ctx, true)
	if err != nil {
		return nil, err
	}
	out.revision = known.IdentityRevision // an accept without the users half is held to it too
	users := identity.RestoreDocuments{Users: tree[syncUsersPath], UserCredentials: tree[syncCredentialsPath]}
	if users.Users != nil {
		if users, err = identity.FromSyncDocuments(users, known); err != nil {
			out.refusal = err
			return out, nil
		}
	}
	out.documents = backup.Documents{Configuration: joined.Configuration, ConfigurationSecrets: joined.ConfigurationSecrets, Users: users.Users, UserCredentials: users.UserCredentials, Netplane: joined.Netplane}
	return out, nil
}

// reserveImport reserves the held head for the Accept operation r, or finds it reserved for r already, which a
// retry resumes; any other reservation refuses it.
func (c *syncCoordinator) reserveImport(head string, r syncReservation) (*syncReservation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	switch {
	case err != nil:
		return nil, err
	case !st.Enabled:
		return nil, errSyncDisabled
	case st.Held == nil:
		return nil, errSyncNoImport
	case st.Held.Head != head:
		return nil, msg.New(syncFetchChanged)
	case st.Held.Reservation != nil && st.Held.Reservation.OperationID != r.OperationID:
		return nil, errSyncAcceptInProgress
	case st.Held.Reservation != nil:
		return st.Held.Reservation, nil // a retry: what it restores was decided the first time
	}
	st.Held.Reservation = &r
	if err = c.save(st); err != nil {
		return nil, err
	}
	return &r, nil
}

// releaseImport clears the reservation of operation, whose restore prepared nothing: it changed nothing.
func (c *syncCoordinator) releaseImport(operation string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil || !st.reserved() || st.Held.Reservation.OperationID != operation {
		return
	}
	st.Held.Reservation = nil
	if err = c.save(st); err != nil {
		c.log.Warn("clear the import's reservation", "error", err)
	}
	c.nudge()
}

// finishImport finishes the Accept operation, whose restore saved version: in the write order, Processed is the
// restored version, so no version saved before it is committed onto the head; the branch moves to the head, which
// takes the unpushed commits off it while their versions stay in the settings history; then Accepted is the head,
// and the reservation and the held head go, with a choice about Netplane's devices not committed yet: the head decides.
func (c *syncCoordinator) finishImport(ctx context.Context, operation string, version config.Version) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return err
	}
	if !st.reserved() || st.Held.Reservation.OperationID != operation {
		return errSyncNoImport
	}
	n, err := strconv.ParseInt(string(version), 10, 64)
	if err != nil {
		return err
	}
	if st.Processed != n {
		st.Processed = n
		if err = c.save(st); err != nil {
			return err
		}
	}
	local, err := c.head(ctx)
	if err != nil {
		return err
	}
	head := st.Held.Head
	if local != head {
		err = c.moveBranch(ctx, local, head)
	} else {
		// A finish that stopped after the branch moved: the index may still hold the tree it moved from.
		_, err = c.git(ctx, "", "read-tree", head)
	}
	if err != nil {
		return err
	}
	st.Accepted, st.Held, st.Refused, st.Netplane = head, nil, nil, nil
	if err = c.savePull(st); err != nil {
		return err
	}
	c.nudge()
	return nil
}

// settleReservation settles, at start, an Accept no client may come back to: once the restore journals are
// reconciled, a committed restore is finished and an abandoned or absent one clears the reservation.
func (c *syncCoordinator) settleReservation(ctx context.Context, restores *restoreCoordinator) error {
	c.mu.Lock()
	st, err := c.load()
	c.mu.Unlock()
	if err != nil || !st.reserved() {
		return err
	}
	operation := st.Held.Reservation.OperationID
	journal, found, err := restores.readJournal(operation)
	if err != nil && !errors.Is(err, identity.ErrInvalid) {
		return err
	}
	if found && journal.State == "committed" && journal.Target == "sync:"+st.Held.Head {
		return c.finishImport(ctx, operation, journal.Result.SavedVersion)
	}
	c.releaseImport(operation)
	return nil
}

// keep writes this node's saved version on top of the held head and pushes it: the head's changes stay in history.
// In the write order, Processed is the kept version, the branch moves to the head and then to the commit on it, and
// Accepted is the head; it moves to the commit on the push's result, as any push moves it.
func (c *syncCoordinator) keep(ctx context.Context, head string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	switch {
	case err != nil:
		return err
	case !st.Enabled:
		return errSyncDisabled
	case st.Held == nil:
		return errSyncNoImport
	case st.Held.Head != head:
		return msg.New(syncFetchChanged)
	case st.reserved():
		return errSyncAcceptInProgress
	}
	id, err := c.identity()
	if err == nil && id == nil {
		err = msg.New(syncIdentityMissing)
	}
	if err != nil {
		return err
	}
	saved, err := c.store.Export(ctx, "", true)
	if err != nil {
		return err
	}
	catalog, err := c.store.AddonCatalogAt(ctx, saved.SavedVersion)
	if err != nil {
		return err
	}
	tree, err := c.headTree(ctx, head, st.NodeName)
	if err != nil {
		return err
	}
	current, err := config.SplitForSync(saved, catalog, st.NodeName, tree) // as commitVersion writes it below
	if err != nil {
		return err
	}
	local, err := c.head(ctx)
	if err != nil {
		return err
	}
	// This node's settings are kept in this too: whether its own history includes Netplane's devices, not the held head.
	netplane, err := c.includesNetplane(ctx, st, local)
	if err != nil {
		return err
	}
	exported, err := c.identities.ExportBackup(ctx, true)
	if err != nil {
		return err
	}
	users, err := identity.SyncDocuments(exported)
	if err != nil {
		return err
	}
	current[syncUsersPath], current[syncCredentialsPath] = users.Users, users.UserCredentials
	current[syncNetplanePath] = saved.Netplane // also when left out: the commit then removes the head's
	if err = config.KeepRefusal(tree, catalog, current); err != nil {
		return err
	}
	if !netplane {
		saved.Netplane = nil
	}
	n, err := strconv.ParseInt(string(saved.SavedVersion), 10, 64)
	if err != nil {
		return err
	}
	processed := st.Processed
	st.Processed, st.Netplane = n, &netplane // stored before the branch moves: the held head says another node's choice
	if err = c.save(st); err != nil {
		return err
	}
	if err = c.moveBranch(ctx, local, head); err == nil {
		err = c.crashAt("keep-moved")
	}
	if err == nil {
		_, err = c.commitVersion(ctx, head, st.NodeName, id, saved, true, false, nil)
	}
	if err != nil {
		// Nothing was kept: the branch goes back from wherever the failure left it, and the versions after processed
		// are still to commit. The choice stays stored: it is what the branch says, or would if it did not go back.
		now, back := c.head(ctx)
		if back == nil && now != local {
			back = c.moveBranch(ctx, now, local)
		}
		if back != nil {
			c.log.Warn("restore the branch after a failed keep", "commit", now, "restore_to", local, "error", back)
		}
		st.Processed = processed
		if back := c.save(st); back != nil {
			c.log.Warn("restore the processed version after a failed keep", "error", back)
		}
		return err
	}
	st.Accepted, st.Held, st.Refused, st.Netplane = head, nil, nil, nil
	if err = c.savePull(st); err != nil {
		return err
	}
	c.nudge()
	return nil
}

// tellHeld raises the notification of a held head's kind, and clears the other kind's, unless this run already
// cleared it.
func (c *syncCoordinator) tellHeld(h *syncHead) {
	for _, key := range []string{syncImportNotice, syncConflictNotice, syncHeldNotice} {
		raise := h != nil && key != syncHeldNotice && (h.Kind == syncKindConflict) == (key == syncConflictNotice)
		if was, ok := c.told[key]; ok && !was && !raise {
			continue
		}
		n := notify.Raise{Key: key}
		if raise {
			n.Severity, n.Link, n.Requires = notify.Warning, syncPage, string(authz.BackupsRestore)
			n.Subject, n.Detail = msg.New(noticeSyncImportSubject).With(map[string]any{"commit": h.Head[:12]}), msg.New(noticeSyncImportDetail)
			if key == syncConflictNotice {
				n.Subject, n.Detail = msg.New(noticeSyncConflictSubject).With(map[string]any{"commit": h.Head[:12]}), msg.New(noticeSyncConflictDetail)
			}
		}
		c.notify(n, raise)
	}
}

// syncScopes are the parts a preview of documents of the settings repository lists.
func syncScopes(documents backup.Documents) []backup.Scope {
	scopes := []backup.Scope{backup.ScopeConfiguration, backup.ScopeUsers, backup.ScopeConfigurationSecrets, backup.ScopeUserCredentials}
	if documents.Netplane != nil {
		scopes = append(scopes, backup.ScopeNetplane)
	}
	return scopes
}

// syncImportPreview is GET /api/v1/sync/import/preview's answer: a restore's preview of the held head, what the
// join resolved, and why it cannot be accepted when it cannot.
type syncImportPreview struct {
	restorePreviewResponse
	Head      string `json:"head"`
	Principal string `json:"principal"`
	Date      string `json:"date"`
	Kind      string `json:"kind"`
	// Join is what joining the shared folder with this node's resolved; its own folder is then pushed alone.
	Join config.SyncImport `json:"join"`
	// Errors are why the import cannot be accepted (Keep may still be offered); empty when it can be.
	Errors []config.FieldError `json:"errors"`
	// SignsOut says accepting changes users or credentials, or records a deleted account this node has no record of,
	// which ends every session.
	SignsOut bool `json:"signsOut"`
	// OperationID is an Accept's that is being saved: a client that reloaded resumes it with this ID.
	OperationID string `json:"operationId,omitempty"`
}

// importErrors are why an import cannot be accepted, as field errors: a join's or validation's details, or the
// message of any other refusal.
func importErrors(err error) []config.FieldError {
	var f *config.Fault
	if errors.As(err, &f) && len(f.Details) > 0 {
		return f.Details
	}
	m := msg.Keep(syncImportInvalid, err)
	return []config.FieldError{{Message: m.Error(), Key: string(m.Key), Params: m.Params}}
}

// importChangesUsers says the import changes users or credentials, or records a deleted account this node has no
// record of, which identity.PreviewRestore counts.
func importChangesUsers(plan identity.RestorePreview) bool {
	return plan.UserChanges != (identity.RestoreCounts{}) || plan.CredentialChanges != (identity.RestoreCounts{}) || plan.Tombstones > 0
}

// importPreview serves GET /api/v1/sync/import/preview: computed on each request, as it diffs against the stores.
func (a *syncAPI) importPreview(w http.ResponseWriter, r *http.Request, actor requestActor) {
	if !a.backups.authorizeRestore(w, r, actor, nil, false) {
		return
	}
	src, err := a.sync.readImport(r.Context(), "")
	if err != nil {
		a.restoreFail(w, r, err)
		return
	}
	out := syncImportPreview{Errors: []config.FieldError{}, Head: src.head, Principal: src.principal, Date: src.date, Kind: src.kind, Join: src.report,
		restorePreviewResponse: restorePreviewResponse{State: "restore-preview", UnresolvedSecrets: []string{}, BlockingSecrets: []string{}, MissingRoleIDs: []string{},
			RecoveryAdministrators: []identity.RecoveryAdministrator{}, HardwareFindings: []hardwareFinding{}, Changes: []config.RestoreChange{}, Accounts: []identity.AccountChange{}}}
	out.Join.Dropped, out.Join.Moved, out.Join.Kept = nonNil(out.Join.Dropped), nonNil(out.Join.Moved), nonNil(out.Join.Kept)
	if src.reservation != nil {
		out.OperationID = src.reservation.OperationID
	}
	if src.refusal == nil {
		src.refusal = errors.Join(config.ValidateBackupDocuments(configurationDocuments(src.documents)),
			identity.ValidateBackupDocuments(identity.RestoreDocuments{Users: src.documents.Users, UserCredentials: src.documents.UserCredentials}))
	}
	if src.refusal != nil {
		out.Errors = importErrors(src.refusal)
		writeJSON(w, r, http.StatusOK, out)
		return
	}
	manifest := backup.Manifest{SavedVersion: src.version, Scopes: syncScopes(src.documents),
		Payloads: map[backup.Member]backup.Payload{}, SavedButUnappliedAreas: []string{}}
	manifest.CreatedAt, _ = time.Parse(time.RFC3339, src.date)
	preview, ok := a.backups.previewRestore(w, r, src.documents, manifest)
	if !ok {
		return
	}
	out.restorePreviewResponse = preview
	out.ExpectedIdentityRevision = src.revision // a head without users' documents previews no identity revision
	changed := preview.ExpectedSavedVersion != src.saved
	if src.documents.Users != nil {
		plan, err := a.backups.identities.PreviewRestore(r.Context(), identity.RestoreDocuments{Users: src.documents.Users, UserCredentials: src.documents.UserCredentials})
		if err != nil {
			writeIdentityError(w, r, err)
			return
		}
		out.SignsOut = importChangesUsers(plan)
		changed = changed || preview.ExpectedIdentityRevision != src.revision || plan.ExpectedIdentityRevision != src.revision
	}
	// The preconditions returned are the ones the diff was made against, and the documents joined with.
	if changed {
		writeMessage(w, r, http.StatusConflict, "SYNC_NOT_READY", msg.New(syncPreviewChanged))
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// accept serves POST /api/v1/sync/import: it saves the held head through the restore path, all stores, with the
// saved version and identity revision the preview showed as preconditions. It reserves the head under the
// coordinator's lock, restores without it (the restore takes the authorization lock), and finishes against the
// reservation. The users half is left out when the import changes no user or credential and records no deleted account
// this node has no record of, so no session ends.
func (a *syncAPI) accept(w http.ResponseWriter, r *http.Request, actor requestActor) {
	if !a.backups.authorizeRestore(w, r, actor, nil, false) {
		return
	}
	_, in, ok := decodeIdentityBody[struct {
		Password                 string `json:"password"`
		OperationID              string `json:"operationId"`
		ExpectedSavedVersion     string `json:"expectedSavedVersion"`
		ExpectedIdentityRevision *int64 `json:"expectedIdentityRevision"`
		ExpectedHead             string `json:"expectedHead"`
	}](w, r, syncBodyMax, "password", "operationId", "expectedSavedVersion", "expectedIdentityRevision", "expectedHead")
	if !ok {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	if in.ExpectedHead == "" || in.OperationID == "" || in.ExpectedSavedVersion == "" || in.ExpectedIdentityRevision == nil {
		writeMessage(w, r, http.StatusPreconditionRequired, "PRECONDITION_REQUIRED", msg.New(backupRestorePreconditionRequired))
		return
	}
	if !restoreOperationPattern.MatchString(in.OperationID) || !syncCommitID.MatchString(in.ExpectedHead) {
		writeIdentityError(w, r, identity.ErrInvalid) // a reservation must name a journal the engine can read back
		return
	}
	if !a.backups.expensive.TryLock() {
		writeMessage(w, r, http.StatusConflict, "BACKUP_BUSY", msg.New(backupBusy))
		return
	}
	defer a.backups.expensive.Unlock()
	if !a.backups.authorizeRestore(w, r, actor, password, true) {
		return
	}
	src, err := a.sync.readImport(r.Context(), in.ExpectedHead)
	if err != nil {
		// A retry of an accept already finished (by the engine's start, or before a later pull held another head):
		// its journal answers it.
		if journal, found, journalErr := a.backups.restores.readJournal(in.OperationID); journalErr == nil && found &&
			journal.State == "committed" && journal.Target == "sync:"+in.ExpectedHead {
			result := journal.Result
			writeJSON(w, r, http.StatusOK, restoreSavedResponse{State: "saved", SavedVersion: result.SavedVersion, IdentityRevision: result.IdentityRevision,
				UnresolvedSecrets: nonNil(result.UnresolvedSecrets), Replayed: true})
			return
		}
		a.restoreFail(w, r, err)
		return
	}
	resuming := src.reservation != nil && src.reservation.OperationID == in.OperationID
	if src.reservation != nil && !resuming {
		a.fail(w, r, errSyncAcceptInProgress)
		return
	}
	// release clears the reservation of an accept whose restore can have changed nothing: no journal was prepared for
	// it, or its operation ID names another restore's journal, or an abandoned one. A prepared journal keeps it: its
	// operation stays in flight, refusing a retry, until the engine's next start settles it.
	release := func(operation string) {
		if journal, found, err := a.backups.restores.readJournal(operation); err == nil &&
			(!found || journal.Target != "sync:"+src.head || journal.State == "abandoned") {
			a.sync.releaseImport(operation)
		}
	}
	// A resume whose restore is journaled is settled by its journal: a committed one is finished, a prepared one is
	// in flight until the next start. Otherwise it restores the join as it is now, whose refusal refuses it as it
	// does a first accept.
	if resuming {
		if journal, found, err := a.backups.restores.readJournal(in.OperationID); err == nil && found && journal.Target == "sync:"+src.head {
			switch journal.State {
			case "committed":
				result := journal.Result
				result.Replayed = true
				a.finishAccept(w, r, in.OperationID, result)
				return
			case "prepared":
				writeSecurityError(w, r, audit.ErrOperationInFlight)
				return
			}
		}
	}
	if src.refusal != nil {
		a.restoreFail(w, r, src.refusal)
		if resuming {
			release(in.OperationID)
		}
		return
	}
	if !validRestoreDocuments(w, r, src.documents) {
		if resuming {
			release(in.OperationID)
		}
		return
	}
	reservation := syncReservation{OperationID: in.OperationID, ExpectedSavedVersion: in.ExpectedSavedVersion, ExpectedIdentityRevision: *in.ExpectedIdentityRevision}
	if resuming {
		reservation = *src.reservation // the retry restores what the first attempt decided
	} else {
		var plan identity.RestorePreview // a head without users' documents changes none
		if src.documents.Users != nil || src.documents.UserCredentials != nil {
			if plan, err = a.backups.identities.PreviewRestore(r.Context(), identity.RestoreDocuments{Users: src.documents.Users, UserCredentials: src.documents.UserCredentials}); err != nil {
				writeIdentityError(w, r, err)
				return
			}
		}
		// A recovery administrator is the archive restore's, from the root console: not offered here.
		if plan.RequiresRootAdministrator {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(backupRecoveryAdminRootOnly))
			return
		}
		reservation.Identity = importChangesUsers(plan)
	}
	documents := src.documents
	if !reservation.Identity {
		documents.Users, documents.UserCredentials = nil, nil
	}
	revision := strconv.FormatInt(reservation.ExpectedIdentityRevision, 10)
	fingerprint := sha256.Sum256([]byte("sync-import\x00" + src.head + "\x00" + reservation.ExpectedSavedVersion + "\x00" + revision + "\x00" + strconv.FormatBool(reservation.Identity)))
	if _, err = a.sync.reserveImport(src.head, reservation); err != nil {
		a.restoreFail(w, r, err)
		return
	}
	// From here the accept runs to its end whether or not the client stays.
	r = r.WithContext(context.WithoutCancel(r.Context()))
	options := restoreOptions{OperationID: reservation.OperationID, ExpectedSavedVersion: reservation.ExpectedSavedVersion,
		ExpectedIdentityRevision: &reservation.ExpectedIdentityRevision, checkIdentity: !reservation.Identity}
	result, ok := a.backups.executeRestore(w, r, documents, options, fingerprint[:], "sync:"+src.head)
	if !ok {
		release(reservation.OperationID)
		return
	}
	a.finishAccept(w, r, reservation.OperationID, result)
}

// finishAccept finishes the Accept operation, whose restore saved result, and answers with it.
func (a *syncAPI) finishAccept(w http.ResponseWriter, r *http.Request, operation string, result coordinatedRestoreResult) {
	if err := a.sync.finishImport(context.WithoutCancel(r.Context()), operation, result.SavedVersion); err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, restoreSavedResponse{State: "saved", SavedVersion: result.SavedVersion, IdentityRevision: result.IdentityRevision,
		UnresolvedSecrets: nonNil(result.UnresolvedSecrets), Replayed: result.Replayed})
}

// keep serves POST /api/v1/sync/keep: this node's settings are written over the held head and pushed. It takes
// Accept's authorization and the head, and restores nothing. Audited with the head.
func (a *syncAPI) keep(w http.ResponseWriter, r *http.Request, actor requestActor) {
	if !a.backups.authorizeRestore(w, r, actor, nil, false) {
		return
	}
	_, in, ok := decodeIdentityBody[struct {
		Password     string `json:"password"`
		ExpectedHead string `json:"expectedHead"`
	}](w, r, syncBodyMax, "password", "expectedHead")
	if !ok {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	if in.ExpectedHead == "" {
		writeMessage(w, r, http.StatusPreconditionRequired, "PRECONDITION_REQUIRED", msg.New(backupRestorePreconditionRequired))
		return
	}
	if !syncCommitID.MatchString(in.ExpectedHead) {
		writeIdentityError(w, r, identity.ErrInvalid)
		return
	}
	if !a.backups.authorizeRestore(w, r, actor, password, true) {
		return
	}
	finish, err := beginAudit(r.Context(), a.audits, actor, audit.ActionSyncSettingsChanged, "keep "+in.ExpectedHead)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
		return
	}
	// Keep runs to its end, or rolls back, whether or not the client stays.
	if err = a.sync.keep(context.WithoutCancel(r.Context()), in.ExpectedHead); err != nil {
		finish(audit.ResultFailure)
		a.restoreFail(w, r, err)
		return
	}
	finish(audit.ResultSuccess)
	a.writeStatus(w, r)
}
