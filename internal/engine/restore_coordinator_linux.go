package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/jsonprofile"
	"github.com/andaru-project/andaru/internal/securefs"
)

var (
	errRestoreOperationConflict = errors.New("restore operation ID was reused with different content")
	errRestoreStateConflict     = errors.New("restore state no longer matches the recorded old or new outcome")
	// restoreJournalStates are a journal's states: prepared until both halves settle, then committed, or abandoned
	// when it can no longer settle.
	restoreJournalStates = []string{"prepared", "committed", "abandoned"}
	// errRestoreAbandoned is a recorded restore that never settled and was set aside; see reconcileLocked.
	errRestoreAbandoned = errors.New("the recorded restore was abandoned")
	// errJournalNewer is a journal of a format a newer Andaru wrote; it is left for that Andaru.
	errJournalNewer         = errors.New("restore journal of a newer format")
	restoreOperationPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	// restoreBackupIDPattern is an archive's backup ID, or sync: and the settings repository's commit restored, SHA-1.
	restoreBackupIDPattern = regexp.MustCompile(`^([0-9a-f]{32}|sync:[0-9a-f]{40})$`)
	// restoreJournalNewest is the newest journal format this Andaru reads.
	restoreJournalNewest = 2
)

type coordinatedIdentityStore interface {
	identity.Store
	identity.BackupStore
	RestoreMatches(context.Context, identity.BackupDocuments) (bool, error)
}

type coordinatedRestoreRequest struct {
	OperationID              string
	Fingerprint              []byte
	Actor                    authz.Actor
	Source                   string
	Target                   string
	ExpectedSavedVersion     config.Version
	ExpectedIdentityRevision int64
	Configuration            config.RestoreDocuments
	Identity                 identity.RestoreDocuments
	RootAdministrator        *identity.RootAdministrator
	// CheckIdentityRevision refuses, under the authorization lock, a restore that leaves the users half out when the
	// identity store moved past ExpectedIdentityRevision: an accepted import whose users the node already holds.
	CheckIdentityRevision bool
}

type coordinatedRestoreResult struct {
	SavedVersion      config.Version `json:"savedVersion,omitempty"`
	IdentityRevision  int64          `json:"identityRevision,omitempty"`
	UnresolvedSecrets []string       `json:"unresolvedSecrets"`
	Replayed          bool           `json:"replayed"`
}

// restoreJournalRecord is what a settled journal keeps: what a replay and the audit's reconciliation read.
type restoreJournalRecord struct {
	SchemaVersion int                      `json:"schemaVersion"`
	OperationID   string                   `json:"operationId"`
	RequestHash   string                   `json:"requestHash"`
	State         string                   `json:"state"`
	Actor         authz.Actor              `json:"actor"`
	Source        string                   `json:"source"`
	Target        string                   `json:"target"`
	Result        coordinatedRestoreResult `json:"result"`
}

// restoreJournal is a restore's journal: its record and, while it is prepared, what crash recovery publishes, the
// stores' target documents with their secrets. A settled journal drops them (settled).
type restoreJournal struct {
	restoreJournalRecord
	ExpectedSavedVersion     config.Version            `json:"expectedSavedVersion,omitempty"`
	TargetSavedVersion       config.Version            `json:"targetSavedVersion,omitempty"`
	Configuration            config.RestoreDocuments   `json:"configuration,omitzero"`
	ExpectedIdentityRevision int64                     `json:"expectedIdentityRevision,omitempty"`
	TargetIdentityRevision   int64                     `json:"targetIdentityRevision,omitempty"`
	Identity                 identity.RestoreDocuments `json:"identity,omitzero"`
}

// settled is the journal in state, committed or abandoned: its record alone.
func (j restoreJournal) settled(state string) restoreJournal {
	j.State = state
	return restoreJournal{restoreJournalRecord: j.restoreJournalRecord}
}

// settledJournal reads a settled journal's record, past the payload an Andaru before this one kept in it, which it
// never decodes.
type settledJournal struct {
	restoreJournalRecord
	ExpectedSavedVersion     unread `json:"expectedSavedVersion"`
	TargetSavedVersion       unread `json:"targetSavedVersion"`
	Configuration            unread `json:"configuration"`
	ExpectedIdentityRevision unread `json:"expectedIdentityRevision"`
	TargetIdentityRevision   unread `json:"targetIdentityRevision"`
	Identity                 unread `json:"identity"`
}

// unread is a journal field read past; it says whether the journal had it.
type unread bool

func (u *unread) UnmarshalJSON([]byte) error {
	*u = true
	return nil
}

// kept says the settled journal still holds payload.
func (j settledJournal) kept() bool {
	return bool(j.ExpectedSavedVersion || j.TargetSavedVersion || j.Configuration || j.ExpectedIdentityRevision || j.TargetIdentityRevision || j.Identity)
}

type restoreCoordinator struct {
	configuration *config.Store
	identities    coordinatedIdentityStore
	security      *securityCoordinator
	stateDir      string
	crash         func(string) error
	// consolePassword gives the console account admin a password hash (identity.ConsoleHash); nil gives none.
	consolePassword func(ctx context.Context, hash []byte) error
	// consolePending records a console change pending before the identity documents commit (pendingConsole).
	consolePending func() (func(), error)
}

func newRestoreCoordinator(configuration *config.Store, identities coordinatedIdentityStore, security *securityCoordinator, stateDir string) *restoreCoordinator {
	return &restoreCoordinator{configuration: configuration, identities: identities, security: security, stateDir: stateDir}
}

func (c *restoreCoordinator) Execute(ctx context.Context, request coordinatedRestoreRequest) (coordinatedRestoreResult, error) {
	if !restoreOperationPattern.MatchString(request.OperationID) || !validRestoreActor(request.Actor) || !validSource(request.Source) || !restoreBackupIDPattern.MatchString(request.Target) || (request.Configuration.Configuration == nil && request.Configuration.ConfigurationSecrets == nil && request.Identity.Users == nil && request.Identity.UserCredentials == nil) {
		return coordinatedRestoreResult{}, identity.ErrInvalid
	}
	requestHash, err := c.identities.HashRequest(ctx, request.Fingerprint)
	if err != nil {
		return coordinatedRestoreResult{}, err
	}
	if _, err = c.security.audits.Begin(ctx, audit.Intent{OperationID: request.OperationID, Actor: request.Actor, Source: request.Source, Action: audit.ActionBackupRestored, Target: request.Target, RequestHash: requestHash, Category: audit.CategoryProtected}); err != nil {
		return coordinatedRestoreResult{}, err
	}
	var result coordinatedRestoreResult
	err = generation.Observe(ctx, generation.Dir(c.stateDir), func(generation.Observation) error {
		return c.security.withAuthorizationLock(ctx, func() error {
			var executeErr error
			if result, executeErr = c.executeLocked(ctx, request, requestHash); executeErr != nil {
				return executeErr
			}
			// Only once the journal is settled: until then, crash recovery expects the identities as the restore left
			// them. The restore stands when this fails, and the next start reconciles again.
			if err := c.security.reconcileProviderAccounts(ctx, c.configuration); err != nil {
				slog.ErrorContext(ctx, "provider accounts may keep roles the restored settings took away", "error", err)
			}
			return nil
		})
	})
	if err != nil {
		if errors.Is(err, errRestoreAbandoned) || errors.Is(err, errJournalNewer) {
			return result, errors.Join(err, c.security.audits.Finish(ctx, audit.Outcome{OperationID: request.OperationID, Result: audit.ResultNotCommitted}))
		}
		if _, found, journalErr := c.readJournal(request.OperationID); journalErr == nil && !found {
			err = errors.Join(err, c.security.audits.Finish(ctx, audit.Outcome{OperationID: request.OperationID, Result: audit.ResultNotCommitted}))
		}
		return result, err
	}
	_ = c.security.audits.Finish(ctx, audit.Outcome{OperationID: request.OperationID, Result: audit.ResultSuccess})
	return result, nil
}

// Replay is the result of the committed restore operationID, for a retry of the request fingerprint names that finds
// nothing left to do; false when no committed restore has operationID.
func (c *restoreCoordinator) Replay(ctx context.Context, operationID string, fingerprint []byte) (coordinatedRestoreResult, bool, error) {
	journal, found, err := c.readJournal(operationID)
	if err != nil || !found || journal.State != "committed" {
		return coordinatedRestoreResult{}, false, err
	}
	requestHash, err := c.identities.HashRequest(ctx, fingerprint)
	if err != nil {
		return coordinatedRestoreResult{}, false, err
	}
	if journal.RequestHash != requestHash {
		return coordinatedRestoreResult{}, false, errRestoreOperationConflict
	}
	journal.Result.Replayed = true
	return journal.Result, true, nil
}

func (c *restoreCoordinator) executeLocked(ctx context.Context, request coordinatedRestoreRequest, requestHash string) (result coordinatedRestoreResult, err error) {
	existing, found, err := c.readJournal(request.OperationID)
	if err != nil {
		return result, err
	}
	if found {
		if existing.RequestHash != requestHash {
			return result, errRestoreOperationConflict
		}
		if existing.State == "committed" {
			existing.Result.Replayed = true
			return existing.Result, nil
		}
		if existing.State == "abandoned" {
			return result, errRestoreAbandoned
		}
		if err = c.reconcileLocked(ctx, &existing); err != nil {
			return result, err
		}
		existing.Result.Replayed = true
		return existing.Result, nil
	}

	if request.CheckIdentityRevision && request.Identity.Users == nil && request.Identity.UserCredentials == nil {
		revision, err := c.identities.Revision(ctx)
		if err != nil {
			return result, err
		}
		if revision != request.ExpectedIdentityRevision {
			return result, identity.ErrConflict
		}
	}
	// A client that goes away must not stop this between the two halves: the journal would stay unsettled, and the next
	// save of anything would keep the engine from starting. The identities' transaction ends with the context it began with.
	ctx = context.WithoutCancel(ctx)
	var preparedConfig *config.PreparedRestore
	if request.Configuration.Configuration != nil || request.Configuration.ConfigurationSecrets != nil {
		preparedConfig, err = c.configuration.PrepareRestore(ctx, request.Actor, request.ExpectedSavedVersion, request.Configuration)
		if err != nil {
			return result, err
		}
		defer func() { err = errors.Join(err, preparedConfig.Close()) }()
	}
	var preparedIdentity *identity.PreparedRestore
	identityPublished := false
	if request.Identity.Users != nil || request.Identity.UserCredentials != nil {
		preparedIdentity, err = c.identities.PrepareRestore(ctx, request.ExpectedIdentityRevision, request.Identity, request.RootAdministrator)
		if err != nil {
			return result, err
		}
		defer func() { err = errors.Join(err, preparedIdentity.Close()) }()
	}

	journal := restoreJournal{restoreJournalRecord: restoreJournalRecord{SchemaVersion: journalSchema(request.Target), OperationID: request.OperationID, RequestHash: requestHash, State: "prepared", Actor: request.Actor, Source: request.Source, Target: request.Target}, ExpectedSavedVersion: request.ExpectedSavedVersion, ExpectedIdentityRevision: request.ExpectedIdentityRevision}
	if preparedConfig != nil {
		journal.Configuration = preparedConfig.TargetDocuments()
		journal.TargetSavedVersion = preparedConfig.TargetVersion()
		journal.Result.SavedVersion = journal.TargetSavedVersion
		journal.Result.UnresolvedSecrets = slices.Clone(preparedConfig.Preview().UnresolvedSecrets)
	}
	if preparedIdentity != nil {
		target := preparedIdentity.TargetDocuments()
		journal.Identity = identity.RestoreDocuments{Users: target.Users, UserCredentials: target.UserCredentials}
		journal.TargetIdentityRevision = target.IdentityRevision
		journal.Result.IdentityRevision = target.IdentityRevision
	}
	if journal.Result.UnresolvedSecrets == nil {
		journal.Result.UnresolvedSecrets = []string{}
	}
	if preparedIdentity != nil {
		undo, markErr := markConsole(c.consolePending)
		if markErr != nil {
			return result, markErr
		}
		// A restore that fails before its identity documents commit takes the record back; one that committed them, or
		// whose journal the next start finishes, gives the console the hash itself (reconcileLocked).
		defer func() {
			if err != nil && !identityPublished {
				undo()
			}
		}()
	}
	if err = c.writeJournal(journal); err != nil {
		return result, err
	}
	if err = c.atCrashPoint("after-journal"); err != nil {
		return result, err
	}
	if preparedConfig != nil {
		if err = c.atCrashPoint("before-config-publication"); err != nil {
			return result, err
		}
		published, publishErr := preparedConfig.Publish(ctx)
		if publishErr != nil {
			return result, publishErr
		}
		if published.SavedVersion != journal.TargetSavedVersion {
			return result, errRestoreStateConflict
		}
		if err = c.atCrashPoint("after-config-publication"); err != nil {
			return result, err
		}
	}
	if preparedIdentity != nil {
		if err = c.atCrashPoint("before-identity-publication"); err != nil {
			return result, err
		}
		published, publishErr := preparedIdentity.Publish(ctx)
		if publishErr != nil {
			return result, publishErr
		}
		identityPublished = true
		if published.IdentityRevision != journal.TargetIdentityRevision {
			return result, errRestoreStateConflict
		}
		// The console follows the restored main administrator's password when the restore carried its hash (#538).
		followStoredConsole(ctx, c.identities, c.consolePassword)
		if err = c.atCrashPoint("after-identity-publication"); err != nil {
			return result, err
		}
	}
	if err = c.writeJournal(journal.settled("committed")); err != nil {
		return result, err
	}
	return journal.Result, nil
}

func (c *restoreCoordinator) Reconcile(ctx context.Context) error {
	journals, err := c.readJournals()
	if err != nil {
		return err
	}
	for i := range journals {
		journal := &journals[i]
		if journal.State == "committed" || journal.State == "abandoned" {
			continue
		}
		if err = generation.Observe(ctx, generation.Dir(c.stateDir), func(generation.Observation) error {
			return c.security.withAuthorizationLock(ctx, func() error { return c.reconcileLocked(ctx, journal) })
		}); err != nil && !errors.Is(err, errRestoreAbandoned) {
			return fmt.Errorf("reconcile restore operation %s: %w", journal.OperationID, err)
		}
	}
	if err = c.security.audits.Reconcile(ctx, restoreAuditSource{coordinator: c, next: c.security}); err != nil && !errors.Is(err, audit.ErrReconciliationComplete) {
		return fmt.Errorf("reconcile restore audit: %w", err)
	}
	return nil
}

type restoreAuditSource struct {
	coordinator *restoreCoordinator
	next        audit.OperationSource
}

func (s restoreAuditSource) LookupOperation(ctx context.Context, operationID string) (audit.OperationRecord, bool, error) {
	journal, found, err := s.coordinator.readJournal(operationID)
	if errors.Is(err, errJournalNewer) {
		err = nil // looked up as an unsettled restore is
	}
	if err != nil || !found || journal.State != "committed" {
		if err != nil {
			return audit.OperationRecord{}, false, err
		}
		return s.next.LookupOperation(ctx, operationID)
	}
	return audit.OperationRecord{
		OperationID: journal.OperationID, RequestHash: journal.RequestHash, Actor: journal.Actor, Source: journal.Source,
		Action: audit.ActionBackupRestored, Target: journal.Target, Category: audit.CategoryProtected,
		Outcome: audit.Outcome{OperationID: journal.OperationID, Result: audit.ResultSuccess},
	}, true, nil
}

func (c *restoreCoordinator) reconcileLocked(ctx context.Context, journal *restoreJournal) error {
	if journal.State != "prepared" {
		return errRestoreStateConflict
	}
	// A configuration half published and then set aside by a rollback, with every other newer version, is done: a
	// later save cannot have taken its version while this journal stayed unsettled, since that stops every start.
	setAside := false
	if journal.TargetSavedVersion != "" {
		var err error
		if setAside, err = c.configuration.Newer(ctx, journal.TargetSavedVersion); err != nil {
			return err
		}
	}
	if journal.TargetSavedVersion != "" && !setAside {
		matches, err := c.configuration.RestoreMatches(ctx, journal.TargetSavedVersion, journal.Configuration)
		if err != nil {
			return err
		}
		if !matches {
			// It must be published now. When this Andaru cannot, the restore is abandoned rather than stopping every
			// start: the version it expected was set aside by a rollback, or its configuration does not read here
			// without provisional choices (settings safe mode). Nothing is published, and the identities stay as
			// they are.
			expectedNewer := false
			if journal.ExpectedSavedVersion != "" {
				if expectedNewer, err = c.configuration.Newer(ctx, journal.ExpectedSavedVersion); err != nil {
					return err
				}
			}
			// The journal holds the secrets in the store's own form, not a backup's, so the configuration alone is read.
			restorable, err := config.RestorableHere(config.RestoreDocuments{Configuration: journal.Configuration.Configuration})
			if err != nil {
				return err
			}
			if expectedNewer || !restorable {
				return c.abandon(journal)
			}
			current, err := c.configuration.Export(ctx, "", true)
			if err != nil {
				return err
			}
			if current.SavedVersion != journal.ExpectedSavedVersion {
				return errRestoreStateConflict
			}
			portable, err := journal.Configuration.Portable(journal.TargetSavedVersion)
			if err != nil {
				return err
			}
			prepared, err := c.configuration.PrepareRestore(ctx, journal.Actor, journal.ExpectedSavedVersion, portable)
			if err != nil {
				return err
			}
			published, publishErr := prepared.Publish(ctx)
			closeErr := prepared.Close()
			if publishErr != nil || closeErr != nil {
				return errors.Join(publishErr, closeErr)
			}
			if published.SavedVersion != journal.TargetSavedVersion {
				return errRestoreStateConflict
			}
		}
	}
	if journal.TargetIdentityRevision != 0 {
		target := identity.BackupDocuments{IdentityRevision: journal.TargetIdentityRevision, Users: journal.Identity.Users, UserCredentials: journal.Identity.UserCredentials}
		matches, err := c.identities.RestoreMatches(ctx, target)
		if err != nil {
			return err
		}
		if !matches {
			current, err := c.identities.Revision(ctx)
			if err != nil {
				return err
			}
			if current != journal.ExpectedIdentityRevision {
				return errRestoreStateConflict
			}
			prepared, err := c.identities.PrepareRestore(ctx, current, journal.Identity, nil)
			if err != nil {
				return err
			}
			published, publishErr := prepared.Publish(ctx)
			closeErr := prepared.Close()
			if publishErr != nil || closeErr != nil {
				return errors.Join(publishErr, closeErr)
			}
			if published.IdentityRevision != journal.TargetIdentityRevision {
				return errRestoreStateConflict
			}
		}
		// Published before a crash or now, the console may not have followed it yet (#538).
		followStoredConsole(ctx, c.identities, c.consolePassword)
	}
	*journal = journal.settled("committed")
	return c.writeJournal(*journal)
}

// abandon records that a prepared restore can no longer settle, and says so to the caller.
func (c *restoreCoordinator) abandon(journal *restoreJournal) error {
	slog.Warn("restore abandoned: it never settled and can no longer", "operation", journal.OperationID)
	*journal = journal.settled("abandoned")
	if err := c.writeJournal(*journal); err != nil {
		return err
	}
	return errRestoreAbandoned
}

func (c *restoreCoordinator) atCrashPoint(point string) error {
	if c.crash == nil {
		return nil
	}
	return c.crash(point)
}

func (c *restoreCoordinator) journalDir() string {
	return filepath.Join(c.stateDir, "restore-operations")
}
func (c *restoreCoordinator) journalPath(operationID string) string {
	return filepath.Join(c.journalDir(), operationID+".json")
}

func (c *restoreCoordinator) ensureJournalDir() error {
	dir := c.journalDir()
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 || !securefs.RootOwned(info) {
		return errors.New("restore journal directory must be root-owned 0700")
	}
	return nil
}

func validRestoreActor(actor authz.Actor) bool {
	_, err := actor.CanonicalLabel()
	return err == nil
}

func (c *restoreCoordinator) writeJournal(journal restoreJournal) error {
	if !restoreOperationPattern.MatchString(journal.OperationID) || !validRestoreActor(journal.Actor) || !validSource(journal.Source) || !restoreBackupIDPattern.MatchString(journal.Target) || journal.SchemaVersion != journalSchema(journal.Target) || !slices.Contains(restoreJournalStates, journal.State) || journal.RequestHash == "" {
		return errRestoreStateConflict
	}
	if err := c.ensureJournalDir(); err != nil {
		return err
	}
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.journalDir(), ".restore-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err = tmp.Chmod(0o600); err == nil {
		_, err = tmp.Write(raw)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if err == nil {
		err = tmp.Close()
	} else {
		_ = tmp.Close()
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmpPath, c.journalPath(journal.OperationID)); err != nil {
		return err
	}
	dir, err := os.Open(c.journalDir())
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// readJournal is operationID's journal, a settled one's record alone; false when there is none.
func (c *restoreCoordinator) readJournal(operationID string) (restoreJournal, bool, error) {
	journal, _, found, err := c.loadJournal(operationID)
	return journal, found, err
}

// loadJournal is readJournal, and whether the journal is settled yet still holds payload.
func (c *restoreCoordinator) loadJournal(operationID string) (restoreJournal, bool, bool, error) {
	if !restoreOperationPattern.MatchString(operationID) {
		return restoreJournal{}, false, false, identity.ErrInvalid
	}
	path := c.journalPath(operationID)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return restoreJournal{}, false, false, nil
	}
	if err != nil {
		return restoreJournal{}, false, false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !securefs.RootOwned(info) {
		return restoreJournal{}, false, false, errRestoreStateConflict
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return restoreJournal{}, false, false, err
	}
	journal, kept, err := decodeRestoreJournal(raw)
	return journal, kept, err == nil, err
}

func (c *restoreCoordinator) readJournals() ([]restoreJournal, error) {
	if err := c.ensureJournalDir(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(c.journalDir())
	if err != nil {
		return nil, err
	}
	journals := make([]restoreJournal, 0, len(entries))
	removedTemporary := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".restore-") {
			info, infoErr := entry.Info()
			if infoErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !securefs.RootOwned(info) {
				return nil, errors.Join(infoErr, errRestoreStateConflict)
			}
			if err = os.Remove(filepath.Join(c.journalDir(), entry.Name())); err != nil {
				return nil, err
			}
			removedTemporary = true
			continue
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			return nil, errors.New("unexpected restore journal entry")
		}
		operationID := strings.TrimSuffix(entry.Name(), ".json")
		journal, kept, found, err := c.loadJournal(operationID)
		if errors.Is(err, errJournalNewer) {
			slog.Warn("restore journal of a newer Andaru left alone", "operation", operationID)
			continue
		}
		if err != nil || !found {
			return nil, errors.Join(err, errRestoreStateConflict)
		}
		// An earlier Andaru kept a settled restore's documents and secrets: only the record stays.
		if kept {
			if err = c.writeJournal(journal); err != nil {
				return nil, err
			}
		}
		journals = append(journals, journal)
	}
	if removedTemporary {
		dir, openErr := os.Open(c.journalDir())
		if openErr != nil {
			return nil, openErr
		}
		if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(journals, func(a, b restoreJournal) int { return strings.Compare(a.OperationID, b.OperationID) })
	return journals, nil
}

// journalSchema is a journal's format: 2 for a restore from the settings repository, so an Andaru from before it,
// which reads format 1 only, leaves the journal alone rather than failing its start on the sync: target.
func journalSchema(target string) int {
	if strings.HasPrefix(target, "sync:") {
		return 2
	}
	return 1
}

// decodeRestoreJournal reads a journal, a settled one's record alone, and says whether a settled one holds payload.
func decodeRestoreJournal(raw []byte) (restoreJournal, bool, error) {
	if !jsonprofile.Valid(raw, true) {
		return restoreJournal{}, false, errRestoreStateConflict
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var head struct {
		SchemaVersion int    `json:"schemaVersion"`
		State         string `json:"state"`
	}
	// A type error in another field still fills SchemaVersion: a newer format is left alone whatever its fields hold.
	if _ = json.Unmarshal(raw, &head); head.SchemaVersion > restoreJournalNewest {
		return restoreJournal{}, false, errJournalNewer
	}
	var journal restoreJournal
	var settled settledJournal
	into := any(&journal)
	if head.State == "committed" || head.State == "abandoned" {
		into = &settled
	}
	if decoder.Decode(into) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return restoreJournal{}, false, errRestoreStateConflict
	}
	if into == &settled {
		journal = restoreJournal{restoreJournalRecord: settled.restoreJournalRecord}
	}
	if journal.SchemaVersion != journalSchema(journal.Target) || !restoreOperationPattern.MatchString(journal.OperationID) || !validRestoreActor(journal.Actor) || !validSource(journal.Source) || !restoreBackupIDPattern.MatchString(journal.Target) || !slices.Contains(restoreJournalStates, journal.State) || journal.RequestHash == "" {
		return restoreJournal{}, false, errRestoreStateConflict
	}
	return journal, settled.kept(), nil
}
