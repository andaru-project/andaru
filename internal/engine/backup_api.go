package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/jsonprofile"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/render"
	"github.com/andaru-project/andaru/internal/reset"
)

// Message keys of the backup API.
const (
	backupArchiveMalformed              msg.Key = "api.backup.archiveMalformed"
	backupArchiveTooLarge               msg.Key = "api.backup.archiveTooLarge"
	backupArchiveUnsupported            msg.Key = "api.backup.archiveUnsupported"
	backupBusy                          msg.Key = "api.backup.busy"
	backupCaptureUnavailable            msg.Key = "api.backup.captureUnavailable"
	backupContentTypeMultipart          msg.Key = "api.backup.contentTypeMultipart"
	backupInventoryUnavailable          msg.Key = "api.backup.inventoryUnavailable"
	backupOptionsInvalid                msg.Key = "api.backup.optionsInvalid"
	backupOptionsTooLarge               msg.Key = "api.backup.optionsTooLarge"
	backupPassphraseInvalid             msg.Key = "api.backup.passphraseInvalid"
	backupPassphraseMismatch            msg.Key = "api.backup.passphraseMismatch"
	backupProcessingUnavailable         msg.Key = "api.backup.processingUnavailable"
	backupQueryNotSupported             msg.Key = "api.backup.queryNotSupported"
	backupRecoveryAdminRootOnly         msg.Key = "api.backup.recoveryAdminRootOnly"
	backupRestoreAbandoned              msg.Key = "api.backup.restoreAbandoned"
	backupRestoreBodyInvalid            msg.Key = "api.backup.restoreBodyInvalid"
	backupRestoreConflict               msg.Key = "api.backup.restoreConflict"
	backupRestoreNewer                  msg.Key = "api.backup.restoreNewer"
	backupRestoreOptionsInvalid         msg.Key = "api.backup.restoreOptionsInvalid"
	backupRestorePreconditionRequired   msg.Key = "api.backup.restorePreconditionRequired"
	backupRestoreReconciliationRequired msg.Key = "api.backup.restoreReconciliationRequired"
	backupRestoreSSHKeysForbidden       msg.Key = "api.backup.restoreSSHKeysForbidden"
	backupRestoreStoresInvalid          msg.Key = "api.backup.restoreStoresInvalid"
	backupRestoreTooLarge               msg.Key = "api.backup.restoreTooLarge"
	backupPasswordIncorrect             msg.Key = "api.backup.passwordIncorrect"
	backupRestoreForbidden              msg.Key = "api.backup.restoreForbidden"
	backupSecretExportAuditFailed       msg.Key = "api.backup.secretExportAuditFailed"
	backupSecretExportForbidden         msg.Key = "api.backup.secretExportForbidden"
	backupSessionRequired               msg.Key = "api.backup.sessionRequired"
	backupStoreNotInArchive             msg.Key = "api.backup.storeNotInArchive"
)

const (
	backupPath         = "/api/v1/backups"
	restorePreviewPath = "/api/v1/restores/preview"
	restorePath        = "/api/v1/restores"
	backupOptionsMax   = 64 << 10
	// MaxRestoreBody is the largest body the engine takes: a restore's, the archive with its options and the form around
	// them.
	MaxRestoreBody = backup.MaxArchiveSize + backupOptionsMax + 16<<10
)

var buildVersion = "development"

// Every version this engine saves says which Andaru wrote it.
func init() { config.Writer = buildVersion }

type backupCreateOptions struct {
	IncludeSecrets     *bool  `json:"includeSecrets"`
	IncludeCredentials *bool  `json:"includeCredentials,omitempty"`
	IncludeNetplane    *bool  `json:"includeNetplane,omitempty"` // the devices Netplane polls, with their credentials
	Passphrase         string `json:"passphrase,omitempty"`
	Password           string `json:"password,omitempty"`
}

type rootAdministratorOptions struct {
	AccountID   string `json:"accountId,omitempty"`
	Login       string `json:"login,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	Password    string `json:"password"`
}

type restoreOptions struct {
	Passphrase               string                    `json:"passphrase,omitempty"`
	Stores                   []string                  `json:"stores,omitempty"`
	OperationID              string                    `json:"operationId,omitempty"`
	ExpectedSavedVersion     string                    `json:"expectedSavedVersion,omitempty"`
	ExpectedIdentityRevision *int64                    `json:"expectedIdentityRevision,omitempty"`
	RootAdministrator        *rootAdministratorOptions `json:"rootAdministrator,omitempty"`
	Password                 string                    `json:"password,omitempty"` // the account's, to restore
	// checkIdentity holds a restore without the users half to ExpectedIdentityRevision (an accepted import).
	checkIdentity bool
}

type restoreCounts struct {
	Created int `json:"created"`
	Updated int `json:"updated"`
	Deleted int `json:"deleted"`
}

type hardwareFinding struct {
	Code    string         `json:"code"`
	Path    string         `json:"path"`
	Message string         `json:"message"`
	Key     string         `json:"key,omitempty"`
	Params  map[string]any `json:"params,omitempty"`
}

type restorePreviewResponse struct {
	State                     string                           `json:"state"`
	Manifest                  backup.Manifest                  `json:"manifest"`
	ExpectedSavedVersion      config.Version                   `json:"expectedSavedVersion,omitempty"`
	ExpectedIdentityRevision  int64                            `json:"expectedIdentityRevision"`
	ConfigurationChanges      restoreCounts                    `json:"configurationChanges"`
	SecretChanges             restoreCounts                    `json:"secretChanges"`
	UserChanges               restoreCounts                    `json:"userChanges"`
	CredentialChanges         restoreCounts                    `json:"credentialChanges"`
	NetplaneChanges           *restoreCounts                   `json:"netplaneChanges,omitempty"` // set when it restores devices
	UnresolvedSecrets         []string                         `json:"unresolvedSecrets"`
	BlockingSecrets           []string                         `json:"blockingSecrets"`
	MissingRoleIDs            []string                         `json:"missingRoleIds"`
	RequiresRootAdministrator bool                             `json:"requiresRootAdministrator"`
	RecoveryAdministrators    []identity.RecoveryAdministrator `json:"recoveryAdministrators"`
	HardwareFindings          []hardwareFinding                `json:"hardwareFindings"`
	Changes                   []config.RestoreChange           `json:"changes"`
	ChangeCount               int                              `json:"changeCount"`
	Accounts                  []identity.AccountChange         `json:"accounts"`
}

type inspectionResponse struct {
	State    string          `json:"state"`
	Manifest backup.Manifest `json:"manifest"`
}

type restoreSavedResponse struct {
	State             string         `json:"state"`
	SavedVersion      config.Version `json:"savedVersion,omitempty"`
	IdentityRevision  int64          `json:"identityRevision,omitempty"`
	UnresolvedSecrets []string       `json:"unresolvedSecrets"`
	Replayed          bool           `json:"replayed"`
}

type backupHandler struct {
	store      *config.Store
	identities coordinatedIdentityStore
	security   *securityCoordinator
	restores   *restoreCoordinator
	stateDir   string
	readLinks  func(context.Context) ([]host.LinkStatus, error)
	expensive  sync.Mutex
	box        reset.Box // what a factory reset works on
}

func newBackupHandler(store *config.Store, identities coordinatedIdentityStore, security *securityCoordinator, stateDir string, readLinks func(context.Context) ([]host.LinkStatus, error)) *backupHandler {
	return &backupHandler{store: store, identities: identities, security: security, restores: newRestoreCoordinator(store, identities, security, stateDir), stateDir: stateDir, readLinks: readLinks, box: reset.Box{StateDir: stateDir}}
}

func isBackupPath(path string) bool {
	return path == backupPath || path == restorePreviewPath || path == restorePath || path == factoryResetPath
}

func (h *backupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !isBackupPath(r.URL.Path) {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	// The factory reset's offer is read with GET (factoryResetOffer); everything else is a POST.
	offer := r.URL.Path == factoryResetPath && r.Method == http.MethodGet
	if r.Method != http.MethodPost && !offer {
		allow := http.MethodPost
		if r.URL.Path == factoryResetPath {
			allow = "GET, POST"
		}
		w.Header().Set("Allow", allow)
		writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
		return
	}
	if r.URL.RawQuery != "" {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(backupQueryNotSupported))
		return
	}
	if offer {
		h.factoryResetOffer(w, r)
		return
	}
	switch r.URL.Path {
	case backupPath:
		h.create(w, r)
		return
	case factoryResetPath:
		h.factoryReset(w, r)
		return
	}
	h.restore(w, r, r.URL.Path == restorePreviewPath)
}

func (h *backupHandler) create(w http.ResponseWriter, r *http.Request) {
	if !jsonContentType(r.Header.Get("Content-Type")) {
		writeMessage(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_CONTENT", msg.New(identityContentTypeJson))
		return
	}
	raw, err := readRequestBody(w, r, backupOptionsMax)
	if err != nil {
		writeMessage(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", msg.New(backupOptionsTooLarge))
		return
	}
	var options backupCreateOptions
	if !strictJSON(raw, &options, "includeSecrets", "includeCredentials", "includeNetplane", "passphrase", "password") || options.IncludeSecrets == nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(backupOptionsInvalid))
		return
	}
	includeCredentials := options.IncludeCredentials != nil && *options.IncludeCredentials
	includeNetplane := options.IncludeNetplane != nil && *options.IncludeNetplane
	sensitive := *options.IncludeSecrets || includeCredentials || includeNetplane
	if sensitive && backup.ValidateNewPassphrase(options.Passphrase) != nil || !sensitive && (options.Passphrase != "" || options.Password != "") {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(backupPassphraseMismatch).With(map[string]any{"min": backup.MinPassphraseChars}))
		return
	}
	if !h.expensive.TryLock() {
		writeMessage(w, r, http.StatusConflict, "BACKUP_BUSY", msg.New(backupBusy))
		return
	}
	defer h.expensive.Unlock()
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(backupSessionRequired))
		return
	}
	password := []byte(options.Password)
	defer clear(password)
	if sensitive && !h.security.allowSecretExport(w, r, actor, password) {
		return
	}
	var exportIntent audit.Intent
	if sensitive {
		var operationID [16]byte
		if _, err = rand.Read(operationID[:]); err != nil {
			writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(backupSecretExportAuditFailed))
			return
		}
		requestHash, hashErr := h.identities.HashRequest(r.Context(), withoutFields(raw, "passphrase", "password")) // #511
		if hashErr != nil {
			writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(backupSecretExportAuditFailed))
			return
		}
		exportIntent = audit.Intent{OperationID: hex.EncodeToString(operationID[:]), Actor: actor.Actor, Source: actor.Source, Action: audit.ActionSecretExported, RequestHash: requestHash, Category: audit.CategoryProtected}
	}

	var documents config.BackupDocuments
	var identityDocuments identity.BackupDocuments
	var observed generation.Observation
	captured := time.Time{}
	auditStarted, auditFinished := false, false
	defer func() {
		if auditStarted && !auditFinished {
			_ = h.security.audits.Finish(context.WithoutCancel(r.Context()), audit.Outcome{OperationID: exportIntent.OperationID, Result: audit.ResultNotCommitted})
		}
	}()
	err = generation.Observe(r.Context(), generation.Dir(h.stateDir), func(value generation.Observation) error {
		observed = value
		return h.security.withAuthorizationLock(r.Context(), func() error {
			if sensitive {
				if err := h.security.checkPassword(r.Context(), actor, password); err != nil {
					return err
				}
				if _, err := h.security.audits.Begin(r.Context(), exportIntent); err != nil {
					return err
				}
				auditStarted = true
			}
			var exportErr error
			documents, exportErr = h.store.Export(r.Context(), "", *options.IncludeSecrets || includeNetplane)
			if !*options.IncludeSecrets {
				documents.ConfigurationSecrets = nil
			}
			if !includeNetplane {
				documents.Netplane = nil
			}
			if exportErr == nil {
				identityDocuments, exportErr = h.identities.ExportBackup(r.Context(), includeCredentials)
			}
			captured = time.Now().UTC()
			return exportErr
		})
	})
	if errors.Is(err, identity.ErrAuthentication) {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(backupSecretExportForbidden))
		return
	}
	if errors.Is(err, identity.ErrRateLimited) {
		writeIdentityError(w, r, err)
		return
	}
	if err != nil {
		if errors.Is(err, audit.ErrOperationConflict) || errors.Is(err, audit.ErrOperationInFlight) || errors.Is(err, audit.ErrGeneralSaturated) || errors.Is(err, audit.ErrProtectedSaturated) || errors.Is(err, audit.ErrStorage) || errors.Is(err, audit.ErrIntegrity) || errors.Is(err, audit.ErrReconciliationRequired) {
			writeSecurityError(w, r, err)
		} else {
			writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(backupCaptureUnavailable))
		}
		return
	}
	realized := false // over the factory network, a backup always says network
	// A standby configuration realizes no saved version; an equal one is realized.
	if observed.Live != nil && !observed.LiveStandby && config.Version(observed.LiveSavedVersion) != documents.SavedVersion {
		if realized, err = realizes(r.Context(), h.store.RealizationInput, &documents.SavedVersion, config.Version(observed.LiveSavedVersion)); err != nil {
			slog.WarnContext(r.Context(), "compare the saved version with the live generation for the backup", "error", err)
		}
	}
	encoded, err := backup.Encode(r.Context(), backup.Source{
		AndaruVersion: buildVersion,
		SavedVersion:  string(documents.SavedVersion),
		CapturedAt:    captured,
		Network: backup.NetworkObservation{Live: observed.Live, Pending: observed.Pending, LiveSavedVersion: observed.LiveSavedVersion,
			LiveStandby: observed.LiveStandby, LiveRealizesSaved: realized},
	}, backup.Documents{Configuration: documents.Configuration, ConfigurationSecrets: documents.ConfigurationSecrets, Users: identityDocuments.Users, UserCredentials: identityDocuments.UserCredentials, Netplane: documents.Netplane}, options.Passphrase)
	if err != nil {
		writeBackupError(w, r, err)
		return
	}
	if sensitive {
		if finishErr := h.security.audits.Finish(r.Context(), audit.Outcome{OperationID: exportIntent.OperationID, Result: audit.ResultSuccess}); finishErr != nil {
			writeSecurityError(w, r, finishErr)
			return
		}
		auditFinished = true
	}
	contentType := "application/zip"
	if sensitive {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Andaru-Saved-Version", string(documents.SavedVersion))
	w.Header().Set("Andaru-Identity-Revision", fmt.Sprint(identityDocuments.IdentityRevision))
	w.Header().Set("Andaru-Captured-At", captured.Format(time.RFC3339Nano))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}

func (h *backupHandler) restore(w http.ResponseWriter, r *http.Request, preview bool) {
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	if !h.authorizeRestore(w, r, actor, nil, false) {
		return
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		writeMessage(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_CONTENT", msg.New(backupContentTypeMultipart))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxRestoreBody)
	archiveBytes, optionsBytes, err := readRestoreParts(multipart.NewReader(r.Body, params["boundary"]))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) || errors.Is(err, errArchiveLimit) {
			code := "REQUEST_TOO_LARGE"
			if errors.Is(err, errArchiveLimit) {
				code = "ARCHIVE_LIMIT"
			}
			writeMessage(w, r, http.StatusRequestEntityTooLarge, code, msg.New(backupRestoreTooLarge))
			return
		}
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(backupRestoreBodyInvalid))
		return
	}
	var options restoreOptions
	if !strictJSON(optionsBytes, &options, "passphrase", "stores", "operationId", "expectedSavedVersion", "expectedIdentityRevision", "rootAdministrator", "password") {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(backupRestoreOptionsInvalid))
		return
	}
	if !validStores(options.Stores, preview) || preview && options.RootAdministrator != nil {
		writeMessage(w, r, http.StatusUnprocessableEntity, "INVALID_RESTORE", msg.New(backupRestoreStoresInvalid))
		return
	}
	if !h.expensive.TryLock() {
		writeMessage(w, r, http.StatusConflict, "BACKUP_BUSY", msg.New(backupBusy))
		return
	}
	defer h.expensive.Unlock()
	password := []byte(options.Password)
	defer clear(password)
	if !preview && !h.authorizeRestore(w, r, actor, password, true) {
		return
	}

	archive, err := backup.Decode(r.Context(), archiveBytes, options.Passphrase)
	if err != nil {
		writeBackupError(w, r, err)
		return
	}
	if !validRestoreDocuments(w, r, archive.Documents) {
		return
	}
	if len(options.Stores) == 0 {
		writeJSON(w, r, http.StatusOK, inspectionResponse{State: "inspection", Manifest: archive.Manifest})
		return
	}
	selected, ok := selectDocuments(archive.Documents, options.Stores)
	if !ok {
		writeMessage(w, r, http.StatusUnprocessableEntity, "UNSUPPORTED_SCOPE", msg.New(backupStoreNotInArchive))
		return
	}
	if preview {
		if response, ok := h.previewRestore(w, r, selected, archive.Manifest); ok {
			writeJSON(w, r, http.StatusOK, response)
		}
		return
	}
	if result, ok := h.executeRestore(w, r, selected, options, restoreFingerprint(archiveBytes, options), archive.Manifest.BackupID); ok {
		writeJSON(w, r, http.StatusOK, restoreSavedResponse{State: "saved", SavedVersion: result.SavedVersion, IdentityRevision: result.IdentityRevision, UnresolvedSecrets: nonNil(result.UnresolvedSecrets), Replayed: result.Replayed})
	}
}

// configurationDocuments are the configuration store's of docs.
func configurationDocuments(docs backup.Documents) config.RestoreDocuments {
	return config.RestoreDocuments{Configuration: docs.Configuration, ConfigurationSecrets: docs.ConfigurationSecrets, Netplane: docs.Netplane}
}

// validRestoreDocuments checks a restore's documents, whatever they came from; false when it answered.
func validRestoreDocuments(w http.ResponseWriter, r *http.Request, docs backup.Documents) bool {
	if err := config.ValidateBackupDocuments(configurationDocuments(docs)); err != nil {
		writeConfigurationError(w, r, err)
		return false
	}
	if docs.Users == nil && docs.UserCredentials == nil {
		return true // the devices of a standalone Netplane
	}
	if err := identity.ValidateBackupDocuments(identity.RestoreDocuments{Users: docs.Users, UserCredentials: docs.UserCredentials}); err != nil {
		writeIdentityError(w, r, err)
		return false
	}
	return true
}

// previewRestore is what restoring selected, the documents of the stores chosen, would change; false when it
// answered with an error.
func (h *backupHandler) previewRestore(w http.ResponseWriter, r *http.Request, selected backup.Documents, manifest backup.Manifest) (restorePreviewResponse, bool) {
	configInput := configurationDocuments(selected)
	identityInput := identity.RestoreDocuments{Users: selected.Users, UserCredentials: selected.UserCredentials}
	response := restorePreviewResponse{State: "restore-preview", Manifest: manifest, UnresolvedSecrets: []string{}, BlockingSecrets: []string{}, MissingRoleIDs: []string{}, RecoveryAdministrators: []identity.RecoveryAdministrator{}, HardwareFindings: []hardwareFinding{}, Changes: []config.RestoreChange{}, Accounts: []identity.AccountChange{}}
	if !configInput.Empty() {
		plan, planErr := h.store.PreviewRestore(r.Context(), configInput)
		if planErr != nil {
			writeConfigurationError(w, r, planErr)
			return response, false
		}
		response.ExpectedSavedVersion = plan.ExpectedSavedVersion
		response.ConfigurationChanges, response.SecretChanges = counts(plan.ConfigurationChanges), counts(plan.SecretChanges)
		if plan.NetplaneChanges != nil {
			response.NetplaneChanges = new(counts(*plan.NetplaneChanges))
		}
		response.UnresolvedSecrets, response.BlockingSecrets = nonNil(plan.UnresolvedSecrets), nonNil(plan.BlockingSecrets)
		response.Changes, response.ChangeCount = nonNil(plan.Changes), plan.ChangeCount
		if configInput.Configuration != nil || configInput.ConfigurationSecrets != nil { // the devices Netplane polls use none
			var err error
			response.HardwareFindings, err = h.hardware(r.Context(), plan.Configuration)
			if err != nil {
				writeMessage(w, r, http.StatusServiceUnavailable, "INVENTORY_UNAVAILABLE", msg.New(backupInventoryUnavailable))
				return response, false
			}
		}
	}
	if identityInput.Users != nil || identityInput.UserCredentials != nil {
		plan, planErr := h.identities.PreviewRestore(r.Context(), identityInput)
		if planErr != nil {
			writeIdentityError(w, r, planErr)
			return response, false
		}
		response.ExpectedIdentityRevision = plan.ExpectedIdentityRevision
		response.UserChanges, response.CredentialChanges = identityCounts(plan.UserChanges), identityCounts(plan.CredentialChanges)
		knownRoles, rolesErr := h.restoreRoleIDs(r.Context(), configInput.Configuration)
		if rolesErr != nil {
			writeConfigurationError(w, r, rolesErr)
			return response, false
		}
		response.MissingRoleIDs = missingSelectedRoles(plan.MissingRoleIDs, knownRoles)
		response.RequiresRootAdministrator = plan.RequiresRootAdministrator
		response.RecoveryAdministrators = plan.RecoveryAdministrators
		response.Accounts = nonNil(plan.Accounts)
	}
	return response, true
}

// restoreFingerprint identifies a restore request for its replay, without its passphrase or passwords: a retry with
// the same operation is the same request whatever secrets it gives, and the fingerprint's keyed hash, stored beside its
// key, must not be a fast hash of them (#511). The archive bytes already tell one passphrase's archive from another's.
// It clears the struct rather than using withoutFields, which drops top-level keys only: the root password is nested.
func restoreFingerprint(archive []byte, options restoreOptions) []byte {
	options.Passphrase, options.Password = "", ""
	if options.RootAdministrator != nil {
		root := *options.RootAdministrator
		root.Password = ""
		options.RootAdministrator = &root
	}
	canonical, _ := json.Marshal(options)
	fingerprint := sha256.New()
	_, _ = fingerprint.Write(archive)
	_, _ = fingerprint.Write([]byte{0})
	_, _ = fingerprint.Write(canonical)
	return fingerprint.Sum(nil)
}

// executeRestore restores selected, the documents of the stores chosen, through the restore coordinator, audited
// against target; false when it answered with an error. fingerprint identifies the request, for its replay.
func (h *backupHandler) executeRestore(w http.ResponseWriter, r *http.Request, selected backup.Documents, options restoreOptions, fingerprint []byte, target string) (coordinatedRestoreResult, bool) {
	configInput := configurationDocuments(selected)
	identityInput := identity.RestoreDocuments{Users: selected.Users, UserCredentials: selected.UserCredentials}
	if options.OperationID == "" || !configInput.Empty() && options.ExpectedSavedVersion == "" || (identityInput.Users != nil || identityInput.UserCredentials != nil || options.checkIdentity) && options.ExpectedIdentityRevision == nil {
		writeMessage(w, r, http.StatusPreconditionRequired, "PRECONDITION_REQUIRED", msg.New(backupRestorePreconditionRequired))
		return coordinatedRestoreResult{}, false
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return coordinatedRestoreResult{}, false
	}
	// A restored SSH key is one more saved, which takes admin or root (setsSSHKeys). The restore replaces the very
	// version read here, or is refused: one not there counts as holding no key.
	if configInput.Configuration != nil && !setsSSHKeys(actor) {
		saved, err := h.store.Export(r.Context(), config.Version(options.ExpectedSavedVersion), false)
		if err != nil && !versionGone(err) {
			writeConfigurationError(w, r, err)
			return coordinatedRestoreResult{}, false
		}
		if lacksSSHKey(configurationSSHKeys(saved.Configuration), configurationSSHKeys(configInput.Configuration)) {
			denyPermission(w, r, h.security.audits, actor, msg.New(backupRestoreSSHKeysForbidden))
			return coordinatedRestoreResult{}, false
		}
	}
	var rootAdministrator *identity.RootAdministrator
	if options.RootAdministrator != nil {
		if !actor.Root {
			denyPermission(w, r, h.security.audits, actor, msg.New(backupRecoveryAdminRootOnly))
			return coordinatedRestoreResult{}, false
		}
		password := []byte(options.RootAdministrator.Password)
		defer clear(password)
		rootAdministrator = &identity.RootAdministrator{AccountID: options.RootAdministrator.AccountID, Login: options.RootAdministrator.Login, DisplayName: options.RootAdministrator.DisplayName, Password: password}
	}
	expectedIdentityRevision := int64(0)
	if options.ExpectedIdentityRevision != nil {
		expectedIdentityRevision = *options.ExpectedIdentityRevision
	}
	result, err := h.restores.Execute(r.Context(), coordinatedRestoreRequest{
		OperationID: options.OperationID, Fingerprint: fingerprint, Actor: actor.Actor, Source: actor.Source, Target: target,
		ExpectedSavedVersion: config.Version(options.ExpectedSavedVersion), ExpectedIdentityRevision: expectedIdentityRevision,
		Configuration: configInput, Identity: identityInput, RootAdministrator: rootAdministrator, CheckIdentityRevision: options.checkIdentity,
	})
	if err != nil {
		writeRestoreError(w, r, err)
		return result, false
	}
	return result, true
}

var errArchiveLimit = errors.New("archive part exceeds limit")

func readRestoreParts(reader *multipart.Reader) ([]byte, []byte, error) {
	var archive, options []byte
	seen := map[string]bool{}
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		name := part.FormName()
		if (name != "archive" && name != "options") || seen[name] {
			part.Close()
			return nil, nil, errors.New("unexpected multipart part")
		}
		seen[name] = true
		limit := backupOptionsMax
		if name == "archive" {
			limit = backup.MaxArchiveSize
		}
		data, err := io.ReadAll(io.LimitReader(part, int64(limit)+1))
		part.Close()
		if err != nil {
			return nil, nil, err
		}
		if len(data) > limit {
			return nil, nil, errArchiveLimit
		}
		if name == "archive" {
			archive = data
		} else {
			options = data
		}
	}
	if !seen["archive"] || !seen["options"] || len(archive) == 0 || len(options) == 0 {
		return nil, nil, errors.New("missing multipart part")
	}
	return archive, options, nil
}

func (h *backupHandler) hardware(ctx context.Context, declaration json.RawMessage) ([]hardwareFinding, error) {
	if declaration == nil {
		return []hardwareFinding{}, nil
	}
	links, err := h.readLinks(ctx)
	if err != nil {
		return nil, err
	}
	findings, err := render.BindingFindings(declaration, links)
	if err != nil {
		return nil, err
	}
	out := make([]hardwareFinding, 0, len(findings))
	for _, finding := range findings {
		out = append(out, hardwareFinding{Code: finding.Code, Path: finding.Path, Message: finding.Message, Key: finding.Key, Params: finding.Params})
	}
	return out, nil
}

func (h *backupHandler) restoreRoleIDs(ctx context.Context, selected json.RawMessage) ([]string, error) {
	raw := selected
	if raw == nil {
		snapshot, err := h.store.Snapshot(ctx)
		if err != nil {
			return nil, err
		}
		raw = snapshot.Value
	}
	var declaration struct {
		Roles []struct {
			ID string `json:"id"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(raw, &declaration); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(declaration.Roles))
	for _, role := range declaration.Roles {
		ids = append(ids, role.ID)
	}
	return ids, nil
}

func missingSelectedRoles(referenced, known []string) []string {
	missing := make([]string, 0, len(referenced))
	for _, id := range referenced {
		if !slices.Contains(known, id) {
			missing = append(missing, id)
		}
	}
	return missing
}

func selectDocuments(documents backup.Documents, stores []string) (backup.Documents, bool) {
	var selected backup.Documents
	for _, store := range stores {
		var from, to *json.RawMessage
		switch store {
		case "configuration":
			from, to = &documents.Configuration, &selected.Configuration
		case "configurationSecrets":
			from, to = &documents.ConfigurationSecrets, &selected.ConfigurationSecrets
		case "users":
			from, to = &documents.Users, &selected.Users
		case "userCredentials":
			from, to = &documents.UserCredentials, &selected.UserCredentials
		case "netplane":
			from, to = &documents.Netplane, &selected.Netplane
		}
		if from == nil || *from == nil {
			return backup.Documents{}, false
		}
		*to = *from
	}
	return selected, true
}

func validStores(stores []string, preview bool) bool {
	if len(stores) == 0 {
		return preview
	}
	seen := map[string]bool{}
	for _, store := range stores {
		if seen[store] || !slices.Contains([]string{"configuration", "configurationSecrets", "users", "userCredentials", "netplane"}, store) {
			return false
		}
		seen[store] = true
	}
	return true
}

func counts(value config.RestoreCounts) restoreCounts {
	return restoreCounts{Created: value.Created, Updated: value.Updated, Deleted: value.Deleted}
}
func identityCounts(value identity.RestoreCounts) restoreCounts {
	return restoreCounts{Created: value.Created, Updated: value.Updated, Deleted: value.Deleted}
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

// authorizeRestore answers whether actor may restore, from an archive or the repository; false when it refused. A
// restore replaces secrets, users and roles, whatever stores it touches, so it is an administrator's
// (authorizeAdministrator).
func (h *backupHandler) authorizeRestore(w http.ResponseWriter, r *http.Request, actor requestActor, password []byte, execute bool) bool {
	return h.authorizeAdministrator(w, r, actor, password, execute, msg.New(backupRestoreForbidden))
}

// authorizeAdministrator answers whether actor may do what only an administrator may, refusing with forbidden: root
// over the socket; an API token of an Administrator account scoped to every capability; or an account session with
// backups.exportSecrets, which gives its password again to execute. Every other token is refused. Call it before
// reading the body with execute false, then with the password before executing.
func (h *backupHandler) authorizeAdministrator(w http.ResponseWriter, r *http.Request, actor requestActor, password []byte, execute bool, forbidden *msg.Error) bool {
	token := actor.Actor.Kind == authz.ActorToken
	allowed := actor.Root ||
		token && slices.Contains(actor.RoleIDs, authz.AdministratorRoleID) && scopeReplacesPassword(actor.TokenScope) ||
		actor.Actor.Kind == authz.ActorAccount && hasCapability(actor, authz.BackupsExportSecrets)
	if !allowed {
		denyPermission(w, r, h.security.audits, actor, forbidden)
		return false
	}
	if !execute || actor.Root || token {
		return true
	}
	if len(password) == 0 { // it may, but left the password out: no denial
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", forbidden)
		return false
	}
	return h.security.confirmPassword(w, r, actor, password)
}

// scopeReplacesPassword reports whether an API token of this scope stands in for a password, its account being an
// Administrator: it holds every capability. authorizeAdministrator accepts a token by it, and createToken asks for the
// password by it, whatever roles the token's account has then, as they may change later (#642).
func scopeReplacesPassword(scope []authz.Capability) bool {
	return !slices.ContainsFunc(authz.Catalog(), func(c authz.Capability) bool { return !slices.Contains(scope, c) })
}

// confirmPassword answers whether password is that of actor's account, refusing a wrong one (checkPassword).
func (c *securityCoordinator) confirmPassword(w http.ResponseWriter, r *http.Request, actor requestActor, password []byte) bool {
	err := c.withAuthorizationLock(r.Context(), func() error {
		return c.checkPassword(r.Context(), actor, password)
	})
	switch {
	case errors.Is(err, identity.ErrAuthentication):
		// Allowed, but the password given again is wrong: say so, so the form asks for it again.
		writeMessage(w, r, http.StatusForbidden, "PASSWORD_INCORRECT", msg.New(backupPasswordIncorrect))
	case errors.Is(err, identity.ErrRateLimited):
		writeIdentityError(w, r, err)
	case err != nil:
		writeSecurityError(w, r, err)
	}
	return err == nil
}

// allowSecretExport answers whether actor may export secrets, refusing anyone else: root over the socket, or an account
// with backups.exportSecrets that gave its password, which checkPassword then checks. An account that may but left the
// password out lacks no permission, so the audit holds no denial for it.
func (c *securityCoordinator) allowSecretExport(w http.ResponseWriter, r *http.Request, actor requestActor, password []byte) bool {
	switch {
	case actor.Root:
		return true
	case actor.Actor.Kind != authz.ActorAccount || !hasCapability(actor, authz.BackupsExportSecrets):
		denyPermission(w, r, c.audits, actor, msg.New(backupSecretExportForbidden))
		return false
	case len(password) == 0:
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(backupSecretExportForbidden))
		return false
	}
	return true
}

// checkPassword checks the password a signed-in account is asked for again; root needs none. A wrong one is
// identity.ErrAuthentication, and any given while wrong ones limit the account identity.ErrRateLimited. Both are
// audited here, against the account and repeats into one event, so check it before auditing what it protects. An empty
// one is identity.ErrAuthentication too, neither counted nor audited.
func (c *securityCoordinator) checkPassword(ctx context.Context, actor requestActor, password []byte) error {
	if actor.Root {
		return nil
	}
	if len(password) == 0 { // no guess: a request that leaves the password out must not limit the account
		return identity.ErrAuthentication
	}
	valid, err := c.identities.VerifyPassword(ctx, actor.AccountID, password)
	action, reason := audit.ActionLoginFailure, audit.ReasonInvalidCredentials
	switch {
	case errors.Is(err, identity.ErrRateLimited):
		action, reason = audit.ActionLoginBackoff, audit.ReasonRateLimited
	case err != nil || valid:
		return err
	default:
		err = identity.ErrAuthentication
	}
	if _, auditErr := c.audits.Append(context.WithoutCancel(ctx), audit.Event{
		Actor: actor.Actor, Source: actor.Source, Action: action,
		Result: audit.ResultFailure, Category: audit.CategoryGeneral,
		Metadata: map[string]string{audit.MetadataReasonCode: reason},
	}); auditErr != nil {
		return auditErr
	}
	return err
}

func strictJSON(raw []byte, target any, allowed ...string) bool {
	if len(raw) == 0 || !jsonprofile.Valid(raw, false) {
		return false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return false
	}
	for key := range object {
		if !slices.Contains(allowed, key) {
			return false
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil && decoder.Decode(&struct{}{}) == io.EOF
}

func jsonContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && mediaType == "application/json"
}

func readRequestBody(w http.ResponseWriter, r *http.Request, limit int) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, int64(limit))
	return io.ReadAll(r.Body)
}

func writeBackupError(w http.ResponseWriter, r *http.Request, err error) {
	var archiveError *backup.Error
	if !errors.As(err, &archiveError) {
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(backupProcessingUnavailable))
		return
	}
	switch code := archiveError.Code; code {
	case "ARCHIVE_LIMIT":
		writeMessage(w, r, http.StatusRequestEntityTooLarge, code, msg.New(backupArchiveTooLarge))
	case "INVALID_ARCHIVE":
		writeMessage(w, r, http.StatusBadRequest, code, msg.New(backupArchiveMalformed))
	case "PASSPHRASE_INVALID", "DECRYPTION_FAILED":
		writeMessage(w, r, http.StatusUnprocessableEntity, code, msg.New(backupPassphraseInvalid))
	default:
		writeMessage(w, r, http.StatusUnprocessableEntity, code, msg.New(backupArchiveUnsupported))
	}
}

func writeRestoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errRestoreOperationConflict):
		writeMessage(w, r, http.StatusConflict, "IDEMPOTENCY_CONFLICT", msg.New(backupRestoreConflict))
	case errors.Is(err, errJournalNewer):
		writeMessage(w, r, http.StatusConflict, "IDEMPOTENCY_CONFLICT", msg.New(backupRestoreNewer))
	case errors.Is(err, errRestoreAbandoned):
		writeMessage(w, r, http.StatusConflict, "RESTORE_ABANDONED", msg.New(backupRestoreAbandoned))
	case errors.Is(err, errRestoreStateConflict):
		writeMessage(w, r, http.StatusServiceUnavailable, "RESTORE_RECONCILIATION_REQUIRED", msg.New(backupRestoreReconciliationRequired))
	case errors.Is(err, audit.ErrOperationConflict), errors.Is(err, audit.ErrOperationInFlight), errors.Is(err, audit.ErrGeneralSaturated), errors.Is(err, audit.ErrProtectedSaturated), errors.Is(err, audit.ErrStorage), errors.Is(err, audit.ErrIntegrity), errors.Is(err, audit.ErrReconciliationRequired):
		writeSecurityError(w, r, err)
	case errors.Is(err, identity.ErrInvalid), errors.Is(err, identity.ErrNotFound), errors.Is(err, identity.ErrConflict), errors.Is(err, identity.ErrDuplicate), errors.Is(err, identity.ErrInvariant), errors.Is(err, identity.ErrAccountLimit), errors.Is(err, identity.ErrTokenLimit):
		writeIdentityError(w, r, err)
	default:
		writeConfigurationError(w, r, err)
	}
}
