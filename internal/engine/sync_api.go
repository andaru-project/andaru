package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the settings repository's API.
const (
	syncEnabled             msg.Key = "api.sync.enabled"
	syncHostKeyInvalid      msg.Key = "api.sync.hostKeyInvalid"
	syncHostKeyRequired     msg.Key = "api.sync.hostKeyRequired"
	syncIdentityInUse       msg.Key = "api.sync.identityInUse"
	syncIdentityNotExported msg.Key = "api.sync.identityNotExported"
	syncIdentityRequired    msg.Key = "api.sync.identityRequired"
	syncNodeInUse           msg.Key = "api.sync.nodeInUse"
	syncPassphraseInvalid   msg.Key = "api.sync.passphraseInvalid"
	syncRepositoryInvalid   msg.Key = "api.sync.repositoryInvalid"
	syncRestoreInterrupted  msg.Key = "api.sync.restoreInterrupted"
	syncRestoreRunning      msg.Key = "api.sync.restoreRunning"
	syncRepositoryOccupied  msg.Key = "api.sync.repositoryOccupied"
	syncProbePending        msg.Key = "api.sync.probePending"
	syncSettingsRequired    msg.Key = "api.sync.settingsRequired"
	syncUnavailable         msg.Key = "api.sync.unavailable"
)

const (
	syncAPIPath = "/api/v1/sync"
	syncBodyMax = 16 << 10
	// syncIdentityTarget is the audit target of the identity's export.
	syncIdentityTarget = "sync-identity"
)

// syncActions are the API's paths under syncAPIPath, by the method each takes; each needs syncCapability's.
var syncActions = map[string]string{"": http.MethodGet, "settings": http.MethodPut, "probe": http.MethodPost, "identity": http.MethodPost,
	"identity/export": http.MethodPost, "enable": http.MethodPost, "disable": http.MethodPost, "role": http.MethodPut,
	"signers": http.MethodPut, "netplane": http.MethodPut, "restore/fetch": http.MethodPost, "restore/preview": http.MethodPost, "restore": http.MethodPost,
	"pull": http.MethodPost, "history": http.MethodPost, "import/preview": http.MethodGet, "import": http.MethodPost, "keep": http.MethodPost, "reset": http.MethodPost}

// syncCapability is the capability an action under syncAPIPath needs: backups.restore to restore from the
// repository, which also takes backups.exportSecrets, and backups.create for the rest.
func syncCapability(action string) authz.Capability {
	if action == "restore" || strings.HasPrefix(action, "restore/") || action == "import" || strings.HasPrefix(action, "import/") || action == "keep" {
		return authz.BackupsRestore
	}
	return authz.BackupsCreate
}

// syncAPI sets up the settings repository: its settings, the probe of the remote, the identity, enable and disable.
// The identity, its export and enabling take the account's password and backups.exportSecrets, as a backup with
// secrets does; root over the socket needs neither.
type syncAPI struct {
	sync   *syncCoordinator
	audits *audit.Store
	// backups restores the stores from the repository, as it restores them from an archive.
	backups *backupHandler
	// locked runs fn holding the authorization lock.
	locked func(ctx context.Context, fn func() error) error
	// reconcile is reconcileProviderAccounts, run holding the authorization lock: nothing on a standby.
	reconcile func(ctx context.Context) error
	// toStandby runs a switch to standby and applies the standby configuration (appliesHandler.applyStandby).
	toStandby func(w http.ResponseWriter, r *http.Request, set func() error) (*generation.Generation, error)
	// applyView is that apply as the API shows it (appliesHandler.view).
	applyView func(generation.Generation) applyView
	// unlessAwaiting runs a switch to active unless an apply awaits confirmation (appliesHandler.unlessAwaiting).
	unlessAwaiting func(set func() error) error
}

// syncStatus is GET /api/v1/sync's answer. It holds no secret: the keys are the public halves.
type syncStatus struct {
	Enabled            bool            `json:"enabled"`
	RepositoryURL      string          `json:"repositoryUrl"`
	HostKey            string          `json:"hostKey"`
	HostKeyFingerprint string          `json:"hostKeyFingerprint"`
	NodeName           string          `json:"nodeName"`
	Role               string          `json:"role"`
	Identity           bool            `json:"identity"`
	IdentityExported   bool            `json:"identityExported"`
	DeployKey          string          `json:"deployKey"`
	SigningKey         string          `json:"signingKey"`
	Head               string          `json:"head"`
	SavedVersion       string          `json:"savedVersion"`
	CommitError        *msg.Error      `json:"commitError,omitempty"`
	LastPush           *syncPushState  `json:"lastPush,omitempty"`
	Probe              *syncProbeState `json:"probe,omitempty"`
	Fetch              *syncFetchState `json:"fetch,omitempty"`
	AllowedSigners     []syncSigner    `json:"allowedSigners"`
	Accepted           string          `json:"accepted"`
	AcceptedBy         string          `json:"acceptedBy,omitempty"`
	Unpushed           int             `json:"unpushed"`
	// Netplane says the repository includes Netplane's devices and their credentials.
	Netplane bool           `json:"netplane"`
	Held     *syncHead      `json:"held,omitempty"`
	Refused  *syncHead      `json:"refused,omitempty"`
	Pull     *syncPullState `json:"pull,omitempty"`
	// Unfinished says a restore or join saved this node's settings but did not enable sync, and how to finish it: kept
	// here, and not only in the restore's answer, for a session signed in again or another administrator.
	Unfinished *msg.Error `json:"unfinished,omitempty"`
}

func (c *syncCoordinator) status(ctx context.Context) (syncStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return syncStatus{}, err
	}
	id, err := c.identity()
	if err != nil {
		return syncStatus{}, err
	}
	commitErr := c.commitErr
	head, interrupted, err := c.restoreHead(ctx)
	if err != nil {
		commitErr = msg.Keep(syncCommitFailed, err)
	}
	if interrupted {
		head = "" // an interrupted restore's head is not this node's: its restore is still to finish
	}
	out := syncStatus{Enabled: st.Enabled, RepositoryURL: st.RepositoryURL, HostKey: st.HostKey, NodeName: st.NodeName, Role: st.role(),
		Identity: id != nil, IdentityExported: st.exported(id), DeployKey: c.publicKey("deploy"), SigningKey: c.publicKey("signing"),
		Head: head, CommitError: commitErr, LastPush: st.LastPush, Probe: c.probe, AllowedSigners: signersOf(st.AllowedSigners),
		Accepted: st.Accepted, Held: st.Held, Refused: st.Refused, Pull: c.pull}
	if c.fetch != nil {
		fetch := *c.fetch // readRestore writes the fetch's subject and version, after the status released c.mu
		out.Fetch = &fetch
	}
	// A restore saved the stores once BeforeRestore is set, and finished once sync is enabled: with its commit, Enable
	// finishes it; without, it is restored again. shortcut: a restore that stopped between saving the stores and
	// saving BeforeRestore (a crash or a failed settings write) is said only in its answer. With the head unread,
	// which of the two is unknown: the commit error says why.
	if !st.Enabled && err == nil && (interrupted || st.BeforeRestore != nil) {
		if head != "" {
			out.Unfinished = msg.New(syncRestoreEnable)
		} else {
			out.Unfinished = msg.New(syncRestoreUnfinished)
		}
	}
	if key, err := parseHostKey(st.HostKey); err == nil {
		out.HostKeyFingerprint = ssh.FingerprintSHA256(key)
	}
	// Left false when git cannot tell: the commit error says why.
	out.Netplane, _ = c.includesNetplane(ctx, st, head)
	if v, ok, err := c.headVersion(ctx, head); err == nil && ok {
		out.SavedVersion = strconv.FormatInt(v, 10)
	}
	if head != "" {
		args := []string{"rev-list", "--count", head}
		if st.Accepted != "" {
			args = append(args, "^"+st.Accepted)
		}
		// Left at zero when git cannot count.
		if n, err := c.git(ctx, "", args...); err == nil {
			out.Unpushed, _ = strconv.Atoi(strings.TrimSpace(n))
		}
	}
	if st.Accepted != "" {
		out.AcceptedBy = c.signer(ctx, st.Accepted, st.AllowedSigners)
	}
	return out, nil
}

func (a *syncAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !noQuery(w, r) {
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	action := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, syncAPIPath), "/")
	allow, known := syncActions[action]
	if allow == http.MethodGet {
		allow = "GET, HEAD"
	}
	switch {
	case !known:
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	case !slices.Contains(strings.Split(allow, ", "), r.Method):
		methodNotAllowed(w, r, allow)
		return
	}
	switch action {
	case "":
		a.writeStatus(w, r)
	case "settings":
		a.settings(w, r, actor)
	case "role":
		a.role(w, r, actor)
	case "probe":
		if !requireNoBody(w, r) {
			return
		}
		id, err := a.sync.askProbe()
		if err != nil {
			a.fail(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusAccepted, map[string]string{"id": id})
	case "disable":
		if requireNoBody(w, r) && a.audited(w, r, actor, audit.ActionSyncDisabled, "", func() error { return a.sync.setEnabled(r.Context(), false) }) {
			a.writeStatus(w, r)
		}
	case "signers":
		a.signers(w, r, actor)
	case "netplane":
		a.netplane(w, r, actor)
	case "pull":
		if !requireNoBody(w, r) {
			return
		}
		if err := a.sync.requestPull(); err != nil {
			a.fail(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusAccepted, struct{}{})
	case "history":
		a.confirmHistory(w, r, actor)
	case "import/preview":
		a.importPreview(w, r, actor)
	case "import":
		a.accept(w, r, actor)
	case "keep":
		a.keep(w, r, actor)
	case "restore/fetch", "restore/preview", "restore":
		a.restore(w, r, actor, action)
	default:
		a.secret(w, r, actor, action)
	}
}

func (a *syncAPI) writeStatus(w http.ResponseWriter, r *http.Request) {
	status, err := a.sync.status(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, status)
}

func (a *syncAPI) settings(w http.ResponseWriter, r *http.Request, actor requestActor) {
	_, in, ok := decodeIdentityBody[struct {
		RepositoryURL string `json:"repositoryUrl"`
		NodeName      string `json:"nodeName"`
		HostKey       string `json:"hostKey"`
	}](w, r, syncBodyMax, "repositoryUrl", "nodeName", "hostKey")
	if !ok {
		return
	}
	in.RepositoryURL, in.NodeName, in.HostKey = strings.TrimSpace(in.RepositoryURL), strings.TrimSpace(in.NodeName), strings.TrimSpace(in.HostKey)
	if !validRepositoryURL(in.RepositoryURL) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncRepositoryInvalid))
		return
	}
	node, invalid := ValidateHostname(in.NodeName)
	if invalid != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", invalid)
		return
	}
	if in.HostKey != "" {
		key, err := parseHostKey(in.HostKey)
		if err != nil {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncHostKeyInvalid))
			return
		}
		in.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	}
	if a.audited(w, r, actor, audit.ActionSyncSettingsChanged, "", func() error {
		return a.sync.configure(r.Context(), in.RepositoryURL, in.HostKey, node)
	}) {
		a.writeStatus(w, r)
	}
}

// netplane serves PUT /api/v1/sync/netplane: whether the repository includes Netplane's devices with their credentials.
// It takes the account's password and backups.exportSecrets, as a backup with them does; root over the socket needs
// neither.
func (a *syncAPI) netplane(w http.ResponseWriter, r *http.Request, actor requestActor) {
	_, in, ok := decodeIdentityBody[struct {
		Password string `json:"password"`
		Include  *bool  `json:"include"`
	}](w, r, syncBodyMax, "password", "include")
	if !ok {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	if in.Include == nil {
		writeIdentityError(w, r, identity.ErrInvalid)
		return
	}
	if !a.backups.security.allowSecretExport(w, r, actor, password) {
		return
	}
	target := audit.SyncNetplaneExcluded
	if *in.Include {
		target = audit.SyncNetplaneIncluded
	}
	if a.backups.security.confirmPassword(w, r, actor, password) && a.audited(w, r, actor, audit.ActionSyncSettingsChanged, string(target), func() error {
		return a.locked(r.Context(), func() error { return a.sync.setNetplane(*in.Include) })
	}) {
		a.writeStatus(w, r)
	}
}

// secret serves the actions that take the password: generating the identity, exporting it, enabling, and starting a
// new history, which discards what enabling would push.
func (a *syncAPI) secret(w http.ResponseWriter, r *http.Request, actor requestActor, action string) {
	export := action == "identity/export"
	fields := []string{"password"}
	if export {
		fields = append(fields, "passphrase")
	}
	_, in, ok := decodeIdentityBody[struct {
		Password   string `json:"password"`
		Passphrase string `json:"passphrase"`
	}](w, r, syncBodyMax, fields...)
	if !ok {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	if export && backup.ValidateNewPassphrase(in.Passphrase) != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncPassphraseInvalid).With(map[string]any{"min": backup.MinPassphraseChars}))
		return
	}
	if !a.backups.security.allowSecretExport(w, r, actor, password) {
		return
	}
	if export {
		a.exportIdentity(w, r, actor, password, in.Passphrase)
		return
	}
	var run func() error
	var respond func()
	var auditAction audit.Action
	target := ""
	switch action {
	case "identity":
		var recipient string
		auditAction = audit.ActionSyncIdentityGenerated
		run = func() (err error) { recipient, err = a.sync.generateIdentity(r.Context()); return err }
		respond = func() { writeJSON(w, r, http.StatusOK, map[string]string{"recipient": recipient}) }
	case "reset":
		auditAction, target = audit.ActionSyncSettingsChanged, "reset"
		run = func() error { return a.sync.reset(r.Context()) }
		respond = func() { a.writeStatus(w, r) }
	default:
		auditAction = audit.ActionSyncEnabled
		run = func() error { return a.sync.setEnabled(r.Context(), true) }
		respond = func() { a.writeStatus(w, r) }
	}
	if a.backups.security.confirmPassword(w, r, actor, password) && a.audited(w, r, actor, auditAction, target, func() error {
		return a.locked(r.Context(), run)
	}) {
		respond()
	}
}

// exportIdentity serves the identity's export: the identity file encrypted to passphrase. The password is checked
// under the authorization lock, and the encryption, which takes seconds, runs after it, as one expensive backup
// operation at a time. The identity counts as exported once its file was sent.
func (a *syncAPI) exportIdentity(w http.ResponseWriter, r *http.Request, actor requestActor, password []byte, passphrase string) {
	if !a.backups.expensive.TryLock() {
		writeMessage(w, r, http.StatusConflict, "BACKUP_BUSY", msg.New(backupBusy))
		return
	}
	defer a.backups.expensive.Unlock()
	var sealed []byte
	var recipient string
	if !a.backups.security.confirmPassword(w, r, actor, password) || !a.audited(w, r, actor, audit.ActionSecretExported, syncIdentityTarget, func() (err error) {
		sealed, recipient, err = a.sync.exportIdentity(r.Context(), passphrase)
		return err
	}) {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="andaru-sync-identity.age"`)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(sealed); err != nil {
		return
	}
	// Sent means handed to the connection: HTTP says no more of whether the client kept the file.
	if err := http.NewResponseController(w).Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return
	}
	if err := a.sync.markExported(recipient); err != nil {
		slog.ErrorContext(r.Context(), "record the sync identity as exported", "error", err)
	}
}

// confirmHistory serves POST /api/v1/sync/history: an administrator confirms the diverged head the last pull
// refused, which this node then fetches whole and verifies as a first fetch. It takes the account's password and
// backups.exportSecrets, as taking the head can change secrets; root over the socket needs neither. Audited with the
// head.
func (a *syncAPI) confirmHistory(w http.ResponseWriter, r *http.Request, actor requestActor) {
	_, in, ok := decodeIdentityBody[struct {
		Password string `json:"password"`
		Head     string `json:"head"`
	}](w, r, syncBodyMax, "password", "head")
	if !ok {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	if !a.backups.security.allowSecretExport(w, r, actor, password) {
		return
	}
	if !syncCommitID.MatchString(in.Head) {
		writeMessage(w, r, http.StatusConflict, "SYNC_NOT_READY", msg.New(syncHistoryNotDiverged))
		return
	}
	if a.backups.security.confirmPassword(w, r, actor, password) && a.audited(w, r, actor, audit.ActionSyncSettingsChanged, "history "+in.Head, func() error {
		return a.locked(r.Context(), func() error { return a.sync.confirmHistory(r.Context(), in.Head) })
	}) {
		writeJSON(w, r, http.StatusAccepted, struct{}{})
	}
}

// audited runs a change audited as action on target; false when it failed, which it answered.
func (a *syncAPI) audited(w http.ResponseWriter, r *http.Request, actor requestActor, action audit.Action, target string, fn func() error) bool {
	finish, err := beginAudit(r.Context(), a.audits, actor, action, target)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
		return false
	}
	if err = fn(); err != nil {
		finish(audit.ResultFailure)
		a.fail(w, r, err)
		return false
	}
	finish(audit.ResultSuccess)
	return true
}

// syncRefusals are the changes refused for the state the settings repository is in.
var syncRefusals = map[error]*msg.Error{
	errSyncEnabled:             msg.New(syncEnabled),
	errSyncSettingsRequired:    msg.New(syncSettingsRequired),
	errSyncHostKeyRequired:     msg.New(syncHostKeyRequired),
	errSyncIdentityRequired:    msg.New(syncIdentityRequired),
	errSyncIdentityNotExported: msg.New(syncIdentityNotExported),
	errSyncIdentityInUse:       msg.New(syncIdentityInUse),
	errSyncNodeInUse:           msg.New(syncNodeInUse),
	errSyncRestoreInterrupted:  msg.New(syncRestoreInterrupted),
	errSyncRestoreRunning:      msg.New(syncRestoreRunning),
	errSyncRepositoryOccupied:  msg.New(syncRepositoryOccupied),
	errSyncProbePending:        msg.New(syncProbePending),
	errSyncRestoreCommits:      msg.New(syncRestoreCommits),
	errSyncFetchRequired:       msg.New(syncFetchRequired),
	errSyncOwnSignerRequired:   msg.New(syncOwnSignerRequired),
	errSyncSignersFull:         msg.New(syncSignersFull),
	errSyncDisabled:            msg.New(syncDisabled),
	errSyncHistoryNotDiverged:  msg.New(syncHistoryNotDiverged),
	errSyncHistoryUnrelated:    msg.New(syncHistoryUnrelated),
	errSyncAcceptInProgress:    msg.New(syncAcceptInProgress),
	errSyncNoImport:            msg.New(syncNoImport),
}

// fail answers a refused or failed change.
func (a *syncAPI) fail(w http.ResponseWriter, r *http.Request, err error) {
	if refusal, ok := syncRefusals[err]; ok {
		writeMessage(w, r, http.StatusConflict, "SYNC_NOT_READY", refusal)
		return
	}
	switch {
	case errors.Is(err, authz.ErrTransitionInProgress):
		writeSecurityError(w, r, err)
	default:
		slog.ErrorContext(r.Context(), "settings sync", "path", r.URL.Path, "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "SYNC_UNAVAILABLE", msg.New(syncUnavailable))
	}
}

// validRepositoryURL reports whether s is an SSH repository: ssh://[user@]host[:port]/path or user@host:path. No part
// may read as an option to ssh or git.
func validRepositoryURL(s string) bool {
	if s == "" || len(s) > 2048 || strings.HasPrefix(s, "-") || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return false
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" {
		if u.Scheme != "ssh" || u.Hostname() == "" || strings.HasPrefix(u.Hostname(), "-") || strings.Trim(u.Path, "/") == "" || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
		if u.User != nil {
			if _, hasPassword := u.User.Password(); hasPassword || strings.HasPrefix(u.User.Username(), "-") {
				return false
			}
		}
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			return err == nil && n >= 1 && n <= 65535
		}
		return true
	}
	user, rest, ok := strings.Cut(s, "@")
	host, path, scp := strings.Cut(rest, ":")
	return ok && scp && user != "" && host != "" && path != "" && !strings.ContainsAny(user+host, "/:") && !strings.HasPrefix(host, "-") && !strings.HasPrefix(path, "-")
}
