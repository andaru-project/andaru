package engine

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the settings repository's API.
const (
	syncEnabled             msg.Key = "api.sync.enabled"
	syncHostKeyInvalid      msg.Key = "api.sync.hostKeyInvalid"
	syncHostKeyRequired     msg.Key = "api.sync.hostKeyRequired"
	syncIdentityNotExported msg.Key = "api.sync.identityNotExported"
	syncIdentityRequired    msg.Key = "api.sync.identityRequired"
	syncPassphraseInvalid   msg.Key = "api.sync.passphraseInvalid"
	syncRepositoryInvalid   msg.Key = "api.sync.repositoryInvalid"
	syncRequestInvalid      msg.Key = "api.sync.requestInvalid"
	syncSettingsRequired    msg.Key = "api.sync.settingsRequired"
	syncUnavailable         msg.Key = "api.sync.unavailable"
)

const (
	syncAPIPath = "/api/v1/sync"
	syncBodyMax = 16 << 10
)

// syncAPI sets up the settings repository: its settings, the probe of the remote, the identity, enable and disable.
// The identity, its export and enabling take the account's password and backups.exportSecrets, as a backup with
// secrets does; root over the socket needs neither.
type syncAPI struct {
	sync   *syncCoordinator
	audits *audit.Store
	verify func(ctx context.Context, accountID string, password []byte) (bool, error)
	// locked runs fn holding the authorization lock, so the capability checked is the one in force.
	locked func(ctx context.Context, fn func() error) error
}

// syncStatus is GET /api/v1/sync's answer. It holds no secret: the keys are the public halves.
type syncStatus struct {
	Enabled            bool            `json:"enabled"`
	RepositoryURL      string          `json:"repositoryUrl"`
	HostKey            string          `json:"hostKey"`
	HostKeyFingerprint string          `json:"hostKeyFingerprint"`
	NodeName           string          `json:"nodeName"`
	Identity           bool            `json:"identity"`
	IdentityExported   bool            `json:"identityExported"`
	DeployKey          string          `json:"deployKey"`
	SigningKey         string          `json:"signingKey"`
	Head               string          `json:"head"`
	SavedVersion       string          `json:"savedVersion"`
	CommitError        *msg.Error      `json:"commitError,omitempty"`
	LastPush           *syncPushState  `json:"lastPush,omitempty"`
	Probe              *syncProbeState `json:"probe,omitempty"`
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
	out := syncStatus{Enabled: st.Enabled, RepositoryURL: st.RepositoryURL, HostKey: st.HostKey, NodeName: st.NodeName,
		Identity: id != nil, IdentityExported: st.IdentityExported, DeployKey: c.publicKey("deploy"), SigningKey: c.publicKey("signing"),
		Head: c.head(ctx), CommitError: c.commitErr, LastPush: st.LastPush, Probe: c.probe}
	if key, err := parseHostKey(st.HostKey); err == nil {
		out.HostKeyFingerprint = ssh.FingerprintSHA256(key)
	}
	if v, ok, err := c.headVersion(ctx); err == nil && ok {
		out.SavedVersion = strconv.FormatInt(v, 10)
	}
	return out, nil
}

// configure sets the repository, its pinned host key and the node name, and creates the deploy and signing keys the
// setup shows. Sync must be disabled.
func (c *syncCoordinator) configure(repository, hostKey, node string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return err
	}
	if st.Enabled {
		return errSyncEnabled
	}
	for _, name := range []string{"deploy", "signing"} {
		if _, err = c.key(name); err != nil {
			return err
		}
	}
	st.RepositoryURL, st.HostKey, st.NodeName = repository, hostKey, node
	return c.save(st)
}

// setEnabled turns committing on or off. Enabling needs the settings, the pinned host key and the exported identity.
func (c *syncCoordinator) setEnabled(enabled bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return err
	}
	if enabled {
		id, err := c.identity()
		switch {
		case err != nil:
			return err
		case st.RepositoryURL == "" || st.NodeName == "":
			return errSyncSettingsRequired
		case st.HostKey == "":
			return errSyncHostKeyRequired
		case id == nil:
			return errSyncIdentityRequired
		case !st.IdentityExported:
			return errSyncIdentityNotExported
		}
	}
	st.Enabled = enabled
	if err = c.save(st); err != nil {
		return err
	}
	c.nudge()
	return nil
}

var (
	errSyncHostKeyRequired     = errors.New("no pinned host key")
	errSyncIdentityRequired    = errors.New("no sync identity")
	errSyncIdentityNotExported = errors.New("the sync identity was not exported")
)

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
	method := map[string]string{"": http.MethodGet, "settings": http.MethodPut, "probe": http.MethodPost, "identity": http.MethodPost,
		"identity/export": http.MethodPost, "enable": http.MethodPost, "disable": http.MethodPost}
	want, known := method[action]
	switch {
	case !known:
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	case action == "" && r.Method != http.MethodGet && r.Method != http.MethodHead:
		methodNotAllowed(w, r, "GET, HEAD")
		return
	case action != "" && r.Method != want:
		methodNotAllowed(w, r, want)
		return
	}
	switch action {
	case "":
		a.writeStatus(w, r, http.StatusOK)
	case "settings":
		a.settings(w, r, actor)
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
		if !requireNoBody(w, r) {
			return
		}
		a.audited(w, r, actor, audit.ActionSyncDisabled, func() error { return a.sync.setEnabled(false) })
	default:
		a.secret(w, r, actor, action)
	}
}

func (a *syncAPI) writeStatus(w http.ResponseWriter, r *http.Request, code int) {
	status, err := a.sync.status(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, r, code, status)
}

// body reads a JSON body with only the fields allowed into target.
func (a *syncAPI) body(w http.ResponseWriter, r *http.Request, target any, allowed ...string) bool {
	if !jsonContentType(r.Header.Get("Content-Type")) {
		writeMessage(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_CONTENT", msg.New(identityContentTypeJson))
		return false
	}
	raw, err := readRequestBody(w, r, syncBodyMax)
	if err != nil || !strictJSON(raw, target, allowed...) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncRequestInvalid))
		return false
	}
	return true
}

func (a *syncAPI) settings(w http.ResponseWriter, r *http.Request, actor requestActor) {
	var in struct {
		RepositoryURL string `json:"repositoryUrl"`
		NodeName      string `json:"nodeName"`
		HostKey       string `json:"hostKey"`
	}
	if !a.body(w, r, &in, "repositoryUrl", "nodeName", "hostKey") {
		return
	}
	if !validRepositoryURL(in.RepositoryURL) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncRepositoryInvalid))
		return
	}
	node, invalid := ValidateHostname(in.NodeName)
	if invalid != nil || node != in.NodeName {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", cmp.Or(invalid, msg.New(setupHostnameCharacters)))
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
	a.audited(w, r, actor, audit.ActionSyncSettingsChanged, func() error { return a.sync.configure(in.RepositoryURL, in.HostKey, node) })
}

// secret serves the actions that take the password: generating the identity, exporting it, and enabling.
func (a *syncAPI) secret(w http.ResponseWriter, r *http.Request, actor requestActor, action string) {
	var in struct {
		Password   string `json:"password"`
		Passphrase string `json:"passphrase"`
	}
	allowed := []string{"password"}
	if action == "identity/export" {
		allowed = append(allowed, "passphrase")
	}
	if !a.body(w, r, &in, allowed...) {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	if action == "identity/export" && backup.ValidatePassphrase(in.Passphrase) != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncPassphraseInvalid))
		return
	}
	if !actor.Root && (actor.Actor.Kind != authz.ActorAccount || !hasCapability(actor, authz.BackupsExportSecrets) || len(password) == 0) {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(backupSecretExportForbidden))
		return
	}
	auditAction := map[string]audit.Action{"identity": audit.ActionSyncIdentityGenerated, "identity/export": audit.ActionSecretExported, "enable": audit.ActionSyncEnabled}[action]
	finish, err := beginAudit(r.Context(), a.audits, actor, auditAction, "")
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
		return
	}
	var recipient string
	var sealed []byte
	err = a.locked(r.Context(), func() error {
		if !actor.Root {
			valid, err := a.verify(r.Context(), actor.AccountID, password)
			if err != nil {
				return err
			}
			if !valid {
				return identity.ErrAuthentication
			}
		}
		var err error
		switch action {
		case "identity":
			recipient, err = a.sync.generateIdentity()
		case "identity/export":
			sealed, err = a.sync.exportIdentity(r.Context(), in.Passphrase)
		default:
			err = a.sync.setEnabled(true)
		}
		return err
	})
	if err != nil {
		finish(audit.ResultFailure)
		if errors.Is(err, identity.ErrAuthentication) {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(backupSecretExportForbidden))
			return
		}
		a.fail(w, r, err)
		return
	}
	finish(audit.ResultSuccess)
	switch action {
	case "identity":
		writeJSON(w, r, http.StatusOK, map[string]string{"recipient": recipient})
	case "identity/export":
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="andaru-sync-identity.age"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(sealed)
	default:
		a.writeStatus(w, r, http.StatusOK)
	}
}

// audited runs a change audited as action and answers with the status.
func (a *syncAPI) audited(w http.ResponseWriter, r *http.Request, actor requestActor, action audit.Action, fn func() error) {
	finish, err := beginAudit(r.Context(), a.audits, actor, action, "")
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
		return
	}
	if err = fn(); err != nil {
		finish(audit.ResultFailure)
		a.fail(w, r, err)
		return
	}
	finish(audit.ResultSuccess)
	a.writeStatus(w, r, http.StatusOK)
}

// fail answers a refused or failed change.
func (a *syncAPI) fail(w http.ResponseWriter, r *http.Request, err error) {
	refusals := []struct {
		err error
		m   *msg.Error
	}{{errSyncEnabled, msg.New(syncEnabled)}, {errSyncSettingsRequired, msg.New(syncSettingsRequired)}, {errSyncHostKeyRequired, msg.New(syncHostKeyRequired)},
		{errSyncIdentityRequired, msg.New(syncIdentityRequired)}, {errSyncIdentityNotExported, msg.New(syncIdentityNotExported)}}
	for _, refusal := range refusals {
		if errors.Is(err, refusal.err) {
			writeMessage(w, r, http.StatusConflict, "SYNC_NOT_READY", refusal.m)
			return
		}
	}
	if errors.Is(err, authz.ErrTransitionInProgress) {
		writeSecurityError(w, r, err)
		return
	}
	slog.ErrorContext(r.Context(), "settings sync", "path", r.URL.Path, "error", err)
	writeMessage(w, r, http.StatusServiceUnavailable, "SYNC_UNAVAILABLE", msg.New(syncUnavailable))
}

// validRepositoryURL reports whether s is an SSH repository: ssh://[user@]host[:port]/path or user@host:path.
func validRepositoryURL(s string) bool {
	if s == "" || len(s) > 2048 || strings.HasPrefix(s, "-") || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return false
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" {
		return u.Scheme == "ssh" && u.Hostname() != "" && strings.Trim(u.Path, "/") != "" && u.RawQuery == "" && u.Fragment == ""
	}
	user, rest, ok := strings.Cut(s, "@")
	host, path, scp := strings.Cut(rest, ":")
	return ok && scp && user != "" && host != "" && path != "" && !strings.ContainsAny(user+host, "/:") && !strings.HasPrefix(host, "-")
}
