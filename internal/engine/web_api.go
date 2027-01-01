package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/oidc"
	"github.com/andaru-project/andaru/internal/relay"
)

// Message keys of the web session API.
const (
	identityAuthenticationUnavailable msg.Key = "api.identity.authenticationUnavailable"
	webAdminPasswordUnset             msg.Key = "api.web.adminPasswordUnset"
	webAmbiguousCredentials           msg.Key = "api.web.ambiguousCredentials"
	webAuthorizationUnavailable       msg.Key = "api.web.authorizationUnavailable"
	webBodyUnreadable                 msg.Key = "api.web.bodyUnreadable"
	webCapabilityMissing              msg.Key = "api.web.capabilityMissing"
	webCredentialRequired             msg.Key = "api.web.credentialRequired"
	webCsrfRequired                   msg.Key = "api.web.csrfRequired"
	webCsrfUnavailable                msg.Key = "api.web.csrfUnavailable"
	webHostInvalid                    msg.Key = "api.web.hostInvalid"
	webLoginCredentialPresent         msg.Key = "api.web.loginCredentialPresent"
	webLoginFailed                    msg.Key = "api.web.loginFailed"
	webLoginUnavailable               msg.Key = "api.web.loginUnavailable"
	webLogoutUnavailable              msg.Key = "api.web.logoutUnavailable"
	webOriginUntrusted                msg.Key = "api.web.originUntrusted"
	webPeerUnverified                 msg.Key = "api.web.peerUnverified"
	webPreferencesContentType         msg.Key = "api.web.preferencesContentType"
	webPreferencesNotObject           msg.Key = "api.web.preferencesNotObject"
	webPreferencesTooLarge            msg.Key = "api.web.preferencesTooLarge"
	webPreferencesUnavailable         msg.Key = "api.web.preferencesUnavailable"
	webSessionNotFound                msg.Key = "api.web.sessionNotFound"
	webSessionRefreshUnavailable      msg.Key = "api.web.sessionRefreshUnavailable"
	webSessionRevokeUnavailable       msg.Key = "api.web.sessionRevokeUnavailable"
	webSessionsUnavailable            msg.Key = "api.web.sessionsUnavailable"
	webSourceRequired                 msg.Key = "api.web.sourceRequired"
)

const (
	WebSourceHeader       = "X-Andaru-Source"
	webSessionCookie      = "__Host-andaru_session"
	webCSRFHeader         = "X-Andaru-CSRF"
	webSessionIdleSeconds = 30 * 60
	webLoginBodyLimit     = 2 << 10
)

var (
	errWebAuditUnavailable  = errors.New("web security audit unavailable")
	errAmbiguousCredentials = errors.New("ambiguous web credentials")
)

type webAPI struct {
	identities    identity.Store
	configuration *config.Store
	coordinator   *securityCoordinator
	rootAPI       http.Handler
	events        *bus.Bus
	stateDir      string
	origins       map[string]struct{}
	hosts         map[string]struct{}
	// SignIns are exported because they hold secrets, which fmt reads in an unexported field past their methods.
	SignIns *oidc.Client
}

type webLoginRequest struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type webAccountView struct {
	ID          string                     `json:"id"`
	Login       string                     `json:"login"`
	DisplayName string                     `json:"displayName"`
	External    *identity.ExternalIdentity `json:"external,omitempty"`
}

type webSessionResponse struct {
	Account            webAccountView     `json:"account"`
	Capabilities       []authz.Capability `json:"capabilities"`
	CSRFToken          string             `json:"csrfToken"`
	ExpiresAt          time.Time          `json:"expiresAt"`
	IdleTimeoutSeconds int                `json:"idleTimeoutSeconds"`
}

type webSessionView struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Current    bool      `json:"current"`
}

type webSessionPage struct {
	Items []webSessionView `json:"items"`
}

func newWebAPI(identities identity.Store, configuration *config.Store, coordinator *securityCoordinator, rootAPI http.Handler, events *bus.Bus, stateDir string, configuredOrigins []string) (http.Handler, error) {
	origins, hosts, err := managementOrigins(configuredOrigins)
	if err != nil {
		return nil, err
	}
	return &webAPI{
		identities: identities, configuration: configuration, coordinator: coordinator, rootAPI: rootAPI, events: events,
		stateDir: stateDir, origins: origins, hosts: hosts,
		SignIns: oidc.New(func(ca string) *http.Client { return relay.Client(relay.Socket, ca) }, time.Now),
	}, nil
}

func managementOrigins(configured []string) (map[string]struct{}, map[string]struct{}, error) {
	if len(configured) == 0 {
		return nil, nil, errors.New("at least one exact HTTPS management origin is required")
	}
	origins := make(map[string]struct{}, len(configured))
	hosts := make(map[string]struct{}, len(configured))
	for _, raw := range configured {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || !validOriginHostname(parsed.Hostname()) || parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != raw {
			return nil, nil, errors.New("management origins must be exact HTTPS origins without paths, queries, fragments, or credentials")
		}
		if _, duplicate := origins[raw]; duplicate {
			return nil, nil, errors.New("management origins must be unique")
		}
		origins[raw] = struct{}{}
		hosts[parsed.Host] = struct{}{}
	}
	return origins, hosts, nil
}

func validOriginHostname(host string) bool {
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return !addr.Is4In6() && addr.String() == host
	}
	return addon.ValidHostname(host)
}

const (
	managementOriginsFile     = "management-origins.json"
	maxManagementOriginsBytes = 64 << 10
)

// reconcileManagementOrigins compares the configured HTTPS management origins against the persisted set
// from the previous startup. If any previously configured origin was dropped (or the persisted file is missing
// on first upgrade from a pre-file release, or unreadable), all active browser sessions are revoked so a retired
// host's __Host-andaru_session cookie cannot be replayed if that hostname is later reassigned to an add-on WebUI.
func reconcileManagementOrigins(ctx context.Context, stateDir string, identities identity.Store, configured []string) (revoked bool, err error) {
	if stateDir == "" || identities == nil {
		return false, nil
	}
	current := slices.Clone(configured)
	slices.Sort(current)
	current = slices.Compact(current)

	data, mErr := json.Marshal(current)
	if mErr != nil {
		return false, mErr
	}
	if len(data) > maxManagementOriginsBytes {
		return false, errors.New("configured management origins exceed size limit")
	}

	path := filepath.Join(stateDir, managementOriginsFile)
	needRevoke := false
	needWrite := false

	raw, readErr := readFileNoFollow(path, maxManagementOriginsBytes+1)
	if errors.Is(readErr, fs.ErrNotExist) {
		// On a fresh install there are zero sessions (no-op); on an upgrade from a build before
		// management-origins.json existed, revoking once prevents pre-upgrade sessions from surviving
		// an origin change performed during the upgrade.
		needRevoke = true
		needWrite = true
	} else if readErr != nil || len(raw) > maxManagementOriginsBytes {
		needRevoke = true
		needWrite = true
	} else {
		var prev []string
		if unmarshalErr := json.Unmarshal(raw, &prev); unmarshalErr != nil {
			needRevoke = true
			needWrite = true
		} else {
			for _, oldOrigin := range prev {
				if !slices.Contains(current, oldOrigin) {
					needRevoke = true
					break
				}
			}
			slices.Sort(prev)
			prev = slices.Compact(prev)
			if !slices.Equal(prev, current) {
				needWrite = true
			}
		}
	}

	if needRevoke {
		count, revErr := identities.RevokeAllSessions(ctx)
		if revErr != nil {
			return false, revErr
		}
		if count > 0 {
			revoked = true
			slog.InfoContext(ctx, "revoked browser sessions after management origin change", "sessions", count)
		}
	}
	if needWrite {
		if wErr := writeFileAtomic(path, data, 0o600); wErr != nil {
			return revoked, wErr
		}
	}
	return revoked, nil
}

// bootIDFile names the running boot; the kernel draws a new one at each boot, so it changes on a reboot but not on an
// engine or web restart.
const bootIDFile = "/proc/sys/kernel/random/boot_id"

// sessionsBootFile, in the state directory, holds the boot whose first engine start last ended the browser sessions.
const sessionsBootFile = "sessions-boot-id"

// endSessionsAtBoot ends every browser session on the engine's first start in a new boot, so a reboot signs everyone
// out while an engine or web restart does not. API tokens are not sessions and stay valid. Sessions go before the boot
// is recorded: a crash between the two only ends them again on the next start.
func endSessionsAtBoot(ctx context.Context, bootIDPath, stateDir string, identities identity.Store) error {
	boot, err := os.ReadFile(bootIDPath)
	if err != nil {
		return err
	}
	path := filepath.Join(stateDir, sessionsBootFile)
	// Any other content or read failure counts as a new boot, so a damaged file costs a sign-in, never the engine.
	if last, err := readFileNoFollow(path, int64(len(boot))+1); err == nil && bytes.Equal(last, boot) {
		return nil
	}
	count, err := identities.RevokeAllSessions(ctx)
	if err != nil {
		return err
	}
	if count > 0 {
		slog.InfoContext(ctx, "ended browser sessions at boot", "sessions", count)
	}
	return writeFileAtomic(path, boot, 0o600)
}

func readFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func (h *webAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Else net/http holds back an answer until the rest of the body has come, and with it one of the few connections
	// of andaru-web.
	_ = http.NewResponseController(w).EnableFullDuplex()
	if r.ContentLength < 0 || r.ContentLength > MaxLogoutBody {
		// net/http closes the connection when much of the body stays unread, but in full duplex it does not say so.
		w.Header().Set("Connection", "close")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	peer, ok := r.Context().Value(peerKey{}).(peerIdentity)
	if !ok || !peer.verified || !peer.web {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(webPeerUnverified))
		return
	}
	sourceValues := r.Header.Values(WebSourceHeader)
	if len(sourceValues) != 1 || !validSource(sourceValues[0]) || strings.HasPrefix(sourceValues[0], "unix") || sourceValues[0] == "local" {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_SOURCE", msg.New(webSourceRequired))
		return
	}
	source := sourceValues[0]
	r.Header.Del(WebSourceHeader)
	if _, ok = h.hosts[r.Host]; !ok && !isRuntimeHost(r.Host) {
		writeMessage(w, r, http.StatusMisdirectedRequest, "INVALID_HOST", msg.New(webHostInvalid))
		return
	}
	if r.URL.Path == "/api/v1/session" {
		h.session(w, r, source)
		return
	}
	if r.URL.Path == oidcPath || r.URL.Path == oidcCallbackPath || r.URL.Path == oidcLogoutPath {
		h.oidc(w, r, source)
		return
	}
	if r.URL.Path == "/api/v1/session/preferences" {
		h.preferences(w, r, source)
		return
	}
	if r.URL.Path == updateTrialPath {
		h.updateTrial(w, r, source)
		return
	}
	if r.URL.Path == eventsPath {
		h.eventStream(w, r, source)
		return
	}
	if r.URL.Path == "/api/v1/sessions" || strings.HasPrefix(r.URL.Path, "/api/v1/sessions/") {
		h.sessions(w, r, source)
		return
	}
	if strings.Contains(r.URL.Path, "/bootstrap") {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	h.protected(w, r, source)
}

func (h *webAPI) session(w http.ResponseWriter, r *http.Request, source string) {
	switch r.Method {
	case http.MethodPost:
		h.login(w, r, source)
	case http.MethodGet:
		h.currentSession(w, r, source)
	case http.MethodDelete:
		h.logout(w, r, source)
	default:
		methodNotAllowed(w, r, "GET, POST, DELETE")
	}
}

func (h *webAPI) login(w http.ResponseWriter, r *http.Request, source string) {
	if !noQuery(w, r) || !h.requireOrigin(w, r) {
		return
	}
	if h.refuseExistingCredential(w, r, msg.New(webLoginCredentialPresent)) {
		return
	}
	_, request, ok := decodeIdentityBody[webLoginRequest](w, r, webLoginBodyLimit, "login", "password")
	if !ok {
		return
	}
	password := request.Password
	request.Password = ""
	h.authenticateAndStartSession(w, r, source, strings.TrimSpace(request.Login), password)
}

func (h *webAPI) authenticateAndStartSession(w http.ResponseWriter, r *http.Request, source, loginName, password string) {
	// A box with no account has no administrator password yet (its data was lost): only the console can set one.
	revision, err := h.identities.Revision(r.Context())
	if err != nil {
		writeAuthenticationUnavailable(w, r, msg.New(webLoginUnavailable), err)
		return
	}
	if revision == 0 {
		writeMessage(w, r, http.StatusServiceUnavailable, "ADMIN_PASSWORD_UNSET", msg.New(webAdminPasswordUnset))
		return
	}
	snapshot, epoch, err := h.readLiveAuthorization(r.Context())
	if err != nil {
		h.loginError(w, r, source, err)
		return
	}
	result, err := h.identities.AuthenticatePasswordWithIntent(r.Context(), loginName, password, source, epoch, func(account identity.Account) error {
		_, auditErr := h.coordinator.audits.Append(r.Context(), audit.Event{
			Actor: authz.Actor{Kind: authz.ActorAccount, ID: account.ID}, Source: source, Action: audit.ActionLoginSuccess,
			Target: account.ID, Result: audit.ResultSuccess, Category: audit.CategoryGeneral,
		})
		return auditErr
	})
	if err != nil {
		h.loginError(w, r, source, err)
		return
	}
	confirmed, confirmedEpoch, err := h.readLiveAuthorization(r.Context())
	if err != nil || confirmedEpoch != epoch {
		if selector, secret, ok := splitCredential(result.SessionCookie); ok {
			// A browser that left is a reason to be here, and must not keep the session that nobody holds then.
			if err := h.identities.Logout(context.WithoutCancel(r.Context()), selector, secret); err != nil {
				slog.ErrorContext(r.Context(), "end the session of a sign-in that did not finish", "error", err)
			}
		}
		if err == nil {
			err = errors.New("the live authorization changed during the sign-in")
		}
		h.loginError(w, r, source, err)
		return
	}
	snapshot = confirmed
	capabilities := snapshot.Resolve(result.Account.RoleIDs)
	setSessionCookie(w, result.SessionCookie, result.ExpiresAt)
	writeJSON(w, r, http.StatusOK, sessionResponse(result.Account, capabilities, result.CSRFSecret, result.ExpiresAt))
}

func writeAuthenticationUnavailable(w http.ResponseWriter, r *http.Request, message *msg.Error, err error) {
	slog.ErrorContext(r.Context(), "authentication unavailable", "error", err)
	writeMessage(w, r, http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE", message)
}

func writeIdentityUnavailable(w http.ResponseWriter, r *http.Request, message *msg.Error, err error) {
	slog.ErrorContext(r.Context(), "identity unavailable", "error", err)
	writeMessage(w, r, http.StatusServiceUnavailable, "IDENTITY_UNAVAILABLE", message)
}

// loginError answers a failed sign-in. A storage failure has one answer, the audit's included: which store fails first
// depends on whether the password was right, and no attempt is counted while the disk is full.
func (h *webAPI) loginError(w http.ResponseWriter, r *http.Request, source string, loginErr error) {
	action, reason, status := audit.ActionLoginFailure, audit.ReasonInvalidCredentials, http.StatusUnauthorized
	if errors.Is(loginErr, identity.ErrRateLimited) {
		action, reason, status = audit.ActionLoginBackoff, audit.ReasonRateLimited, http.StatusTooManyRequests
	} else if !errors.Is(loginErr, identity.ErrAuthentication) {
		writeAuthenticationUnavailable(w, r, msg.New(webLoginUnavailable), loginErr)
		return
	}
	if _, err := h.coordinator.audits.Append(r.Context(), audit.Event{
		Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: source, Action: action,
		Result: audit.ResultFailure, Category: audit.CategoryGeneral,
		Metadata: map[string]string{audit.MetadataReasonCode: reason},
	}); err != nil {
		writeAuthenticationUnavailable(w, r, msg.New(webLoginUnavailable), err)
		return
	}
	writeMessage(w, r, status, "AUTHENTICATION_FAILED", msg.New(webLoginFailed))
}

func (h *webAPI) currentSession(w http.ResponseWriter, r *http.Request, source string) {
	if !noQuery(w, r) || !requireNoBody(w, r) {
		return
	}
	principal, _, secret, snapshot, epoch, ok := h.cookiePrincipal(w, r, source)
	if !ok {
		return
	}
	csrf, err := h.identities.SessionCSRF(r.Context(), principal.SessionSelector, secret, epoch)
	if err != nil {
		if errors.Is(err, identity.ErrAuthentication) {
			writeAuthenticationFailure(w, r)
		} else {
			writeIdentityUnavailable(w, r, msg.New(webSessionRefreshUnavailable), err)
		}
		return
	}
	writeJSON(w, r, http.StatusOK, sessionResponse(principal.Account, snapshot.Resolve(principal.Account.RoleIDs), csrf, principal.SessionExpiresAt))
}

// preferences serves what the web UI keeps for the signed-in account, such as its dashboard layout. The engine
// stores the document and acts on nothing in it, so it is outside the saved configuration: no apply, no generation.
// Any signed-in human may read and replace their own; no capability governs it.
func (h *webAPI) preferences(w http.ResponseWriter, r *http.Request, source string) {
	unavailable := func(err error) {
		slog.ErrorContext(r.Context(), "preferences unavailable", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(webPreferencesUnavailable))
	}
	var document []byte
	switch r.Method {
	case http.MethodGet:
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		principal, _, _, _, _, ok := h.cookiePrincipal(w, r, source)
		if !ok {
			return
		}
		var err error
		if document, err = readPreferences(h.stateDir, principal.Account.ID); err != nil {
			unavailable(err)
			return
		}
	case http.MethodPut:
		if !noQuery(w, r) || !h.requireOrigin(w, r) {
			return
		}
		principal, selector, secret, _, _, ok := h.cookiePrincipal(w, r, source)
		if !ok || !h.validateCSRF(w, r, selector, secret) || refusedInTrial(w, r, h.coordinator.onTrial) {
			return
		}
		if !jsonContentType(r.Header.Get("Content-Type")) {
			writeMessage(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_CONTENT", msg.New(webPreferencesContentType))
			return
		}
		var err error
		document, err = readRequestBody(w, r, maxPreferencesBytes)
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeMessage(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", msg.New(webPreferencesTooLarge))
			return
		}
		if err != nil {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(webBodyUnreadable))
			return
		}
		if err = writePreferences(h.stateDir, principal.Account.ID, document); errors.Is(err, errInvalidPreferences) {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(webPreferencesNotObject))
			return
		} else if err != nil {
			unavailable(err)
			return
		}
		// A deletion of the account removes its document, maybe before this wrote it. A browser that has left does not
		// change that, and a store that cannot tell is no reason to lose the document.
		if _, err = h.identities.GetAccount(context.WithoutCancel(r.Context()), principal.Account.ID); errors.Is(err, identity.ErrNotFound) {
			removePreferences(h.stateDir, principal.Account.ID)
			writeAuthenticationFailure(w, r)
			return
		} else if err != nil {
			slog.WarnContext(r.Context(), "whether the account of saved preferences still exists cannot be told", "error", err)
		}
	default:
		methodNotAllowed(w, r, "GET, PUT")
		return
	}
	// The stored bytes, as they are: a read answers with the file, a write with what it has just stored.
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(document)
}

func (h *webAPI) logout(w http.ResponseWriter, r *http.Request, source string) {
	if !noQuery(w, r) || !h.requireOrigin(w, r) {
		return
	}
	principal, selector, secret, _, _, err := h.readCookiePrincipal(r, userActivity(r))
	if errors.Is(err, identity.ErrAuthentication) {
		// The cookie stays: by the time this arrives, the browser may hold that of a newer session. A dead one is harmless.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if errors.Is(err, errAmbiguousCredentials) {
		writeMessage(w, r, http.StatusBadRequest, "AMBIGUOUS_CREDENTIALS", msg.New(webAmbiguousCredentials))
		return
	}
	if err != nil {
		writeAuthenticationUnavailable(w, r, msg.New(identityAuthenticationUnavailable), err)
		return
	}
	if !h.validateCSRF(w, r, selector, secret) {
		return
	}
	ended := false // by this request, not by another that came first
	err = h.identities.LogoutWithIntent(r.Context(), selector, secret, func(target string) error {
		ended = true
		_, auditErr := h.coordinator.audits.Append(r.Context(), audit.Event{
			Actor: principal.Actor, Source: source, Action: audit.ActionSessionLogout, Target: target,
			Result: audit.ResultSuccess, Category: audit.CategoryGeneral,
		})
		if auditErr != nil {
			return errors.Join(errWebAuditUnavailable, auditErr)
		}
		return nil
	})
	if errors.Is(err, errWebAuditUnavailable) {
		slog.ErrorContext(r.Context(), "audit unavailable", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(webLogoutUnavailable))
		return
	}
	if err != nil {
		writeIdentityUnavailable(w, r, msg.New(webLogoutUnavailable), err)
		return
	}
	if ended {
		clearSessionCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *webAPI) sessions(w http.ResponseWriter, r *http.Request, source string) {
	if r.URL.Path == "/api/v1/sessions" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, r, "GET")
			return
		}
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		principal, selector, _, _, epoch, ok := h.cookiePrincipal(w, r, source)
		if !ok {
			return
		}
		items, err := h.identities.ListSessions(r.Context(), principal.Account.ID, epoch)
		if err != nil {
			writeIdentityUnavailable(w, r, msg.New(webSessionsUnavailable), err)
			return
		}
		views := make([]webSessionView, 0, len(items))
		for _, item := range items {
			views = append(views, webSessionView{ID: item.Selector, CreatedAt: item.CreatedAt, LastSeenAt: item.LastSeenAt, ExpiresAt: item.ExpiresAt, Current: item.Selector == selector})
		}
		writeJSON(w, r, http.StatusOK, webSessionPage{Items: views})
		return
	}
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, r, "DELETE")
		return
	}
	if !noQuery(w, r) || !h.requireOrigin(w, r) {
		return
	}
	target := strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/")
	if target == "" || strings.Contains(target, "/") {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	principal, selector, secret, _, _, ok := h.cookiePrincipal(w, r, source)
	if !ok || !h.validateCSRF(w, r, selector, secret) {
		return
	}
	err := h.identities.RevokeSessionWithIntent(r.Context(), principal.Account.ID, target, func() error {
		_, auditErr := h.coordinator.audits.Append(r.Context(), audit.Event{
			Actor: principal.Actor, Source: source, Action: audit.ActionSessionRevoked, Target: target,
			Result: audit.ResultSuccess, Category: audit.CategoryGeneral,
		})
		if auditErr != nil {
			return errors.Join(errWebAuditUnavailable, auditErr)
		}
		return nil
	})
	if errors.Is(err, errWebAuditUnavailable) {
		slog.ErrorContext(r.Context(), "audit unavailable", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(webSessionRevokeUnavailable))
		return
	}
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(webSessionNotFound))
		} else {
			writeIdentityUnavailable(w, r, msg.New(webSessionRevokeUnavailable), err)
		}
		return
	}
	if target == selector {
		clearSessionCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *webAPI) protected(w http.ResponseWriter, r *http.Request, source string) {
	route, found := routeForRequest(r.Method, r.URL.Path)
	if !found {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	cookiePresent := cookieCredentialPresent(r)
	authorizations := r.Header.Values("Authorization")
	if cookiePresent && len(authorizations) != 0 {
		writeMessage(w, r, http.StatusBadRequest, "AMBIGUOUS_CREDENTIALS", msg.New(webAmbiguousCredentials))
		return
	}
	var principal identity.Principal
	var snapshot authz.Snapshot
	var sessionSelector, sessionSecret string
	var err error
	if cookiePresent {
		principal, sessionSelector, sessionSecret, snapshot, _, found = h.cookiePrincipal(w, r, source)
		if !found {
			return
		}
		principal.Capabilities = snapshot.Resolve(principal.Account.RoleIDs)
		if requestChangesState(r.Method) && (!h.requireOrigin(w, r) || !h.validateCSRF(w, r, sessionSelector, sessionSecret)) {
			return
		}
	} else {
		principal, err = h.readTokenPrincipal(r)
		if err != nil {
			if errors.Is(err, identity.ErrAuthentication) {
				writeAuthenticationFailure(w, r)
			} else {
				writeAuthenticationUnavailable(w, r, msg.New(identityAuthenticationUnavailable), err)
			}
			return
		}
	}
	actor := requestActor{Actor: principal.Actor, Source: source, AccountID: principal.Account.ID, Capabilities: slices.Clone(principal.Capabilities)}
	if !hasCapability(actor, route.Capability) && !ownPasswordChange(actor, r.Method, r.URL.Path) {
		denyPermission(w, r, h.coordinator.audits, actor, msg.New(webCapabilityMissing))
		return
	}
	if route.Path == fleetEventsPath {
		ctx, stop := h.whileAllowed(r, route.Capability)
		defer stop()
		r = r.WithContext(ctx)
	}
	h.rootAPI.ServeHTTP(w, r.WithContext(withVerifiedPrincipal(r.Context(), principal, source)))
}

// whileAllowed returns a context for a stream that r opened and another handler serves: it ends at the first
// heartbeat at which r's session or API token no longer authenticates or lacks the capability. The checks are not
// the session's activity. stop ends them.
func (h *webAPI) whileAllowed(r *http.Request, capability authz.Capability) (ctx context.Context, stop func()) {
	ctx, cancel := context.WithCancel(r.Context())
	r = r.WithContext(ctx)
	var checks sync.WaitGroup
	checks.Go(func() {
		defer cancel()
		heartbeat := time.NewTicker(eventsHeartbeat)
		defer heartbeat.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-heartbeat.C:
			}
			var principal identity.Principal
			var err error
			if cookieCredentialPresent(r) {
				principal, _, _, _, _, err = h.readCookiePrincipal(r, false)
			} else {
				principal, err = h.readTokenPrincipal(r)
			}
			if err != nil || !hasCapability(requestActor{Actor: principal.Actor, Capabilities: principal.Capabilities}, capability) {
				return
			}
		}
	})
	return ctx, func() { cancel(); checks.Wait() }
}

func (h *webAPI) cookiePrincipal(w http.ResponseWriter, r *http.Request, _ string) (identity.Principal, string, string, authz.Snapshot, uint64, bool) {
	principal, selector, secret, snapshot, epoch, err := h.readCookiePrincipal(r, userActivity(r))
	if errors.Is(err, errAmbiguousCredentials) {
		writeMessage(w, r, http.StatusBadRequest, "AMBIGUOUS_CREDENTIALS", msg.New(webAmbiguousCredentials))
		return identity.Principal{}, "", "", authz.Snapshot{}, 0, false
	}
	if errors.Is(err, identity.ErrAuthentication) {
		writeAuthenticationFailure(w, r)
		return identity.Principal{}, "", "", authz.Snapshot{}, 0, false
	}
	if err != nil {
		writeAuthenticationUnavailable(w, r, msg.New(identityAuthenticationUnavailable), err)
		return identity.Principal{}, "", "", authz.Snapshot{}, 0, false
	}
	// A read needs no CSRF token. One that carries its page's gets an answer from that page's session only, not from
	// the one another tab has started since, maybe as somebody else.
	if !requestChangesState(r.Method) && len(r.Header.Values(webCSRFHeader)) != 0 && !h.validateCSRF(w, r, selector, secret) {
		return identity.Principal{}, "", "", authz.Snapshot{}, 0, false
	}
	return principal, selector, secret, snapshot, epoch, true
}

func (h *webAPI) readCookiePrincipal(r *http.Request, activity bool) (identity.Principal, string, string, authz.Snapshot, uint64, error) {
	if len(r.Header.Values("Authorization")) != 0 {
		return identity.Principal{}, "", "", authz.Snapshot{}, 0, errAmbiguousCredentials
	}
	selector, secret, ok := sessionCredential(r)
	if !ok {
		return identity.Principal{}, "", "", authz.Snapshot{}, 0, identity.ErrAuthentication
	}
	var principal identity.Principal
	var snapshot authz.Snapshot
	var epoch uint64
	err := h.withAuthorizationSnapshot(r.Context(), allowedInHandoff(r), func(live authz.Snapshot, liveEpoch uint64) error {
		snapshot, epoch = live, liveEpoch
		var authErr error
		principal, authErr = h.identities.AuthenticateSession(r.Context(), selector, secret, epoch, activity)
		return authErr
	})
	if err != nil {
		return identity.Principal{}, "", "", authz.Snapshot{}, 0, err
	}
	principal.Capabilities = snapshot.Resolve(principal.Account.RoleIDs)
	return principal, selector, secret, snapshot, epoch, nil
}

// allowedInHandoff says whether a session's or an API token's request may go on while a transition that keeps the live
// authorization is staged: a read, a preview, and the end of a session, which whoever can read with it must be able to
// ask for.
func allowedInHandoff(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost:
		return changesNothing[r.URL.Path]
	case http.MethodDelete:
		return r.URL.Path == "/api/v1/session" || strings.HasPrefix(r.URL.Path, "/api/v1/sessions/")
	}
	return !requestChangesState(r.Method)
}

// readTokenPrincipal authenticates the API token r carries, with the capabilities it has now.
func (h *webAPI) readTokenPrincipal(r *http.Request) (identity.Principal, error) {
	selector, secret, ok := bearerCredential(r.Header.Values("Authorization"))
	if !ok {
		return identity.Principal{}, identity.ErrAuthentication
	}
	var principal identity.Principal
	err := h.withAuthorizationSnapshot(r.Context(), allowedInHandoff(r), func(live authz.Snapshot, _ uint64) error {
		var authErr error
		principal, authErr = h.identities.AuthenticateToken(r.Context(), selector, secret, live)
		return authErr
	})
	return principal, err
}

// userActivity is false for a read the web UI marks as made without the user (a poll), and for the event streams
// (the bus's and the fleet's), which a browser opens and reopens on its own and whose EventSource cannot set
// headers, so that a screen left open still reaches the idle timeout. A write is always activity.
func userActivity(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return true
	}
	if r.Header.Get("X-Andaru-Background") == "1" {
		return false
	}
	return r.URL.Path != eventsPath && r.URL.Path != fleetEventsPath
}

func (h *webAPI) withLiveAuthorization(ctx context.Context, fn func(authz.Snapshot, uint64) error) error {
	return h.withAuthorizationSnapshot(ctx, false, fn)
}

func (h *webAPI) withAuthorizationSnapshot(ctx context.Context, allowUnchangedTransition bool, fn func(authz.Snapshot, uint64) error) error {
	lock, err := authz.Acquire(ctx, h.stateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	transition, pending, err := lock.Pending()
	if err != nil {
		return err
	}
	if pending {
		if !allowUnchangedTransition {
			return authz.ErrTransitionInProgress
		}
		// During the handoff to realize, what allowedInHandoff names can use the live authorization when the
		// staged digest matches. A session still has to authenticate against the live epoch.
		state, err := lock.Read()
		if err != nil {
			return err
		}
		if state.LiveDigest != transition.AuthorizationDigest {
			return authz.ErrTransitionInProgress
		}
	}
	snapshot, epoch, err := liveAuthorizationLocked(ctx, h.stateDir, h.configuration, lock)
	if err != nil {
		return err
	}
	return fn(snapshot, epoch)
}

func (h *webAPI) readLiveAuthorization(ctx context.Context) (authz.Snapshot, uint64, error) {
	var snapshot authz.Snapshot
	var epoch uint64
	err := h.withLiveAuthorization(ctx, func(live authz.Snapshot, liveEpoch uint64) error {
		snapshot, epoch = live, liveEpoch
		return nil
	})
	return snapshot, epoch, err
}

func (h *webAPI) validateCSRF(w http.ResponseWriter, r *http.Request, sessionSelector, sessionSecret string) bool {
	values := r.Header.Values(webCSRFHeader)
	if len(values) != 1 {
		writeMessage(w, r, http.StatusForbidden, "CSRF_FAILED", msg.New(webCsrfRequired))
		return false
	}
	selector, secret, ok := splitCredential(values[0])
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "CSRF_FAILED", msg.New(webCsrfRequired))
		return false
	}
	err := h.identities.ValidateCSRF(r.Context(), sessionSelector, sessionSecret, selector, secret)
	if errors.Is(err, identity.ErrAuthentication) {
		writeMessage(w, r, http.StatusForbidden, "CSRF_FAILED", msg.New(webCsrfRequired))
		return false
	}
	if err != nil {
		writeIdentityUnavailable(w, r, msg.New(webCsrfUnavailable), err)
		return false
	}
	return true
}

func (h *webAPI) requireOrigin(w http.ResponseWriter, r *http.Request) bool {
	values := r.Header.Values("Origin")
	if len(values) != 1 {
		writeMessage(w, r, http.StatusForbidden, "ORIGIN_FAILED", msg.New(webOriginUntrusted))
		return false
	}
	host, https := strings.CutPrefix(values[0], "https://")
	if _, ok := h.origins[values[0]]; !ok && !(https && isRuntimeHost(host)) {
		writeMessage(w, r, http.StatusForbidden, "ORIGIN_FAILED", msg.New(webOriginUntrusted))
		return false
	}
	return true
}

// isRuntimeHost says whether host is where andaru-web listens in management recovery, or on a management zone's
// address: its origin is trusted then, as andaru-web trusts it. Otherwise nothing is, not even an empty host.
func isRuntimeHost(host string) bool {
	return host != "" && (host == generation.RecoveryListen(systemRoot) || host == generation.RecoveryListenBefore(systemRoot) ||
		slices.Contains(generation.ZoneListens(systemRoot), host))
}

func sessionCredential(r *http.Request) (string, string, bool) {
	cookies := r.CookiesNamed(webSessionCookie)
	if len(cookies) != 1 {
		return "", "", false
	}
	return splitCredential(cookies[0].Value)
}

func cookieCredentialPresent(r *http.Request) bool {
	return len(r.CookiesNamed(webSessionCookie)) != 0
}

// refuseExistingCredential answers a request that would start a session while carrying a credential that still
// works: a bearer token, several session cookies or a live one. A single cookie whose session has ended is let
// through for the new one to replace, since the browser cannot drop an HttpOnly cookie itself.
func (h *webAPI) refuseExistingCredential(w http.ResponseWriter, r *http.Request, m *msg.Error) bool {
	cookies := len(r.CookiesNamed(webSessionCookie))
	if cookies == 0 && len(r.Header.Values("Authorization")) == 0 {
		return false
	}
	err := errAmbiguousCredentials
	if cookies == 1 {
		_, _, _, _, _, err = h.readCookiePrincipal(r, false)
	}
	switch {
	case errors.Is(err, identity.ErrAuthentication):
		return false
	case err == nil || errors.Is(err, errAmbiguousCredentials):
		writeMessage(w, r, http.StatusBadRequest, "AMBIGUOUS_CREDENTIALS", m)
	default:
		writeAuthenticationUnavailable(w, r, msg.New(identityAuthenticationUnavailable), err)
	}
	return true
}

func bearerCredential(values []string) (string, string, bool) {
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return "", "", false
	}
	selector, secret, ok := splitCredential(strings.TrimPrefix(values[0], "Bearer "))
	if !ok || !canonicalRawURL(selector, 16) || !canonicalRawURL(secret, 32) {
		return "", "", false
	}
	return selector, secret, true
}

func canonicalRawURL(value string, size int) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(size) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func splitCredential(value string) (string, string, bool) {
	selector, secret, ok := strings.Cut(value, ".")
	return selector, secret, ok && selector != "" && secret != "" && !strings.Contains(secret, ".")
}

func sessionResponse(account identity.Account, capabilities []authz.Capability, csrf string, expires time.Time) webSessionResponse {
	if capabilities == nil {
		capabilities = []authz.Capability{}
	}
	return webSessionResponse{
		Account:      webAccountView{ID: account.ID, Login: account.Login, DisplayName: account.DisplayName, External: account.External},
		Capabilities: capabilities, CSRFToken: csrf, ExpiresAt: expires.UTC(), IdleTimeoutSeconds: webSessionIdleSeconds,
	}
}

func setSessionCookie(w http.ResponseWriter, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: webSessionCookie, Value: value, Path: "/", Expires: expires.UTC(), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: webSessionCookie, Value: "", Path: "/", Expires: time.Unix(1, 0).UTC(), MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func writeAuthenticationFailure(w http.ResponseWriter, r *http.Request) {
	writeMessage(w, r, http.StatusUnauthorized, "AUTHENTICATION_FAILED", msg.New(webCredentialRequired))
}

func requestChangesState(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}
