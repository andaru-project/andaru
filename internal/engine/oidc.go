package engine

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/oidc"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of the sign-in through the OpenID Connect provider.
const (
	webOidcNotConfigured msg.Key = "api.web.oidcNotConfigured"
	webOidcRateLimited   msg.Key = "api.web.oidcRateLimited"
	webOidcUnavailable   msg.Key = "api.web.oidcUnavailable"
)

const (
	oidcPath         = "/api/v1/session/oidc"
	oidcCallbackPath = oidcPath + "/callback"
	// oidcLogoutPath is the back-channel logout URL, which the provider itself posts to.
	oidcLogoutPath = oidcPath + "/logout"
	// MaxLogoutBody is the largest body that the engine reads before it knows who asks.
	MaxLogoutBody = 16 << 10
	// webAttemptCookie ties a sign-in in progress to the browser that began it. It is Lax, because the provider's site
	// begins the navigation that brings the person back.
	webAttemptCookie = "__Host-andaru_oidc"
)

// The codes the callback hands the sign-in page, which has a text for each.
const (
	signInFailed      = "failed"
	signInExpired     = "expired"
	signInUnavailable = "unavailable"
	signInNoAccess    = "noAccess"
	signInStandby     = "standby"
	signInTrial       = "trial"
)

// errNotALogout refuses a request that holds no logout token.
var errNotALogout = errors.New("the request holds not one logout token, or is too large")

// errAttemptExpired refuses an attempt begun under settings that are no longer in force.
var errAttemptExpired = errors.New("the sign-in began under other settings")

type oidcStatusResponse struct {
	Configured bool `json:"configured"`
}

type oidcStartResponse struct {
	AuthorizationURL string `json:"authorizationUrl"`
}

func (h *webAPI) oidc(w http.ResponseWriter, r *http.Request, source string) {
	switch {
	case r.URL.Path == oidcCallbackPath && r.Method == http.MethodGet:
		http.SetCookie(w, attemptCookie("", -1))
		target := "/"
		if code := h.finishProviderSignIn(w, r, source); code != "" {
			target = "/?signIn=" + code
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	case r.URL.Path == oidcCallbackPath:
		methodNotAllowed(w, r, "GET")
	case r.URL.Path == oidcLogoutPath && r.Method == http.MethodPost:
		// The answer says no more than its status: the log has the reason.
		status := http.StatusOK
		if err := h.endProviderSessions(w, r, source); err != nil {
			status = http.StatusBadRequest
			slog.WarnContext(r.Context(), "a logout by the provider was refused", "source", source, "error", err)
		}
		w.WriteHeader(status)
	case r.URL.Path == oidcLogoutPath:
		methodNotAllowed(w, r, "POST")
	case r.Method == http.MethodGet:
		if !noQuery(w, r) || !requireNoBody(w, r) {
			return
		}
		provider, err := h.configuration.Provider(r.Context())
		if err != nil {
			writeAuthenticationUnavailable(w, r, msg.New(webLoginUnavailable), err)
			return
		}
		writeJSON(w, r, http.StatusOK, oidcStatusResponse{Configured: provider != nil})
	case r.Method == http.MethodPost:
		h.startProviderSignIn(w, r, source)
	default:
		methodNotAllowed(w, r, "GET, POST")
	}
}

func attemptCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: webAttemptCookie, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// startProviderSignIn begins an attempt and answers with the provider's page.
func (h *webAPI) startProviderSignIn(w http.ResponseWriter, r *http.Request, source string) {
	if !noQuery(w, r) || !h.requireOrigin(w, r) || h.refuseExistingCredential(w, r, msg.New(webLoginCredentialPresent)) || !requireNoBody(w, r) {
		return
	}
	provider, err := h.configuration.Provider(r.Context())
	if err == nil && provider == nil {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(webOidcNotConfigured))
		return
	}
	if err == nil {
		err = h.limitProviderSignIn(r.Context(), source)
	}
	if err == nil {
		// ServeHTTP has checked that the Host is an address of Andaru's own.
		page, cookie, beginErr := h.SignIns.Begin(r.Context(), provider, source, "https://"+r.Host+oidcCallbackPath)
		if beginErr == nil {
			http.SetCookie(w, attemptCookie(string(cookie), int(oidc.AttemptLife.Seconds())))
			writeJSON(w, r, http.StatusOK, oidcStartResponse{AuthorizationURL: page})
			return
		}
		err = beginErr
	}
	h.refuseProviderSignIn(r.Context(), source, provider, err)
	refused, ok := errors.AsType[*oidc.Error](err)
	switch {
	case !ok:
		writeMessage(w, r, http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE", msg.New(webLoginUnavailable))
	case refused.Reason == audit.ReasonRateLimited:
		writeMessage(w, r, http.StatusTooManyRequests, "RATE_LIMITED", msg.New(webOidcRateLimited))
	default:
		writeMessage(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", msg.New(webOidcUnavailable))
	}
}

// finishProviderSignIn signs in the person the provider sent back, and returns the code of what stopped it, or "".
func (h *webAPI) finishProviderSignIn(w http.ResponseWriter, r *http.Request, source string) string {
	ctx, query := r.Context(), r.URL.Query()
	cookies := r.CookiesNamed(webAttemptCookie)
	if len(cookies) != 1 {
		return signInExpired
	}
	// Without an attempt nothing is recorded or counted: another site can send a browser here.
	attempt, ok := h.SignIns.Take(cookies[0].Value, query.Get("state"))
	if !ok {
		return signInExpired
	}
	provider, err := h.configuration.Provider(ctx)
	if err == nil && (provider == nil || provider.Digest != attempt.Settings) {
		return signInExpired
	}
	if err == nil {
		err = h.limitProviderSignIn(ctx, source)
	}
	var person oidc.Person
	if err == nil {
		person, err = h.SignIns.Redeem(ctx, provider, attempt, query)
	}
	var result identity.LoginResult
	if err == nil {
		result, err = h.admitPerson(ctx, source, attempt.Settings, person)
	}
	if err != nil {
		return h.refuseProviderSignIn(ctx, source, provider, err)
	}
	setSessionCookie(w, result.SessionCookie, result.ExpiresAt)
	return ""
}

// admitPerson is a sign-in's last step: it gives the person's account the roles of their groups and starts its session.
// It holds the authorization lock from the check of the settings to the session, as a save of other settings does until
// it has taken away the roles they no longer give, so neither stores roles the other has replaced.
func (h *webAPI) admitPerson(ctx context.Context, source string, settings [32]byte, person oidc.Person) (result identity.LoginResult, err error) {
	err = h.withLiveAuthorization(ctx, func(_ authz.Snapshot, epoch uint64) error {
		provider, err := h.configuration.Provider(ctx)
		if err != nil {
			return err
		}
		if provider == nil || provider.Digest != settings {
			return errAttemptExpired
		}
		account, err := h.coordinator.providerAccount(ctx, source, provider, person)
		if err != nil {
			return err
		}
		result, err = h.identities.StartProviderSession(ctx, account.ID, person.SessionID, epoch, func() error {
			_, err := h.coordinator.audits.Append(ctx, audit.Event{
				Actor: authz.Actor{Kind: authz.ActorAccount, ID: account.ID}, Source: source, Action: audit.ActionLoginSuccess,
				Target: account.ID, Result: audit.ResultSuccess, Category: audit.CategoryGeneral,
				Metadata: map[string]string{audit.MetadataIssuer: provider.Issuer, audit.MetadataSubject: person.Subject},
			})
			return err
		})
		return err
	})
	return
}

// providerAccount returns the person's account with the roles their groups give, creating it at the first sign-in. A
// standby writes no account, so there it must be as the active node left it, and so does a box with an update on trial. The caller holds the authorization lock.
func (c *securityCoordinator) providerAccount(ctx context.Context, source string, provider *config.Provider, person oidc.Person) (identity.Account, error) {
	refuse := func(reason string) (identity.Account, error) {
		return identity.Account{}, &oidc.Error{Reason: reason, Step: "the person's access", Subject: person.Subject}
	}
	external := identity.ExternalIdentity{Issuer: provider.Issuer, Subject: person.Subject}
	roles := provider.Roles(person.Groups)
	slices.Sort(roles) // as an account lists them
	account, err := c.identities.AccountByExternal(ctx, external)
	known := err == nil
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		return identity.Account{}, err
	}
	standby, trial := c.standby != nil && c.standby(), c.onTrial != nil && c.onTrial() != nil
	switch {
	case known && !account.Enabled:
		return refuse(audit.ReasonAccountDisabled)
	case len(roles) == 0 && (!known || standby || trial):
		return refuse(audit.ReasonNoMappedRole)
	case known && slices.Equal(account.RoleIDs, roles):
		if len(roles) == 0 {
			return refuse(audit.ReasonNoMappedRole)
		}
		return account, nil
	case standby:
		return refuse(audit.ReasonStandbyAccount)
	case trial:
		return refuse(audit.ReasonTrialAccount)
	}
	action, target := audit.ActionAccountCreated, ""
	metadata := map[string]string{audit.MetadataIssuer: provider.Issuer, audit.MetadataSubject: person.Subject}
	if known {
		action, target, metadata = audit.ActionAccountUpdated, account.ID, map[string]string{audit.MetadataChanged: "true"}
	}
	// A browser that leaves between the intent and its outcome does not leave the operation open.
	execution, err := c.executeUnder(context.WithoutCancel(ctx), lockHeld, requestActor{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: source},
		"op-"+rand.Text(), []byte("provider-sign-in\x00"+external.Issuer+"\x00"+external.Subject), action, audit.CategoryProtected, target, metadata,
		func(ctx context.Context) (string, any, error) {
			var err error
			account, err = c.identities.SyncProviderAccount(ctx, identity.ProviderSignIn{
				External: external, PreferredUsername: person.PreferredUsername, Name: person.Name, RoleIDs: roles})
			return account.ID, nil, err
		})
	if err = errors.Join(err, execution.MutationErr); err != nil {
		return identity.Account{}, err
	}
	if len(roles) == 0 {
		return refuse(audit.ReasonNoMappedRole)
	}
	return account, nil
}

// limitProviderSignIn refuses a source whose sign-ins through the provider failed too often.
func (h *webAPI) limitProviderSignIn(ctx context.Context, source string) error {
	err := h.identities.BeginProviderSignIn(ctx, source)
	if errors.Is(err, identity.ErrRateLimited) {
		return &oidc.Error{Reason: audit.ReasonRateLimited, Step: "too many failures of this source"}
	}
	return err
}

// refuseProviderSignIn records why a sign-in failed, counts it against its source when the provider's answer was at
// fault, and returns the code for the sign-in page.
func (h *webAPI) refuseProviderSignIn(ctx context.Context, source string, provider *config.Provider, err error) string {
	if errors.Is(err, errAttemptExpired) {
		return signInExpired
	}
	refused, ok := errors.AsType[*oidc.Error](err)
	if !ok {
		slog.ErrorContext(ctx, "a sign-in through the provider failed in Andaru", "error", err)
		return signInFailed
	}
	if refused.Reason == audit.ReasonProviderUnreachable && refused.Status == 0 && ctx.Err() != nil {
		return signInUnavailable // the browser left a silent provider, which says nothing about it
	}
	ctx = context.WithoutCancel(ctx) // a browser that leaves now does not keep the failure from being counted
	slog.WarnContext(ctx, "a sign-in through the provider was refused", "reason", refused.Reason, "step", refused.Step, "host", refused.Host, "status", refused.Status)
	action, code, counted := audit.ActionLoginFailure, signInFailed, false
	switch refused.Reason {
	case audit.ReasonRateLimited:
		action = audit.ActionLoginBackoff
	case audit.ReasonProviderUnreachable:
		code = signInUnavailable
	case audit.ReasonNoMappedRole, audit.ReasonAccountDisabled:
		code = signInNoAccess
	case audit.ReasonStandbyAccount:
		code = signInStandby
	case audit.ReasonTrialAccount:
		code = signInTrial
	default:
		counted = true
	}
	if counted {
		if err := h.identities.ProviderSignInFailed(ctx, source); err != nil {
			slog.ErrorContext(ctx, "could not count a failed sign-in", "error", err)
		}
	}
	metadata := map[string]string{audit.MetadataReasonCode: refused.Reason, audit.MetadataIssuer: provider.Issuer}
	if refused.Subject != "" {
		metadata[audit.MetadataSubject] = refused.Subject
	}
	if _, err := h.coordinator.audits.Append(ctx, audit.Event{
		Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: source, Action: action,
		Result: audit.ResultFailure, Category: audit.CategoryGeneral, Metadata: metadata,
	}); err != nil {
		slog.ErrorContext(ctx, "could not record a failed sign-in", "error", err)
	}
	return code
}

// endProviderSessions ends the sessions the request's logout token names. The token's signature is all that says who
// asks, so nothing here acts on a token the checks have not accepted. It writes no account, so a standby does it too.
func (h *webAPI) endProviderSessions(w http.ResponseWriter, r *http.Request, source string) error {
	ctx := r.Context()
	// A browser sends an Origin and a provider none: a page must not spend the limit of whoever opens it.
	if len(r.Header.Values("Origin")) != 0 {
		return errors.New("the request has an Origin, so a browser sent it")
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxLogoutBody)
	err := r.ParseForm()
	tokens := r.PostForm["logout_token"]
	if err != nil || len(tokens) != 1 {
		return errNotALogout // not err, which can quote the body
	}
	provider, err := h.configuration.Provider(ctx)
	if err != nil {
		return err
	}
	if provider == nil {
		return errors.New("no provider is configured")
	}
	if err = h.limitProviderSignIn(ctx, source); err != nil {
		return err
	}
	logout, err := h.SignIns.VerifyLogout(ctx, provider, secret.SecretValue(tokens[0]))
	ctx = context.WithoutCancel(ctx) // a provider that leaves now keeps neither a failure from being counted nor a session
	if err != nil {
		if refused, ok := errors.AsType[*oidc.Error](err); ok && refused.Reason != audit.ReasonProviderUnreachable {
			err = errors.Join(err, h.identities.ProviderSignInFailed(ctx, source))
		}
		return err
	}
	sessions, err := h.identities.ProviderSessions(ctx, identity.ExternalIdentity{Issuer: provider.Issuer, Subject: logout.Subject}, logout.SessionID)
	for _, session := range sessions {
		revokeErr := h.identities.RevokeSessionWithIntent(ctx, session.AccountID, session.Selector, func() error {
			_, err := h.coordinator.audits.Append(ctx, audit.Event{
				Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: source, Action: audit.ActionSessionRevoked,
				Target: session.Selector, Result: audit.ResultSuccess, Category: audit.CategoryGeneral,
				Metadata: map[string]string{audit.MetadataReasonCode: audit.ReasonProviderLogout,
					audit.MetadataIssuer: provider.Issuer, audit.MetadataSubject: session.Subject},
			})
			return err
		})
		if !errors.Is(revokeErr, identity.ErrNotFound) { // which ended meanwhile
			err = errors.Join(err, revokeErr)
		}
	}
	return err
}
