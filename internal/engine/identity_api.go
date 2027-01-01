package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the identity API.
const (
	identityAccountIdRequired          msg.Key = "api.identity.accountIdRequired"
	identityAdminPasswordRootOnly      msg.Key = "api.identity.adminPasswordRootOnly"
	identityAdminIsService             msg.Key = "api.identity.adminIsService"
	identityAlreadyExists              msg.Key = "api.identity.alreadyExists"
	identityAuditUnavailable           msg.Key = "api.identity.auditUnavailable"
	identityBodyInvalid                msg.Key = "api.identity.bodyInvalid"
	identityBodyNotAccepted            msg.Key = "api.identity.bodyNotAccepted"
	identityBodyTooLarge               msg.Key = "api.identity.bodyTooLarge"
	identityBuiltinPasswordRootOnly    msg.Key = "api.identity.builtinPasswordRootOnly"
	identityContentTypeJson            msg.Key = "api.identity.contentTypeJson"
	identityCursorInvalid              msg.Key = "api.identity.cursorInvalid"
	identityForbidden                  msg.Key = "api.identity.forbidden"
	identityIdempotencyConflict        msg.Key = "api.identity.idempotencyConflict"
	identityIdempotencyKeyRequired     msg.Key = "api.identity.idempotencyKeyRequired"
	identityIfMatchInvalid             msg.Key = "api.identity.ifMatchInvalid"
	identityIfMatchRequired            msg.Key = "api.identity.ifMatchRequired"
	identityLastAdministrator          msg.Key = "api.identity.lastAdministrator"
	identityLimitReached               msg.Key = "api.identity.limitReached"
	identityNotFound                   msg.Key = "api.identity.notFound"
	identityOperationInFlight          msg.Key = "api.identity.operationInFlight"
	identityOperationUnavailable       msg.Key = "api.identity.operationUnavailable"
	identityPageSizeInvalid            msg.Key = "api.identity.pageSizeInvalid"
	identityPasswordAuthFailed         msg.Key = "api.identity.passwordAuthFailed"
	identityPasswordLimited            msg.Key = "api.identity.passwordLimited"
	identityPasswordPolicy             msg.Key = "api.identity.passwordPolicy"
	identityPasswordChangeInvalid      msg.Key = "api.identity.passwordChangeInvalid"
	identityPasswordNeedsUsersManage   msg.Key = "api.identity.passwordNeedsUsersManage"
	identityProviderAccount            msg.Key = "api.identity.providerAccount"
	identityProviderAccountToken       msg.Key = "api.identity.providerAccountToken"
	identityQueryInvalid               msg.Key = "api.identity.queryInvalid"
	identityQueryNotSupported          msg.Key = "api.identity.queryNotSupported"
	identityQueryParameterInvalid      msg.Key = "api.identity.queryParameterInvalid"
	identityReauthNeedsBrowserSession  msg.Key = "api.identity.reauthNeedsBrowserSession"
	identityRequestInvalid             msg.Key = "api.identity.requestInvalid"
	identityRevisionChanged            msg.Key = "api.identity.revisionChanged"
	identityRootResetNoCurrentPassword msg.Key = "api.identity.rootResetNoCurrentPassword"
	identityStoreChanged               msg.Key = "api.identity.storeChanged"
	identityStoreUnavailable           msg.Key = "api.identity.storeUnavailable"
	identityTokenNeedsPassword         msg.Key = "api.identity.tokenNeedsPassword"
	identityTokenRequestInvalid        msg.Key = "api.identity.tokenRequestInvalid"
	identityTokensListOwnOnly          msg.Key = "api.identity.tokensListOwnOnly"
	identityTokensRevokeOwnOnly        msg.Key = "api.identity.tokensRevokeOwnOnly"
	identityUserCreateInvalid          msg.Key = "api.identity.userCreateInvalid"
	identityUserUpdateInvalid          msg.Key = "api.identity.userUpdateInvalid"
)

const identityBodyLimit = 16 << 10

var idempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._:@%/-]{1,128}$`)

type identityAPI struct {
	identities    identity.Store
	configuration *config.Store
	coordinator   *securityCoordinator
	// consolePassword gives the console account admin a password hash (identity.ConsoleHash); nil gives none.
	consolePassword func(ctx context.Context, hash []byte) error
	// consolePending records a console change pending before its identity change commits (pendingConsole).
	consolePending func() (func(), error)
}

type operationResponse struct {
	OperationID  string            `json:"operationId"`
	Result       string            `json:"result"`
	Target       string            `json:"target"`
	Metadata     map[string]string `json:"metadata"`
	AuditPending bool              `json:"auditPending,omitempty"`
}

type tokenIssueResponse struct {
	operationResponse
	Selector          string     `json:"selector"`
	Secret            string     `json:"secret,omitempty"`
	SecretUnavailable bool       `json:"secretUnavailable"`
	Token             *tokenView `json:"token,omitempty"`
}

type identityPage[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"nextCursor,omitempty"`
}

type userView struct {
	ID          string   `json:"id"`
	Login       string   `json:"login"`
	DisplayName string   `json:"displayName"`
	Kind        string   `json:"kind"`
	Enabled     bool     `json:"enabled"`
	RoleIDs     []string `json:"roleIds"`
	Revision    int64    `json:"revision"`
	CreatedAt   int64    `json:"createdAt"`
	UpdatedAt   int64    `json:"updatedAt"`
	// External is who a provider account is at the sign-in provider; absent for a local account.
	External *identity.ExternalIdentity `json:"external,omitempty"`
}

type roleView struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Description  string             `json:"description,omitempty"`
	Capabilities []authz.Capability `json:"capabilities"`
	BuiltIn      string             `json:"builtIn,omitempty"`
}

type tokenView struct {
	Selector               string             `json:"selector"`
	AccountID              string             `json:"accountId"`
	Name                   string             `json:"name"`
	Scope                  []authz.Capability `json:"scope"`
	CreatedAt              time.Time          `json:"createdAt"`
	ExpiresAt              *time.Time         `json:"expiresAt,omitempty"`
	NoExpiry               bool               `json:"noExpiry"`
	RevokedAt              *time.Time         `json:"revokedAt,omitempty"`
	LastUsedAt             *time.Time         `json:"lastUsedAt,omitempty"`
	RevokeOnPasswordChange bool               `json:"revokeOnPasswordChange"`
	Revision               uint64             `json:"revision"`
}

type createUserRequest struct {
	Login            string               `json:"login"`
	DisplayName      string               `json:"displayName"`
	Kind             identity.AccountKind `json:"kind"`
	Enabled          *bool                `json:"enabled"`
	RoleIDs          []string             `json:"roleIds"`
	ExpectedRevision *int64               `json:"expectedRevision"`
}

type updateUserRequest struct {
	Login            *string               `json:"login"`
	DisplayName      *string               `json:"displayName"`
	Kind             *identity.AccountKind `json:"kind"`
	Enabled          *bool                 `json:"enabled"`
	RoleIDs          *[]string             `json:"roleIds"`
	ExpectedRevision *int64                `json:"expectedRevision"`
}

type passwordRequest struct {
	CurrentPassword  string `json:"currentPassword"`
	NewPassword      string `json:"newPassword"`
	ExpectedRevision *int64 `json:"expectedRevision"`
}

// tokenRequest carries in Password the acting account's own, which a session gives for a scope that replaces it.
type tokenRequest struct {
	AccountID              string              `json:"accountId"`
	Name                   string              `json:"name"`
	Scope                  *[]authz.Capability `json:"scope"`
	ExpiresAt              *time.Time          `json:"expiresAt"`
	NoExpiry               bool                `json:"noExpiry"`
	RevokeOnPasswordChange *bool               `json:"revokeOnPasswordChange"`
	Password               requestSecret       `json:"password"`
}

func newIdentityAPI(identities identity.Store, configuration *config.Store, coordinator *securityCoordinator, consolePending func() (func(), error), consolePassword func(context.Context, []byte) error) http.Handler {
	return &identityAPI{identities: identities, configuration: configuration, coordinator: coordinator, consolePending: consolePending, consolePassword: consolePassword}
}

// builtinPassword reports an account whose password only root or the account itself changes: one with the
// administrator role, and the account admin, whatever its roles, since its password becomes the console's (#538).
func builtinPassword(account identity.Account) bool {
	return slices.Contains(account.RoleIDs, authz.AdministratorRoleID) ||
		account.Login == identity.AdminLogin && account.Kind == identity.Human
}

// followConsole gives the console account admin hash, the web interface admin's new password's (#535). It runs in a
// mutation, under the authorization lock, so the console ends with the last password set. The web's change stands
// either way: on a failure, logged, the console keeps its old password, which still logs in, until the next start
// gives it again (pendingConsole).
func followConsole(ctx context.Context, consolePassword func(context.Context, []byte) error, hash []byte) {
	if consolePassword == nil || hash == nil {
		return
	}
	if err := consolePassword(context.WithoutCancel(ctx), hash); err != nil {
		slog.WarnContext(ctx, "the console account admin keeps its old password", "error", err)
	}
}

// followStoredConsole gives the console the main administrator's console hash the identity store holds, if any: after
// a password change, a restore or a settings sync brought it (#538). Without one, the console keeps its password. It
// runs after the change committed, so a request that goes away does not stop it.
func followStoredConsole(ctx context.Context, identities identity.Store, consolePassword func(context.Context, []byte) error) {
	if consolePassword == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	hash, err := identities.ConsolePasswordHash(ctx)
	if err != nil {
		slog.WarnContext(ctx, "the console account admin keeps its old password", "error", err)
		return
	}
	followConsole(ctx, consolePassword, hash)
}

func (h *identityAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/v1/capabilities" {
		h.capabilities(w, r)
		return
	}
	if r.URL.Path == "/api/v1/roles" {
		h.roles(w, r)
		return
	}
	if r.URL.Path == "/api/v1/tokens" {
		h.tokens(w, r)
		return
	}
	if r.URL.Path == "/api/v1/admin-password" {
		h.resetAdminPassword(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/users") {
		h.users(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/tokens/") {
		h.revokeToken(w, r)
		return
	}
	writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
}

func (h *identityAPI) capabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, r, "GET, HEAD")
		return
	}
	if !requireNoBody(w, r) {
		return
	}
	cursor, limit, _, ok := parsePageQuery(w, r, 100)
	if !ok {
		return
	}
	capabilities := authz.Catalog()
	start := 0
	if cursor != "" {
		index := slices.Index(capabilities, authz.Capability(cursor))
		if index < 0 {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityCursorInvalid))
			return
		}
		start = index + 1
	}
	end := min(start+limit, len(capabilities))
	items := slices.Clone(capabilities[start:end])
	page := identityPage[authz.Capability]{Items: items}
	if end < len(capabilities) && len(items) > 0 {
		page.NextCursor = string(items[len(items)-1])
	}
	writeJSON(w, r, http.StatusOK, page)
}

func (h *identityAPI) roles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, r, "GET, HEAD")
		return
	}
	if !requireNoBody(w, r) {
		return
	}
	cursor, limit, _, ok := parsePageQuery(w, r, 100)
	if !ok {
		return
	}
	actor, verified := actorFromRequest(r)
	roles, err := h.listRoles(r.Context(), verified && actor.Root)
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	start := sortAfterRole(roles, cursor)
	if cursor != "" && start == 0 {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityCursorInvalid))
		return
	}
	end := min(start+limit, len(roles))
	items := make([]roleView, 0, end-start)
	for _, role := range roles[start:end] {
		items = append(items, roleResponse(role))
	}
	page := identityPage[roleView]{Items: items}
	if end < len(roles) && len(items) > 0 {
		page.NextCursor = items[len(items)-1].ID
	}
	writeJSON(w, r, http.StatusOK, page)
}

func (h *identityAPI) users(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/users")
	if rest == "" {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			h.listUsers(w, r)
		case http.MethodPost:
			h.createUser(w, r)
		default:
			methodNotAllowed(w, r, "GET, HEAD, POST")
		}
		return
	}
	if !strings.HasPrefix(rest, "/") {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	parts := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	if len(parts) == 1 && parts[0] != "" {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			h.getUser(w, r, parts[0])
		case http.MethodPatch:
			h.updateUser(w, r, parts[0])
		case http.MethodDelete:
			h.deleteUser(w, r, parts[0])
		default:
			methodNotAllowed(w, r, "GET, HEAD, PATCH, DELETE")
		}
		return
	}
	if len(parts) == 2 && parts[0] != "" && parts[1] == "password" {
		if r.Method != http.MethodPut {
			methodNotAllowed(w, r, "PUT")
			return
		}
		h.changePassword(w, r, parts[0])
		return
	}
	writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
}

func (h *identityAPI) listUsers(w http.ResponseWriter, r *http.Request) {
	if !requireNoBody(w, r) {
		return
	}
	cursor, limit, _, ok := parsePageQuery(w, r, identity.MaxAccountPageSize)
	if !ok {
		return
	}
	var page identity.AccountPage
	var revision int64
	stable := false
	for range 3 {
		before, err := h.identities.Revision(r.Context())
		if err != nil {
			writeIdentityError(w, r, err)
			return
		}
		page, err = h.identities.ListAccounts(r.Context(), cursor, limit)
		if err != nil {
			writeIdentityError(w, r, err)
			return
		}
		revision, err = h.identities.Revision(r.Context())
		if err != nil {
			writeIdentityError(w, r, err)
			return
		}
		if before == revision {
			stable = true
			break
		}
	}
	if !stable {
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_BUSY", msg.New(identityStoreChanged))
		return
	}
	items := make([]userView, 0, len(page.Items))
	for _, account := range page.Items {
		items = append(items, viewUser(account, revision))
	}
	writeJSON(w, r, http.StatusOK, identityPage[userView]{Items: items, NextCursor: page.NextCursor})
}

func (h *identityAPI) getUser(w http.ResponseWriter, r *http.Request, id string) {
	if !noQuery(w, r) {
		return
	}
	if !requireNoBody(w, r) {
		return
	}
	var account identity.Account
	var revision int64
	stable := false
	for range 3 {
		before, err := h.identities.Revision(r.Context())
		if err != nil {
			writeIdentityError(w, r, err)
			return
		}
		account, err = h.identities.GetAccount(r.Context(), id)
		if err != nil {
			writeIdentityError(w, r, err)
			return
		}
		revision, err = h.identities.Revision(r.Context())
		if err != nil {
			writeIdentityError(w, r, err)
			return
		}
		if before == revision {
			stable = true
			break
		}
	}
	if !stable {
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_BUSY", msg.New(identityStoreChanged))
		return
	}
	writeJSON(w, r, http.StatusOK, viewUser(account, revision))
}

func (h *identityAPI) createUser(w http.ResponseWriter, r *http.Request) {
	raw, request, ok := decodeIdentityBody[createUserRequest](w, r, identityBodyLimit, "login", "displayName", "kind", "enabled", "roleIds", "expectedRevision")
	if !ok {
		return
	}
	if !noQuery(w, r) {
		return
	}
	if request.ExpectedRevision == nil || *request.ExpectedRevision < 0 || request.Enabled == nil || request.Login == "" || request.Kind != identity.Human && request.Kind != identity.Service {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityUserCreateInvalid))
		return
	}
	actor, ok := mutationActor(w, r)
	if !ok {
		return
	}
	if err := h.validateRoleAssignments(r.Context(), request.RoleIDs, actor.Root); err != nil {
		writeIdentityError(w, r, err)
		return
	}
	operationID, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	input := identity.CreateAccountInput{Login: strings.TrimSpace(request.Login), DisplayName: strings.TrimSpace(request.DisplayName), Kind: request.Kind, Enabled: *request.Enabled, RoleIDs: request.RoleIDs}
	execution, ok := h.executeMutation(w, r, actor, operationID, raw, audit.ActionAccountCreated, audit.CategoryProtected, "", func(ctx context.Context) (string, any, error) {
		account, _, err := h.identities.CreateAccount(ctx, input, *request.ExpectedRevision)
		return account.ID, nil, err
	})
	if ok {
		writeOperationResult(w, r, execution, http.StatusCreated, "")
	}
}

func (h *identityAPI) updateUser(w http.ResponseWriter, r *http.Request, id string) {
	raw, request, ok := decodeIdentityBody[updateUserRequest](w, r, identityBodyLimit, "login", "displayName", "kind", "enabled", "roleIds", "expectedRevision")
	if !ok {
		return
	}
	if !noQuery(w, r) {
		return
	}
	if request.ExpectedRevision == nil || *request.ExpectedRevision < 0 || request.Login == nil && request.DisplayName == nil && request.Kind == nil && request.Enabled == nil && request.RoleIDs == nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityUserUpdateInvalid))
		return
	}
	actor, ok := mutationActor(w, r)
	if !ok {
		return
	}
	if request.RoleIDs != nil {
		if err := h.validateRoleAssignments(r.Context(), *request.RoleIDs, actor.Root); err != nil {
			writeIdentityError(w, r, err)
			return
		}
	}
	operationID, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	action := audit.ActionAccountUpdated
	if request.Enabled != nil && !*request.Enabled && request.Login == nil && request.DisplayName == nil && request.Kind == nil && request.RoleIDs == nil {
		action = audit.ActionAccountDisabled
	}
	if request.Login != nil {
		*request.Login = strings.TrimSpace(*request.Login)
	}
	if request.DisplayName != nil {
		*request.DisplayName = strings.TrimSpace(*request.DisplayName)
	}
	input := identity.UpdateAccountInput{Login: request.Login, DisplayName: request.DisplayName, Kind: request.Kind, Enabled: request.Enabled, RoleIDs: request.RoleIDs}
	execution, ok := h.executeMutation(w, r, actor, operationID, raw, action, audit.CategoryProtected, id, func(ctx context.Context) (string, any, error) {
		undo := func() {}
		if request.RoleIDs != nil && slices.Contains(*request.RoleIDs, authz.AdministratorRoleID) {
			current, err := h.identities.GetAccount(ctx, id)
			if err != nil {
				return id, nil, err
			}
			if current.Login == identity.AdminLogin && current.Kind == identity.Human {
				if undo, err = markConsole(h.consolePending); err != nil {
					return id, nil, err
				}
			}
		}
		account, _, err := h.identities.UpdateAccount(ctx, id, *request.ExpectedRevision, input)
		if err != nil {
			undo()
		}
		if err == nil && request.RoleIDs != nil && identity.MainAdmin(account) {
			// admin given back the administrator role: the console follows its password again (#538).
			followStoredConsole(ctx, h.identities, h.consolePassword)
		}
		return id, nil, err
	})
	if ok {
		writeOperationResult(w, r, execution, http.StatusOK, id)
	}
}

func (h *identityAPI) deleteUser(w http.ResponseWriter, r *http.Request, id string) {
	if !noQuery(w, r) {
		return
	}
	if !requireNoBody(w, r) {
		return
	}
	revision, ok := requiredIfMatch(w, r)
	if !ok {
		return
	}
	actor, ok := mutationActor(w, r)
	if !ok {
		return
	}
	operationID, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	execution, ok := h.executeMutation(w, r, actor, operationID, nil, audit.ActionAccountDeleted, audit.CategoryProtected, id, func(ctx context.Context) (string, any, error) {
		return id, nil, h.identities.DeleteAccount(ctx, id, revision)
	})
	// A replay answers for a deletion done earlier; the account may exist again since, by a restore.
	if ok && !execution.Replay {
		removePreferences(h.coordinator.stateDir, id)
	}
	if ok {
		writeOperationResult(w, r, execution, http.StatusOK, id)
	}
}

func (h *identityAPI) changePassword(w http.ResponseWriter, r *http.Request, id string) {
	raw, request, ok := decodeIdentityBody[passwordRequest](w, r, 4096, "currentPassword", "newPassword", "expectedRevision")
	if !ok {
		return
	}
	if !noQuery(w, r) {
		return
	}
	if request.ExpectedRevision == nil || *request.ExpectedRevision < 0 || request.NewPassword == "" {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityPasswordChangeInvalid))
		return
	}
	actor, ok := mutationActor(w, r)
	if !ok {
		return
	}
	target, err := h.identities.GetAccount(r.Context(), id)
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	if target.External != nil {
		writeIdentityError(w, r, identity.ErrProviderAccount)
		return
	}
	self := actor.Actor.Kind == authz.ActorAccount && actor.AccountID == id
	if builtinPassword(target) && !actor.Root && !self {
		denyPermission(w, r, h.coordinator.audits, actor, msg.New(identityBuiltinPasswordRootOnly))
		return
	}
	if !actor.Root && !self && !hasCapability(actor, authz.UsersManage) {
		denyPermission(w, r, h.coordinator.audits, actor, msg.New(identityPasswordNeedsUsersManage))
		return
	}
	if actor.Root {
		if request.CurrentPassword != "" {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityRootResetNoCurrentPassword))
			return
		}
	} else {
		if actor.Actor.Kind != authz.ActorAccount {
			denyPermission(w, r, h.coordinator.audits, actor, msg.New(identityReauthNeedsBrowserSession))
			return
		}
		if request.CurrentPassword == "" {
			writeMessage(w, r, http.StatusUnauthorized, "AUTHENTICATION_FAILED", msg.New(identityPasswordAuthFailed))
			return
		}
		currentPassword := []byte(request.CurrentPassword)
		err := h.coordinator.checkPassword(r.Context(), actor, currentPassword)
		clear(currentPassword)
		if err != nil {
			writeIdentityError(w, r, err)
			return
		}
	}
	operationID, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	password := []byte(request.NewPassword)
	defer clear(password)
	// Hashed before the authorization lock, which the console's change then holds only briefly: the account admin's
	// password carries it (#538), and SetPassword refuses one given for any other account, or none given for admin.
	// A password longer than the policy allows is refused there, so it is not hashed.
	var console []byte
	if target.Login == identity.AdminLogin && target.Kind == identity.Human && len(password) <= 512 {
		console = identity.ConsoleHash(password)
	}
	execution, ok := h.executeMutation(w, r, actor, operationID, raw, audit.ActionPasswordChanged, audit.CategoryProtected, id, func(ctx context.Context) (string, any, error) {
		// The account as it is now, under the lock: one that became built-in since the check above refuses too.
		current, err := h.identities.GetAccount(ctx, id)
		if err != nil {
			return id, nil, err
		}
		if builtinPassword(current) && !actor.Root && !self {
			return id, nil, identity.ErrUnauthorized
		}
		undo := func() {}
		if console != nil {
			if undo, err = markConsole(h.consolePending); err != nil {
				return id, nil, err
			}
		}
		_, err = h.identities.SetPassword(ctx, id, *request.ExpectedRevision, password, console)
		if err != nil {
			undo()
		}
		if err == nil && console != nil {
			followStoredConsole(ctx, h.identities, h.consolePassword)
		}
		return id, nil, err
	})
	if ok {
		writeOperationResult(w, r, execution, http.StatusOK, id)
	}
}

// resetAdminPassword is the console's way back in (#452), and the way to the first administrator on a box whose data
// was lost: as root only, it gives admin a new password without touching the configuration. It creates admin if no
// account has that login; otherwise it enables admin, gives it back the administrator role, and ends its sessions and
// every API token of its own.
func (h *identityAPI) resetAdminPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		methodNotAllowed(w, r, "PUT")
		return
	}
	raw, request, ok := decodeIdentityBody[passwordRequest](w, r, 4096, "newPassword")
	if !ok || !noQuery(w, r) {
		return
	}
	if request.NewPassword == "" {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityPasswordChangeInvalid))
		return
	}
	actor, ok := mutationActor(w, r)
	if !ok {
		return
	}
	if !actor.Root {
		denyPermission(w, r, h.coordinator.audits, actor, msg.New(identityAdminPasswordRootOnly))
		return
	}
	password := []byte(request.NewPassword)
	hashes, err := identity.HashAdminPassword(r.Context(), password)
	clear(password)
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	operationID, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	// The audit names admin's account, or records its creation. A retry keeps the intent its first request recorded:
	// the admin that request created now exists, but the replay is still that creation.
	action, target := audit.ActionPasswordChanged, ""
	var admin identity.Account
	if record, found, err := h.coordinator.LookupOperation(r.Context(), operationID); err != nil {
		writeIdentityError(w, r, err)
		return
	} else if found {
		action, target = record.Action, record.Target
	} else if admin, err = h.identities.AccountByLogin(r.Context(), identity.AdminLogin); errors.Is(err, identity.ErrNotFound) {
		action = audit.ActionAccountCreated
	} else if err != nil {
		writeIdentityError(w, r, err)
		return
	} else {
		target = admin.ID
	}
	// A service account holding the login has no password to give; the refusal changes nothing.
	if target != "" && admin.ID != "" && admin.Kind != identity.Human {
		writeMessage(w, r, http.StatusConflict, "ADMIN_IS_SERVICE", msg.New(identityAdminIsService))
		return
	}
	execution, ok := h.executeMutation(w, r, actor, operationID, raw, action, audit.CategoryProtected, target, func(ctx context.Context) (string, any, error) {
		undo, err := markConsole(h.consolePending)
		if err != nil {
			return target, nil, err
		}
		account, _, _, err := h.identities.ResetAdminPassword(ctx, hashes)
		if err != nil {
			undo()
		}
		if err == nil {
			followConsole(ctx, h.consolePassword, hashes.Console)
		}
		return account.ID, nil, err
	})
	if ok {
		writeOperationResult(w, r, execution, http.StatusOK, target)
	}
}

func (h *identityAPI) tokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.listTokens(w, r)
	case http.MethodPost:
		h.createToken(w, r)
	default:
		methodNotAllowed(w, r, "GET, HEAD, POST")
	}
}

func (h *identityAPI) listTokens(w http.ResponseWriter, r *http.Request) {
	if !requireNoBody(w, r) {
		return
	}
	cursor, limit, values, ok := parsePageQuery(w, r, identity.MaxTokenPageSize, "accountId")
	if !ok {
		return
	}
	accountIDs := values["accountId"]
	if len(accountIDs) != 1 || !validAccountActorID(accountIDs[0]) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityAccountIdRequired))
		return
	}
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	if !hasCapability(actor, authz.TokensManageAll) && actor.AccountID != accountIDs[0] {
		denyPermission(w, r, h.coordinator.audits, actor, msg.New(identityTokensListOwnOnly))
		return
	}
	page, err := h.identities.ListTokensPage(r.Context(), accountIDs[0], cursor, limit)
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	items := make([]tokenView, 0, len(page.Items))
	for _, token := range page.Items {
		items = append(items, viewToken(token))
	}
	writeJSON(w, r, http.StatusOK, identityPage[tokenView]{Items: items, NextCursor: page.NextCursor})
}

func (h *identityAPI) createToken(w http.ResponseWriter, r *http.Request) {
	raw, request, ok := decodeIdentityBody[tokenRequest](w, r, identityBodyLimit, "accountId", "name", "scope", "expiresAt", "noExpiry", "revokeOnPasswordChange", "password")
	if !ok {
		return
	}
	if !noQuery(w, r) {
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	if !validAccountActorID(request.AccountID) || request.Name == "" || request.Scope == nil || request.NoExpiry && request.ExpiresAt != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityTokenRequestInvalid))
		return
	}
	actor, ok := mutationActor(w, r)
	if !ok {
		return
	}
	revision, err := h.identities.Revision(r.Context())
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	operationID, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	// Refused before the password below, which a provider account cannot give. Any other fault is the mutation's to tell.
	if target, err := h.identities.GetAccount(r.Context(), request.AccountID); err == nil && target.External != nil {
		writeIdentityError(w, r, identity.ErrProviderToken)
		return
	}
	// Root needs no password, and a token can pass on only a scope it holds, so one
	// that holds this one came from root or from a password.
	if actor.Actor.Kind == authz.ActorAccount && scopeReplacesPassword(*request.Scope) {
		if !scopeReplacesPassword(actor.Capabilities) { // it cannot issue this scope, whatever its password
			denyPermission(w, r, h.coordinator.audits, actor, msg.New(identityForbidden))
			return
		}
		password := []byte(request.Password.SecretValue)
		defer clear(password)
		if len(password) == 0 {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(identityTokenNeedsPassword))
			return
		}
		if !h.coordinator.confirmPassword(w, r, actor, password) {
			return
		}
	}
	issue := identity.TokenIssue{
		AccountID: request.AccountID, Name: request.Name, Scope: *request.Scope,
		ExpiresAt: request.ExpiresAt, NoExpiry: request.NoExpiry,
		RevokeOnPasswordChange: request.RevokeOnPasswordChange,
	}
	execution, ok := h.executeMutation(w, r, actor, operationID, raw, audit.ActionTokenCreated, audit.CategoryGeneral, "", func(ctx context.Context) (string, any, error) {
		snapshot, _, err := liveRoleSnapshot(ctx, h.coordinator.stateDir, h.configuration)
		if err != nil && actor.Root {
			snapshot, err = authz.NewSnapshot(nil)
		}
		if err != nil {
			return "", nil, err
		}
		target, err := h.identities.GetAccount(ctx, request.AccountID)
		if err != nil {
			return "", nil, err
		}
		issuerCapabilities := authz.Catalog()
		if !actor.Root {
			issuer, issuerErr := h.identities.GetAccount(ctx, actor.AccountID)
			if issuerErr != nil {
				return "", nil, issuerErr
			}
			issuerCapabilities = snapshot.Resolve(issuer.RoleIDs)
			if actor.Actor.Kind == authz.ActorToken {
				issuerCapabilities = restrictCapabilities(actor.TokenScope, issuerCapabilities)
			}
		}
		issued, err := h.identities.IssueTokenAtRevision(
			ctx, revision, actor.Actor, issuerCapabilities, snapshot.Resolve(target.RoleIDs), issue,
		)
		return issued.Selector, issued, err
	})
	if !ok {
		return
	}
	result := operationResult(execution, "")
	response := tokenIssueResponse{operationResponse: result, SecretUnavailable: execution.Replay || execution.Outcome.Metadata[audit.MetadataSecretUnavailable] == "true"}
	response.Selector = result.Target
	if execution.Replay {
		response.Metadata[audit.MetadataSecretUnavailable] = "true"
		if token, err := h.identities.GetToken(r.Context(), result.Target); err == nil {
			view := viewToken(token)
			response.Token = &view
		}
	} else if issued, ok := execution.Value.(identity.IssuedToken); ok {
		response.Selector = issued.Selector
		response.Secret = issued.Secret
		view := viewToken(issued.Metadata)
		response.Token = &view
	}
	status := http.StatusCreated
	if execution.Replay {
		status = http.StatusOK
	}
	if execution.AuditPending {
		status = http.StatusAccepted
	}
	writeJSON(w, r, status, response)
}

func (h *identityAPI) revokeToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, r, "DELETE")
		return
	}
	selector := strings.TrimPrefix(r.URL.Path, "/api/v1/tokens/")
	if selector == "" || strings.Contains(selector, "/") {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	if !noQuery(w, r) {
		return
	}
	if !requireNoBody(w, r) {
		return
	}
	actor, ok := mutationActor(w, r)
	if !ok {
		return
	}
	token, err := h.identities.GetToken(r.Context(), selector)
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	if !hasCapability(actor, authz.TokensManageAll) && actor.AccountID != token.AccountID {
		denyPermission(w, r, h.coordinator.audits, actor, msg.New(identityTokensRevokeOwnOnly))
		return
	}
	operationID, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	execution, ok := h.executeMutation(w, r, actor, operationID, nil, audit.ActionTokenRevoked, audit.CategoryProtected, selector, func(ctx context.Context) (string, any, error) {
		return selector, nil, h.identities.RevokeToken(ctx, selector)
	})
	if ok {
		writeOperationResult(w, r, execution, http.StatusOK, selector)
	}
}

func (h *identityAPI) executeMutation(w http.ResponseWriter, r *http.Request, actor requestActor, operationID string, body []byte, action audit.Action, category audit.Category, target string, mutate func(context.Context) (string, any, error)) (operationExecution, bool) {
	// A retry with the same Idempotency-Key and another password then replays the first result: the key is the
	// caller's own, and a fingerprint over the password would be a fast hash of it beside its key in identity.db (#511).
	body = withoutFields(body, "currentPassword", "newPassword", "password")
	fingerprint := make([]byte, 0, len(r.Method)+len(r.URL.Path)+len(r.Header.Get("If-Match"))+len(body)+3)
	fingerprint = append(fingerprint, r.Method...)
	fingerprint = append(fingerprint, '\n')
	fingerprint = append(fingerprint, r.URL.Path...)
	fingerprint = append(fingerprint, '\n')
	fingerprint = append(fingerprint, r.Header.Get("If-Match")...)
	fingerprint = append(fingerprint, '\n')
	fingerprint = append(fingerprint, body...)
	execution, err := h.coordinator.execute(r.Context(), actor, operationID, fingerprint, action, category, target, mutate)
	if err != nil {
		writeSecurityError(w, r, err)
		return operationExecution{}, false
	}
	if execution.MutationErr != nil {
		writeIdentityError(w, r, execution.MutationErr)
		return operationExecution{}, false
	}
	return execution, true
}

func writeOperationResult(w http.ResponseWriter, r *http.Request, execution operationExecution, successStatus int, fallbackTarget string) {
	status := successStatus
	if execution.Replay {
		status = http.StatusOK
	}
	if execution.AuditPending {
		status = http.StatusAccepted
	}
	writeJSON(w, r, status, operationResult(execution, fallbackTarget))
}

func operationResult(execution operationExecution, fallbackTarget string) operationResponse {
	target := execution.Outcome.Target
	if target == "" {
		target = fallbackTarget
	}
	metadata := execution.Outcome.Metadata
	if metadata == nil {
		metadata = map[string]string{}
	}
	return operationResponse{
		OperationID:  execution.Outcome.OperationID,
		Result:       string(execution.Outcome.Result),
		Target:       target,
		Metadata:     cloneStringMap(metadata),
		AuditPending: execution.AuditPending,
	}
}

func mutationActor(w http.ResponseWriter, r *http.Request) (requestActor, bool) {
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return requestActor{}, false
	}
	return actor, true
}

func idempotencyKey(w http.ResponseWriter, r *http.Request) (string, bool) {
	values := r.Header.Values("Idempotency-Key")
	if len(values) != 1 || !idempotencyKeyPattern.MatchString(values[0]) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityIdempotencyKeyRequired))
		return "", false
	}
	return values[0], true
}

// withoutFields is the JSON object raw without fields, its keys sorted: a request's fingerprint without its secrets.
// raw is a body decodeIdentityBody or strictJSON accepted, or nil; anything that is not a JSON object gives nil, so
// a body it cannot read never reaches the hash with its secrets.
func withoutFields(raw []byte, fields ...string) []byte {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil
	}
	for _, field := range fields {
		delete(object, field)
	}
	canonical, _ := json.Marshal(object)
	return canonical
}

func decodeIdentityBody[T any](w http.ResponseWriter, r *http.Request, limit int, fields ...string) ([]byte, T, bool) {
	var request T
	if !jsonContentType(r.Header.Get("Content-Type")) {
		writeMessage(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_CONTENT", msg.New(identityContentTypeJson))
		return nil, request, false
	}
	raw, err := readRequestBody(w, r, limit)
	if err != nil {
		writeMessage(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", msg.New(identityBodyTooLarge))
		return nil, request, false
	}
	if !strictJSON(raw, &request, fields...) {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityBodyInvalid))
		return nil, request, false
	}
	return raw, request, true
}

func parsePageQuery(w http.ResponseWriter, r *http.Request, maximum int, additional ...string) (string, int, url.Values, bool) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityQueryInvalid))
		return "", 0, nil, false
	}
	allowed := []string{"cursor", "limit"}
	allowed = append(allowed, additional...)
	for key, items := range values {
		if !slices.Contains(allowed, key) || len(items) != 1 || items[0] == "" {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityQueryParameterInvalid))
			return "", 0, nil, false
		}
	}
	cursor := values.Get("cursor")
	if len(cursor) > 128 {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityCursorInvalid))
		return "", 0, nil, false
	}
	limit := min(50, maximum)
	if raw := values.Get("limit"); raw != "" {
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil || parsed < 1 || parsed > maximum || strconv.Itoa(parsed) != raw {
			writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityPageSizeInvalid))
			return "", 0, nil, false
		}
		limit = parsed
	}
	return cursor, limit, values, true
}

func requiredIfMatch(w http.ResponseWriter, r *http.Request) (int64, bool) {
	values := r.Header.Values("If-Match")
	if len(values) != 1 {
		writeMessage(w, r, http.StatusPreconditionRequired, "PRECONDITION_REQUIRED", msg.New(identityIfMatchRequired))
		return 0, false
	}
	tag := values[0]
	if len(tag) < 3 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityIfMatchInvalid))
		return 0, false
	}
	revision, err := strconv.ParseInt(tag[1:len(tag)-1], 10, 64)
	if err != nil || revision < 0 || strconv.FormatInt(revision, 10) != tag[1:len(tag)-1] {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityIfMatchInvalid))
		return 0, false
	}
	return revision, true
}

func noQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return true
	}
	writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityQueryNotSupported))
	return false
}
func requireNoBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	body, err := readRequestBody(w, r, 1)
	if err != nil || len(body) != 0 {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityBodyNotAccepted))
		return false
	}
	return true
}

func methodNotAllowed(w http.ResponseWriter, r *http.Request, allow string) {
	w.Header().Set("Allow", allow)
	writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
}

func (h *identityAPI) listRoles(ctx context.Context, allowBeforeLive bool) ([]authz.Role, error) {
	if h.configuration == nil {
		if allowBeforeLive {
			return authz.BuiltIns(), nil
		}
		return nil, errLiveAuthorizationUnavailable
	}
	snapshot, _, err := LiveAuthorization(ctx, h.coordinator.stateDir, h.configuration)
	if err != nil {
		if allowBeforeLive {
			return authz.BuiltIns(), nil
		}
		return nil, err
	}
	roles := append(authz.BuiltIns(), snapshot.Roles...)
	slices.SortFunc(roles, func(a, b authz.Role) int { return strings.Compare(a.ID, b.ID) })
	return roles, nil
}

func (h *identityAPI) validateRoleAssignments(ctx context.Context, ids []string, allowBeforeLive bool) error {
	roles, err := h.listRoles(ctx, allowBeforeLive)
	if err != nil {
		return err
	}
	known := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		known[role.ID] = struct{}{}
	}
	for _, id := range ids {
		if _, ok := known[id]; !ok {
			return identity.ErrInvalid
		}
	}
	return nil
}

func roleResponse(role authz.Role) roleView {
	return roleView{ID: role.ID, Name: role.Name, Description: role.Description, Capabilities: slices.Clone(role.Capabilities), BuiltIn: role.BuiltIn}
}

func sortAfterRole(roles []authz.Role, cursor string) int {
	if cursor == "" {
		return 0
	}
	for i, role := range roles {
		if role.ID == cursor {
			return i + 1
		}
	}
	return 0
}

func viewUser(account identity.Account, revision int64) userView {
	roles := account.RoleIDs
	if roles == nil {
		roles = []string{}
	}
	return userView{ID: account.ID, Login: account.Login, DisplayName: account.DisplayName, Kind: string(account.Kind), Enabled: account.Enabled,
		RoleIDs: slices.Clone(roles), Revision: revision, CreatedAt: account.CreatedAt, UpdatedAt: account.UpdatedAt, External: account.External}
}

func restrictCapabilities(scope, current []authz.Capability) []authz.Capability {
	result := make([]authz.Capability, 0, min(len(scope), len(current)))
	for _, capability := range scope {
		if slices.Contains(current, capability) {
			result = append(result, capability)
		}
	}
	return result
}

func viewToken(token identity.Token) tokenView {
	scope := token.Scope
	if scope == nil {
		scope = []authz.Capability{}
	}
	return tokenView{Selector: token.Selector, AccountID: token.AccountID, Name: token.Name, Scope: slices.Clone(scope), CreatedAt: token.CreatedAt,
		ExpiresAt: token.ExpiresAt, NoExpiry: token.NoExpiry, RevokedAt: token.RevokedAt, LastUsedAt: token.LastUsedAt,
		RevokeOnPasswordChange: token.RevokeOnPasswordChange, Revision: token.Revision}
}

func cloneStringMap(input map[string]string) map[string]string {
	output := make(map[string]string, len(input))
	for key, value := range input {
		output[key] = value
	}
	return output
}

func writeSecurityError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, audit.ErrOperationConflict):
		writeMessage(w, r, http.StatusConflict, "IDEMPOTENCY_CONFLICT", msg.New(identityIdempotencyConflict))
	case errors.Is(err, audit.ErrOperationInFlight):
		writeMessage(w, r, http.StatusConflict, "OPERATION_IN_FLIGHT", msg.New(identityOperationInFlight))
	case errors.Is(err, audit.ErrGeneralSaturated), errors.Is(err, audit.ErrProtectedSaturated), errors.Is(err, audit.ErrStorage), errors.Is(err, audit.ErrIntegrity), errors.Is(err, audit.ErrReconciliationRequired):
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(identityAuditUnavailable))
	default:
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(identityOperationUnavailable))
	}
}

func writeIdentityError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, identity.ErrInvalid):
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityRequestInvalid))
	case errors.Is(err, identity.ErrPasswordPolicy):
		writeMessage(w, r, http.StatusBadRequest, "PASSWORD_POLICY", msg.New(identityPasswordPolicy))
	case errors.Is(err, identity.ErrNotFound):
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(identityNotFound))
	case errors.Is(err, identity.ErrConflict):
		writeMessage(w, r, http.StatusPreconditionFailed, "PRECONDITION_FAILED", msg.New(identityRevisionChanged))
	case errors.Is(err, identity.ErrDuplicate):
		writeMessage(w, r, http.StatusConflict, "ALREADY_EXISTS", msg.New(identityAlreadyExists))
	case errors.Is(err, identity.ErrProviderAccount):
		writeMessage(w, r, http.StatusConflict, "PROVIDER_ACCOUNT", msg.New(identityProviderAccount))
	case errors.Is(err, identity.ErrProviderToken):
		writeMessage(w, r, http.StatusConflict, "PROVIDER_ACCOUNT", msg.New(identityProviderAccountToken))
	case errors.Is(err, identity.ErrInvariant):
		writeMessage(w, r, http.StatusConflict, "ADMINISTRATOR_REQUIRED", msg.New(identityLastAdministrator))
	case errors.Is(err, identity.ErrAccountLimit), errors.Is(err, identity.ErrTokenLimit):
		writeMessage(w, r, http.StatusConflict, "IDENTITY_LIMIT", msg.New(identityLimitReached))
	case errors.Is(err, identity.ErrAuthentication):
		writeMessage(w, r, http.StatusUnauthorized, "AUTHENTICATION_FAILED", msg.New(identityPasswordAuthFailed))
	case errors.Is(err, identity.ErrUnauthorized):
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(identityForbidden))
	case errors.Is(err, identity.ErrRateLimited):
		writeMessage(w, r, http.StatusTooManyRequests, "AUTHENTICATION_FAILED", msg.New(identityPasswordLimited))
	default:
		writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(identityStoreUnavailable))
	}
}
