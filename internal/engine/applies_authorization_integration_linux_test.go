//go:build integration

package engine

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/identity"
)

func TestApplyRefusesStaleIdentityRevisionBeforeActivation(t *testing.T) {
	b := newApplyBench(t)
	b.afterArm = func() {
		b.identities.mu.Lock()
		b.identities.revision++
		b.identities.mu.Unlock()
	}
	response := b.call(http.MethodPost, appliesPath, applyBody)
	assertAPIError(t, response, http.StatusPreconditionFailed, "IDENTITY_REVISION_CHANGED")
	if slices.Contains(b.calls, "activate 1") {
		t.Fatalf("stale candidate reached activation: %q", b.calls)
	}
}

func TestApplyBlocksAccountEditAcrossActivationGap(t *testing.T) {
	b := newApplyBench(t)
	var mutationErr error
	b.beforeVerb = func() {
		mutationErr = b.coordinator.withAuthorizationLock(t.Context(), func() error {
			b.identities.mu.Lock()
			b.identities.revision++
			b.identities.mu.Unlock()
			return nil
		})
	}
	b.apply(applyBody)
	if !errors.Is(mutationErr, authz.ErrTransitionInProgress) {
		t.Fatalf("concurrent identity mutation error = %v", mutationErr)
	}
	if revision, _ := b.identities.Revision(t.Context()); revision != 1 {
		t.Fatalf("identity revision changed during activation: %d", revision)
	}
}

// A helper killed once it has recorded its result, before its cleanup, leaves the authorization transition staged, which
// refuses sign-ins and writes. The rollback timer would remove it, so the engine stops that only once it is gone.
func TestTransitionLeftByAKilledHelper(t *testing.T) {
	transitionFile := func(b *applyBench) string { return filepath.Join(b.state, "authorization-transition.json") }
	kill := func(b *applyBench, left func(staged []byte) []byte) {
		transition := transitionFile(b)
		var staged []byte
		b.beforeVerb = func() { staged, _ = os.ReadFile(transition) }
		b.afterVerb = func() {
			b.beforeVerb, b.afterVerb = nil, nil
			if len(staged) == 0 {
				b.t.Fatal("no transition was staged")
			}
			if err := os.WriteFile(transition, left(staged), 0o600); err != nil {
				b.t.Fatal(err)
			}
		}
	}
	asStaged := func(staged []byte) []byte { return staged }
	confirm := func(b *applyBench, id string) {
		b.t.Helper()
		if g := b.decode(b.call(http.MethodPost, appliesPath+"/"+id+"/confirmation", ""), http.StatusOK); g.State != generation.Confirmed {
			b.t.Fatalf("state %q", g.State)
		}
	}
	for _, test := range []struct {
		name    string
		run     func(b *applyBench) (id string)
		cleared bool
	}{
		{"confirmation", func(b *applyBench) string {
			id := b.apply(applyBody).ID
			kill(b, asStaged)
			confirm(b, id)
			return id
		}, true},
		{"confirmation, and the transition cannot be removed", func(b *applyBench) string {
			id := b.apply(applyBody).ID
			kill(b, func([]byte) []byte { return []byte("{") })
			confirm(b, id)
			return id
		}, false},
		{"activation that failed", func(b *applyBench) string {
			kill(b, asStaged)
			b.unbound = true
			return b.decode(b.call(http.MethodPost, appliesPath, applyBody), http.StatusOK).ID
		}, true},
		{"activation, then a confirmation that stages nothing", func(b *applyBench) string {
			confirm(b, b.apply(applyBody).ID)
			kill(b, asStaged)
			id := b.apply(applyBody).ID
			confirm(b, id)
			return id
		}, true},
		{"activation, then a requested rollback", func(b *applyBench) string {
			kill(b, asStaged)
			id := b.apply(applyBody).ID
			kill(b, asStaged)
			if g := b.decode(b.call(http.MethodPost, appliesPath+"/"+id+"/rollback", ""), http.StatusOK); g.State != generation.RolledBack {
				b.t.Fatalf("state %q", g.State)
			}
			return id
		}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newApplyBench(t)
			b.onDisarm = func() {
				if _, err := os.Lstat(transitionFile(b)); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("rollback timer stopped with a transition staged: %v", err)
				}
			}
			id := test.run(b)
			if got := slices.Contains(b.calls, "disarm "+id); got != test.cleared {
				t.Errorf("rollback timer stopped: %v, want %v (%q)", got, test.cleared, b.calls)
			}
			if err := b.coordinator.withAuthorizationLock(t.Context(), func() error { return nil }); (err == nil) != test.cleared {
				t.Errorf("writes allowed: %v, want %v (%v)", err == nil, test.cleared, err)
			}
		})
	}
}

func TestAuthorizationChangingConfirmationRequiresNewHumanAdministrator(t *testing.T) {
	b := newApplyBench(t)
	applied := b.apply(applyBody)
	audits, err := audit.Open(t.Context(), b.state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	b.coordinator.audits = audits
	denied := func(want int) {
		t.Helper()
		if got := len(denials(t, audits)); got != want {
			t.Fatalf("audited %d refusals, want %d", got, want)
		}
	}
	accountID := "00000000-0000-4000-8000-000000000001"
	admin := identity.Account{ID: accountID, Kind: identity.Human, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}}
	service := identity.Account{ID: accountID, Kind: identity.Service, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}}
	b.identities.accounts[accountID] = admin
	capabilities := []authz.Capability{authz.ConfigurationConfirm}
	old := identity.Principal{Account: admin, Actor: authz.Actor{Kind: authz.ActorAccount, ID: accountID}, Capabilities: capabilities, SessionSelector: strings.Repeat("s", 43)}
	assertAPIError(t, b.callPrincipal(http.MethodPost, appliesPath+"/"+applied.ID+"/confirmation", old), http.StatusForbidden, "NEW_ADMIN_SESSION_REQUIRED")
	denied(0) // it only has to sign in again

	token := identity.Principal{Account: service, Actor: authz.Actor{Kind: authz.ActorToken, ID: strings.Repeat("A", 22)}, Capabilities: capabilities}
	assertAPIError(t, b.callPrincipal(http.MethodPost, appliesPath+"/"+applied.ID+"/confirmation", token), http.StatusForbidden, "NEW_ADMIN_SESSION_REQUIRED")
	denied(1)

	serviceSession := identity.Principal{Account: service, Actor: authz.Actor{Kind: authz.ActorAccount, ID: accountID}, Capabilities: capabilities, SessionSelector: strings.Repeat("s", 43), AuthorizationEpoch: b.authorizationState().AuthorizationEpoch}
	assertAPIError(t, b.callPrincipal(http.MethodPost, appliesPath+"/"+applied.ID+"/confirmation", serviceSession), http.StatusForbidden, "NEW_ADMIN_SESSION_REQUIRED")
	denied(2)

	// A person who is no administrator cannot confirm by signing in again, so an old session is recorded too.
	b.identities.accounts[accountID] = identity.Account{ID: accountID, Kind: identity.Human, Enabled: true}
	assertAPIError(t, b.callPrincipal(http.MethodPost, appliesPath+"/"+applied.ID+"/confirmation", old), http.StatusForbidden, "NEW_ADMIN_SESSION_REQUIRED")
	denied(3)
	b.identities.accounts[accountID] = admin

	fresh := identity.Principal{Account: admin, Actor: authz.Actor{Kind: authz.ActorAccount, ID: accountID}, Capabilities: capabilities, SessionSelector: strings.Repeat("s", 43), AuthorizationEpoch: b.authorizationState().AuthorizationEpoch}
	response := b.callPrincipal(http.MethodPost, appliesPath+"/"+applied.ID+"/confirmation", fresh)
	if response.Code != http.StatusOK {
		t.Fatalf("fresh administrator confirmation status=%d body=%s", response.Code, response.Body)
	}
}

func TestBrowserSessionDuringApplyAuthorizationTransitions(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned stores require root")
	}
	for _, rolesChange := range []bool{false, true} {
		name := "same roles"
		if rolesChange {
			name = "changed roles"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			b := newApplyBench(t)
			configuration, err := config.Open(ctx, b.state)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { configuration.Close() })
			store, err := identity.Open(ctx, b.state)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { store.Close() })
			const password = "unique-test-admin-password-73"
			admin, _, err := store.BootstrapAdmin(ctx, "rootadmin", "Administrator", []byte(password))
			if err != nil {
				t.Fatal(err)
			}

			const baselineApply = `{"savedVersion":"0"}`
			b.head = "0"
			first := b.apply(baselineApply)
			b.decode(b.call(http.MethodPost, appliesPath+"/"+first.ID+"/confirmation", ""), http.StatusOK)
			next := baselineApply
			if rolesChange {
				change, err := config.ObjectChange(config.OpCreate, config.CollectionRoles, "", nil, []byte(`{"name":"Operator","capabilities":["configuration.confirm"]}`))
				if err != nil {
					t.Fatal(err)
				}
				saved, err := configuration.Save(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, change)
				if err != nil {
					t.Fatal(err)
				}
				b.head = saved.SavedVersion
				input, err := configuration.RealizationInput(ctx, &b.head)
				if err != nil {
					t.Fatal(err)
				}
				b.roles = input.Authorization.Roles
				next = `{"savedVersion":"` + string(b.head) + `"}`
			}

			const origin = "https://router.example"
			rootAPI := newHandler(b.applies.read.Links, newSavedHandler(configuration, b.applies.read.Links, b.applies.read.Facts, b.applies, nil))
			browser := &webAPI{identities: store, configuration: configuration, stateDir: b.state, rootAPI: rootAPI,
				coordinator: newSecurityCoordinator(store, b.audited(t), b.state),
				hosts:       map[string]struct{}{"router.example": {}}, origins: map[string]struct{}{origin: {}}}
			logged := journal(t)
			signIn := func() identity.LoginResult {
				t.Helper()
				session, err := store.AuthenticatePassword(ctx, "rootadmin", password, "192.0.2.20", b.authorizationState().AuthorizationEpoch)
				if err != nil {
					t.Fatal(err)
				}
				return session
			}
			call := func(session identity.LoginResult, method, path, body string) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
				r.Header.Set(WebSourceHeader, "192.0.2.20")
				r.Header.Set("Origin", origin)
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set(webCSRFHeader, session.CSRFSecret)
				r.AddCookie(&http.Cookie{Name: webSessionCookie, Value: session.SessionCookie})
				w := httptest.NewRecorder()
				browser.ServeHTTP(w, r.WithContext(context.WithValue(ctx, peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
				return w
			}
			list := func(session identity.LoginResult) *httptest.ResponseRecorder {
				return call(session, http.MethodGet, appliesPath, "")
			}
			requireOK := func(stage string, w *httptest.ResponseRecorder) {
				t.Helper()
				if w.Code != http.StatusOK {
					t.Errorf("%s: status=%d body=%s", stage, w.Code, w.Body)
				}
			}
			// Whoever can read with a session can end it: their own, and another one of the account.
			endsSessions := func(stage string) {
				t.Helper()
				own, other := signIn(), signIn()
				selector, _, _ := strings.Cut(other.SessionCookie, ".")
				for _, end := range []struct {
					ended identity.LoginResult
					path  string
				}{{other, "/api/v1/sessions/" + selector}, {own, "/api/v1/session"}} {
					if w := call(own, http.MethodDelete, end.path, ""); w.Code != http.StatusNoContent {
						t.Errorf("%s: DELETE %s: status=%d body=%s", stage, end.path, w.Code, w.Body)
					}
					assertAPIError(t, list(end.ended), http.StatusUnauthorized, "AUTHENTICATION_FAILED")
				}
			}
			scope := []authz.Capability{authz.ConfigurationRead, authz.ConfigurationWrite}
			token, err := store.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, scope, scope, identity.TokenIssue{AccountID: admin.ID, Name: "script", Scope: scope})
			if err != nil {
				t.Fatal(err)
			}
			script := func(method, path, body string) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
				r.Header.Set(WebSourceHeader, "192.0.2.21")
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "Bearer "+token.Selector+"."+token.Secret)
				w := httptest.NewRecorder()
				browser.ServeHTTP(w, r.WithContext(context.WithValue(ctx, peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
				return w
			}
			session := signIn()
			requireOK("before apply", list(session))
			requireOK("a script before apply", script(http.MethodGet, appliesPath, ""))
			b.beforeVerb = func() {
				if rolesChange {
					before := logged.Len()
					assertAPIError(t, script(http.MethodGet, appliesPath, ""), http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE")
					assertAPIError(t, list(session), http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE")
					newLogs := logged.String()[before:]
					if !strings.Contains(newLogs, authz.ErrTransitionInProgress.Error()) {
						t.Error("authentication unavailability reason missing from log")
					}
					_, sessionSecret, _ := strings.Cut(session.SessionCookie, ".")
					if strings.Contains(newLogs, sessionSecret) {
						t.Error("authentication unavailability log contained the session secret")
					}
				} else {
					requireOK("during activation of unchanged roles", list(session))
					requireOK("a script during activation of unchanged roles", script(http.MethodGet, appliesPath, ""))
					assertAPIError(t, script(http.MethodPost, "/api/v1/config/changes", `{"operations":[]}`), http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE")
					requireOK("upgrade preview during activation", call(session, http.MethodPost, "/api/v1/config/upgrade/preview", `{}`))
					assertAPIError(t, call(session, http.MethodPost, "/api/v1/config/roles", `{"name":"New role","capabilities":["configuration.read"]}`),
						http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE")
					assertAPIError(t, call(session, http.MethodPost, "/api/v1/config/changes", `{"operations":[{"op":"create","collection":"roles","value":{"name":"New role","capabilities":["configuration.read"]}}]}`),
						http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE")
					assertAPIError(t, call(session, http.MethodDelete, "/api/v1/config/roles/"+authz.AdministratorRoleID, ""),
						http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE")
					assertAPIError(t, call(identity.LoginResult{}, http.MethodPost, "/api/v1/session", `{"login":"rootadmin","password":"`+password+`"}`),
						http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE")
					endsSessions("during activation of unchanged roles")
				}
			}
			applied := b.apply(next)
			if rolesChange {
				assertAPIError(t, list(session), http.StatusUnauthorized, "AUTHENTICATION_FAILED")
				session = signIn()
			}
			requireOK("before confirmation", list(session))
			b.beforeVerb = func() {
				requireOK("during confirmation", list(session))
				if rolesChange {
					endsSessions("during confirmation of changed roles")
				}
			}
			b.decode(b.call(http.MethodPost, appliesPath+"/"+applied.ID+"/confirmation", ""), http.StatusOK)
			requireOK("after confirmation", list(session))
		})
	}
}

// The deadline's rollback may end an apply between the engine's look at it and the staging of its confirmation, which
// would then stay with no helper and no timer to remove it.
func TestNoConfirmationIsStagedOnceTheApplyIsRolledBack(t *testing.T) {
	b := newApplyBench(t)
	applied := b.apply(applyBody)
	id, err := strconv.Atoi(applied.ID)
	if err != nil {
		t.Fatal(err)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/"+applied.ID+"/rollback", ""), http.StatusOK)
	if err := (&appliesHandler{dir: generation.Dir(b.state), stateDir: b.state}).stageAuthorizationTransition(t.Context(), id, authz.TransitionConfirm, nil); !errors.Is(err, generation.ErrWrongState) {
		t.Errorf("staged a confirmation of an apply that is over: %v", err)
	}
	if err := b.coordinator.withAuthorizationLock(t.Context(), func() error { return nil }); err != nil {
		t.Errorf("writes are refused: %v", err)
	}
}
