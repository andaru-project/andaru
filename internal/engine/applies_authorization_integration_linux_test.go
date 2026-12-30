//go:build integration

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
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
			if _, _, err = store.BootstrapAdmin(ctx, "rootadmin", "Administrator", []byte(password)); err != nil {
				t.Fatal(err)
			}

			const baselineApply = `{"savedVersion":"0"}`
			b.head = "0"
			first := b.apply(baselineApply)
			b.decode(b.call(http.MethodPost, appliesPath+"/"+first.ID+"/confirmation", ""), http.StatusOK)
			next := baselineApply
			if rolesChange {
				change, err := config.ObjectChange("create", "roles", "", nil, []byte(`{"name":"Operator","capabilities":["configuration.confirm"]}`))
				if err != nil {
					t.Fatal(err)
				}
				saved, err := configuration.Save(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, change)
				if err != nil {
					t.Fatal(err)
				}
				b.head = saved.SavedVersion
				roles, err := configuration.Roles(ctx, b.head)
				if err != nil {
					t.Fatal(err)
				}
				snapshot, err := customRoleSnapshot(roles)
				if err != nil {
					t.Fatal(err)
				}
				b.roles = snapshot.Roles
				next = `{"savedVersion":"` + string(b.head) + `"}`
			}

			const origin = "https://router.example"
			browser := &webAPI{identities: store, configuration: configuration, stateDir: b.state, rootAPI: b.h,
				hosts: map[string]struct{}{"router.example": {}}}
			signIn := func() identity.LoginResult {
				t.Helper()
				session, err := store.AuthenticatePassword(ctx, "rootadmin", password, "192.0.2.20", b.authorizationState().AuthorizationEpoch)
				if err != nil {
					t.Fatal(err)
				}
				return session
			}
			list := func(session identity.LoginResult) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(http.MethodGet, origin+appliesPath, nil)
				r.Header.Set(WebSourceHeader, "192.0.2.20")
				r.AddCookie(&http.Cookie{Name: webSessionCookie, Value: session.SessionCookie})
				w := httptest.NewRecorder()
				browser.ServeHTTP(w, r.WithContext(context.WithValue(ctx, peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
				return w
			}
			requireList := func(stage string, w *httptest.ResponseRecorder) {
				t.Helper()
				if w.Code != http.StatusOK {
					t.Errorf("%s: status=%d body=%s", stage, w.Code, w.Body)
				}
			}
			session := signIn()
			requireList("before apply", list(session))
			b.beforeVerb = func() {
				if rolesChange {
					var logged strings.Builder
					previous := slog.Default()
					slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
					defer slog.SetDefault(previous)
					assertAPIError(t, list(session), http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE")
					if !strings.Contains(logged.String(), authz.ErrTransitionInProgress.Error()) {
						t.Errorf("authentication unavailability reason missing from log: %s", logged.String())
					}
				} else {
					requireList("during activation of unchanged roles", list(session))
				}
			}
			applied := b.apply(next)
			if rolesChange {
				assertAPIError(t, list(session), http.StatusUnauthorized, "AUTHENTICATION_FAILED")
				session = signIn()
			}
			requireList("before confirmation", list(session))
			b.beforeVerb = func() {
				requireList("during confirmation", list(session))
			}
			b.decode(b.call(http.MethodPost, appliesPath+"/"+applied.ID+"/confirmation", ""), http.StatusOK)
			requireList("after confirmation", list(session))
		})
	}
}
