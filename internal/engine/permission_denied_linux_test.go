package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
)

// denials returns the refusals for want of a permission that the security audit holds.
func denials(t *testing.T, audits *audit.Store) []audit.Event {
	t.Helper()
	events, err := audits.ListEventsBefore(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var denied []audit.Event
	for _, event := range events {
		if event.Action == audit.ActionPermissionDenied {
			denied = append(denied, event)
		}
	}
	return denied
}

// A handler that refuses an actor by itself, past the capability of its route, leaves the entry in the security audit
// that a request without that capability does.
func TestRefusalsByHandlersAreAudited(t *testing.T) {
	p := withProviders(t, newSyncFixture(t))
	const password = "unique-admin-password-41"
	identities := p.identities.(identity.Store)
	identityAPI := newIdentityAPI(identities, p.store, p.coordinator, nil, nil)
	openVPN := &openvpnAPI{store: p.store, audits: p.audits, stateDir: p.stateDir}
	// A person who is no administrator, whose password is not the built-in one.
	person := p.person(t, testIssuer, "bob", authz.ReadOnlyRoleID)
	revision, err := identities.Revision(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	service, revision, err := identities.CreateAccount(t.Context(), identity.CreateAccountInput{Login: "worker", DisplayName: "Worker", Kind: identity.Service, Enabled: true, RoleIDs: []string{authz.ReadOnlyRoleID}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := identities.IssueTokenAtRevision(t.Context(), revision, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, authz.Catalog(), authz.Catalog(),
		identity.TokenIssue{AccountID: service.ID, Name: "worker", Scope: []authz.Capability{authz.StatusRead}, NoExpiry: true})
	if err != nil {
		t.Fatal(err)
	}

	adminSession, adminToken := restoreActors(p.admin.ID)
	personSession, _ := restoreActors(person)
	writer := adminSession(authz.ConfigurationRead, authz.ConfigurationWrite)
	token := adminToken([]string{authz.AdministratorRoleID}, authz.Catalog())
	narrowToken := adminToken([]string{authz.AdministratorRoleID}, []authz.Capability{authz.BackupsRestore})
	everything, err := json.Marshal(authz.Catalog())
	if err != nil {
		t.Fatal(err)
	}
	recovery := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.api.backups.executeRestore(w, r, backup.Documents{}, restoreOptions{OperationID: "refused-restore-1", RootAdministrator: &rootAdministratorOptions{}}, nil, "")
	})
	const batch = "/api/v1/config/changes"
	operation := func(op string) string { return `{"operations":[` + op + `]}` }

	for name, c := range map[string]struct {
		handler      http.Handler
		actor        *requestActor
		method, path string
		body         string
		key          msg.Key
	}{
		"notification channel": {p.configuration, writer, http.MethodPost, batch, operation(`{"op":"create","collection":"notifications.channels","value":{"name":"ops","kind":"webhook","webhook":{"url":{"secret":"OPS_URL","set":"https://hooks.example/x","expectedVersion":"0"}}}}`), configNotificationsForbidden},
		"certificate":          {p.configuration, writer, http.MethodPost, batch, operation(`{"op":"delete","collection":"pki.certificates","id":"crt_00000001-0000-4000-8000-000000000001","expectedVersion":"1"}`), configPkiForbidden},
		"ACME account, batch":  {p.configuration, writer, http.MethodPost, batch, operation(`{"op":"create","collection":"acme.accounts","value":{"name":"x","directoryUrl":"https://ca.example/d","email":"a@b.c"}}`), configAcmeForbidden},
		"ACME account, route":  {p.configuration, writer, http.MethodPost, "/api/v1/config/acme/accounts", `{"name":"x","directoryUrl":"https://ca.example/d","email":"a@b.c"}`, configAcmeForbidden},
		"role":                 {p.configuration, token, http.MethodPost, "/api/v1/config/roles", `{"name":"Other","capabilities":["configuration.read"]}`, configRolesForbidden},
		"sign-in provider":     {p.configuration, token, http.MethodPost, batch, operation(`{"op":"delete","collection":"oidc","expectedVersion":"1"}`), configOidcForbidden},
		"SSH key": {p.configuration, token, http.MethodPost, batch, operation(`{"op":"replace","collection":"management","expectedVersion":"0","value":{"ssh":{"enabled":true,"port":22,"passwords":false,"keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g a@b"]}}}`),
			configSSHKeysForbidden},

		"built-in password":                         {identityAPI, personSession(authz.UsersManage), http.MethodPut, "/api/v1/users/" + p.admin.ID + "/password", `{"newPassword":"another-long-password-1","expectedRevision":1}`, identityBuiltinPasswordRootOnly},
		"another's password":                        {identityAPI, writer, http.MethodPut, "/api/v1/users/" + service.ID + "/password", `{"newPassword":"another-long-password-1","expectedRevision":1}`, identityPasswordNeedsUsersManage},
		"password by a token":                       {identityAPI, token, http.MethodPut, "/api/v1/users/" + service.ID + "/password", `{"newPassword":"another-long-password-1","expectedRevision":1}`, identityReauthNeedsBrowserSession},
		"admin's password":                          {identityAPI, token, http.MethodPut, "/api/v1/admin-password", `{"newPassword":"another-long-password-1"}`, identityAdminPasswordRootOnly},
		"another's tokens":                          {identityAPI, personSession(authz.TokensManageSelf), http.MethodGet, "/api/v1/tokens?accountId=" + service.ID, "", identityTokensListOwnOnly},
		"another's token, revoked":                  {identityAPI, personSession(authz.TokensManageSelf), http.MethodDelete, "/api/v1/tokens/" + issued.Selector, "", identityTokensRevokeOwnOnly},
		"token of a wider scope":                    {identityAPI, adminSession(authz.TokensManageSelf), http.MethodPost, "/api/v1/tokens", `{"accountId":"` + p.admin.ID + `","name":"all","scope":` + string(everything) + `,"noExpiry":true}`, identityForbidden},
		"secrets' export":                           {p.api.backups, adminSession(authz.BackupsCreate), http.MethodPost, backupPath, `{"includeSecrets":true,"passphrase":"` + syncTestPassphrase + `","password":"` + password + `"}`, backupSecretExportForbidden},
		"secrets' export, token":                    {p.api.backups, token, http.MethodPost, backupPath, `{"includeSecrets":true,"passphrase":"` + syncTestPassphrase + `","password":"` + password + `"}`, backupSecretExportForbidden},
		"secrets' export, token without a password": {p.api.backups, token, http.MethodPost, backupPath, `{"includeSecrets":true,"passphrase":"` + syncTestPassphrase + `"}`, backupSecretExportForbidden},
		"Netplane's devices' export":                {p.api.backups, adminSession(authz.BackupsCreate), http.MethodPost, backupPath, `{"includeSecrets":false,"includeNetplane":true,"passphrase":"` + syncTestPassphrase + `","password":"` + password + `"}`, backupSecretExportForbidden},
		"factory reset":                             {p.api.backups, narrowToken, http.MethodPost, factoryResetPath, `{}`, factoryResetForbidden},
		"factory reset, offer":                      {p.api.backups, narrowToken, http.MethodGet, factoryResetPath, "", factoryResetForbidden},
		"restore":                                   {p.api.backups, narrowToken, http.MethodPost, restorePath, "", backupRestoreForbidden},
		"recovery administrator":                    {recovery, token, http.MethodPost, restorePath, "", backupRecoveryAdminRootOnly},
		"settings history":                          {p.api, adminSession(authz.BackupsCreate), http.MethodPost, "/api/v1/sync/history", `{"password":"` + password + `","head":""}`, backupSecretExportForbidden},
		"settings, Netplane's devices":              {p.api, adminSession(authz.BackupsCreate), http.MethodPut, "/api/v1/sync/netplane", `{"password":"` + password + `","include":true}`, backupSecretExportForbidden},
		"settings signers":                          {p.api, adminSession(authz.BackupsCreate), http.MethodPut, "/api/v1/sync/signers", `{"password":"` + password + `","allowedSigners":[]}`, backupSecretExportForbidden},
		"settings identity":                         {p.api, adminSession(authz.BackupsCreate), http.MethodPost, "/api/v1/sync/identity", `{"password":"` + password + `"}`, backupSecretExportForbidden},
		"settings role by a token":                  {p.api, token, http.MethodPut, "/api/v1/sync/role", `{"role":"active"}`, identityReauthNeedsBrowserSession},
		"settings role to standby":                  {p.api, adminSession(authz.BackupsCreate), http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"` + password + `"}`, syncRoleApplyForbidden},
		"OpenVPN profile's key":                     {openVPN, adminSession(authz.VPNControl), http.MethodPost, openvpnAPIPrefix + "ovn_00000001-0000-4000-8000-000000000001/client-profile", `{"certId":"crt_00000001-0000-4000-8000-000000000001","includePrivateKey":true,"remoteHost":"vpn.example"}`, openvpnPrivateKeyForbidden},
		"OpenVPN profile, imported":                 {openVPN, adminSession(authz.CertificatesManage), http.MethodPost, openvpnAPIPrefix + "import-profile", `{"profile":"client","preview":true}`, openvpnImportForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(denials(t, p.audits))
			r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
			if c.body != "" {
				r.Header.Set("Content-Type", "application/json")
			}
			r.Header.Set("Idempotency-Key", "refused-operation-1")
			w := httptest.NewRecorder()
			c.handler.ServeHTTP(w, asActor(r, c.actor))
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"key":"`+string(c.key)+`"`) {
				t.Fatalf("answered %d %s, want 403 %s", w.Code, w.Body, c.key)
			}
			after := denials(t, p.audits) // newest first
			if len(after) != before+1 {
				t.Fatalf("audited %d refusals, want 1", len(after)-before)
			}
			if e := after[0]; e.Actor != c.actor.Actor || e.Source != c.actor.Source || e.Result != audit.ResultDenied || e.Metadata[audit.MetadataReasonCode] != audit.ReasonPermissionDenied {
				t.Fatalf("audited %+v", e)
			}
		})
	}

	// An actor who may, but left out the password the operation asks for, lacks no permission.
	exporter := adminSession(authz.BackupsCreate, authz.BackupsRestore, authz.BackupsExportSecrets)
	for path, handler := range map[string]http.Handler{"/api/v1/sync/identity": p.api, factoryResetPath: p.api.backups} {
		before := len(denials(t, p.audits))
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "refused-operation-2")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, asActor(r, exporter))
		if w.Code != http.StatusForbidden || len(denials(t, p.audits)) != before {
			t.Errorf("%s without the password: %d %s, %d refusals more", path, w.Code, w.Body, len(denials(t, p.audits))-before)
		}
	}
}

// A client that leaves before it is refused is audited too.
func TestARefusalIsAuditedOnceItsClientHasGone(t *testing.T) {
	p := withProviders(t, newSyncFixture(t))
	session, _ := restoreActors(p.admin.ID)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/config/roles", strings.NewReader(`{"name":"Other","capabilities":[]}`))
	r.Header.Set("Content-Type", "application/json")
	ctx, leave := context.WithCancel(r.Context())
	leave()
	p.configuration.ServeHTTP(httptest.NewRecorder(), asActor(r.WithContext(ctx), session(authz.ConfigurationWrite)))
	if denied := len(denials(t, p.audits)); denied != 1 {
		t.Fatalf("audited %d refusals, want 1", denied)
	}
}

// A refusal the audit cannot hold is answered as such, not as an unrecorded refusal.
func TestARefusalTheAuditCannotHoldSaysSo(t *testing.T) {
	p := withProviders(t, newSyncFixture(t))
	if err := p.audits.Close(); err != nil {
		t.Fatal(err)
	}
	session, _ := restoreActors(p.admin.ID)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/config/roles", strings.NewReader(`{"name":"Other","capabilities":[]}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	p.configuration.ServeHTTP(w, asActor(r, session(authz.ConfigurationWrite)))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"AUDIT_UNAVAILABLE"`) || !json.Valid(w.Body.Bytes()) { // one answer, not the refusal too
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
