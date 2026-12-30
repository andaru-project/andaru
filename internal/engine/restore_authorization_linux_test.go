package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/config"
)

const restoreTestTokenID = "AAAAAAAAAAAAAAAAAAAAAA"

// asActor is r as actor would send it; nil is root over the socket.
func asActor(r *http.Request, actor *requestActor) *http.Request {
	if actor == nil {
		return r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 0, verified: true}))
	}
	return r.WithContext(context.WithValue(r.Context(), authenticatedActorKey{}, *actor))
}

func restoreActors(accountID string) (session func(...authz.Capability) *requestActor, token func([]string, []authz.Capability) *requestActor) {
	session = func(caps ...authz.Capability) *requestActor {
		return &requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: accountID}, AccountID: accountID, Source: "127.0.0.1", Capabilities: caps}
	}
	token = func(roles []string, scope []authz.Capability) *requestActor {
		return &requestActor{Actor: authz.Actor{Kind: authz.ActorToken, ID: restoreTestTokenID}, AccountID: accountID, Source: "127.0.0.1",
			RoleIDs: roles, TokenScope: scope, Capabilities: scope}
	}
	return session, token
}

// TestArchiveRestoreAuthorization: restoring an archive, even of the configuration alone, is an administrator's. An
// account session needs backups.exportSecrets, and its password to restore; an API token only an Administrator's
// token scoped to every capability, which needs no password; root over the socket needs neither.
func TestArchiveRestoreAuthorization(t *testing.T) {
	f := newSyncFixture(t)
	api, _ := f.restoreAPI(t)
	handler := api.backups
	serve := func(r *http.Request, actor *requestActor) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, asActor(r, actor))
		return w
	}
	request := httptest.NewRequest(http.MethodPost, backupPath, strings.NewReader(`{"includeSecrets":false}`))
	request.Header.Set("Content-Type", "application/json")
	created := serve(request, nil)
	if created.Code != http.StatusOK {
		t.Fatalf("backup: %d %s", created.Code, created.Body)
	}
	archive := created.Body.Bytes()
	restore := func(path string, options map[string]any, actor *requestActor) *httptest.ResponseRecorder {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		part, _ := writer.CreateFormFile("archive", "backup.zip")
		_, _ = part.Write(archive)
		raw, _ := json.Marshal(options)
		_ = writer.WriteField("options", string(raw))
		_ = writer.Close()
		r := httptest.NewRequest(http.MethodPost, path, &body)
		r.Header.Set("Content-Type", writer.FormDataContentType())
		return serve(r, actor)
	}
	stores := []string{"configuration"}
	operations := 0
	execute := func(password string, actor *requestActor) *httptest.ResponseRecorder {
		w := restore(restorePreviewPath, map[string]any{"stores": stores}, nil)
		var preview restorePreviewResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &preview) != nil {
			t.Fatalf("root preview: %d %s", w.Code, w.Body)
		}
		operations++
		options := map[string]any{"stores": stores, "operationId": fmt.Sprintf("restore-authorization-%d", operations), "expectedSavedVersion": preview.ExpectedSavedVersion}
		if password != "" {
			options["password"] = password
		}
		return restore(restorePath, options, actor)
	}
	session, token := restoreActors(f.admin.ID)
	providerSession, _ := restoreActors(f.providerAdministrator(t).ID)
	administrator := []string{authz.AdministratorRoleID}
	// A caller the rule refuses is refused before the body is read: root gets the body's error instead.
	for _, actor := range []*requestActor{nil, token(administrator, restoreCaps)} {
		want := http.StatusUnsupportedMediaType
		if actor != nil {
			want = http.StatusForbidden
		}
		if w := serve(httptest.NewRequest(http.MethodPost, restorePath, strings.NewReader("not multipart")), actor); w.Code != want {
			t.Fatalf("restore of a body that is not multipart: %d %s, want %d", w.Code, w.Body, want)
		}
	}
	const password = "unique-admin-password-41"
	for _, tc := range []struct {
		name            string
		actor           *requestActor
		password        string
		preview, commit int
	}{
		{"root over the socket", nil, "", http.StatusOK, http.StatusOK},
		{"administrator token with every capability", token(administrator, authz.Catalog()), "", http.StatusOK, http.StatusOK},
		{"administrator token with a narrow scope", token(administrator, restoreCaps), password, http.StatusForbidden, http.StatusForbidden},
		{"token of a non-administrator with every capability", token([]string{authz.ReadOnlyRoleID}, authz.Catalog()), "", http.StatusForbidden, http.StatusForbidden},
		{"session without backups.exportSecrets", session(authz.BackupsCreate, authz.BackupsRestore), password, http.StatusForbidden, http.StatusForbidden},
		{"session without its password", session(restoreCaps...), "", http.StatusOK, http.StatusForbidden},
		{"session with a wrong password", session(restoreCaps...), "not the password", http.StatusOK, http.StatusForbidden},
		{"session with a wrong password, having none", providerSession(authz.Catalog()...), password, http.StatusOK, http.StatusForbidden},
		{"session with its password", session(restoreCaps...), password, http.StatusOK, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, path := range []string{restorePreviewPath, restorePath} {
				var w *httptest.ResponseRecorder
				want := tc.preview
				if path == restorePreviewPath {
					w = restore(path, map[string]any{"stores": stores}, tc.actor)
				} else {
					w, want = execute(tc.password, tc.actor), tc.commit
				}
				if w.Code != want {
					t.Fatalf("POST %s: %d %s, want %d", path, w.Code, w.Body, want)
				}
				refusal := backupRestoreForbidden
				if strings.HasPrefix(tc.name, "session with a wrong password") && path == restorePath {
					refusal = backupPasswordIncorrect // allowed, but the password given again is wrong
				}
				if want == http.StatusForbidden && !strings.Contains(w.Body.String(), string(refusal)) {
					t.Fatalf("POST %s refused with %s", path, w.Body)
				}
			}
		})
	}
}

// TestRestoringAnSSHKeyTakesTheAdminUser: settings that hold one of admin's SSH keys the saved ones lack are restored by
// admin's own session or root (#741); any administrator restores them once the key is saved, or without it.
func TestRestoringAnSSHKeyTakesTheAdminUser(t *testing.T) {
	f := newSyncFixture(t)
	api, audits := f.restoreAPI(t)
	configuration := newConfigurationHandlerWithPKI(f.store, nil)
	session, token := restoreActors(f.admin.ID)
	save := func(actor *requestActor, body string) string {
		t.Helper()
		r, w := httptest.NewRequest(http.MethodPost, "/api/v1/config/changes", strings.NewReader(body)), httptest.NewRecorder()
		r.Header.Set("Content-Type", "application/json")
		configuration.ServeHTTP(w, asActor(r, actor))
		var result config.SaveResult
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("save: %d %s", w.Code, w.Body)
		}
		return result.Created["seg"]
	}
	segment := save(nil, `{"operations":[`+
		`{"op":"create","collection":"links","localId":"l","value":{"name":"lan0","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:00:00:01"}},`+
		`{"op":"create","collection":"zones","localId":"z","value":{"name":"lan"}},`+
		`{"op":"create","collection":"segments","localId":"seg","value":{"name":"lan","link":"@l","zone":"@z","addressing":{"ipv4":{"mode":"static","addresses":["192.0.2.7/24"]},"ipv6":{"mode":"none"}}}}]}`)
	keys := func(actor *requestActor, keys ...string) {
		t.Helper()
		view, _, err := f.store.Get(t.Context(), config.CollectionManagement, "management")
		if err != nil {
			t.Fatal(err)
		}
		list, _ := json.Marshal(append([]string{}, keys...))
		save(actor, `{"operations":[{"op":"replace","collection":"management","expectedVersion":"`+string(view.Version)+`","value":{"segment":"`+segment+`","ssh":{"enabled":true,"port":22,"passwords":false,"keys":`+string(list)+`}}}]}`)
	}
	documents := func() backup.Documents {
		t.Helper()
		saved, err := f.store.Export(t.Context(), "", false)
		if err != nil {
			t.Fatal(err)
		}
		return backup.Documents{Configuration: saved.Configuration}
	}
	operations := 0
	head := func() string {
		t.Helper()
		saved, err := f.store.Export(t.Context(), "", false)
		if err != nil {
			t.Fatal(err)
		}
		return string(saved.SavedVersion)
	}
	restoreOver := func(version string, actor *requestActor, d backup.Documents) *httptest.ResponseRecorder {
		t.Helper()
		operations++
		operation := fmt.Sprintf("restore-ssh-%d", operations)
		w := httptest.NewRecorder()
		if _, ok := api.backups.executeRestore(w, asActor(httptest.NewRequest(http.MethodPost, restorePath, nil), actor), d,
			restoreOptions{OperationID: operation, ExpectedSavedVersion: version}, []byte(operation), "sync:"+strings.Repeat("a", 40)); !ok && w.Code == http.StatusOK {
			t.Fatal("refused without an answer")
		}
		return w
	}
	restore := func(actor *requestActor, d backup.Documents) *httptest.ResponseRecorder {
		t.Helper()
		return restoreOver(head(), actor, d)
	}
	keys(nil, sshKeyA)
	withKey := documents()
	keys(nil)
	withoutKey := documents()
	administrator, admin := session(authz.Catalog()...), session(authz.Catalog()...)
	admin.Admin = true
	for name, actor := range map[string]*requestActor{"another administrator": administrator, "a token": token([]string{authz.AdministratorRoleID}, authz.Catalog())} {
		// A version not saved yet is no way around: a save made meanwhile could make it the one replaced.
		for _, version := range []string{head(), "999"} {
			before := head()
			if w := restoreOver(version, actor, withKey); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), string(backupRestoreSSHKeysForbidden)) {
				t.Fatalf("%s brings a key back over version %s: %d %s", name, version, w.Code, w.Body)
			}
			if after := head(); after != before {
				t.Fatalf("%s was refused, but version %s was saved over %s", name, after, before)
			}
		}
		if w := restore(actor, withoutKey); w.Code != http.StatusOK {
			t.Fatalf("%s restores settings without a key: %d %s", name, w.Code, w.Body)
		}
	}
	if denied := len(denials(t, audits)); denied != 4 {
		t.Fatalf("audited %d refusals, want 4", denied)
	}
	for name, actor := range map[string]*requestActor{"admin": admin, "root": nil} {
		remover := administrator
		if actor == nil {
			remover = token([]string{authz.AdministratorRoleID}, authz.Catalog())
		}
		if w := restore(actor, withKey); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		if w := restore(administrator, withKey); w.Code != http.StatusOK {
			t.Fatalf("another administrator restores a key that is saved: %d %s", w.Code, w.Body)
		}
		// A restore without the key removes it, by a token that may restore too.
		if w := restore(remover, withoutKey); w.Code != http.StatusOK || len(configurationSSHKeys(documents().Configuration)) != 0 {
			t.Fatalf("a restore without the key: %d %s", w.Code, w.Body)
		}
	}
}

// TestSyncRestoreAuthorization: a restore from the repository follows the archive restore's rule for API tokens.
func TestSyncRestoreAuthorization(t *testing.T) {
	b, api, _ := newRestoreTarget(t)
	_, signer := testSigningKey(t)
	body, _ := json.Marshal(map[string]any{"allowedSigners": []string{"node:a " + signer}})
	_, token := restoreActors(b.admin.ID)
	administrator := []string{authz.AdministratorRoleID}
	for _, tc := range []struct {
		name  string
		actor *requestActor
		want  int
	}{
		{"administrator token with a narrow scope", token(administrator, restoreCaps), http.StatusForbidden},
		{"administrator token with every capability", token(administrator, authz.Catalog()), http.StatusAccepted},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/sync/restore/fetch", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, asActor(r, tc.actor))
		if w.Code != tc.want {
			t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body)
		}
	}
}
