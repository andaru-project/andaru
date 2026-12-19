package engine

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/identity"
)

// Every check that asks a signed-in account for its password again shares one limit, and each wrong or limited answer
// is audited once, against the account, repeats counting into one event.
func TestPasswordPromptsShareOneLimit(t *testing.T) {
	synctest.Test(t, testPasswordPromptsShareOneLimit)
}

func testPasswordPromptsShareOneLimit(t *testing.T) {
	f, backups, audits, box := factoryResetFixture(t)
	identities := f.identities.(identity.Store)
	sync := f.api(audits)
	sync.backups = backups
	users := newIdentityAPI(identities, f.store, newSecurityCoordinator(identities, audits, f.stateDir), nil, nil)
	person, revision, err := identities.CreateAccount(t.Context(), identity.CreateAccountInput{Login: "person", Kind: identity.Human, Enabled: true}, f.revision)
	if err != nil {
		t.Fatal(err)
	}
	session, _ := restoreActors(f.admin.ID)
	admin := session(authz.Catalog()...)
	const right, wrong, fresh = "unique-admin-password-41", "not the password", "amber-falcon-river-2026"

	operations := 0
	send := func(h http.Handler, method, path, contentType string, body []byte, actor *requestActor) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		operations++
		r.Header.Set("Idempotency-Key", "prompt-"+strconv.Itoa(operations))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, asActor(r, actor))
		return w
	}
	type prompt struct {
		h            http.Handler
		method, path string
		field        string
		fields       map[string]any
	}
	head := strings.Repeat("a", 40)
	_, signer := testSigningKey(t)
	prompts := []prompt{
		{users, http.MethodPut, "/api/v1/users/" + f.admin.ID + "/password", "currentPassword", map[string]any{"newPassword": fresh, "expectedRevision": revision}},
		{users, http.MethodPut, "/api/v1/users/" + person.ID + "/password", "currentPassword", map[string]any{"newPassword": fresh, "expectedRevision": revision}},
		{users, http.MethodPost, "/api/v1/tokens", "password", map[string]any{"accountId": f.admin.ID, "name": "ci", "scope": authz.Catalog()}},
		{backups, http.MethodPost, backupPath, "password", map[string]any{"includeSecrets": true, "passphrase": syncTestPassphrase}},
		{backups, http.MethodPost, restorePath, "password", map[string]any{"stores": []string{"configuration"}, "operationId": "prompt", "expectedSavedVersion": "0"}},
		{backups, http.MethodPost, factoryResetPath, "password", map[string]any{"newPassword": factoryResetNewPassword}},
		{sync, http.MethodPost, "/api/v1/sync/identity", "password", map[string]any{}},
		{sync, http.MethodPost, "/api/v1/sync/identity/export", "password", map[string]any{"passphrase": syncTestPassphrase}},
		{sync, http.MethodPost, "/api/v1/sync/enable", "password", map[string]any{}},
		{sync, http.MethodPost, "/api/v1/sync/reset", "password", map[string]any{}},
		{sync, http.MethodPost, "/api/v1/sync/history", "password", map[string]any{"head": head}},
		{sync, http.MethodPut, "/api/v1/sync/role", "password", map[string]any{"role": syncRoleStandby}},
		{sync, http.MethodPut, "/api/v1/sync/signers", "password", map[string]any{"allowedSigners": []string{"admin:ops " + signer}}},
		{sync, http.MethodPost, "/api/v1/sync/restore", "password", map[string]any{"identity": "AAAA", "passphrase": syncTestPassphrase, "fetch": "1", "operationId": "prompt", "expectedHead": head}},
		{sync, http.MethodPost, "/api/v1/sync/import", "password", map[string]any{"operationId": "prompt-import", "expectedSavedVersion": "0", "expectedIdentityRevision": revision, "expectedHead": head}},
		{sync, http.MethodPost, "/api/v1/sync/keep", "password", map[string]any{"expectedHead": head}},
	}
	answer := func(p prompt, password string, actor *requestActor) *httptest.ResponseRecorder {
		t.Helper()
		fields := map[string]any{p.field: password}
		for k, v := range p.fields {
			fields[k] = v
		}
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if p.path != restorePath {
			return send(p.h, p.method, p.path, "application/json", raw, actor)
		}
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		part, _ := writer.CreateFormFile("archive", "backup.zip")
		_, _ = part.Write([]byte("an archive"))
		_ = writer.WriteField("options", string(raw))
		_ = writer.Close()
		return send(p.h, p.method, p.path, writer.FormDataContentType(), body.Bytes(), actor)
	}
	// recorded checks the audit store holds nothing but failures wrong answers and limited refused ones, in one event each.
	recorded := func(when string, failures, limited uint64) {
		t.Helper()
		events, err := audits.ListEvents(t.Context(), 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		got := map[audit.Action]uint64{}
		for _, e := range events {
			if e.Actor != admin.Actor || e.Source != admin.Source || e.Result != audit.ResultFailure || e.Target != "" || got[e.Action] != 0 {
				t.Fatalf("%s: recorded %+v", when, e)
			}
			got[e.Action] = e.Count
			reason := map[audit.Action]string{audit.ActionLoginFailure: audit.ReasonInvalidCredentials, audit.ActionLoginBackoff: audit.ReasonRateLimited}[e.Action]
			if len(e.Metadata) != 1 || e.Metadata[audit.MetadataReasonCode] != reason {
				t.Fatalf("%s: recorded %+v", when, e)
			}
		}
		if got[audit.ActionLoginFailure] != failures || got[audit.ActionLoginBackoff] != limited {
			t.Fatalf("%s: recorded %v, want %d wrong and %d limited", when, got, failures, limited)
		}
	}

	for i, p := range prompts {
		if w := answer(p, wrong, admin); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with a wrong password: %d %s", p.method, p.path, w.Code, w.Body)
		}
		recorded(p.path, uint64(i+1), 0)
		// Cleared, so that the next one's answer is checked too.
		if ok, err := identities.VerifyPassword(t.Context(), f.admin.ID, []byte(right)); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	failures := uint64(len(prompts))
	for _, p := range prompts[:5] {
		answer(p, wrong, admin)
		failures++
	}
	for i, p := range prompts {
		w := answer(p, right, admin)
		var refused errorResponse
		if err := json.Unmarshal(w.Body.Bytes(), &refused); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusTooManyRequests || refused.Error.Code != "AUTHENTICATION_FAILED" || refused.Error.Key != string(identityPasswordLimited) {
			t.Fatalf("%s %s while limited: %d %s", p.method, p.path, w.Code, w.Body)
		}
		recorded(p.path, failures, uint64(i+1))
	}
	if now, err := identities.Revision(t.Context()); err != nil || now != revision || len(box.taken) != 0 {
		t.Fatalf("a refused prompt changed something: revision %d, %d resets, %v", now, len(box.taken), err)
	}
	if _, err := identities.AuthenticatePassword(t.Context(), "operator", right, "192.0.2.1", 1); err != nil {
		t.Fatalf("limited prompts limited signing in: %v", err)
	}
	// Root over the socket is asked for no password.
	if w := send(sync, http.MethodPut, "/api/v1/sync/role", "application/json", []byte(`{"role":"active"}`), nil); w.Code != http.StatusOK {
		t.Fatalf("root while the account is limited: %d %s", w.Code, w.Body)
	}
}

// A prompt sent no password has had no guess: it is refused as a wrong one is, but neither counted nor audited.
func TestPasswordPromptWithoutPassword(t *testing.T) {
	f := newSyncFixture(t)
	api, audits := f.restoreAPI(t)
	role := func(body string) *httptest.ResponseRecorder {
		return f.call(api, http.MethodPut, "/api/v1/sync/role", body, authz.Catalog()...)
	}
	for range 6 {
		if w := role(`{"role":"active"}`); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"PASSWORD_INCORRECT"`) {
			t.Fatalf("no password: %d %s", w.Code, w.Body)
		}
	}
	if events, err := audits.ListEvents(t.Context(), 0, 10); err != nil || len(events) != 0 {
		t.Fatalf("recorded %+v, %v", events, err)
	}
	if w := role(`{"role":"active","password":"unique-admin-password-41"}`); w.Code != http.StatusOK {
		t.Fatalf("the right password: %d %s", w.Code, w.Body)
	}
}
