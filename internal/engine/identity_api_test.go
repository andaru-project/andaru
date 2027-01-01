//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/identity"
)

func identityTestServices(t *testing.T) (identity.Store, *audit.Store, *securityCoordinator, http.Handler) {
	t.Helper()
	return identityTestServicesWith(t, nil)
}

func identityTestServicesWith(t *testing.T, consolePassword func(context.Context, []byte) error) (identity.Store, *audit.Store, *securityCoordinator, http.Handler) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("identity and audit stores require root")
	}
	stateDir := t.TempDir() + "/state"
	identities, err := identity.Open(context.Background(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = identities.Close() })
	audits, err := audit.Open(context.Background(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audits.Close() })
	coordinator := newSecurityCoordinator(identities, audits, stateDir)
	identityAPI := newIdentityAPI(identities, nil, coordinator, nil, consolePassword)
	auditAPI := newAuditAPI(coordinator)
	handler := newHandlerWithAPIs(func(context.Context) ([]host.LinkStatus, error) { return []host.LinkStatus{}, nil }, http.NotFoundHandler(), identityAPI, auditAPI)
	return identities, audits, coordinator, handler
}

func TestIdentityAPICreationTargetsAndTokenReplay(t *testing.T) {
	identities, audits, coordinator, handler := identityTestServices(t)
	admin, _, err := identities.BootstrapAdmin(context.Background(), "rootadmin", "Root", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}

	bad := identityRequest(handler, http.MethodPost, "/api/v1/users", `{"login":"worker","kind":"service","enabled":true,"roleIds":["read-only"],"expectedRevision":1,"credential":"forbidden"}`, "bad-body")
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("unknown body field status=%d body=%s", bad.Code, bad.Body)
	}
	stale := identityRequest(handler, http.MethodPost, "/api/v1/users", `{"login":"worker","displayName":"Worker","kind":"service","enabled":true,"roleIds":["read-only"],"expectedRevision":0}`, "stale-body")
	if stale.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale CAS status=%d body=%s", stale.Code, stale.Body)
	}

	userBody := `{"login":" worker ","displayName":" Worker\t","kind":"service","enabled":true,"roleIds":["read-only"],"expectedRevision":1}`
	created := identityRequest(handler, http.MethodPost, "/api/v1/users", userBody, "account-create-1")
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body)
	}
	var accountResult operationResponse
	if err = json.Unmarshal(created.Body.Bytes(), &accountResult); err != nil || accountResult.Target == "" {
		t.Fatalf("account create result=%s err=%v", created.Body, err)
	}
	if !strings.Contains(accountResult.Target, "-") || strings.Contains(created.Body.String(), "password") || strings.Contains(created.Body.String(), "credential") {
		t.Fatalf("unsafe account response: %s", created.Body)
	}
	underScoped := `{"accountId":"` + accountResult.Target + `","name":"under-scoped","scope":["users.manage"],"noExpiry":true}`
	if denied := identityRequest(handler, http.MethodPost, "/api/v1/tokens", underScoped, "token-scope-denied"); denied.Code != http.StatusForbidden {
		t.Fatalf("target scope intersection status=%d body=%s", denied.Code, denied.Body)
	}

	list := httptest.NewRecorder()
	handler.ServeHTTP(list, rootRequest(http.MethodGet, "/api/v1/users?limit=1"))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"nextCursor"`) || strings.Contains(list.Body.String(), `"secret"`) {
		t.Fatalf("bounded user list status=%d body=%s", list.Code, list.Body)
	}

	users := httptest.NewRecorder()
	handler.ServeHTTP(users, rootRequest(http.MethodGet, "/api/v1/users"))
	if !strings.Contains(users.Body.String(), `"displayName":"Worker"`) {
		t.Fatalf("a display name keeps the white space around it: %s", users.Body)
	}
	revision, err := identities.Revision(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	renamed := identityRequest(handler, http.MethodPatch, "/api/v1/users/"+accountResult.Target, `{"login":"helper ","displayName":" Helper ","expectedRevision":`+strconv.FormatInt(revision, 10)+`}`, "account-rename-1")
	if account, err := identities.GetAccount(context.Background(), accountResult.Target); renamed.Code != http.StatusOK || err != nil || account.Login != "helper" || account.DisplayName != "Helper" {
		t.Fatalf("renamed: %d %s %+v %v", renamed.Code, renamed.Body, account, err)
	}

	tokenBody := `{"accountId":"` + admin.ID + `","name":" automation ","scope":["status.read"],"noExpiry":true}`
	issued := identityRequest(handler, http.MethodPost, "/api/v1/tokens", tokenBody, "token-create-1")
	if issued.Code != http.StatusCreated {
		t.Fatalf("token issue status=%d body=%s", issued.Code, issued.Body)
	}
	var tokenResult tokenIssueResponse
	if err = json.Unmarshal(issued.Body.Bytes(), &tokenResult); err != nil || tokenResult.Secret == "" || tokenResult.Target != tokenResult.Selector {
		t.Fatalf("one-time token response=%s err=%v", issued.Body, err)
	}
	tokenList := httptest.NewRecorder()
	handler.ServeHTTP(tokenList, rootRequest(http.MethodGet, "/api/v1/tokens?accountId="+admin.ID))
	if tokenList.Code != http.StatusOK || strings.Contains(tokenList.Body.String(), tokenResult.Secret) || !strings.Contains(tokenList.Body.String(), tokenResult.Selector) || !strings.Contains(tokenList.Body.String(), `"name":"automation"`) {
		t.Fatalf("credential-free token page status=%d body=%s", tokenList.Code, tokenList.Body)
	}
	replayed := identityRequest(handler, http.MethodPost, "/api/v1/tokens", tokenBody, "token-create-1")
	var replayResult tokenIssueResponse
	if replayed.Code != http.StatusOK || json.Unmarshal(replayed.Body.Bytes(), &replayResult) != nil || replayResult.Secret != "" || !replayResult.SecretUnavailable || replayResult.Target != tokenResult.Selector {
		t.Fatalf("token replay status=%d body=%s", replayed.Code, replayed.Body)
	}
	changed := identityRequest(handler, http.MethodPost, "/api/v1/tokens", strings.Replace(tokenBody, "automation", "changed", 1), "token-create-1")
	if changed.Code != http.StatusConflict {
		t.Fatalf("changed idempotency body status=%d body=%s", changed.Code, changed.Body)
	}

	if strings.Contains(issued.Body.String(), `"secretHash"`) || strings.Contains(issued.Body.String(), `"passwordHash"`) {
		t.Fatal("credential fields leaked in the token response")
	}
	for _, path := range []string{"/api/v1/audit/events?limit=100", "/api/v1/audit/export?limit=100"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, rootRequest(http.MethodGet, path))
		if response.Code != http.StatusOK || strings.Contains(response.Body.String(), tokenResult.Secret) {
			t.Fatalf("audited query %s status=%d body=%s", path, response.Code, response.Body)
		}
		// Byte-exact names: a browser, unlike Go's decoder, does not read "Kind" as "kind".
		if !strings.Contains(response.Body.String(), `"actor":{"kind":"system","id":"root"}`) {
			t.Fatalf("audit actor is not in the contract's form: %s", response.Body)
		}
		if strings.Contains(path, "/export") && !strings.Contains(response.Header().Get("Content-Disposition"), "andaru-audit.json") {
			t.Fatalf("audit export missing attachment header: %v", response.Header())
		}
	}
	events, err := audits.ListEvents(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	queries := 0
	found := map[string]bool{}
	for _, event := range events {
		if event.Action == audit.ActionAccountCreated && event.Target == accountResult.Target && event.Actor == (authz.Actor{Kind: authz.ActorSystem, ID: "root"}) {
			found["account"] = true
		}
		if event.Action == audit.ActionTokenCreated && event.Target == tokenResult.Selector && event.Actor == (authz.Actor{Kind: authz.ActorSystem, ID: "root"}) {
			found["token"] = true
		}
		// Repeated reads by one actor, a page or an export, coalesce into one event that counts them.
		if event.Action == audit.ActionAuditQueried && event.Result == audit.ResultSuccess {
			queries += int(event.Count)
		}
	}
	if !found["account"] || !found["token"] || queries != 2 {
		t.Fatalf("actual generated creation targets or audited reads missing: creations=%+v queryCount=%d", found, queries)
	}
	// order=desc reads newest first, and its cursor pages towards older events.
	var newest auditPage
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, rootRequest(http.MethodGet, "/api/v1/audit/events?order=desc&limit=1"))
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &newest) != nil || len(newest.Items) != 1 || newest.Items[0].ID != events[len(events)-1].ID || newest.NextCursor != strconv.FormatUint(newest.Items[0].ID, 10) {
		t.Fatalf("newest page status=%d body=%s", response.Code, response.Body)
	}
	var older auditPage
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rootRequest(http.MethodGet, "/api/v1/audit/events?order=desc&limit=1&cursor="+newest.NextCursor))
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &older) != nil || len(older.Items) != 1 || older.Items[0].ID != events[len(events)-2].ID {
		t.Fatalf("older page status=%d body=%s", response.Code, response.Body)
	}
	var oldest auditPage
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rootRequest(http.MethodGet, "/api/v1/audit/events?order=asc&limit=1"))
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &oldest) != nil || len(oldest.Items) != 1 || oldest.Items[0].ID != events[0].ID {
		t.Fatalf("oldest page status=%d body=%s", response.Code, response.Body)
	}
	for _, path := range []string{"/api/v1/audit/events?order=sideways", "/api/v1/audit/events?order=desc&cursor=9223372036854775808"} {
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, rootRequest(http.MethodGet, path))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("%s status=%d", path, response.Code)
		}
	}
	// A query refused as invalid is not recorded as the store failing.
	after, err := audits.ListEventsBefore(context.Background(), 0, 1)
	if err != nil || len(after) != 1 || after[0].Result == audit.ResultUnavailable {
		t.Fatalf("newest event after refused queries = %+v, %v", after, err)
	}
	// An account's events carry its login, so the page names who acted; a gone account's carry none.
	for _, id := range []string{admin.ID, "00000000-0000-4000-8000-000000000000"} {
		if _, err = audits.Append(context.Background(), audit.Event{Actor: authz.Actor{Kind: authz.ActorAccount, ID: id}, Source: "local", Action: audit.ActionLoginSuccess, Target: id, Result: audit.ResultSuccess, Category: audit.CategoryGeneral}); err != nil {
			t.Fatal(err)
		}
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rootRequest(http.MethodGet, "/api/v1/audit/events?order=desc&limit=2"))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `"actor":{"kind":"account","id":"`+admin.ID+`","name":"rootadmin"}`) || !strings.Contains(body, `"actor":{"kind":"account","id":"00000000-0000-4000-8000-000000000000"}`) {
		t.Fatalf("account actors not named by login: status=%d body=%s", response.Code, body)
	}
	// A caller that may read the log but not the users sees account IDs only.
	auditor := requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: admin.ID}, AccountID: admin.ID, Source: "local", Capabilities: []authz.Capability{authz.AuditRead}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/audit/events?order=desc&limit=3", nil)
	response = httptest.NewRecorder()
	newAuditAPI(coordinator).ServeHTTP(response, request.WithContext(context.WithValue(request.Context(), authenticatedActorKey{}, auditor)))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"name":`) || !strings.Contains(response.Body.String(), `"kind":"account","id":"`+admin.ID+`"`) {
		t.Fatalf("logins shown without users.read: status=%d body=%s", response.Code, response.Body)
	}
}

func TestAuditReconcilesIdentityGeneratedCreationTarget(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("identity and audit stores require root")
	}
	ctx := context.Background()
	stateDir := t.TempDir() + "/state"
	identities, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer identities.Close()
	_, revision, err := identities.BootstrapAdmin(ctx, "rootadmin", "Root", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	audits, err := audit.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := newSecurityCoordinator(identities, audits, stateDir)
	body := []byte(`{"login":"worker","kind":"service"}`)
	hash, err := identities.HashRequest(ctx, body)
	if err != nil {
		t.Fatal(err)
	}
	intent := audit.Intent{
		OperationID: "reconcile-create-1", Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0",
		Action: audit.ActionAccountCreated, Category: audit.CategoryProtected, RequestHash: hash,
	}
	if _, err = audits.Begin(ctx, intent); err != nil {
		t.Fatal(err)
	}
	account, _, err := identities.CreateAccount(identity.WithOperation(ctx, identity.OperationIntent{
		OperationID: intent.OperationID, RequestHash: hash, Actor: intent.Actor, Source: intent.Source,
		Action: string(intent.Action), Category: string(intent.Category),
	}), identity.CreateAccountInput{Login: "worker", Kind: identity.Service, Enabled: true, RoleIDs: []string{authz.ReadOnlyRoleID}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	record, found, err := identities.LookupOperation(ctx, intent.OperationID)
	if err != nil || !found || record.Target != "" || record.OutcomeTarget != account.ID {
		t.Fatalf("authoritative creation record = %+v, found=%t err=%v", record, found, err)
	}
	if err = audits.Close(); err != nil {
		t.Fatal(err)
	}
	audits, err = audit.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	coordinator = newSecurityCoordinator(identities, audits, stateDir)
	if err = audits.Reconcile(ctx, coordinator); err != nil {
		t.Fatal(err)
	}
	events, err := audits.ListEvents(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	intentFound, outcomeFound := false, false
	for _, event := range events {
		if event.Action != audit.ActionAccountCreated || event.OperationID != intent.OperationID {
			continue
		}
		switch event.Result {
		case audit.ResultPending:
			if event.Target != "" {
				t.Fatalf("creation intent target = %q, want empty", event.Target)
			}
			intentFound = true
		case audit.ResultSuccess:
			if event.Target != account.ID {
				t.Fatalf("reconciled creation target = %q, want generated account ID %q", event.Target, account.ID)
			}
			outcomeFound = true
		}
	}
	if !intentFound || !outcomeFound {
		t.Fatalf("reconciliation did not preserve empty intent and generated outcome target: intent=%t outcome=%t", intentFound, outcomeFound)
	}
	replay, err := audits.Begin(ctx, intent)
	if err != nil || !replay.Replay || replay.Outcome == nil || replay.Outcome.Target != account.ID {
		t.Fatalf("reconciled replay = %+v, error=%v", replay, err)
	}
}

func identityRequest(handler http.Handler, method, path, body, operationID string) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	request := rootRequest(method, path)
	request.Body = http.NoBody
	if body != "" {
		request = httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(rootRequest(method, path).Context())
		request.Header.Set("Content-Type", "application/json")
	}
	if operationID != "" {
		request.Header.Set("Idempotency-Key", operationID)
	}
	handler.ServeHTTP(recorder, request)
	return recorder
}

func TestDeletingAnAccountRemovesItsPreferencesButAReplayDoesNot(t *testing.T) {
	identities, _, coordinator, handler := identityTestServices(t)
	if _, _, err := identities.BootstrapAdmin(context.Background(), "rootadmin", "Root", []byte("unique-admin-password-41")); err != nil {
		t.Fatal(err)
	}
	created := identityRequest(handler, http.MethodPost, "/api/v1/users", `{"login":"worker","displayName":"Worker","kind":"service","enabled":true,"roleIds":["read-only"],"expectedRevision":1}`, "account-create-1")
	var account operationResponse
	if err := json.Unmarshal(created.Body.Bytes(), &account); err != nil || created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s err=%v", created.Code, created.Body, err)
	}
	stored := func() string {
		t.Helper()
		document, err := readPreferences(coordinator.stateDir, account.Target)
		if err != nil {
			t.Fatal(err)
		}
		return string(document)
	}
	remove := func() *httptest.ResponseRecorder {
		request := rootRequest(http.MethodDelete, "/api/v1/users/"+account.Target)
		request.Body = http.NoBody
		request.Header.Set("Idempotency-Key", "account-delete-1")
		request.Header.Set("If-Match", `"2"`)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}

	if err := writePreferences(coordinator.stateDir, account.Target, []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if response := remove(); response.Code != http.StatusOK || stored() != "{}" {
		t.Fatalf("deleting the account left its preferences: status=%d body=%s stored=%s", response.Code, response.Body, stored())
	}
	// A restore may bring the account back under its ID; a replayed delete answers for the old one and removes nothing.
	if err := writePreferences(coordinator.stateDir, account.Target, []byte(`{"a":2}`)); err != nil {
		t.Fatal(err)
	}
	if response := remove(); response.Code != http.StatusOK || stored() != `{"a":2}` {
		t.Fatalf("a replayed delete removed preferences: status=%d body=%s stored=%s", response.Code, response.Body, stored())
	}
}

// The console's admin password reset (#452) answers root only, refuses a password the policy refuses, creates admin
// on a box with none and resets it after, and its audit records the account, never the password.
func TestAdminPasswordResetIsRootOnly(t *testing.T) {
	identities, audits, _, handler := identityTestServices(t)
	const password = "violet-lemur-console-2026"
	body := `{"newPassword":"` + password + `"}`
	if refused := identityRequest(handler, http.MethodPut, "/api/v1/admin-password", `{"newPassword":"admin-box-2026"}`, "admin-password-policy"); refused.Code != http.StatusBadRequest || !strings.Contains(refused.Body.String(), "PASSWORD_POLICY") {
		t.Fatalf("a password the policy refuses: %d %s", refused.Code, refused.Body)
	}
	created := identityRequest(handler, http.MethodPut, "/api/v1/admin-password", body, "admin-password-1")
	var result operationResponse
	if created.Code != http.StatusOK || json.Unmarshal(created.Body.Bytes(), &result) != nil || result.Target == "" {
		t.Fatalf("create admin: %d %s", created.Code, created.Body)
	}
	admin, err := identities.GetAccount(context.Background(), result.Target)
	if err != nil || admin.Login != identity.AdminLogin {
		t.Fatalf("admin=%+v err=%v", admin, err)
	}
	// A retry of the creation, its answer lost, replays it, though admin now exists.
	if replay := identityRequest(handler, http.MethodPut, "/api/v1/admin-password", body, "admin-password-1"); replay.Code != http.StatusOK || !strings.Contains(replay.Body.String(), admin.ID) {
		t.Fatalf("replay the creation: %d %s", replay.Code, replay.Body)
	}
	if reset := identityRequest(handler, http.MethodPut, "/api/v1/admin-password", `{"newPassword":"violet-lemur-console-2027"}`, "admin-password-2"); reset.Code != http.StatusOK || !strings.Contains(reset.Body.String(), admin.ID) {
		t.Fatalf("reset admin: %d %s", reset.Code, reset.Body)
	}
	request := httptest.NewRequest(http.MethodPut, "/api/v1/admin-password", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "admin-password-3")
	principal := identity.Principal{Account: admin, Actor: authz.Actor{Kind: authz.ActorAccount, ID: admin.ID}, Capabilities: authz.Catalog()}
	request = request.WithContext(withVerifiedPrincipal(request.Context(), principal, "192.0.2.2"))
	refused := httptest.NewRecorder()
	handler.ServeHTTP(refused, request)
	// The route table serves the path to no account; the handler's own check is behind it.
	if refused.Code != http.StatusNotFound && refused.Code != http.StatusForbidden {
		t.Fatalf("an account, even an administrator: %d %s", refused.Code, refused.Body)
	}
	events, err := audits.ListEvents(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range events {
		if e.Result == audit.ResultSuccess {
			actions = append(actions, string(e.Action)+" "+e.Target)
		}
		if raw, _ := json.Marshal(e); strings.Contains(string(raw), "violet-lemur") {
			t.Fatalf("the audit holds the password: %s", raw)
		}
	}
	if want := []string{"account.created " + admin.ID, "password.changed " + admin.ID}; strings.Join(actions, ",") != strings.Join(want, ",") {
		t.Fatalf("audit %q, want %q", actions, want)
	}

	// A service account that took the login admin has no password to give: the console says so.
	ctx := context.Background()
	revision, err := identities.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	alice := "alice"
	if _, revision, err = identities.UpdateAccount(ctx, admin.ID, revision, identity.UpdateAccountInput{Login: &alice}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = identities.CreateAccount(ctx, identity.CreateAccountInput{Login: identity.AdminLogin, Kind: identity.Service, Enabled: true}, revision); err != nil {
		t.Fatal(err)
	}
	if service := identityRequest(handler, http.MethodPut, "/api/v1/admin-password", body, "admin-password-4"); service.Code != http.StatusConflict || !strings.Contains(service.Body.String(), "ADMIN_IS_SERVICE") || !strings.Contains(service.Body.String(), string(identityAdminIsService)) {
		t.Fatalf("a service account named admin: %d %s", service.Code, service.Body)
	}
}

// admin's console password follows its web password (#535): a reset from the console and a change set it, a replay and
// another account's change do not, nor does a change of an account that took the login admin without the
// administrator role; a console that fails to take it does not fail the change.
func TestAdminPasswordFollowsToTheConsole(t *testing.T) {
	ctx := context.Background()
	var hashes []string
	var fail error
	identities, _, _, handler := identityTestServicesWith(t, func(_ context.Context, hash []byte) error {
		hashes = append(hashes, string(hash))
		return fail
	})
	given := func(n int, password, what string) {
		t.Helper()
		if len(hashes) != n || password != "" && !identity.MatchConsoleHash([]byte(hashes[n-1]), []byte(password)) {
			t.Fatalf("%s: console hashes %q", what, hashes)
		}
	}
	reset := identityRequest(handler, http.MethodPut, "/api/v1/admin-password", `{"newPassword":"violet-lemur-console-2026"}`, "console-1")
	var result operationResponse
	if reset.Code != http.StatusOK || json.Unmarshal(reset.Body.Bytes(), &result) != nil {
		t.Fatalf("reset admin: %d %s", reset.Code, reset.Body)
	}
	given(1, "violet-lemur-console-2026", "the reset")
	if replay := identityRequest(handler, http.MethodPut, "/api/v1/admin-password", `{"newPassword":"violet-lemur-console-2026"}`, "console-1"); replay.Code != http.StatusOK {
		t.Fatalf("replay: %d %s", replay.Code, replay.Body)
	}
	given(1, "", "the replay")
	change := func(id, password, key string) {
		t.Helper()
		revision, err := identities.Revision(ctx)
		if err != nil {
			t.Fatal(err)
		}
		body := `{"newPassword":"` + password + `","expectedRevision":` + strconv.FormatInt(revision, 10) + `}`
		if w := identityRequest(handler, http.MethodPut, "/api/v1/users/"+id+"/password", body, key); w.Code != http.StatusOK {
			t.Fatalf("change %s: %d %s", id, w.Code, w.Body)
		}
	}
	fail = errors.New("injected: chpasswd failed")
	change(result.Target, "amber-falcon-river-2026", "console-2")
	given(2, "amber-falcon-river-2026", "a change the console failed to take")
	if ok, err := identities.VerifyPassword(ctx, result.Target, []byte("amber-falcon-river-2026")); err != nil || !ok {
		t.Fatalf("the web password: %t %v", ok, err)
	}
	fail = nil
	revision, err := identities.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	worker, _, err := identities.CreateAccount(ctx, identity.CreateAccountInput{Login: "worker", DisplayName: "Worker", Kind: identity.Human, Enabled: true, RoleIDs: []string{"read-only"}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	change(worker.ID, "other-falcon-river-2027", "console-3")
	given(2, "", "another account's change")
	// admin renamed, and a read-only account given the login: its password never reaches the console.
	alice, admin := "alice", identity.AdminLogin
	if revision, err = identities.Revision(ctx); err != nil {
		t.Fatal(err)
	}
	if _, revision, err = identities.UpdateAccount(ctx, result.Target, revision, identity.UpdateAccountInput{Login: &alice}); err != nil {
		t.Fatal(err)
	}
	// An account with a password cannot take the login, which has no console hash for it (#538); one without can.
	if _, _, err = identities.UpdateAccount(ctx, worker.ID, revision, identity.UpdateAccountInput{Login: &admin}); !errors.Is(err, identity.ErrInvalid) {
		t.Fatalf("an account with a password took the login admin: %v", err)
	}
	spare, revision, err := identities.CreateAccount(ctx, identity.CreateAccountInput{Login: "spare", DisplayName: "Spare", Kind: identity.Human, Enabled: true, RoleIDs: []string{"read-only"}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = identities.UpdateAccount(ctx, spare.ID, revision, identity.UpdateAccountInput{Login: &admin}); err != nil {
		t.Fatal(err)
	}
	change(spare.ID, "taken-login-river-2028", "console-4")
	given(2, "", "an account that took the login admin")
	// Whatever its roles, admin's password is changed by root or admin alone: it becomes the console's (#538).
	if revision, err = identities.Revision(ctx); err != nil {
		t.Fatal(err)
	}
	manager, revision, err := identities.CreateAccount(ctx, identity.CreateAccountInput{Login: "manager", DisplayName: "Manager", Kind: identity.Human, Enabled: true, RoleIDs: []string{"read-only"}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	if revision, err = identities.SetPassword(ctx, manager.ID, revision, []byte("cobalt-falcon-river-2029"), nil); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPut, "/api/v1/users/"+spare.ID+"/password", strings.NewReader(`{"currentPassword":"cobalt-falcon-river-2029","newPassword":"planted-falcon-river-2030","expectedRevision":`+strconv.FormatInt(revision, 10)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "console-planted")
	principal := identity.Principal{Account: manager, Actor: authz.Actor{Kind: authz.ActorAccount, ID: manager.ID}, Capabilities: []authz.Capability{authz.UsersManage}}
	planted := httptest.NewRecorder()
	handler.ServeHTTP(planted, request.WithContext(withVerifiedPrincipal(request.Context(), principal, "192.0.2.2")))
	if planted.Code != http.StatusForbidden {
		t.Fatalf("a users manager changed admin's password: %d %s", planted.Code, planted.Body)
	}
	// Given back the administrator role, admin's password is the console's again.
	body := `{"enabled":true,"roleIds":["administrator"],"expectedRevision":` + strconv.FormatInt(revision, 10) + `}`
	if w := identityRequest(handler, http.MethodPatch, "/api/v1/users/"+spare.ID, body, "console-5"); w.Code != http.StatusOK {
		t.Fatalf("give admin the administrator role: %d %s", w.Code, w.Body)
	}
	given(3, "taken-login-river-2028", "admin given back the administrator role")
}

// An identity operation's stored request hash is keyed by limiter_key, which identity.db also holds: over a password it
// would let anyone who reads the file test candidates at SHA-256 speed (#511). The hash is over the body without its
// passwords, so a retry with the same key and another password gets the same hash and replays the first result.
func TestIdentityRequestHashLeavesOutPasswords(t *testing.T) {
	identities, _, _, handler := identityTestServices(t)
	ctx := context.Background()
	if _, _, err := identities.BootstrapAdmin(ctx, "rootadmin", "Root", []byte("unique-admin-password-41")); err != nil {
		t.Fatal(err)
	}
	created := identityRequest(handler, http.MethodPost, "/api/v1/users", `{"login":"operator","displayName":"Operator","kind":"human","enabled":true,"roleIds":["read-only"],"expectedRevision":1}`, "hash-user")
	var account operationResponse
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &account) != nil {
		t.Fatalf("create user: %d %s", created.Code, created.Body)
	}
	revision, err := identities.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := strconv.FormatInt(revision, 10)
	path := "/api/v1/users/" + account.Target + "/password"
	for _, c := range []struct{ path, key, first, second, rest string }{
		{path, "hash-password", `{"newPassword":"amber-falcon-river-2026","expectedRevision":` + rev + `}`, `{"expectedRevision":` + rev + `,"newPassword":"other-falcon-river-2027"}`, `{"expectedRevision":` + rev + `}`},
		{"/api/v1/admin-password", "hash-admin-password", `{"newPassword":"violet-lemur-console-2026"}`, `{"newPassword":"violet-lemur-console-2027"}`, `{}`},
	} {
		if first := identityRequest(handler, http.MethodPut, c.path, c.first, c.key); first.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.path, first.Code, first.Body)
		}
		if retry := identityRequest(handler, http.MethodPut, c.path, c.second, c.key); retry.Code != http.StatusOK {
			t.Fatalf("%s retry with another password: %d %s", c.path, retry.Code, retry.Body)
		}
		record, found, err := identities.LookupOperation(ctx, c.key)
		if err != nil || !found {
			t.Fatalf("%s: found=%t err=%v", c.path, found, err)
		}
		want, err := identities.HashRequest(ctx, []byte(http.MethodPut+"\n"+c.path+"\n\n"+c.rest))
		if err != nil {
			t.Fatal(err)
		}
		if record.RequestHash != want {
			t.Fatalf("%s: request hash %s, want the hash of the body without its password %s", c.path, record.RequestHash, want)
		}
	}
	// The retry replayed the change: the first password holds, not the retry's.
	first, err := identities.VerifyPassword(ctx, account.Target, []byte("amber-falcon-river-2026"))
	if err != nil || !first {
		t.Fatalf("first password valid=%t err=%v", first, err)
	}
	if second, err := identities.VerifyPassword(ctx, account.Target, []byte("other-falcon-river-2027")); err != nil || second {
		t.Fatalf("the retry's password valid=%t err=%v", second, err)
	}

	// An account changing its own password sends its current one too, which the hash leaves out as well.
	operator, err := identities.GetAccount(ctx, account.Target)
	if err != nil {
		t.Fatal(err)
	}
	if revision, err = identities.Revision(ctx); err != nil {
		t.Fatal(err)
	}
	rev = strconv.FormatInt(revision, 10)
	request := httptest.NewRequest(http.MethodPut, path, strings.NewReader(`{"currentPassword":"amber-falcon-river-2026","newPassword":"amber-falcon-river-2028","expectedRevision":`+rev+`}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "hash-own-password")
	principal := identity.Principal{Account: operator, Actor: authz.Actor{Kind: authz.ActorAccount, ID: operator.ID}}
	request = request.WithContext(withVerifiedPrincipal(request.Context(), principal, "192.0.2.2"))
	own := httptest.NewRecorder()
	handler.ServeHTTP(own, request)
	if own.Code != http.StatusOK {
		t.Fatalf("own password change: %d %s", own.Code, own.Body)
	}
	record, found, err := identities.LookupOperation(ctx, "hash-own-password")
	if err != nil || !found {
		t.Fatalf("own change found=%t err=%v", found, err)
	}
	want, err := identities.HashRequest(ctx, []byte(http.MethodPut+"\n"+path+"\n\n"+`{"expectedRevision":`+rev+`}`))
	if err != nil || record.RequestHash != want {
		t.Fatalf("own change request hash %s, want the hash of the body without its passwords %s (err=%v)", record.RequestHash, want, err)
	}
}

// A roles-only update changes the roles and is audited once, against the account (#639).
func TestRolesOnlyUpdateIsAuditedAgainstTheAccount(t *testing.T) {
	identities, audits, _, handler := identityTestServices(t)
	ctx := context.Background()
	_, revision, err := identities.BootstrapAdmin(ctx, "rootadmin", "Root", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	worker, revision, err := identities.CreateAccount(ctx, identity.CreateAccountInput{Login: "worker", Kind: identity.Service, Enabled: true, RoleIDs: []string{authz.ReadOnlyRoleID}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"roleIds":["administrator"],"expectedRevision":` + strconv.FormatInt(revision, 10) + `}`
	if w := identityRequest(handler, http.MethodPatch, "/api/v1/users/"+worker.ID, body, "roles-only"); w.Code != http.StatusOK {
		t.Fatalf("roles-only update: %d %s", w.Code, w.Body)
	}
	if worker, err = identities.GetAccount(ctx, worker.ID); err != nil || !slices.Equal(worker.RoleIDs, []string{authz.AdministratorRoleID}) {
		t.Fatalf("roles after the update = %v, %v", worker.RoleIDs, err)
	}
	events, err := audits.ListEvents(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	recorded := 0
	for _, event := range events {
		if event.OperationID == "roles-only" && event.Result == audit.ResultSuccess {
			recorded++
			if event.Action != audit.ActionAccountUpdated || event.Target != worker.ID {
				t.Fatalf("audited as %s of %q", event.Action, event.Target)
			}
		}
	}
	if recorded != 1 {
		t.Fatalf("%d successes recorded, want 1", recorded)
	}
}

// A token scoped to every capability stands in for a password (authorizeAdministrator), so a session gives its own
// account's password to create one, whoever it is for (#642). Root, a token and a narrower scope need none.
func TestTokenThatReplacesAPasswordNeedsIt(t *testing.T) {
	identities, audits, coordinator, _ := identityTestServices(t)
	ctx := context.Background()
	configuration, err := config.Open(ctx, coordinator.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { configuration.Close() })
	handler := newIdentityAPI(identities, configuration, coordinator, nil, nil)
	const password = "unique-admin-password-41"
	admin, revision, err := identities.BootstrapAdmin(ctx, "rootadmin", "Root", []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	other, revision, err := identities.CreateAccount(ctx, identity.CreateAccountInput{Login: "other", Kind: identity.Human, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	const otherPassword = "amber-falcon-river-2026"
	if _, err = identities.SetPassword(ctx, other.ID, revision, []byte(otherPassword), nil); err != nil {
		t.Fatal(err)
	}
	all := authz.Catalog()
	session := &requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: admin.ID}, AccountID: admin.ID, Source: "192.0.2.2", RoleIDs: admin.RoleIDs, Capabilities: all}
	create := func(actor *requestActor, accountID string, scope []authz.Capability, password, key string) *httptest.ResponseRecorder {
		t.Helper()
		fields := map[string]any{"accountId": accountID, "name": "automation", "scope": scope}
		if password != "" {
			fields["password"] = password
		}
		body, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/tokens", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, asActor(r, actor))
		return w
	}
	tokenActor := func(scope []authz.Capability, key string) *requestActor {
		t.Helper()
		w := create(nil, admin.ID, scope, "", key)
		var issued tokenIssueResponse
		if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &issued) != nil {
			t.Fatalf("root's token: %d %s", w.Code, w.Body)
		}
		return &requestActor{Actor: authz.Actor{Kind: authz.ActorToken, ID: issued.Selector}, AccountID: admin.ID, Source: "192.0.2.2", RoleIDs: admin.RoleIDs, TokenScope: scope, Capabilities: scope}
	}
	// A session that cannot issue the scope is refused as the store refuses it, whatever its password.
	narrowSession := *session
	narrowSession.Capabilities = all[1:]
	fullToken, narrowToken := tokenActor(all, "root-full"), tokenActor(all[1:], "root-narrow")
	reversed := slices.Clone(all)
	slices.Reverse(reversed)
	for _, tc := range []struct {
		name, account string
		actor         *requestActor
		scope         []authz.Capability
		password      string
		want          int
		code          string
	}{
		{"own, no password", admin.ID, session, all, "", http.StatusForbidden, "FORBIDDEN"},
		{"own, scope in another order", admin.ID, session, reversed, "", http.StatusForbidden, "FORBIDDEN"},
		{"own, wrong password", admin.ID, session, all, "not the password", http.StatusForbidden, "PASSWORD_INCORRECT"},
		{"own, password", admin.ID, session, all, password, http.StatusCreated, ""},
		{"another's, no password", other.ID, session, all, "", http.StatusForbidden, "FORBIDDEN"},
		{"another's, with that account's password", other.ID, session, all, otherPassword, http.StatusForbidden, "PASSWORD_INCORRECT"},
		{"another's, password", other.ID, session, all, password, http.StatusCreated, ""},
		{"session without every capability, no password", admin.ID, &narrowSession, all, "", http.StatusForbidden, string(identityForbidden)},
		{"session without every capability, wrong password", admin.ID, &narrowSession, all, "not the password", http.StatusForbidden, string(identityForbidden)},
		{"narrower, no password", admin.ID, session, all[1:], "", http.StatusCreated, ""},
		{"token with every capability", admin.ID, fullToken, all, "", http.StatusCreated, ""},
		{"narrower token", admin.ID, narrowToken, all, "", http.StatusForbidden, "FORBIDDEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := strings.ReplaceAll(strings.ReplaceAll(tc.name, " ", "-"), ",", "")
			key = strings.ReplaceAll(key, "'", "")
			w := create(tc.actor, tc.account, tc.scope, tc.password, key)
			if w.Code != tc.want || !strings.Contains(w.Body.String(), tc.code) {
				t.Fatalf("%d %s, want %d %s", w.Code, w.Body, tc.want, tc.code)
			}
			_, found, err := identities.LookupOperation(ctx, key)
			if err != nil || found != (tc.want == http.StatusCreated) {
				t.Fatalf("operation recorded = %t, %v", found, err)
			}
		})
	}

	// The stored request hash leaves the password out (#511), and nothing recorded carries it.
	body, err := json.Marshal(map[string]any{"accountId": admin.ID, "name": "automation", "scope": all})
	if err != nil {
		t.Fatal(err)
	}
	want, err := identities.HashRequest(ctx, append([]byte("POST\n/api/v1/tokens\n\n"), body...))
	if err != nil {
		t.Fatal(err)
	}
	if record, found, err := identities.LookupOperation(ctx, "own-password"); err != nil || !found || record.RequestHash != want {
		t.Fatalf("request hash %s, found %t, %v; want the hash without the password %s", record.RequestHash, found, err, want)
	}
	events, err := audits.ListEvents(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if recorded, err := json.Marshal(events); err != nil || strings.Contains(string(recorded), password) {
		t.Fatalf("the audit log carries the password (%v)", err)
	}
	// A retry gives the password again, and replays without the secret.
	if w := create(session, admin.ID, all, "", "own-password"); w.Code != http.StatusForbidden {
		t.Fatalf("a retry without the password: %d %s", w.Code, w.Body)
	}
	if w := create(session, admin.ID, all, password, "own-password"); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"secret"`) {
		t.Fatalf("a retry: %d %s", w.Code, w.Body)
	}
}
