package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
)

var providerPerson = ProviderSignIn{
	External:          ExternalIdentity{Issuer: "https://auth.example.net/andaru/", Subject: "auth0|5f7c"},
	PreferredUsername: "Alice", Name: "Alice Example", RoleIDs: []string{authz.AdministratorRoleID},
}

// providerStore is a store with the local administrator admin and provider administrator alice.
func providerStore(t *testing.T) (s *store, admin, alice Account) {
	t.Helper()
	s, _ = openTestStore(t)
	admin, _, err := s.BootstrapAdmin(t.Context(), AdminLogin, "Administrator", []byte("unique-falcon-river-41"))
	if err != nil {
		t.Fatal(err)
	}
	if alice, err = s.SyncProviderAccount(t.Context(), providerPerson); err != nil {
		t.Fatal(err)
	}
	return s, admin, alice
}

func revisionOf(t *testing.T, s *store) int64 {
	t.Helper()
	revision, err := s.Revision(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return revision
}

// Each row of the roles table in the OIDC design, section 4.
func TestSyncProviderAccountReplacesRoles(t *testing.T) {
	ctx := t.Context()
	s, _, alice := providerStore(t)
	if alice.Login != "alice" || alice.DisplayName != "Alice Example" || alice.Kind != Human || !alice.Enabled || alice.External == nil || *alice.External != providerPerson.External {
		t.Fatalf("created %+v", alice)
	}
	signIn := func() {
		t.Helper()
		account, err := readEpoch(ctx, s.db, "account_epoch:"+alice.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.createSession(ctx, alice.ID, "", account, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	sessions := func() (count int) {
		t.Helper()
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM sessions WHERE account_id=?", alice.ID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	with := func(roles ...string) ProviderSignIn {
		in := providerPerson
		// The provider renaming the person changes neither the account nor who it is.
		in.PreferredUsername, in.Name, in.RoleIDs = "renamed", "Renamed", roles
		return in
	}
	signIn()
	for _, tc := range []struct {
		name     string
		roles    []string
		changes  int64
		sessions int
	}{
		{"unchanged", []string{authz.AdministratorRoleID}, 0, 1},
		{"changed", []string{authz.ReadOnlyRoleID}, 1, 0},
		{"none left", nil, 1, 0},
		{"still none", nil, 0, 0},
		{"mapped again", []string{authz.ReadOnlyRoleID, authz.AdministratorRoleID}, 1, 0},
	} {
		before := revisionOf(t, s)
		got, err := s.SyncProviderAccount(ctx, with(tc.roles...))
		slices.Sort(tc.roles)
		if err != nil || got.ID != alice.ID || got.Login != "alice" || got.DisplayName != "Alice Example" || !slices.Equal(got.RoleIDs, tc.roles) {
			t.Fatalf("%s: %+v, %v", tc.name, got, err)
		}
		if stored, err := s.AccountByExternal(ctx, providerPerson.External); err != nil || !slices.Equal(stored.RoleIDs, tc.roles) {
			t.Fatalf("%s: stored %+v, %v", tc.name, stored, err)
		}
		if moved := revisionOf(t, s) - before; moved != tc.changes || sessions() != tc.sessions {
			t.Fatalf("%s: revision moved %d, %d sessions", tc.name, moved, sessions())
		}
	}

	// A disabled account is refused and keeps its roles; enabled again, it signs in as before.
	if err := s.DisableAccount(ctx, alice.ID, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	before := revisionOf(t, s)
	if got, err := s.SyncProviderAccount(ctx, with(authz.ReadOnlyRoleID)); !errors.Is(err, ErrUnauthorized) || got.ID != alice.ID || got.Enabled || len(got.RoleIDs) != 2 {
		t.Fatalf("disabled: %+v, %v", got, err)
	}
	// No group maps and no account: nothing is created.
	stranger := with()
	stranger.External.Subject = "stranger"
	if got, err := s.SyncProviderAccount(ctx, stranger); !errors.Is(err, ErrUnauthorized) || got.ID != "" {
		t.Fatalf("stranger: %+v, %v", got, err)
	}
	if _, err := s.AccountByExternal(ctx, stranger.External); !errors.Is(err, ErrNotFound) || revisionOf(t, s) != before {
		t.Fatalf("a refused sign-in wrote: %v", err)
	}

	// The same subject of another issuer is another person, as is a subject in another case.
	// The longest issuer and subject are accepted.
	for _, external := range []ExternalIdentity{{"https://other.example.net", providerPerson.External.Subject}, {providerPerson.External.Issuer, "AUTH0|5F7C"},
		{strings.Repeat("a", 512), strings.Repeat("a", 255)}} {
		in := with(authz.ReadOnlyRoleID)
		in.External = external
		if got, err := s.SyncProviderAccount(ctx, in); err != nil || got.ID == alice.ID {
			t.Fatalf("%+v: %+v, %v", external, got, err)
		}
	}
	for _, external := range []ExternalIdentity{{}, {"https://auth.example.net", ""}, {"", "x"}, {"https://auth.example.net", "a\nb"}, {"https://auth.example.net", "é"},
		{"https://auth.example.net", strings.Repeat("a", 256)}, {strings.Repeat("a", 513), "x"},
		{"https://auth.example.net/\n", "x"}, {"https://auth.example.net/é", "x"}} {
		in := with(authz.ReadOnlyRoleID)
		in.External = external
		if _, err := s.SyncProviderAccount(ctx, in); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%+v: %v", external, err)
		}
	}
}

func TestProviderAccountLogins(t *testing.T) {
	ctx := t.Context()
	s, admin, alice := providerStore(t)
	long := strings.Repeat("a", 64)
	// The fallback is oidc- and the start of sha256(issuer \0 subject).
	issuer := "https://auth.example.net"
	for _, tc := range []struct{ subject, preferred, name, login, display string }{
		{"1", "ALICE", "", "alice-2", "alice-2"},
		{"2", "alice", "A", "alice-3", "A"},
		{"3", "Admin", "Administrator", "admin-2", "Administrator"},
		{"4", long, "", long, long},
		{"5", long, "", long[:62] + "-2", long[:62] + "-2"},
		{"6", "", strings.Repeat("é", 128), "oidc-87e1b6ff90e7", strings.Repeat("é", 128)},
		{"7", "bob@example.net", strings.Repeat("é", 129), "oidc-cc3a0d3ead46", "oidc-cc3a0d3ead46"},
		{"8", "nul", "a\x00b", "nul", "nul"},
		{"9", "utf", "a\xffb", "utf", "utf"},
	} {
		got, err := s.SyncProviderAccount(ctx, ProviderSignIn{External: ExternalIdentity{issuer, tc.subject}, PreferredUsername: tc.preferred, Name: tc.name, RoleIDs: []string{authz.ReadOnlyRoleID}})
		if err != nil || got.Login != tc.login || got.DisplayName != tc.display {
			t.Errorf("%s: login %q, display name %q, %v; want %q, %q", tc.subject, got.Login, got.DisplayName, err, tc.login, tc.display)
		}
	}
	// A taken fallback gets a number too.
	if _, _, err := s.CreateAccount(ctx, CreateAccountInput{Login: "oidc-d77467bf6bd3", Kind: Service}, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	got, err := s.SyncProviderAccount(ctx, ProviderSignIn{External: ExternalIdentity{issuer, "10"}, RoleIDs: []string{authz.ReadOnlyRoleID}})
	if err != nil || got.Login != "oidc-d77467bf6bd3-2" {
		t.Errorf("taken fallback: %q, %v", got.Login, err)
	}

	// admin is reserved even when no account holds it.
	other, _, err := s.CreateAccount(ctx, CreateAccountInput{Login: "local", Kind: Human, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}}, revisionOf(t, s))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetPassword(ctx, other.ID, revisionOf(t, s), []byte("other-falcon-river-41"), nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{admin.ID, alice.ID} {
		if err = s.DeleteAccount(ctx, id, revisionOf(t, s)); err != nil {
			t.Fatal(err)
		}
	}
	got, err = s.SyncProviderAccount(ctx, ProviderSignIn{External: ExternalIdentity{issuer, "11"}, PreferredUsername: AdminLogin, RoleIDs: []string{authz.ReadOnlyRoleID}})
	if err != nil || got.Login != "admin-3" {
		t.Errorf("admin with none: %q, %v", got.Login, err)
	}
	// A deleted person who comes back gets a new account.
	if got, err = s.SyncProviderAccount(ctx, providerPerson); err != nil || got.ID == alice.ID || got.Login != "alice" {
		t.Errorf("came back: %+v, %v", got, err)
	}
}

func TestProviderAccountRefusesEditsPasswordsAndTokens(t *testing.T) {
	ctx := t.Context()
	s, admin, alice := providerStore(t)
	revision := revisionOf(t, s)
	login, name, service := "bob", "Bob", Service
	roles, none := []string{authz.ReadOnlyRoleID}, []string{}
	for label, input := range map[string]UpdateAccountInput{
		"login": {Login: &login}, "display name": {DisplayName: &name}, "kind": {Kind: &service}, "roles": {RoleIDs: &roles}, "no roles": {RoleIDs: &none},
	} {
		if _, _, err := s.UpdateAccount(ctx, alice.ID, revision, input); !errors.Is(err, ErrProviderAccount) {
			t.Errorf("%s: %v", label, err)
		}
	}
	if _, err := s.SetPassword(ctx, alice.ID, revision, []byte("unique-otter-river-41"), nil); !errors.Is(err, ErrProviderAccount) {
		t.Errorf("password: %v", err)
	}
	all := authz.Catalog()
	for label, actor := range map[string]authz.Actor{
		"own": {Kind: authz.ActorAccount, ID: alice.ID}, "administrator": {Kind: authz.ActorAccount, ID: admin.ID}, "root": {Kind: authz.ActorSystem, ID: "root"},
	} {
		if _, err := s.IssueToken(ctx, actor, all, all, TokenIssue{AccountID: alice.ID, Name: "ci", Scope: []authz.Capability{authz.StatusRead}}); !errors.Is(err, ErrProviderToken) {
			t.Errorf("%s token: %v", label, err)
		}
	}
	if ok, err := s.VerifyPassword(ctx, alice.ID, []byte("unique-falcon-river-41")); err != nil || ok {
		t.Errorf("a provider account verified a password: %t, %v", ok, err)
	}
	if _, err := s.AuthenticatePassword(ctx, "alice", "unique-falcon-river-41", "192.0.2.1", 0); !errors.Is(err, ErrAuthentication) {
		t.Errorf("a provider account signed in with a password: %v", err)
	}
	if got, err := s.GetAccount(ctx, alice.ID); err != nil || revisionOf(t, s) != revision || got.Login != "alice" {
		t.Fatalf("a refusal changed the store: %+v, %v", got, err)
	}

	// It can be disabled and enabled, also by a form that sends every field as it is.
	for _, enabled := range []bool{false, true} {
		got, _, err := s.UpdateAccount(ctx, alice.ID, revisionOf(t, s), UpdateAccountInput{Login: &alice.Login, DisplayName: &alice.DisplayName, Kind: &alice.Kind, RoleIDs: &alice.RoleIDs, Enabled: &enabled})
		if err != nil || got.Enabled != enabled {
			t.Fatalf("enabled=%t: %+v, %v", enabled, got, err)
		}
	}
	page, err := s.ListAccounts(ctx, "", 10)
	if err != nil || len(page.Items) != 2 || page.Items[0].External != nil || page.Items[1].External == nil || *page.Items[1].External != providerPerson.External {
		t.Fatalf("listed %+v, %v", page.Items, err)
	}
	// A service account still gets tokens.
	worker, _, err := s.CreateAccount(ctx, CreateAccountInput{Login: "worker", Kind: Service, Enabled: true, RoleIDs: roles}, revisionOf(t, s))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.IssueToken(ctx, authz.Actor{Kind: authz.ActorAccount, ID: alice.ID}, all, all, TokenIssue{AccountID: worker.ID, Name: "ci", Scope: []authz.Capability{authz.StatusRead}}); err != nil {
		t.Fatal(err)
	}
}

// The check of the whole store holds what the refusals above should never let through.
func TestProviderAccountInvariant(t *testing.T) {
	s, admin, alice := providerStore(t)
	for label, breakage := range map[string]string{
		"service":  "UPDATE accounts SET kind='service' WHERE id=?",
		"admin":    "UPDATE accounts SET login=CASE WHEN id=? THEN 'admin' ELSE 'other' END",
		"password": "INSERT INTO password_credentials SELECT ?,salt,hash,algorithm_version,memory_kib,time_cost,parallelism,updated_at FROM password_credentials",
		"token":    "INSERT INTO api_tokens(selector,account_id,secret_hash,name,scopes,created_at,revoke_on_password_change,password_epoch,revision) VALUES(zeroblob(16),?,zeroblob(32),'ci','',0,0,0,0)",
	} {
		t.Run(label, func(t *testing.T) {
			tx, err := s.beginMutation(t.Context(), revisionOf(t, s))
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if label == "admin" { // the login is unique
				if _, err = tx.ExecContext(t.Context(), "UPDATE accounts SET login='former' WHERE id=?", admin.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = tx.ExecContext(t.Context(), breakage, alice.ID); err != nil {
				t.Fatal(err)
			}
			if _, err = s.finishMutation(t.Context(), tx); !errors.Is(err, ErrInvalid) {
				t.Fatalf("committed: %v", err)
			}
		})
	}
	// Creation ends in it too.
	tx, err := s.beginMutation(t.Context(), revisionOf(t, s))
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	robot := Account{Login: "robot", Kind: Service, External: &ExternalIdentity{"https://auth.example.net", "robot"}}
	if _, _, err = s.createAccount(t.Context(), tx, robot); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a service provider account created: %v", err)
	}
}

// A provider administrator is not the local one that must remain (section 6).
func TestProviderAdministratorIsNotTheLastAdministrator(t *testing.T) {
	ctx := t.Context()
	s, admin, _ := providerStore(t)
	revision := revisionOf(t, s)
	readOnly := []string{authz.ReadOnlyRoleID}
	if err := s.DisableAccount(ctx, admin.ID, revision); !errors.Is(err, ErrInvariant) {
		t.Errorf("disabled: %v", err)
	}
	if _, _, err := s.UpdateAccount(ctx, admin.ID, revision, UpdateAccountInput{RoleIDs: &readOnly}); !errors.Is(err, ErrInvariant) {
		t.Errorf("demoted: %v", err)
	}
	if err := s.DeleteAccount(ctx, admin.ID, revision); !errors.Is(err, ErrInvariant) {
		t.Errorf("deleted: %v", err)
	}
}

func restoreInto(s *store, docs RestoreDocuments, root *RootAdministrator) error {
	ctx := context.Background()
	revision, err := s.Revision(ctx)
	if err != nil {
		return err
	}
	prepared, err := s.PrepareRestore(ctx, revision, docs, root)
	if err != nil {
		return err
	}
	defer prepared.Close()
	_, err = prepared.Publish(ctx)
	return err
}

func TestProviderAccountsInBackups(t *testing.T) {
	ctx := t.Context()
	source, admin, alice := providerStore(t)
	docs, err := source.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(docs.Users, []byte(`"external":{"issuer":"https://auth.example.net/andaru/","subject":"auth0|5f7c"}`)) || bytes.Count(docs.Users, []byte(`"external"`)) != 1 {
		t.Fatalf("users.json: %s", docs.Users)
	}
	full := RestoreDocuments{Users: docs.Users, UserCredentials: docs.UserCredentials}

	// A full restore brings the account back with its ID, identity and roles.
	target, _ := openTestStore(t)
	if _, _, err = target.BootstrapAdmin(ctx, AdminLogin, "", []byte("target-falcon-river-41")); err != nil {
		t.Fatal(err)
	}
	if err = restoreInto(target, full, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := target.AccountByExternal(ctx, providerPerson.External); err != nil || got.ID != alice.ID || !slices.Equal(got.RoleIDs, alice.RoleIDs) {
		t.Fatalf("restored %+v, %v", got, err)
	}

	// The users alone bring no password, so root names an administrator to give one: a local account only.
	usersOnly := RestoreDocuments{Users: docs.Users}
	preview, err := target.PreviewRestore(ctx, usersOnly)
	if err != nil || !preview.RequiresRootAdministrator || len(preview.RecoveryAdministrators) != 1 || preview.RecoveryAdministrators[0].ID != admin.ID {
		t.Fatalf("recovery administrators %+v, %v", preview.RecoveryAdministrators, err)
	}
	password := []byte("recovery-falcon-river-41")
	if err = restoreInto(target, usersOnly, &RootAdministrator{AccountID: alice.ID, Password: password}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a provider account as the recovery administrator: %v", err)
	}
	if _, err = target.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, nil, nil, TokenIssue{AccountID: admin.ID, Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	if err = restoreInto(target, usersOnly, &RootAdministrator{AccountID: admin.ID, Password: password}); err != nil {
		t.Fatal(err)
	}
	if tokens, err := target.ListTokens(ctx, admin.ID); err != nil || len(tokens) != 0 {
		t.Fatalf("a restore of the users alone left %d tokens, %v", len(tokens), err)
	}

	// What a document may not say of a provider account.
	users := func(edit func(admin, alice *backupAccount)) json.RawMessage {
		t.Helper()
		var document usersBackupDocument
		if err := json.Unmarshal(docs.Users, &document); err != nil {
			t.Fatal(err)
		}
		find := func(id string) *backupAccount {
			return &document.Accounts[slices.IndexFunc(document.Accounts, func(a backupAccount) bool { return a.ID == id })]
		}
		edit(find(admin.ID), find(alice.ID))
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, raw := range map[string]json.RawMessage{
		"service":       users(func(_, a *backupAccount) { a.Kind = Service }),
		"admin":         users(func(l, a *backupAccount) { l.Login, a.Login = "former", AdminLogin }),
		"no subject":    users(func(_, a *backupAccount) { a.External.Subject = "" }),
		"control":       users(func(_, a *backupAccount) { a.External.Subject = "a\nb" }),
		"issuer length": users(func(_, a *backupAccount) { a.External.Issuer = strings.Repeat("a", 513) }),
		"duplicate":     users(func(l, a *backupAccount) { l.Login, l.External = "former", a.External }),
		"null":          bytes.Replace(docs.Users, []byte(`"updatedAt"`), []byte(`"external":null,"updatedAt"`), 1),
	} {
		if err := ValidateBackupDocuments(RestoreDocuments{Users: raw}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	withPassword := func(id string) json.RawMessage {
		t.Helper()
		var document credentialsBackupDocument
		if err := json.Unmarshal(docs.UserCredentials, &document); err != nil {
			t.Fatal(err)
		}
		document.Passwords[0].AccountID, document.Passwords[0].ConsoleHash = id, nil // only admin's has one
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	withToken := func(id string) json.RawMessage {
		t.Helper()
		var document credentialsBackupDocument
		if err := json.Unmarshal(docs.UserCredentials, &document); err != nil {
			t.Fatal(err)
		}
		document.Tokens = []backupToken{{Selector: bytes.Repeat([]byte{1}, tokenSelectorBytes), AccountID: id, SecretHash: bytes.Repeat([]byte{2}, 32), Name: "ci", Scopes: []authz.Capability{}}}
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	revision := revisionOf(t, target)
	for name, credentials := range map[string]json.RawMessage{"password": withPassword(alice.ID), "token": withToken(alice.ID)} {
		for scope, in := range map[string]RestoreDocuments{"both": {Users: docs.Users, UserCredentials: credentials}, "credentials alone": {UserCredentials: credentials}} {
			if _, err := target.PreviewRestore(ctx, in); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s, %s: previewed: %v", name, scope, err)
			}
			if err := restoreInto(target, in, nil); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s, %s: %v", name, scope, err)
			}
		}
	}
	if revisionOf(t, target) != revision {
		t.Fatal("a refused restore changed the store")
	}
	if err = restoreInto(target, RestoreDocuments{Users: docs.Users, UserCredentials: withToken(admin.ID)}, nil); err != nil {
		t.Fatalf("a local account's token: %v", err)
	}

	// The preview names an account whose identity alone changes.
	moved := users(func(_, a *backupAccount) { a.External.Subject = "other" })
	preview, err = target.PreviewRestore(ctx, RestoreDocuments{Users: moved, UserCredentials: withToken(admin.ID)})
	if err != nil || preview.UserChanges != (RestoreCounts{Updated: 1}) || len(preview.Accounts) != 1 || !slices.Equal(preview.Accounts[0].Fields, []string{"external"}) {
		t.Fatalf("preview %+v, %v", preview, err)
	}
	// One whose roles alone change keeps its identity.
	demoted := users(func(_, a *backupAccount) { a.RoleIDs = []string{authz.ReadOnlyRoleID} })
	preview, err = target.PreviewRestore(ctx, RestoreDocuments{Users: demoted, UserCredentials: withToken(admin.ID)})
	if err != nil || len(preview.Accounts) != 1 || !slices.Equal(preview.Accounts[0].Fields, []string{"roleIds"}) {
		t.Fatalf("preview of changed roles %+v, %v", preview, err)
	}
}

// An import keeps this node's tokens, so one that makes their account a provider account is refused.
func TestProviderAccountsInSync(t *testing.T) {
	ctx := t.Context()
	s, _, alice := providerStore(t)
	local, _, err := s.CreateAccount(ctx, CreateAccountInput{Login: "local", Kind: Human, Enabled: true, RoleIDs: []string{}}, revisionOf(t, s))
	if err != nil {
		t.Fatal(err)
	}
	synced := func() (RestoreDocuments, BackupDocuments) {
		t.Helper()
		docs, err := s.ExportBackup(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		out, err := SyncDocuments(docs)
		if err != nil {
			t.Fatal(err)
		}
		return out, docs
	}
	repository, _ := synced()
	if !bytes.Contains(repository.Users, []byte(providerPerson.External.Subject)) {
		t.Fatalf("the repository lost the identity: %s", repository.Users)
	}
	var document syncUsersDocument
	if err = json.Unmarshal(repository.Users, &document); err != nil {
		t.Fatal(err)
	}
	for i := range document.Accounts {
		if document.Accounts[i].ID == local.ID {
			document.Accounts[i].External = &ExternalIdentity{"https://auth.example.net", "local"}
		}
	}
	if repository.Users, err = json.Marshal(document); err != nil {
		t.Fatal(err)
	}
	accept := func() error {
		t.Helper()
		_, current := synced()
		docs, err := FromSyncDocuments(repository, current)
		if err != nil {
			t.Fatal(err)
		}
		validated := ValidateBackupDocuments(docs)
		if restored := restoreInto(s, docs, nil); !errors.Is(restored, validated) {
			t.Fatalf("validated %v, restored %v", validated, restored)
		}
		return validated
	}
	if _, err = s.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, nil, nil, TokenIssue{AccountID: local.ID, Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	if err = accept(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a kept token on a provider account: %v", err)
	}
	if got, err := s.GetAccount(ctx, local.ID); err != nil || got.External != nil {
		t.Fatalf("the refused import changed the account: %+v, %v", got, err)
	}
	if _, err = s.db.ExecContext(ctx, "DELETE FROM api_tokens"); err != nil {
		t.Fatal(err)
	}
	if err = accept(); err != nil {
		t.Fatal(err)
	}
	for id, subject := range map[string]string{local.ID: "local", alice.ID: providerPerson.External.Subject} {
		if got, err := s.GetAccount(ctx, id); err != nil || got.External == nil || got.External.Subject != subject {
			t.Fatalf("imported %+v, %v", got, err)
		}
	}
}

// RetainProviderRoles only takes roles away, ends the sessions of the account it changes, and reaches a disabled one.
func TestRetainProviderRoles(t *testing.T) {
	ctx := t.Context()
	s, admin, alice := providerStore(t)
	both := providerPerson
	both.RoleIDs = []string{authz.AdministratorRoleID, authz.ReadOnlyRoleID}
	if _, err := s.SyncProviderAccount(ctx, both); err != nil {
		t.Fatal(err)
	}
	epoch, err := readEpoch(ctx, s.db, "account_epoch:"+alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.createSession(ctx, alice.ID, "", epoch, 0, 0); err != nil {
		t.Fatal(err)
	}
	check := func(name string, keep, want []string, moved int64, sessions int) {
		t.Helper()
		before := revisionOf(t, s)
		if err := s.RetainProviderRoles(ctx, alice.ID, keep); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := s.GetAccount(ctx, alice.ID)
		if err != nil || !slices.Equal(got.RoleIDs, want) || revisionOf(t, s)-before != moved {
			t.Fatalf("%s: roles %v, revision moved %d, %v", name, got.RoleIDs, revisionOf(t, s)-before, err)
		}
		var count int
		if err = s.db.QueryRowContext(ctx, "SELECT count(*) FROM sessions WHERE account_id=?", alice.ID).Scan(&count); err != nil || count != sessions {
			t.Fatalf("%s: %d sessions, %v", name, count, err)
		}
	}
	check("all kept", []string{authz.ReadOnlyRoleID, authz.AdministratorRoleID, "rol_other"}, both.RoleIDs, 0, 1)
	check("one taken", []string{authz.ReadOnlyRoleID}, []string{authz.ReadOnlyRoleID}, 1, 0)
	check("never added", []string{authz.ReadOnlyRoleID, authz.AdministratorRoleID}, []string{authz.ReadOnlyRoleID}, 0, 0)
	if err = s.DisableAccount(ctx, alice.ID, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	check("disabled", nil, nil, 1, 0)
	if err = s.RetainProviderRoles(ctx, admin.ID, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a local account: %v", err)
	}
}
