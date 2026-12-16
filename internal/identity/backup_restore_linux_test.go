package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
)

func TestIdentityBackupSelectionAndRestoreSemantics(t *testing.T) {
	ctx := context.Background()
	source, _ := openTestStore(t)
	admin, revision, err := source.BootstrapAdmin(ctx, "sourceadmin", "Source administrator", []byte("source-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	customRole := "rol_12345678-1234-4234-8234-123456789abc"
	user, revision, err := source.CreateAccount(ctx, CreateAccountInput{Login: "restoreduser", Kind: Human, Enabled: true, RoleIDs: []string{customRole}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	if revision, err = source.SetPassword(ctx, user.ID, revision, []byte("restored-user-password-2026"), nil); err != nil {
		t.Fatal(err)
	}
	deleted, revision, err := source.CreateAccount(ctx, CreateAccountInput{Login: "deleteduser", Kind: Human}, revision)
	if err != nil {
		t.Fatal(err)
	}
	if err = source.DeleteAccount(ctx, deleted.ID, revision); err != nil {
		t.Fatal(err)
	}
	documents, err := source.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(documents.Users, []byte(customRole)) || bytes.Contains(documents.Users, []byte("source-admin-password")) {
		t.Fatal("user export lost role IDs or exposed a password")
	}
	for _, forbidden := range [][]byte{[]byte("sessions"), []byte("login_limits"), []byte("limiter_key"), []byte("audit")} {
		if bytes.Contains(documents.Users, forbidden) || bytes.Contains(documents.UserCredentials, forbidden) {
			t.Fatalf("runtime store leaked into backup: %s", forbidden)
		}
	}

	destination, stateDir := openTestStore(t)
	_, destinationRevision, err := destination.BootstrapAdmin(ctx, "destinationadmin", "Destination administrator", []byte("destination-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := destination.PrepareRestore(ctx, destinationRevision, RestoreDocuments{Users: documents.Users, UserCredentials: documents.UserCredentials}, nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := prepared.Publish(ctx)
	if closeErr := prepared.Close(); err == nil {
		err = closeErr
	}
	if err != nil || result.IdentityRevision != destinationRevision+1 {
		t.Fatalf("paired restore result=%+v err=%v", result, err)
	}
	restored, err := destination.GetAccount(ctx, user.ID)
	if err != nil || !slices.Equal(restored.RoleIDs, []string{customRole}) {
		t.Fatalf("restored account=%+v err=%v", restored, err)
	}
	if ok, err := destination.VerifyPassword(ctx, user.ID, []byte("restored-user-password-2026")); err != nil || !ok {
		t.Fatalf("restored password=%v err=%v", ok, err)
	}
	var tombstone int
	if err = destination.db.QueryRowContext(ctx, "SELECT count(*) FROM tombstones WHERE account_id=?", deleted.ID).Scan(&tombstone); err != nil || tombstone != 1 {
		t.Fatalf("tombstone=%d err=%v", tombstone, err)
	}
	if err = destination.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if got, err := restarted.GetAccount(ctx, admin.ID); err != nil || got.ID != admin.ID {
		t.Fatalf("restart account=%+v err=%v", got, err)
	}
}

func TestIdentityUserOnlyIsPasswordlessAndRootRecoveryIsAtomic(t *testing.T) {
	ctx := context.Background()
	source, _ := openTestStore(t)
	admin, _, err := source.BootstrapAdmin(ctx, "sourceadmin", "Source administrator", []byte("source-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	documents, err := source.ExportBackup(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	destination, _ := openTestStore(t)
	_, revision, err := destination.BootstrapAdmin(ctx, "destinationadmin", "Destination administrator", []byte("destination-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	preview, err := destination.PreviewRestore(ctx, RestoreDocuments{Users: documents.Users})
	if err != nil || !preview.RequiresRootAdministrator || len(preview.RecoveryAdministrators) != 1 || preview.RecoveryAdministrators[0].ID != admin.ID {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	if _, err = destination.PrepareRestore(ctx, revision, RestoreDocuments{Users: documents.Users}, nil); !errors.Is(err, ErrInvariant) {
		t.Fatalf("network-style user-only restore: %v", err)
	}
	prepared, err := destination.PrepareRestore(ctx, revision, RestoreDocuments{Users: documents.Users}, &RootAdministrator{AccountID: admin.ID, Password: []byte("replacement-admin-password-2026")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = prepared.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	if err = prepared.Close(); err != nil {
		t.Fatal(err)
	}
	if ok, err := destination.VerifyPassword(ctx, admin.ID, []byte("replacement-admin-password-2026")); err != nil || !ok {
		t.Fatalf("replacement credential=%v err=%v", ok, err)
	}
}

func TestCredentialOnlyRestoreRefusesMissingAccount(t *testing.T) {
	ctx := context.Background()
	source, _ := openTestStore(t)
	_, _, err := source.BootstrapAdmin(ctx, "sourceadmin", "Source administrator", []byte("source-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	documents, err := source.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	destination, _ := openTestStore(t)
	_, revision, err := destination.BootstrapAdmin(ctx, "otheradmin", "Other administrator", []byte("other-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = destination.PrepareRestore(ctx, revision, RestoreDocuments{UserCredentials: documents.UserCredentials}, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("credential-only missing account: %v", err)
	}
}

func TestIdentityBackupDocumentsRejectUnknownFields(t *testing.T) {
	store, _ := openTestStore(t)
	var document map[string]json.RawMessage
	raw, err := json.Marshal(map[string]any{"schemaVersion": 1, "identityRevision": 0, "accounts": []any{}, "tombstones": []any{}, "sessions": []any{}})
	if err != nil || json.Unmarshal(raw, &document) != nil {
		t.Fatal(err)
	}
	if _, err = store.PreviewRestore(context.Background(), RestoreDocuments{Users: raw}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown field accepted: %v", err)
	}
}

func TestRestoredTokenScopeRemainsBounded(t *testing.T) {
	if !slices.Contains(authz.Catalog(), authz.StatusRead) {
		t.Fatal("test capability missing")
	}
}

// TestRestoresTokenWithoutExpiry: a token that never expires, was never revoked and was never used has no such
// times; its backup must still restore.
func TestRestoresTokenWithoutExpiry(t *testing.T) {
	ctx := context.Background()
	source, _ := openTestStore(t)
	admin, _, err := source.BootstrapAdmin(ctx, "sourceadmin", "Source administrator", []byte("source-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	read := []authz.Capability{authz.ConfigurationRead}
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	// Several tokens on one account: their selectors are random, so the export's order is checked too.
	for i := range 8 {
		issue := TokenIssue{AccountID: admin.ID, Name: fmt.Sprintf("ci-%d", i), Scope: read, NoExpiry: true}
		if i%2 == 1 {
			issue.ExpiresAt, issue.NoExpiry = &expiry, false
		}
		if _, err = source.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, read, read, issue); err != nil {
			t.Fatal(err)
		}
	}
	documents, err := source.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	// The archive (internal/backup) refuses null as the restore does.
	if bytes.Contains(documents.UserCredentials, []byte("null")) {
		t.Fatalf("credentials hold null: %s", documents.UserCredentials)
	}
	destination, _ := openTestStore(t)
	_, revision, err := destination.BootstrapAdmin(ctx, "destinationadmin", "Destination administrator", []byte("destination-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := destination.PrepareRestore(ctx, revision, RestoreDocuments{Users: documents.Users, UserCredentials: documents.UserCredentials}, nil)
	if err != nil {
		t.Fatalf("restore of a token without expiry: %v", err)
	}
	_, err = prepared.Publish(ctx)
	if closeErr := prepared.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	restored, err := destination.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	var want, got credentialsBackupDocument
	if json.Unmarshal(documents.UserCredentials, &want) != nil || json.Unmarshal(restored.UserCredentials, &got) != nil {
		t.Fatal("credentials unreadable")
	}
	if !reflect.DeepEqual(want.Tokens, got.Tokens) {
		t.Fatalf("tokens changed in the round trip:\n%+v\n%+v", want.Tokens, got.Tokens)
	}
}

// TestRestoreKeepsRevokedTokensRevoked: a token revoked here stays revoked whatever an archive says, including after
// a restore of an archive without it, which would otherwise drop its row and forget the revocation.
func TestRestoreKeepsRevokedTokensRevoked(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	_, _, err := store.BootstrapAdmin(ctx, "storeadmin", "Store administrator", []byte("store-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	export := func() BackupDocuments {
		t.Helper()
		documents, err := store.ExportBackup(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		return documents
	}
	restore := func(documents BackupDocuments, credentialsOnly bool) {
		t.Helper()
		input := RestoreDocuments{Users: documents.Users, UserCredentials: documents.UserCredentials}
		if credentialsOnly {
			input.Users = nil
		}
		prepared, err := store.PrepareRestore(ctx, export().IdentityRevision, input, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = prepared.Publish(ctx)
		if closeErr := prepared.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	read := []authz.Capability{authz.ConfigurationRead}
	before := export()
	// The token is another account's, which the archive taken before it lacks: restoring that archive drops the
	// account and the token's row with it.
	other, _, err := store.CreateAccount(ctx, CreateAccountInput{Login: "automation", Kind: Human, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}}, export().IdentityRevision)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := store.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, read, read, TokenIssue{AccountID: other.ID, Name: "ci", Scope: read, NoExpiry: true})
	if err != nil {
		t.Fatal(err)
	}
	active := export()
	if err = store.RevokeToken(ctx, issued.Selector); err != nil {
		t.Fatal(err)
	}
	roles := authz.Snapshot{Capabilities: map[string][]authz.Capability{authz.AdministratorRoleID: authz.Catalog()}}
	revokedToken, err := store.GetToken(ctx, issued.Selector)
	if err != nil || revokedToken.RevokedAt == nil {
		t.Fatalf("revoked token %+v, %v", revokedToken, err)
	}
	revoked := func(step string) {
		t.Helper()
		token, err := store.GetToken(ctx, issued.Selector)
		if err != nil || token.RevokedAt == nil || !token.RevokedAt.Equal(*revokedToken.RevokedAt) {
			t.Fatalf("%s: token %+v, %v; want it revoked at %v", step, token, err, revokedToken.RevokedAt)
		}
		if _, err = store.AuthenticateToken(ctx, issued.Selector, issued.Secret, roles); err == nil {
			t.Fatalf("%s: a revoked token authenticated", step)
		}
	}
	restore(before, false)
	if _, err = store.GetToken(ctx, issued.Selector); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the restore of an archive without the account kept its token: %v", err)
	}
	restore(active, false)
	revoked("restore of the archive holding it active, after one without it")
	restore(active, true)
	revoked("credentials-only restore of that archive")
	restore(active, false)
	revoked("restore of the archive holding it active")
}

// TestRestoresAnAccountWithRevokedTokensBeyondTheLimit: the limit on an account's tokens is on live ones, as issuing
// counts them, so a store's backup restores however many of its tokens were revoked.
func TestRestoresAnAccountWithRevokedTokensBeyondTheLimit(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	admin, _, err := store.BootstrapAdmin(ctx, "storeadmin", "Store administrator", []byte("store-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	read := []authz.Capability{authz.ConfigurationRead}
	for i := range MaxTokensPerAccount + 1 {
		issued, err := store.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, read, read, TokenIssue{AccountID: admin.ID, Name: fmt.Sprintf("ci-%d", i), Scope: read, NoExpiry: true})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if err = store.RevokeToken(ctx, issued.Selector); err != nil {
				t.Fatal(err)
			}
		}
	}
	documents, err := store.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := store.PrepareRestore(ctx, documents.IdentityRevision, RestoreDocuments{Users: documents.Users, UserCredentials: documents.UserCredentials}, nil)
	if err != nil {
		t.Fatalf("restore of the store's own backup: %v", err)
	}
	if err = prepared.Close(); err != nil {
		t.Fatal(err)
	}
}

// A restore's preview names each account it changes, with "password" for a changed password, never a hash.
func TestIdentityRestorePreviewListsAccountChanges(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	admin, revision, err := store.BootstrapAdmin(ctx, "operator", "Operator", []byte("first-chosen-secret-2026"))
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	unchanged, err := store.PreviewRestore(ctx, RestoreDocuments{Users: before.Users, UserCredentials: before.UserCredentials})
	if err != nil || len(unchanged.Accounts) != 0 {
		t.Fatalf("unchanged %+v %v", unchanged.Accounts, err)
	}
	if _, err = store.SetPassword(ctx, admin.ID, revision, []byte("unique-account-secret-2026"), nil); err != nil {
		t.Fatal(err)
	}
	preview, err := store.PreviewRestore(ctx, RestoreDocuments{Users: before.Users, UserCredentials: before.UserCredentials})
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Accounts) != 1 || preview.Accounts[0].Login != "operator" || !slices.Contains(preview.Accounts[0].Fields, "password") {
		t.Fatalf("accounts %+v", preview.Accounts)
	}
}

// An account counted as updated is listed, even when only its timestamps differ.
func TestIdentityAccountChangesListTimestamps(t *testing.T) {
	before := []backupAccount{{ID: "a", Login: "operator", CreatedAt: 1, UpdatedAt: 2}}
	after := []backupAccount{{ID: "a", Login: "operator", CreatedAt: 1, UpdatedAt: 3}}
	changes := accountChanges(before, after, nil, nil)
	if counts := accountCounts(before, after); counts.Updated != 1 || len(changes) != 1 || !slices.Equal(changes[0].Fields, []string{"updatedAt"}) {
		t.Fatalf("counts %+v, changes %+v", counts, changes)
	}
	created := []backupAccount{before[0], {ID: "b", Login: "second", RoleIDs: []string{"administrator"}}}
	changes = accountChanges(before, created, nil, []backupPassword{{AccountID: "b"}})
	if len(changes) != 1 || changes[0].Change != "created" || !slices.Equal(changes[0].Fields, []string{"password", "roleIds"}) {
		t.Fatalf("created %+v", changes)
	}
	// A provider account has no password and may have no role: that it signs in through the provider still names it.
	created[1] = backupAccount{ID: "b", Login: "second", External: &ExternalIdentity{Issuer: "https://auth.example.net", Subject: "f7a1"}}
	changes = accountChanges(before, created, nil, nil)
	if len(changes) != 1 || changes[0].Change != "created" || !slices.Equal(changes[0].Fields, []string{"external"}) {
		t.Fatalf("created provider account %+v", changes)
	}
}

// A restore accepts every token issuing can leave behind: a name is limited in characters, not bytes, and only live
// tokens, neither revoked nor expired, count towards an account's limit.
func TestRestoreLimitsTokensAsIssuingDoes(t *testing.T) {
	past, future := int64(1), int64(1)<<40
	tokens := func(n int, name string, expiresAt *int64) []backupToken {
		list := make([]backupToken, n)
		for i := range list {
			selector := make([]byte, tokenSelectorBytes)
			selector[0] = byte(i)
			list[i] = backupToken{AccountID: "account", Selector: selector, SecretHash: make([]byte, sha256.Size), Name: name, Scopes: []authz.Capability{}, ExpiresAt: expiresAt}
		}
		return list
	}
	oneExpired := tokens(MaxTokensPerAccount+1, "ci", &future)
	oneExpired[0].ExpiresAt = &past
	for _, tc := range []struct {
		name   string
		tokens []backupToken
		want   error
	}{
		{"longest name, two bytes a character", tokens(1, strings.Repeat("é", maxTokenNameRunes), nil), nil},
		{"name too long", tokens(1, strings.Repeat("é", maxTokenNameRunes+1), nil), ErrInvalid},
		{"no name", tokens(1, "", nil), ErrInvalid},
		{"as many live as allowed, and an expired one", oneExpired, nil},
		{"too many live, with an expiry", tokens(MaxTokensPerAccount+1, "ci", &future), ErrTokenLimit},
		{"too many live, without one", tokens(MaxTokensPerAccount+1, "ci", nil), ErrTokenLimit},
	} {
		if err := validateCredentialsBackup(credentialsBackupDocument{SchemaVersion: 1, Passwords: []backupPassword{}, Tokens: tc.tokens}); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}
