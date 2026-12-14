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

func consoleMatches(t *testing.T, s *store, password string) bool {
	t.Helper()
	hash, err := s.ConsolePasswordHash(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return hash != nil && MatchConsoleHash(hash, []byte(password))
}

func consoleRows(t *testing.T, s *store) int {
	t.Helper()
	var count int
	if err := s.db.QueryRowContext(context.Background(), "SELECT count(*) FROM console_credentials").Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// The account admin's password carries its console hash, and no other's does (#538): every password set keeps it, a
// role change keeps it, giving up the login drops it, and an account with a password cannot take the login.
func TestConsoleHashFollowsTheAdminPassword(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	if _, _, _, err := s.ResetAdminPassword(ctx, AdminHashes{Verifier: adminHashes(t, adminTestPassword).Verifier}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a reset without a console hash: %v", err)
	}
	admin, _, _, err := s.ResetAdminPassword(ctx, adminHashes(t, adminTestPassword))
	if err != nil {
		t.Fatal(err)
	}
	if !consoleMatches(t, s, adminTestPassword) {
		t.Fatal("the reset's console hash is not kept")
	}
	revision, err := s.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const changed = "violet-heron-console-2026"
	if _, err = s.SetPassword(ctx, admin.ID, revision, []byte(changed), nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("admin's password without a console hash: %v", err)
	}
	if revision, err = s.SetPassword(ctx, admin.ID, revision, []byte(changed), ConsoleHash([]byte(changed))); err != nil {
		t.Fatal(err)
	}
	if !consoleMatches(t, s, changed) {
		t.Fatal("a password change's console hash is not kept")
	}
	other, revision, err := s.CreateAccount(ctx, CreateAccountInput{Login: "otheradmin", Kind: Human, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	const otherPassword = "granite-finch-console-2026"
	if _, err = s.SetPassword(ctx, other.ID, revision, []byte(otherPassword), ConsoleHash([]byte(otherPassword))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a console hash for another account: %v", err)
	}
	if revision, err = s.SetPassword(ctx, other.ID, revision, []byte(otherPassword), nil); err != nil {
		t.Fatal(err)
	}
	// Without the administrator role, admin is not the main administrator: the console is given nothing, but the hash
	// stays with its password, for when the role comes back.
	readOnly := []string{authz.ReadOnlyRoleID}
	if _, revision, err = s.UpdateAccount(ctx, admin.ID, revision, UpdateAccountInput{RoleIDs: &readOnly}); err != nil {
		t.Fatal(err)
	}
	if hash, err := s.ConsolePasswordHash(ctx); err != nil || hash != nil || consoleRows(t, s) != 1 {
		t.Fatalf("hash %q rows %d err %v", hash, consoleRows(t, s), err)
	}
	// Renamed, it drops the hash; an account with a password cannot take the login, which has no hash for it.
	renamed, admins := "formeradmin", AdminLogin
	if _, revision, err = s.UpdateAccount(ctx, admin.ID, revision, UpdateAccountInput{Login: &renamed}); err != nil {
		t.Fatal(err)
	}
	if consoleRows(t, s) != 0 {
		t.Fatal("a console hash for an account that gave up the login admin")
	}
	if _, _, err = s.UpdateAccount(ctx, other.ID, revision, UpdateAccountInput{Login: &admins}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an account with a password took the login admin: %v", err)
	}
}

// A backup carries the console hash beside admin's password; restored, it comes back. A backup whose admin password
// has none, or that gives one to another account or of another form, is refused.
func TestConsoleHashTravelsWithBackups(t *testing.T) {
	ctx := context.Background()
	source, _ := openTestStore(t)
	if _, _, _, err := source.ResetAdminPassword(ctx, adminHashes(t, adminTestPassword)); err != nil {
		t.Fatal(err)
	}
	documents, err := source.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(documents.UserCredentials, []byte(`"consoleHash"`)) {
		t.Fatalf("no console hash in %s", documents.UserCredentials)
	}
	destination, _ := openTestStore(t)
	revision, err := destination.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := destination.PrepareRestore(ctx, revision, RestoreDocuments{Users: documents.Users, UserCredentials: documents.UserCredentials}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if _, err = prepared.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	if !consoleMatches(t, destination, adminTestPassword) {
		t.Fatal("the restored console hash is not the backup's")
	}
	var credentials credentialsBackupDocument
	var users usersBackupDocument
	if err = json.Unmarshal(documents.UserCredentials, &credentials); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(documents.Users, &users); err != nil {
		t.Fatal(err)
	}
	refused := func(edit func(*usersBackupDocument, *credentialsBackupDocument)) bool {
		t.Helper()
		u, c := users, credentials
		u.Accounts = append([]backupAccount(nil), users.Accounts...)
		c.Passwords = append([]backupPassword(nil), credentials.Passwords...)
		edit(&u, &c)
		rawUsers, err := json.Marshal(u)
		if err != nil {
			t.Fatal(err)
		}
		rawCredentials, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return errors.Is(ValidateBackupDocuments(RestoreDocuments{Users: rawUsers, UserCredentials: rawCredentials}), ErrInvalid)
	}
	if !refused(func(_ *usersBackupDocument, c *credentialsBackupDocument) { c.Passwords[0].ConsoleHash = nil }) {
		t.Fatal("admin's password without a console hash is accepted")
	}
	if !refused(func(u *usersBackupDocument, _ *credentialsBackupDocument) { u.Accounts[0].Login = "notadmin" }) {
		t.Fatal("a console hash on another account is accepted")
	}
	if !refused(func(_ *usersBackupDocument, c *credentialsBackupDocument) {
		c.Passwords[0].ConsoleHash = []byte("$1$weak$hash")
	}) {
		t.Fatal("a console hash of another form is accepted")
	}
	// encoding/json would read a case variant of a member the settings repository encrypts by its exact name.
	for _, variant := range []string{"ConsoleHash", "Passwords"} {
		exact := []byte(`"` + strings.ToLower(variant[:1]) + variant[1:] + `"`)
		spelled := bytes.Replace(documents.UserCredentials, exact, []byte(`"`+variant+`"`), 1)
		if bytes.Equal(spelled, documents.UserCredentials) {
			t.Fatalf("%s: nothing to respell", variant)
		}
		if err := ValidateBackupDocuments(RestoreDocuments{Users: documents.Users, UserCredentials: spelled}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", variant, err)
		}
	}
	// A console hash that changes alone names admin in the preview: its console password changes.
	other := credentials
	other.Passwords = append([]backupPassword(nil), credentials.Passwords...)
	other.Passwords[0].ConsoleHash = ConsoleHash([]byte("another-console-secret-2026"))
	raw, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := destination.PreviewRestore(ctx, RestoreDocuments{Users: documents.Users, UserCredentials: raw})
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Accounts) != 1 || preview.Accounts[0].Login != AdminLogin || !slices.Contains(preview.Accounts[0].Fields, "password") {
		t.Fatalf("preview accounts %+v", preview.Accounts)
	}
}
