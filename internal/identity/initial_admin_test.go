package identity

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
)

const adminTestPassword = "violet-lemur-session-key-2026"

func adminHashes(t *testing.T, password string) AdminHashes {
	t.Helper()
	hashes, err := HashAdminPassword(context.Background(), []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	return hashes
}

// The verifier is the password's hash under the policy for admin: the password itself never appears in it.
func TestHashAdminPasswordAppliesThePolicy(t *testing.T) {
	ctx := context.Background()
	for _, refused := range []string{"admin", "short", "my-admin-password-2026", "password123"} {
		if _, err := HashAdminPassword(ctx, []byte(refused)); !errors.Is(err, ErrPasswordPolicy) {
			t.Errorf("%q: %v", refused, err)
		}
	}
	hashes, err := HashAdminPassword(ctx, []byte(adminTestPassword))
	if err != nil || !MatchConsoleHash(hashes.Console, []byte(adminTestPassword)) {
		t.Fatalf("console hash %q: %v", hashes.Console, err)
	}
	verifier := adminHashes(t, adminTestPassword).Verifier
	if _, err := parsePasswordHash(verifier); err != nil || slices.Contains([]string{adminTestPassword}, string(verifier)) {
		t.Fatalf("verifier %q: %v", verifier, err)
	}
}

// On an empty store, admin is created with the verifier's password and signs in with no change required.
func TestResetAdminPasswordCreatesTheFirstAdministrator(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	admin, created, revision, err := s.ResetAdminPassword(ctx, adminHashes(t, adminTestPassword))
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if admin.Login != AdminLogin || admin.Kind != Human || !admin.Enabled || revision != 1 || !slices.Equal(admin.RoleIDs, []string{authz.AdministratorRoleID}) {
		t.Fatalf("admin=%+v revision=%d", admin, revision)
	}
	if _, err = s.AuthenticatePassword(ctx, AdminLogin, AdminLogin, "192.0.2.10", 0); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("admin/admin: %v", err)
	}
	if _, err = s.AuthenticatePassword(ctx, AdminLogin, adminTestPassword, "192.0.2.10", 0); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = s.ResetAdminPassword(ctx, AdminHashes{Verifier: []byte("not a verifier")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a malformed verifier: %v", err)
	}
}

// On a box with admin, the reset sets its password, enables it, gives it back the administrator role, and ends its
// sessions and every API token of its own, whatever their setting; other accounts keep theirs.
func TestResetAdminPasswordRecoversAdmin(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	other, revision, err := s.BootstrapAdmin(ctx, "rootadmin", "", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	admin, revision, err := s.CreateAccount(ctx, CreateAccountInput{Login: AdminLogin, Kind: Human, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}}, revision)
	if err != nil {
		t.Fatal(err)
	}
	if revision, err = s.SetPassword(ctx, admin.ID, revision, []byte("forgotten-password-2026"), ConsoleHash([]byte("forgotten-password-2026"))); err != nil {
		t.Fatal(err)
	}
	login, err := s.AuthenticatePassword(ctx, AdminLogin, "forgotten-password-2026", "192.0.2.10", 0)
	if err != nil {
		t.Fatal(err)
	}
	keep := false
	read := []authz.Capability{authz.StatusRead}
	token, err := s.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, read, read, TokenIssue{AccountID: admin.ID, Name: "t", Scope: read, RevokeOnPasswordChange: &keep})
	if err != nil {
		t.Fatal(err)
	}
	otherToken, err := s.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, read, read, TokenIssue{AccountID: other.ID, Name: "t", Scope: read})
	if err != nil {
		t.Fatal(err)
	}
	// On an enabled administrator, so only the reset can end its session and token.
	if _, _, _, err = s.ResetAdminPassword(ctx, adminHashes(t, "replaced-password-2026")); err != nil {
		t.Fatal(err)
	}
	selector, secret := splitCredential(t, login.SessionCookie)
	if _, err = s.AuthenticateSession(ctx, selector, secret, 0, false); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("admin's session: %v", err)
	}
	if revoked, err := s.GetToken(ctx, token.Selector); err != nil || revoked.RevokedAt == nil {
		t.Fatalf("admin's token: %+v %v", revoked, err)
	}
	if kept, err := s.GetToken(ctx, otherToken.Selector); err != nil || kept.RevokedAt != nil {
		t.Fatalf("another account's token: %+v %v", kept, err)
	}
	// A disabled admin, stripped of its administrator role, gets both back.
	revision, err = s.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	disabled, readOnly := false, []string{authz.ReadOnlyRoleID}
	if _, revision, err = s.UpdateAccount(ctx, admin.ID, revision, UpdateAccountInput{Enabled: &disabled, RoleIDs: &readOnly}); err != nil {
		t.Fatal(err)
	}
	reset, created, _, err := s.ResetAdminPassword(ctx, adminHashes(t, adminTestPassword))
	if err != nil || created || reset.ID != admin.ID || !reset.Enabled || !slices.Equal(reset.RoleIDs, []string{authz.AdministratorRoleID, authz.ReadOnlyRoleID}) {
		t.Fatalf("reset=%+v created=%v err=%v", reset, created, err)
	}
	if stored, err := s.GetAccount(ctx, admin.ID); err != nil || !stored.Enabled || !slices.Equal(stored.RoleIDs, reset.RoleIDs) {
		t.Fatalf("stored=%+v err=%v", stored, err)
	}
	if _, err = s.AuthenticatePassword(ctx, AdminLogin, adminTestPassword, "192.0.2.10", 0); err != nil {
		t.Fatal(err)
	}
}

// With other accounts but none called admin, the reset recreates admin as an administrator.
func TestResetAdminPasswordRecreatesAdmin(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	if _, _, err := s.BootstrapAdmin(ctx, "rootadmin", "", []byte("unique-admin-password-41")); err != nil {
		t.Fatal(err)
	}
	admin, created, _, err := s.ResetAdminPassword(ctx, adminHashes(t, adminTestPassword))
	if err != nil || !created || admin.Login != AdminLogin || !slices.Equal(admin.RoleIDs, []string{authz.AdministratorRoleID}) {
		t.Fatalf("admin=%+v created=%v err=%v", admin, created, err)
	}
}

// A service account called admin has no password to set: the reset refuses it and changes nothing.
func TestResetAdminPasswordRefusesServiceAdmin(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	_, revision, err := s.BootstrapAdmin(ctx, "rootadmin", "", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	if _, revision, err = s.CreateAccount(ctx, CreateAccountInput{Login: AdminLogin, Kind: Service, Enabled: true}, revision); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = s.ResetAdminPassword(ctx, adminHashes(t, adminTestPassword)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("service admin: %v", err)
	}
	if after, err := s.Revision(ctx); err != nil || after != revision {
		t.Fatalf("revision %d, want %d: %v", after, revision, err)
	}
}

func TestAdminStillRefusedElsewhere(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	if _, _, err := s.BootstrapAdmin(ctx, "admin", "", []byte("admin")); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("bootstrap: %v", err)
	}
	_, revision, err := s.BootstrapAdmin(ctx, "rootadmin", "", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	named, revision, err := s.CreateAccount(ctx, CreateAccountInput{Login: "admin", Kind: Human, Enabled: true}, revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetPassword(ctx, named.ID, revision, []byte("admin"), nil); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("set password: %v", err)
	}
}
