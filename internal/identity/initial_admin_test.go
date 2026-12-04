package identity

import (
	"context"
	"errors"
	"testing"
)

// The default administrator signs in with admin and must change it; the change clears the mark, which a backup keeps.
func TestInitialAdminDefaultRequiresChange(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	admin, revision, err := s.BootstrapInitialAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if admin.Login != "admin" || admin.Kind != Human || !admin.Enabled || revision != 1 || len(admin.RoleIDs) != 1 {
		t.Fatalf("admin=%+v revision=%d", admin, revision)
	}
	login, err := s.AuthenticatePassword(ctx, "admin", "admin", "192.0.2.10", 0)
	if err != nil || !login.PasswordChangeRequired {
		t.Fatalf("default sign-in: change required=%v err=%v", login.PasswordChangeRequired, err)
	}
	if valid, err := s.VerifyPassword(ctx, admin.ID, make([]byte, 513)); valid || err != nil {
		t.Fatalf("an oversize current password: valid=%v err=%v", valid, err)
	}
	selector, secret := splitCredential(t, login.SessionCookie)
	principal, err := s.AuthenticateSession(ctx, selector, secret, 0, false)
	if err != nil || !principal.PasswordChangeRequired {
		t.Fatalf("session: change required=%v err=%v", principal.PasswordChangeRequired, err)
	}
	document, err := readCredentialsBackup(ctx, s.db, revision)
	if err != nil || len(document.Passwords) != 1 || !document.Passwords[0].ChangeRequired {
		t.Fatalf("backup passwords=%+v err=%v", document.Passwords, err)
	}
	documents, err := s.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	destination, _ := openTestStore(t)
	_, destinationRevision, err := destination.BootstrapAdmin(ctx, "destinationadmin", "", []byte("destination-admin-password-2026"))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := destination.PrepareRestore(ctx, destinationRevision, RestoreDocuments{Users: documents.Users, UserCredentials: documents.UserCredentials}, nil)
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
	if restored, err := destination.AuthenticatePassword(ctx, "admin", "admin", "192.0.2.10", 0); err != nil || !restored.PasswordChangeRequired {
		t.Fatalf("restored sign-in: change required=%v err=%v", restored.PasswordChangeRequired, err)
	}
	if _, err = s.SetPassword(ctx, admin.ID, revision, []byte("violet-lemur-session-key-2026")); err != nil {
		t.Fatal(err)
	}
	login, err = s.AuthenticatePassword(ctx, "admin", "violet-lemur-session-key-2026", "192.0.2.10", 0)
	if err != nil || login.PasswordChangeRequired {
		t.Fatalf("after the change: change required=%v err=%v", login.PasswordChangeRequired, err)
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
	if _, err = s.SetPassword(ctx, named.ID, revision, []byte("admin")); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("set password: %v", err)
	}
}

func TestInitialAdminNeedsEmptyStore(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	if _, _, err := s.BootstrapAdmin(ctx, "rootadmin", "", []byte("unique-admin-password-41")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.BootstrapInitialAdmin(ctx); !errors.Is(err, ErrConflict) {
		t.Fatalf("non-empty store: %v", err)
	}
}
