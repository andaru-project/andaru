package identity

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// An account's SSH access is stored, read back, listed and exported, and refused keys leave it as it was.
func TestAccountSSHAccess(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	admin, revision, err := s.BootstrapAdmin(ctx, "operator", "Operator", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	if admin.SSHAllowed || len(admin.SSHKeys) != 0 {
		t.Fatalf("a new account has SSH: %+v", admin)
	}
	key := testSSHKey(t, 1)
	allowed, keys := true, []string{key + "  laptop"}
	if _, revision, err = s.UpdateAccount(ctx, admin.ID, revision, UpdateAccountInput{SSHAllowed: &allowed, SSHKeys: &keys}); err != nil {
		t.Fatal(err)
	}
	want := []string{key + " laptop"}
	got, err := s.GetAccount(ctx, admin.ID)
	if err != nil || !got.SSHAllowed || !slices.Equal(got.SSHKeys, want) {
		t.Fatalf("got %+v, %v", got, err)
	}
	page, err := s.ListAccounts(ctx, "", 10)
	if err != nil || len(page.Items) != 1 || !page.Items[0].SSHAllowed || !slices.Equal(page.Items[0].SSHKeys, want) {
		t.Fatalf("listed %+v, %v", page.Items, err)
	}
	docs, err := s.ExportBackup(ctx, false)
	if err != nil || !bytes.Contains(docs.Users, []byte(`"sshAllowed":true,"sshKeys":["`+key+` laptop"]`)) {
		t.Fatalf("exported %s, %v", docs.Users, err)
	}
	bad := []string{"ssh-ed25519 nope"}
	if _, _, err = s.UpdateAccount(ctx, admin.ID, revision, UpdateAccountInput{SSHKeys: &bad}); err != ErrSSHKey {
		t.Fatalf("a bad key: %v", err)
	}
	if got, _ = s.GetAccount(ctx, admin.ID); !slices.Equal(got.SSHKeys, want) {
		t.Fatalf("a refused key changed %+v", got)
	}
}

// A restore lists and brings back an account's SSH access, and refuses a backup holding a key that is not one.
func TestRestoreSSHAccess(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	admin, revision, err := s.BootstrapAdmin(ctx, "operator", "Operator", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	allowed, keys := true, []string{testSSHKey(t, 1) + " laptop"}
	if _, revision, err = s.UpdateAccount(ctx, admin.ID, revision, UpdateAccountInput{SSHAllowed: &allowed, SSHKeys: &keys}); err != nil {
		t.Fatal(err)
	}
	docs, err := s.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	off, none := false, []string{}
	if _, revision, err = s.UpdateAccount(ctx, admin.ID, revision, UpdateAccountInput{SSHAllowed: &off, SSHKeys: &none}); err != nil {
		t.Fatal(err)
	}
	input := RestoreDocuments{Users: docs.Users, UserCredentials: docs.UserCredentials}
	preview, err := s.PreviewRestore(ctx, input)
	if err != nil || len(preview.Accounts) != 1 || !slices.Contains(preview.Accounts[0].Fields, "sshAllowed") || !slices.Contains(preview.Accounts[0].Fields, "sshKeys") {
		t.Fatalf("preview %+v, %v", preview.Accounts, err)
	}
	bad := RestoreDocuments{Users: bytes.Replace(docs.Users, []byte(keys[0]), []byte("ssh-ed25519 nope"), 1), UserCredentials: docs.UserCredentials}
	if _, err = s.PreviewRestore(ctx, bad); err == nil {
		t.Fatal("a backup with a bad key was taken")
	}
	prepared, err := s.PrepareRestore(ctx, revision, input, nil)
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
	if got, err := s.GetAccount(ctx, admin.ID); err != nil || !got.SSHAllowed || !slices.Equal(got.SSHKeys, keys) {
		t.Fatalf("restored %+v, %v", got, err)
	}
}
