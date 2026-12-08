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
