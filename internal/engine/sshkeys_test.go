package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/render"
)

type listedAccounts []identity.Account

func (l listedAccounts) ListAccounts(_ context.Context, cursor string, _ int) (identity.AccountPage, error) {
	// One account a page, so the writer follows the cursor.
	for i, a := range l {
		if a.Login > cursor {
			page := identity.AccountPage{Items: []identity.Account{a}}
			if i < len(l)-1 {
				page.NextCursor = a.Login
			}
			return page, nil
		}
	}
	return identity.AccountPage{}, nil
}

// The writer installs the keys of every administrator allowed SSH, across pages, and writes nothing off the box.
func TestSSHKeysWritten(t *testing.T) {
	root := t.TempDir()
	admin := []string{authz.AdministratorRoleID}
	accounts := listedAccounts{
		{Login: "alice", Enabled: true, RoleIDs: admin, SSHAllowed: true, SSHKeys: []string{"ssh-ed25519 AAAA alice"}},
		{Login: "bob", Enabled: true, RoleIDs: admin, SSHAllowed: true, SSHKeys: []string{"ssh-ed25519 BBBB bob"}},
	}
	k := &sshKeys{path: root + render.SSHAuthorizedKeys, identities: accounts}
	if err := k.write(t.Context()); err != nil {
		t.Fatalf("without its directory: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(k.path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := k.write(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(k.path)
	info, _ := os.Stat(k.path)
	if err != nil || !strings.Contains(string(got), "ssh-ed25519 AAAA alice\n") || !strings.Contains(string(got), "ssh-ed25519 BBBB bob\n") || info.Mode().Perm() != 0o644 {
		t.Fatalf("written %s, %v", got, err)
	}
	k.identities = accounts[:1]
	if err := k.write(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ = os.ReadFile(k.path); strings.Contains(string(got), "bob") {
		t.Fatalf("bob's key stayed:\n%s", got)
	}
}
