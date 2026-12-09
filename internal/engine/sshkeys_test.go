package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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

// failOnce fails its first read, as a busy store would.
type failOnce struct {
	listedAccounts
	failed bool
}

func (f *failOnce) ListAccounts(ctx context.Context, cursor string, n int) (identity.AccountPage, error) {
	if !f.failed {
		f.failed = true
		return identity.AccountPage{}, errors.New("database is locked")
	}
	return f.listedAccounts.ListAccounts(ctx, cursor, n)
}

// A failed write is tried again without waiting for another change, so a revoked key does not stay installed.
func TestSSHKeysRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := t.TempDir()
		accounts := &failOnce{listedAccounts: listedAccounts{{Login: "alice", Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}, SSHAllowed: true, SSHKeys: []string{"ssh-ed25519 AAAA alice"}}}}
		k := &sshKeys{path: root + render.SSHAuthorizedKeys, identities: accounts, poke: make(chan struct{}, 1)}
		if err := os.MkdirAll(filepath.Dir(k.path), 0o755); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go k.run(ctx)
		synctest.Wait()
		if _, err := os.Stat(k.path); err == nil {
			t.Fatal("written despite the failed read")
		}
		time.Sleep(sshKeysRetry)
		synctest.Wait()
		if got, err := os.ReadFile(k.path); err != nil || !strings.Contains(string(got), "alice") {
			t.Fatalf("not retried: %s, %v", got, err)
		}
	})
}

// A nudge, as identity.Store.OnChange gives on every change of the users, rewrites the file: a revoked key goes.
func TestSSHKeysNudged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := t.TempDir()
		admin := []string{authz.AdministratorRoleID}
		accounts := &failOnce{failed: true, listedAccounts: listedAccounts{{Login: "alice", Enabled: true, RoleIDs: admin, SSHAllowed: true, SSHKeys: []string{"ssh-ed25519 AAAA alice"}}}}
		k := &sshKeys{path: root + render.SSHAuthorizedKeys, identities: accounts, poke: make(chan struct{}, 1)}
		if err := os.MkdirAll(filepath.Dir(k.path), 0o755); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go k.run(ctx)
		synctest.Wait()
		if got, err := os.ReadFile(k.path); err != nil || !strings.Contains(string(got), "alice") {
			t.Fatalf("at the start: %s, %v", got, err)
		}
		accounts.listedAccounts[0].SSHAllowed = false
		k.nudge()
		synctest.Wait()
		if got, err := os.ReadFile(k.path); err != nil || strings.Contains(string(got), "alice") {
			t.Fatalf("after the nudge: %s, %v", got, err)
		}
	})
}
