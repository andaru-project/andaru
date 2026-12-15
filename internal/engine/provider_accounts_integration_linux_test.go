//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/identity"
)

// waitForLockWaiter returns once this process has opened the authorization lock of stateDir twice: by the test, which
// holds it, and by a save that waits for it.
func waitForLockWaiter(t *testing.T, stateDir string) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		files, err := filepath.Glob("/proc/self/fd/*")
		if err != nil {
			t.Fatal(err)
		}
		opened := 0
		for _, file := range files {
			if target, err := os.Readlink(file); err == nil && filepath.Dir(target) == stateDir && filepath.Base(target) == "authorization.lock" {
				opened++
			}
		}
		if opened == 2 {
			return
		}
	}
	t.Fatal("the save did not wait for the authorization lock")
}

// A save that begins during a sign-in's last step, which holds the authorization lock, is published and reconciled
// after it: the roles that step stored from the settings before do not outlive them.
func TestProviderSaveWaitsForASignIn(t *testing.T) {
	requireRoot(t)
	p := withProviders(t, newSyncFixture(t))
	p.save(t, oidcValue(testIssuer, authz.AdministratorRoleID))
	before := p.version(t)
	lock, err := authz.Acquire(t.Context(), p.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	saved := make(chan *httptest.ResponseRecorder, 1)
	go func() { saved <- p.send(t, nil, false, oidcValue(testIssuer, authz.ReadOnlyRoleID)) }()
	waitForLockWaiter(t, p.stateDir)
	if p.version(t) != before {
		t.Fatal("the settings were published while a sign-in held the lock")
	}
	alice := p.person(t, testIssuer, "alice", authz.AdministratorRoleID)
	if err = lock.Close(); err != nil {
		t.Fatal(err)
	}
	if w := <-saved; w.Code != http.StatusOK || p.version(t) == before {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	p.holds(t, alice)
}

// An engine start repairs what a crash between a save and its reconciliation left.
func TestEngineStartReconcilesProviderAccounts(t *testing.T) {
	requireRoot(t)
	root := privateTestDir(t)
	ctx := context.Background()
	identities, err := identity.Open(ctx, filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = identities.BootstrapAdmin(ctx, "operator", "Operator", []byte("unique-admin-password-41")); err != nil {
		t.Fatal(err)
	}
	alice, err := identities.SyncProviderAccount(ctx, identity.ProviderSignIn{External: identity.ExternalIdentity{Issuer: testIssuer, Subject: "alice"}, PreferredUsername: "alice", RoleIDs: []string{authz.AdministratorRoleID}})
	if err != nil {
		t.Fatal(err)
	}
	if err = identities.Close(); err != nil {
		t.Fatal(err)
	}
	client, _, _ := startEngineOn(t, root)
	response, err := client.Get("http://unix/api/v1/users/" + alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var got struct {
		Login   string   `json:"login"`
		RoleIDs []string `json:"roleIds"`
	}
	if err = json.NewDecoder(response.Body).Decode(&got); err != nil || got.Login != "alice" || len(got.RoleIDs) != 0 {
		t.Fatalf("alice after the start: %+v (%v)", got, err)
	}
}
