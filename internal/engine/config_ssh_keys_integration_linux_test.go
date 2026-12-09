//go:build integration

package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
)

// Adding a key to admin's SSH keys takes root or a signed-in session with users.manage, whichever route carries it;
// a change that adds none is left to the store.
func TestSSHKeysNeedASessionWithUsersManage(t *testing.T) {
	requireRoot(t)
	store, err := config.Open(context.Background(), filepath.Join(privateTestDir(t), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	h := newConfigurationHandler(store)
	const withKey = `{"segment":"seg_00000000-0000-4000-8000-000000000001","ssh":{"enabled":true,"port":22,"passwords":false,"keys":["ssh-ed25519 AAAA a@b"]}}`
	const without = `{"segment":"seg_00000000-0000-4000-8000-000000000001","ssh":{"enabled":true,"port":22,"passwords":false}}`
	send := func(kind authz.ActorKind, body string, batch bool, caps ...authz.Capability) int {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/config/management", strings.NewReader(body))
		req.Header.Set("If-Match", `"management.0"`)
		if batch {
			req = httptest.NewRequest(http.MethodPost, "/api/v1/config/changes", strings.NewReader(`{"operations":[{"op":"replace","collection":"management","value":`+body+`}]}`))
		}
		req.Header.Set("Content-Type", "application/json")
		req = withActor(req, append(caps, authz.ConfigurationRead, authz.ConfigurationWrite)...)
		actor, _ := actorFromRequest(req)
		if kind == authz.ActorToken {
			actor.Actor = authz.Actor{Kind: kind, ID: strings.Repeat("A", 22)}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req.WithContext(context.WithValue(req.Context(), authenticatedActorKey{}, actor)))
		if rec.Code == http.StatusForbidden && !strings.Contains(rec.Body.String(), `"key":"api.config.sshKeysForbidden"`) {
			t.Fatalf("refused otherwise: %s", rec.Body)
		}
		return rec.Code
	}
	for _, batch := range []bool{false, true} {
		if code := send(authz.ActorToken, withKey, batch, authz.UsersManage); code != http.StatusForbidden {
			t.Errorf("token, batch=%v: %d", batch, code)
		}
		if code := send(authz.ActorAccount, withKey, batch); code != http.StatusForbidden {
			t.Errorf("session without users.manage, batch=%v: %d", batch, code)
		}
		// Past the check, the store refuses the unknown segment.
		if code := send(authz.ActorAccount, withKey, batch, authz.UsersManage); code == http.StatusForbidden {
			t.Errorf("session with users.manage, batch=%v: %d", batch, code)
		}
		if code := send(authz.ActorToken, without, batch); code == http.StatusForbidden {
			t.Errorf("token without keys, batch=%v: %d", batch, code)
		}
	}
}

// Keys already saved, and their removal, add nothing.
func TestAddsSSHKey(t *testing.T) {
	change := func(keys string) config.Changes {
		return config.Changes{Operations: []config.Operation{{Op: "replace", Collection: "management", Value: []byte(`{"ssh":{"keys":` + keys + `}}`)}}}
	}
	saved := []byte(`{"ssh":{"keys":["k1","k2"]}}`)
	for keys, want := range map[string]bool{`["k1","k2"]`: false, `["k2"]`: false, `[]`: false, `["k1","k3"]`: true} {
		if got := addsSSHKey(change(keys), saved); got != want {
			t.Errorf("%s: %v", keys, got)
		}
	}
	if !addsSSHKey(change(`["k1"]`), []byte("null")) {
		t.Error("a first key")
	}
}
