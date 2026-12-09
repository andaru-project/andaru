//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
)

// Adding a key to admin's SSH keys takes root or a signed-in session with users.manage, whichever route carries it.
// Keeping or removing saved keys does not, and a change that does not name the version it replaces is refused before
// the keys are compared.
func TestSSHKeysNeedASessionWithUsersManage(t *testing.T) {
	requireRoot(t)
	store, err := config.Open(context.Background(), filepath.Join(privateTestDir(t), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	h := newConfigurationHandler(store)
	const keyA, keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g a@b",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAfHh0cGxoZGBcWFRQTEhEQDw4NDAsKCQgHBgUEAwIB c@d"
	call := func(kind authz.ActorKind, method, path, body, ifMatch string, caps ...authz.Capability) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		req = withActor(req, append(caps, authz.ConfigurationRead, authz.ConfigurationWrite)...)
		actor, _ := actorFromRequest(req)
		ctx := context.WithValue(req.Context(), authenticatedActorKey{}, actor)
		switch kind {
		case authz.ActorToken:
			actor.Actor = authz.Actor{Kind: kind, ID: strings.Repeat("A", 22)}
			ctx = context.WithValue(req.Context(), authenticatedActorKey{}, actor)
		case authz.ActorSystem:
			ctx = context.WithValue(req.Context(), peerKey{}, peerIdentity{uid: 0, verified: true})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req.WithContext(ctx))
		if rec.Code == http.StatusForbidden && !strings.Contains(rec.Body.String(), `"key":"api.config.sshKeysForbidden"`) {
			t.Fatalf("refused otherwise: %s", rec.Body)
		}
		return rec
	}
	seeded := call(authz.ActorSystem, http.MethodPost, "/api/v1/config/changes", `{"operations":[`+
		`{"op":"create","collection":"links","localId":"l","value":{"name":"lan0","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:00:00:01"}},`+
		`{"op":"create","collection":"zones","localId":"z","value":{"name":"lan"}},`+
		`{"op":"create","collection":"segments","localId":"seg","value":{"name":"lan","link":"@l","zone":"@z","addressing":{"ipv4":{"mode":"static","addresses":["192.0.2.7/24"]},"ipv6":{"mode":"none"}}}}]}`, "")
	var result config.SaveResult
	if err = json.Unmarshal(seeded.Body.Bytes(), &result); seeded.Code != http.StatusOK || err != nil {
		t.Fatalf("seed: %d %s", seeded.Code, seeded.Body)
	}
	management := func(keys ...string) string {
		raw, _ := json.Marshal(map[string]any{"segment": result.Created["seg"], "ssh": map[string]any{"enabled": true, "port": 22, "passwords": false, "keys": keys}})
		return string(raw)
	}
	version := func() string {
		v, _, err := store.Get(context.Background(), "management", "management")
		if err != nil {
			t.Fatal(err)
		}
		return string(v.Version)
	}
	put := func(kind authz.ActorKind, body, version string, caps ...authz.Capability) int {
		return call(kind, http.MethodPut, "/api/v1/config/management", body, `"management.`+version+`"`, caps...).Code
	}
	batch := func(kind authz.ActorKind, body, version string, caps ...authz.Capability) int {
		return call(kind, http.MethodPost, "/api/v1/config/changes", `{"operations":[{"op":"replace","collection":"management","expectedVersion":"`+version+`","value":`+body+`}]}`, "", caps...).Code
	}
	if code := put(authz.ActorSystem, management(keyA), "0"); code != http.StatusOK {
		t.Fatalf("root: %d", code)
	}
	if code := call(authz.ActorToken, http.MethodPut, "/api/v1/config/management", management(keyA), "").Code; code != http.StatusPreconditionRequired {
		t.Errorf("put without a version: %d", code)
	}
	if code := call(authz.ActorToken, http.MethodPost, "/api/v1/config/changes", `{"operations":[{"op":"replace","collection":"management","value":`+management(keyA)+`}]}`, "").Code; code != http.StatusPreconditionRequired {
		t.Errorf("batch without a version: %d", code)
	}
	for name, send := range map[string]func(authz.ActorKind, string, string, ...authz.Capability) int{"put": put, "batch": batch} {
		if code := send(authz.ActorToken, management(keyA, keyB), version(), authz.UsersManage); code != http.StatusForbidden {
			t.Errorf("%s: token adds a key: %d", name, code)
		}
		if code := send(authz.ActorAccount, management(keyA, keyB), version()); code != http.StatusForbidden {
			t.Errorf("%s: session without users.manage adds a key: %d", name, code)
		}
		// Checked before the keys: the keys compared are those of the version the change replaces.
		if code := send(authz.ActorToken, management(keyA, keyB), "99"); code != http.StatusPreconditionFailed {
			t.Errorf("%s: token on another version: %d", name, code)
		}
		if code := send(authz.ActorToken, management(keyA), version()); code != http.StatusOK {
			t.Errorf("%s: token keeps the keys: %d", name, code)
		}
		if code := send(authz.ActorAccount, management(keyA, keyB), version(), authz.UsersManage); code != http.StatusOK {
			t.Errorf("%s: session with users.manage adds a key: %d", name, code)
		}
		if code := send(authz.ActorToken, management(keyA), version()); code != http.StatusOK {
			t.Errorf("%s: token removes a key: %d", name, code)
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
	// A saved key with its whitespace or comment changed, as the web UI's trimming does, is the same key.
	const material = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
	if addsSSHKey(change(`["`+material+` laptop"]`), []byte(`{"ssh":{"keys":["`+material+` a@b "]}}`)) {
		t.Error("a saved key retrimmed")
	}
}
