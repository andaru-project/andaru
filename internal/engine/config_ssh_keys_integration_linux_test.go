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

// Setting one of admin's SSH keys takes root or admin's own session, whichever route carries it (#741); removing one
// takes users.manage in a session. Keeping saved keys takes neither, and a change that does not name the version it
// replaces is refused before the keys are compared.
func TestSSHKeysAreSetByTheAdminUser(t *testing.T) {
	requireRoot(t)
	store, err := config.Open(context.Background(), filepath.Join(privateTestDir(t), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	h := newConfigurationHandler(store)
	const keyA, keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g a@b",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAfHh0cGxoZGBcWFRQTEhEQDw4NDAsKCQgHBgUEAwIB c@d"
	admin := false // whether the caller is the account admin
	call := func(kind authz.ActorKind, method, path, body, ifMatch string, caps ...authz.Capability) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		if kind == authz.ActorSystem {
			req = req.WithContext(context.WithValue(req.Context(), peerKey{}, peerIdentity{uid: 0, verified: true}))
		} else {
			principal := roleTestSession(append(caps, authz.ConfigurationRead, authz.ConfigurationWrite)...)
			principal.Account.Login = "other"
			principal.Account.RoleIDs = []string{authz.AdministratorRoleID}
			if admin {
				principal = adminSession(principal)
			}
			if kind == authz.ActorToken {
				principal.Actor, principal.SessionSelector = authz.Actor{Kind: kind, ID: strings.Repeat("A", 22)}, ""
			}
			req = req.WithContext(withVerifiedPrincipal(req.Context(), principal, "192.0.2.2"))
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusForbidden && !strings.Contains(rec.Body.String(), `"key":"api.config.sshKeys`) {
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
		refused := func(who string, kind authz.ActorKind, body string, caps ...authz.Capability) {
			t.Helper()
			if code := send(kind, body, version(), caps...); code != http.StatusForbidden {
				t.Errorf("%s: %s: %d", name, who, code)
			}
		}
		for change, body := range map[string]string{"add": management(keyA, keyB), "replace": management(keyB), "relabel": management(keyA + "x")} {
			refused("token, "+change, authz.ActorToken, body, authz.UsersManage)
			refused("session, "+change, authz.ActorAccount, body)
			refused("administrator, "+change, authz.ActorAccount, body, authz.Catalog()...)
			admin = true
			refused("admin's token, "+change, authz.ActorToken, body, authz.Catalog()...)
			admin = false
		}
		// Checked before the keys: the keys compared are those of the version the change replaces.
		if code := send(authz.ActorToken, management(keyA, keyB), "99"); code != http.StatusPreconditionFailed {
			t.Errorf("%s: token on another version: %d", name, code)
		}
		if code := send(authz.ActorToken, management(keyA+" "), version()); code != http.StatusOK {
			t.Errorf("%s: token keeps the keys: %d", name, code)
		}
		// A key under a member the settings do not have is no way around.
		if code := send(authz.ActorToken, strings.Replace(management(keyA, keyB), `"ssh"`, `"SSH"`, 1), version()); code == http.StatusOK {
			t.Errorf("%s: keys under another spelling were saved", name)
		}
		admin = true
		if code := send(authz.ActorAccount, management(keyA, keyB), version()); code != http.StatusOK {
			t.Errorf("%s: admin adds a key: %d", name, code)
		}
		admin = false
		refused("session removes a key", authz.ActorAccount, management(keyA))
		refused("token removes a key", authz.ActorToken, management(keyA), authz.UsersManage)
		if code := send(authz.ActorAccount, management(keyA), version(), authz.UsersManage); code != http.StatusOK {
			t.Errorf("%s: session with users.manage removes a key: %d", name, code)
		}
	}
	// Deleting the management settings removes the keys with them.
	if code := call(authz.ActorToken, http.MethodDelete, "/api/v1/config/management", "", `"management.`+version()+`"`).Code; code != http.StatusForbidden {
		t.Errorf("token deletes the settings with their keys: %d", code)
	}
}
