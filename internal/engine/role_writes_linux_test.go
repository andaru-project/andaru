package engine

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
)

// Creating, changing and deleting a custom role takes root or a signed-in session with users.manage, whichever route
// carries it: whoever writes roles could otherwise give their own users.manage, and with it make themselves an
// administrator.
func TestRolesNeedASessionWithUsersManage(t *testing.T) {
	p := withProviders(t, newSyncFixture(t))
	session, token := restoreActors(p.admin.ID)
	narrow := session(authz.ConfigurationRead, authz.ConfigurationWrite, authz.ConfigurationApply)
	manager := session(authz.ConfigurationRead, authz.ConfigurationWrite, authz.UsersManage)
	refused := map[string]*requestActor{"token": token([]string{authz.AdministratorRoleID}, authz.Catalog()), "session without users.manage": narrow}
	send := func(actor *requestActor, method, path, tag, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if tag != "" {
			r.Header.Set("If-Match", tag)
		}
		w := httptest.NewRecorder()
		p.configuration.ServeHTTP(w, asActor(r, actor))
		return w
	}
	const roles, batch = "/api/v1/config/roles", "/api/v1/config/changes"
	const plain = `{"name":"Operator","capabilities":["configuration.read","configuration.write"]}`
	const raised = `{"name":"Operator","capabilities":["configuration.read","configuration.write","users.manage"]}`
	create := func(t *testing.T) (id, version string) {
		t.Helper()
		w := send(nil, http.MethodPost, roles, "", plain) // as root
		var object struct {
			Version string
			Value   authz.Role
		}
		if err := json.Unmarshal(w.Body.Bytes(), &object); err != nil || w.Code != http.StatusCreated {
			t.Fatalf("root: %d %s", w.Code, w.Body)
		}
		return object.Value.ID, object.Version
	}
	id, version := create(t)
	tag := `"` + id + "." + version + `"`
	object := `"collection":"roles","id":"` + id + `","expectedVersion":"` + version + `"`
	// The role is not the first change, and a refusal must save none of them.
	const mixed = `{"operations":[{"op":"create","collection":"zones","value":{"name":"lab"}},{"op":"create","collection":"roles","value":{"name":"Third","capabilities":[]}}]}`
	for name, c := range map[string]struct{ method, path, tag, body string }{
		"create":          {http.MethodPost, roles, "", `{"name":"Other","capabilities":["configuration.read"]}`},
		"change":          {http.MethodPut, roles + "/" + id, tag, raised},
		"delete":          {http.MethodDelete, roles + "/" + id, tag, ""},
		"create in batch": {http.MethodPost, batch, "", mixed},
		"change in batch": {http.MethodPost, batch, "", `{"operations":[{"op":"replace",` + object + `,"value":` + raised + `}]}`},
		"delete in batch": {http.MethodPost, batch, "", `{"operations":[{"op":"delete",` + object + `}]}`},
	} {
		for who, actor := range refused {
			if w := send(actor, c.method, c.path, c.tag, c.body); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), string(configRolesForbidden)) {
				t.Errorf("%s, %s: %d %s", who, name, w.Code, w.Body)
			}
		}
	}
	if t.Failed() {
		return
	}
	if w := send(manager, http.MethodPut, roles+"/"+id, tag, raised); w.Code != http.StatusOK {
		t.Fatalf("users.manage, a change: %d %s", w.Code, w.Body)
	}
	if w := send(manager, http.MethodPost, roles, "", `{"name":"Other","capabilities":["configuration.read"]}`); w.Code != http.StatusCreated {
		t.Fatalf("users.manage, a new role: %d %s", w.Code, w.Body)
	}
	if w := send(nil, http.MethodGet, "/api/v1/config/zones", "", ""); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"lab"`) {
		t.Fatalf("a refused batch saved its zone: %d %s", w.Code, w.Body)
	}
	if w := send(manager, http.MethodPost, batch, "", mixed); w.Code != http.StatusOK {
		t.Fatalf("users.manage, a batch: %d %s", w.Code, w.Body)
	}
	// Reading them, and saving anything else, stay as they were.
	if w := send(narrow, http.MethodGet, roles, "", ""); w.Code != http.StatusOK {
		t.Fatalf("read: %d %s", w.Code, w.Body)
	}
	if w := send(narrow, http.MethodPost, "/api/v1/config/zones", "", `{"name":"guests"}`); w.Code != http.StatusCreated {
		t.Fatalf("a zone: %d %s", w.Code, w.Body)
	}
}
