//go:build integration

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func configurationFixture(t *testing.T) (http.Handler, *config.Store) {
	t.Helper()
	requireRoot(t)
	s, e := config.Open(context.Background(), filepath.Join(privateTestDir(t), "state"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return newHandler(host.ReadLinks, newSavedHandler(s, host.ReadLinks, host.ReadRealizerFacts, http.NotFoundHandler(), nil)), s
}

// auditedConfiguration is the configuration API with the security audit its refusals are recorded in.
func auditedConfiguration(t *testing.T, store *config.Store) (http.Handler, *audit.Store) {
	t.Helper()
	stateDir := filepath.Join(privateTestDir(t), "state")
	audits, err := audit.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	return newConfigurationHandlerWithPKI(store, &pkiAPI{store: store, coordinator: newSecurityCoordinator(nil, audits, stateDir)}), audits
}

func configCall(h http.Handler, method, path, body, tag string) *httptest.ResponseRecorder {
	r := rootRequest(method, path)
	r.Body = io.NopCloser(strings.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Type", "application/json")
	if tag != "" {
		r.Header.Set("If-Match", tag)
	}
	r.Header.Set("X-Actor", "forged")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func apiObject(t *testing.T, w *httptest.ResponseRecorder) config.ObjectView {
	t.Helper()
	var v config.ObjectView
	if e := json.Unmarshal(w.Body.Bytes(), &v); e != nil {
		t.Fatal(e)
	}
	return v
}
func valueID(t *testing.T, v config.ObjectView) string {
	t.Helper()
	var m map[string]any
	if e := json.Unmarshal(v.Value, &m); e != nil {
		t.Fatal(e)
	}
	id, ok := m["id"].(string)
	if !ok {
		t.Fatal("no generated ID")
	}
	return id
}
func TestConfigurationHTTPContract(t *testing.T) {
	h, _ := configurationFixture(t)
	created := configCall(h, "POST", "/api/v1/config/zones", `{"name":"lan"}`, "")
	if created.Code != 201 || created.Header().Get("ETag") != "" || created.Header().Get("Andaru-Saved-Version") != "1" {
		t.Fatalf("create: %d %s", created.Code, created.Body)
	}
	v := apiObject(t, created)
	id := valueID(t, v)
	path := "/api/v1/config/zones/" + id
	read := configCall(h, "GET", path, "", "")
	tag := `"` + id + `.1"`
	if read.Code != 200 || read.Header().Get("ETag") != tag {
		t.Fatalf("object: %d %v", read.Code, read.Header())
	}
	updated := configCall(h, "PUT", path, `{"name":"renamed"}`, tag)
	if updated.Code != 200 || updated.Header().Get("ETag") != "" {
		t.Fatalf("update: %d %s", updated.Code, updated.Body)
	}
	newtag := `"` + id + `.2"`
	noop := configCall(h, "PUT", path, `{"name":"renamed"}`, newtag)
	if noop.Code != 200 || noop.Header().Get("Andaru-Saved-Version") != "2" {
		t.Fatal("no-op published a version")
	}
	assertAPIError(t, configCall(h, "PUT", path, `{"name":"stale"}`, tag), 412, "PRECONDITION_FAILED")
	assertAPIError(t, configCall(h, "PUT", path, `{"name":"missing"}`, ""), 428, "PRECONDITION_REQUIRED")
	assertAPIError(t, configCall(h, "PUT", path, `{`, ""), 400, "INVALID_REQUEST")
	assertAPIError(t, configCall(h, "PUT", path, strings.Repeat(" ", 1024*1024+1), ""), 413, "REQUEST_TOO_LARGE")
	assertAPIError(t, configCall(h, "PUT", path, `{"name":"blind"}`, "*"), 400, "INVALID_REQUEST")
	assertAPIError(t, configCall(h, "POST", "/api/v1/config/zones", `{"name":"renamed"}`, ""), 422, "VALIDATION_FAILED")
	history := configCall(h, "GET", "/api/v1/versions?limit=2", "", "")
	var hv config.HistoryView
	if e := json.Unmarshal(history.Body.Bytes(), &hv); e != nil || len(hv.Items) != 2 || hv.Items[0].ID != "2" || hv.Items[0].Actor != "system.root" {
		t.Fatalf("history: %s %v", history.Body, e)
	}
	head := configCall(h, "HEAD", path, "", "")
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("ETag") != newtag {
		t.Fatal("HEAD contract")
	}
	assertAPIError(t, configCall(h, "PATCH", path, `{}`, ""), 405, "METHOD_NOT_ALLOWED")
	// Settings that wait for no decision ask nothing, and have nothing to answer.
	if pending := configCall(h, "POST", "/api/v1/config/upgrade/preview", `{}`, ""); pending.Code != 200 || !strings.Contains(pending.Body.String(), `"questions":[]`) {
		t.Fatalf("upgrade preview: %d %s", pending.Code, pending.Body)
	}
	assertAPIError(t, configCall(h, "POST", "/api/v1/config/upgrade", `{"choices":{},"expectedSavedVersion":"2"}`, ""), 412, "PRECONDITION_FAILED")
	assertAPIError(t, configCall(h, "POST", "/api/v1/config/upgrade", `{"answers":{}}`, ""), 400, "INVALID_REQUEST")
	contract := configCall(h, "GET", "/api/v1/openapi.json", "", "")
	var document struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if e := json.Unmarshal(contract.Body.Bytes(), &document); e != nil {
		t.Fatal(e)
	}
	expected := map[string][]string{
		"/api/v1/status/links": {"get", "head"}, "/api/v1/status/prefixes": {"get", "head"}, "/api/v1/status/leases": {"get", "head"}, "/api/v1/status/lldp": {"get", "head"}, "/api/v1/status/offloads": {"get", "head"}, "/api/v1/status/system": {"get", "head"}, "/api/v1/status/usage": {"get", "head"}, "/api/v1/status/traffic": {"get", "head"}, "/api/v1/status/connections": {"get", "head"},
		"/api/v1/status/rule-counters": {"get", "head"}, "/api/v1/openapi.json": {"get", "head"},
		"/api/v1/schema": {"get", "head"}, "/api/v1/config": {"get", "head"}, "/api/v1/config/{collection}": {"get", "head", "post"},
		"/api/v1/config/{collection}/{id}": {"get", "head", "put", "delete"}, "/api/v1/config/changes": {"post"},
		"/api/v1/config/upgrade": {"post"}, "/api/v1/config/upgrade/preview": {"post"},
		"/api/v1/versions": {"get", "head"}, "/api/v1/versions/{id}": {"get", "head"}, "/api/v1/versions/retention": {"get", "head"}, "/api/v1/preview/network": {"get", "head"},
		"/api/v1/traffic/simulate": {"post"},
		"/api/v1/applies":          {"get", "head", "post"}, "/api/v1/applies/{id}": {"get", "head"},
		"/api/v1/applies/{id}/confirmation": {"post"}, "/api/v1/applies/{id}/rollback": {"post"},
		"/api/v1/config/rules": {"get", "head", "post"}, "/api/v1/config/rules/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/aliases/search": {"get", "head"},
		"/api/v1/config/aliases/{kind}": {"get", "head", "post"}, "/api/v1/config/aliases/{kind}/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/notifications/channels": {"get", "head", "post"}, "/api/v1/config/notifications/channels/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/rules/order": {"put"}, "/api/v1/config/nat/{list}": {"get", "head", "post"},
		"/api/v1/config/nat/{list}/{id}": {"get", "head", "put", "delete"}, "/api/v1/config/nat/{list}/order": {"put"},
		"/api/v1/config/management": {"get", "head", "put", "delete"}, "/api/v1/config/nat/outbound": {"get", "head", "put", "delete"},
		"/api/v1/config/dns": {"get", "head", "put", "delete"}, "/api/v1/backups": {"post"},
		"/api/v1/restores/preview": {"post"}, "/api/v1/restores": {"post"},
		"/api/v1/capabilities": {"get", "head"}, "/api/v1/roles": {"get", "head"},
		"/api/v1/users": {"get", "head", "post"}, "/api/v1/users/{id}": {"get", "head", "patch", "delete"},
		"/api/v1/users/{id}/password": {"put"}, "/api/v1/tokens": {"get", "head", "post"},
		"/api/v1/tokens/{selector}": {"delete"}, "/api/v1/audit/events": {"get", "head"},
		"/api/v1/audit/export":  {"get", "head"},
		"/api/v1/notifications": {"get", "head"}, "/api/v1/notifications/{id}/dismiss": {"post"}, "/api/v1/notifications/channels/{id}/test": {"post"},
		"/api/v1/aliases/addresses/status": {"get", "head"}, "/api/v1/aliases/addresses/{id}/refresh": {"post"},
		"/api/v1/session": {"get", "post", "delete"}, "/api/v1/sessions": {"get"}, "/api/v1/session/preferences": {"get", "put"}, "/api/v1/session/update-trial": {"get"},
		"/api/v1/session/oidc": {"get", "post"}, "/api/v1/session/oidc/callback": {"get"}, "/api/v1/session/oidc/logout": {"post"},
		"/api/v1/sessions/{id}": {"delete"}, "/api/v1/events": {"get"},
		"/api/v1/fleet/state": {"get", "head"}, "/api/v1/fleet/devices": {"get", "head"},
		"/api/v1/fleet/devices/{id}": {"get", "head"},
		"/api/v1/fleet/topology":     {"get", "head"}, "/api/v1/fleet/vlans/flow": {"get", "head"},
		"/api/v1/fleet/clients": {"get", "head"}, "/api/v1/fleet/targets": {"get", "head", "post"},
		"/api/v1/fleet/targets/{id}": {"delete"}, "/api/v1/fleet/targets/{id}/poll": {"post"},
		"/api/v1/fleet/diagnostics": {"post"}, "/api/v1/fleet/events/stream": {"get"},
		"/api/v1/system/update": {"get", "head"}, "/api/v1/system/update/check": {"post"},
		"/api/v1/system/update/stage": {"post"}, "/api/v1/system/update/rollback": {"post"},
		"/api/v1/system/update/reboot": {"post"}, "/api/v1/system/hostname": {"post"}, "/api/v1/system/factory-reset": {"get", "post"},
		"/api/v1/addons": {"get", "head"}, "/api/v1/addons/{slug}": {"get", "head"},
		"/api/v1/addons/catalog": {"get", "head"}, "/api/v1/addons/catalog/refresh": {"post"},
		"/api/v1/addons/{slug}/stage": {"post", "delete"}, "/api/v1/addons/{slug}/start": {"post"},
		"/api/v1/addons/{slug}/stop": {"post"}, "/api/v1/addons/{slug}/restart": {"post"},
		"/api/v1/addons/{slug}/logs/{name}": {"get", "head"},
		"/api/v1/addons/{slug}/changelog":   {"get", "head"}, "/api/v1/addons/{slug}/icon.svg": {"get", "head"},
		"/api/v1/config/pki/cas": {"get", "head", "post"}, "/api/v1/config/pki/cas/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pki/certificates": {"get", "head", "post"}, "/api/v1/config/pki/certificates/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pki/tls-crypt-keys": {"get", "head", "post"}, "/api/v1/config/pki/tls-crypt-keys/{id}": {"get", "head", "put", "delete"},
		"/api/v1/pki/cas/generate": {"post"}, "/api/v1/pki/certificates/generate": {"post"},
		"/api/v1/pki/cas/import": {"post"}, "/api/v1/pki/certificates/import": {"post"}, "/api/v1/pki/tls-crypt-keys/generate": {"post"}, "/api/v1/pki/tls-crypt-keys/import": {"post"},
		"/api/v1/pki/cas/{id}/pem": {"get", "head"}, "/api/v1/pki/certificates/{id}/pem": {"get", "head"}, "/api/v1/pki/certificates/{id}/revoke": {"post"},
		"/api/v1/config/acme/accounts": {"get", "head", "post"}, "/api/v1/config/acme/accounts/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/acme/orders": {"get", "head", "post"}, "/api/v1/config/acme/orders/{id}": {"get", "head", "put", "delete"},
		"/api/v1/status/acme": {"get", "head"}, "/api/v1/acme/orders/{id}/renew": {"post"}, "/api/v1/acme/orders/{id}/test-staging": {"post"},
		"/api/v1/config/vpn/wireguard": {"get", "head", "post"}, "/api/v1/config/vpn/wireguard/{id}": {"get", "head", "put", "delete"},
		"/api/v1/status/vpn/wireguard": {"get", "head"}, "/api/v1/vpn/wireguard/keypair": {"post"}, "/api/v1/vpn/wireguard/{id}/peers/{peerId}/config": {"post"},
		"/api/v1/config/vpn/ipsec": {"get", "head", "post"}, "/api/v1/config/vpn/ipsec/{id}": {"get", "head", "put", "delete"},
		"/api/v1/status/vpn/ipsec": {"get", "head"}, "/api/v1/vpn/ipsec/{id}/initiate": {"post"}, "/api/v1/vpn/ipsec/{id}/terminate": {"post"},
		"/api/v1/config/upnp": {"get", "head", "put", "delete"}, "/api/v1/config/metrics": {"get", "head", "put", "delete"}, "/api/v1/config/logs": {"get", "head", "put", "delete"}, "/api/v1/config/system": {"get", "head", "put", "delete"}, "/api/v1/config/oidc": {"get", "head", "put", "delete"}, "/api/v1/config/clock": {"get", "head", "put", "delete"}, "/api/v1/logs": {"get", "head"}, "/api/v1/status/upnp": {"get", "head"}, "/api/v1/upnp/mappings/clear": {"post"},
		"/api/v1/config/vpn/openvpn": {"get", "head", "post"}, "/api/v1/config/vpn/openvpn/{id}": {"get", "head", "put", "delete"},
		"/api/v1/status/vpn/openvpn": {"get", "head"}, "/api/v1/vpn/openvpn/{id}/client-profile": {"post"}, "/api/v1/vpn/openvpn/import-profile": {"post"}, "/api/v1/vpn/openvpn/{id}/clients/{cid}/disconnect": {"post"},
		"/api/v1/config/ddns": {"get", "head", "post"}, "/api/v1/config/ddns/{id}": {"get", "head", "put", "delete"},
		"/api/v1/pfblockerng/status": {"get", "head"}, "/api/v1/pfblockerng/update": {"post"}, "/api/v1/pfblockerng/catalog": {"get", "head", "post"}, "/api/v1/pfblockerng/countries": {"get", "head"}, "/api/v1/pfblockerng/doh-servers": {"get", "head"}, "/api/v1/pfblockerng/text-check": {"post"}, "/api/v1/pfblockerng/upstream-check": {"post"},
		"/api/v1/pfblockerng/unlocks": {"get", "head", "post"}, "/api/v1/pfblockerng/unlocks/{address}": {"delete"}, "/api/v1/pfblockerng/addresses/{address}": {"get", "head"},
		"/api/v1/status/ddns": {"get", "head"}, "/api/v1/ddns/{id}/update": {"post"},
		"/api/v1/config/pfblockerng/ipFeeds": {"get", "head", "post"}, "/api/v1/config/pfblockerng/ipFeeds/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/ipLists": {"get", "head", "post"}, "/api/v1/config/pfblockerng/ipLists/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/dnsFeeds": {"get", "head", "post"}, "/api/v1/config/pfblockerng/dnsFeeds/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/dnsLists": {"get", "head", "post"}, "/api/v1/config/pfblockerng/dnsLists/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/dnsLists/order": {"put"},
		"/api/v1/config/pfblockerng/users":          {"get", "head", "post"}, "/api/v1/config/pfblockerng/users/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/userGroups": {"get", "head", "post"}, "/api/v1/config/pfblockerng/userGroups/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/policies": {"get", "head", "post"}, "/api/v1/config/pfblockerng/policies/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/policies/order": {"put"},
		"/api/v1/config/pfblockerng/scripts":        {"get", "head", "post"}, "/api/v1/config/pfblockerng/scripts/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/hooks": {"get", "head", "post"}, "/api/v1/config/pfblockerng/hooks/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/hooks/order": {"put"},
		"/api/v1/config/pfblockerng/credentials": {"get", "head", "post"}, "/api/v1/config/pfblockerng/credentials/{id}": {"get", "head", "put", "delete"},
		"/api/v1/config/pfblockerng/ipLists/order": {"put"}, "/api/v1/config/pfblockerng/ipSettings": {"get", "head", "put", "delete"}, "/api/v1/config/pfblockerng/dnsSettings": {"get", "head", "put", "delete"},
		"/api/v1/sync": {"get", "head"}, "/api/v1/sync/settings": {"put"}, "/api/v1/sync/probe": {"post"},
		"/api/v1/sync/identity": {"post"}, "/api/v1/sync/identity/export": {"post"},
		"/api/v1/sync/enable": {"post"}, "/api/v1/sync/disable": {"post"}, "/api/v1/sync/role": {"put"}, "/api/v1/sync/signers": {"put"}, "/api/v1/sync/netplane": {"put"}, "/api/v1/sync/pull": {"post"}, "/api/v1/sync/history": {"post"},
		"/api/v1/sync/restore/fetch": {"post"}, "/api/v1/sync/restore/preview": {"post"}, "/api/v1/sync/restore": {"post"},
		"/api/v1/sync/import/preview": {"get", "head"}, "/api/v1/sync/import": {"post"}, "/api/v1/sync/keep": {"post"}, "/api/v1/sync/reset": {"post"},
	}
	if len(document.Paths) != len(expected) {
		t.Fatalf("unimplemented or missing contract paths: %d", len(document.Paths))
	}
	for p, methods := range expected {
		for _, m := range methods {
			if document.Paths[p][m] == nil {
				t.Fatalf("missing contract %s %s", p, m)
			}
		}
	}
	// A restore from the settings repository names the head its preview showed, and the fetch it read.
	if raw, _ := json.Marshal(document.Paths["/api/v1/sync/restore"]["post"]); !strings.Contains(string(raw), `"required":["identity","passphrase","operationId","expectedSavedVersion","expectedIdentityRevision","expectedHead","fetch"]`) {
		t.Fatalf("POST /api/v1/sync/restore does not require expectedHead and fetch: %s", raw)
	}
	rawSchema := configCall(h, "GET", "/api/v1/schema", "", "")
	instance, e := jsonschema.UnmarshalJSON(bytes.NewReader(rawSchema.Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	compiler.AssertFormat()
	if e = compiler.AddResource("https://andaru.invalid/api/v1/schema", instance); e != nil {
		t.Fatal(e)
	}
	for suffix, reply := range map[string]*httptest.ResponseRecorder{"snapshotView": configCall(h, "GET", "/api/v1/config", "", ""), "collectionView": configCall(h, "GET", "/api/v1/config/zones", "", ""), "objectView": read} {
		sch, e := compiler.Compile("https://andaru.invalid/api/v1/schema#/$defs/" + suffix)
		if e != nil {
			t.Fatal(e)
		}
		v, e := jsonschema.UnmarshalJSON(bytes.NewReader(reply.Body.Bytes()))
		if e != nil {
			t.Fatal(e)
		}
		if e = sch.Validate(v); e != nil {
			t.Fatalf("served %s violated schema: %v", suffix, e)
		}
	}
	deleted := configCall(h, "DELETE", path, "", newtag)
	if deleted.Code != 200 {
		t.Fatal(deleted.Body.String())
	}
	assertAPIError(t, configCall(h, "GET", path, "", ""), 404, "NOT_FOUND")
	assertAPIError(t, configCall(h, "DELETE", path, "", newtag), 412, "PRECONDITION_FAILED")
}

func TestConfigurationRolesCRUDAndCAS(t *testing.T) {
	h, _ := configurationFixture(t)
	created := configCall(h, http.MethodPost, "/api/v1/config/roles", `{"name":"Operator","capabilities":["configuration.read"]}`, "")
	if created.Code != http.StatusCreated || created.Header().Get("Andaru-Saved-Version") != "1" {
		t.Fatalf("create role: status=%d body=%s", created.Code, created.Body)
	}
	view := apiObject(t, created)
	id := valueID(t, view)
	var role authz.Role
	if err := json.Unmarshal(view.Value, &role); err != nil || role.ID != id || role.BuiltIn != "" {
		t.Fatalf("created role = %+v error=%v", role, err)
	}
	path := "/api/v1/config/roles/" + id
	read := configCall(h, http.MethodGet, path, "", "")
	tag := `"` + id + `.1"`
	if read.Code != http.StatusOK || read.Header().Get("ETag") != tag {
		t.Fatalf("read role: status=%d headers=%v body=%s", read.Code, read.Header(), read.Body)
	}
	updated := configCall(h, http.MethodPut, path, `{"name":"Operator","description":"saved only","capabilities":["configuration.read","configuration.write"]}`, tag)
	if updated.Code != http.StatusOK || updated.Header().Get("Andaru-Saved-Version") != "2" {
		t.Fatalf("update role: status=%d body=%s", updated.Code, updated.Body)
	}
	assertAPIError(t, configCall(h, http.MethodPut, path, `{"name":"Stale","capabilities":["configuration.read"]}`, tag), http.StatusPreconditionFailed, "PRECONDITION_FAILED")
	deleted := configCall(h, http.MethodDelete, path, "", `"`+id+`.2"`)
	if deleted.Code != http.StatusOK || deleted.Header().Get("Andaru-Saved-Version") != "3" {
		t.Fatalf("delete role: status=%d body=%s", deleted.Code, deleted.Body)
	}
}

func TestConfigurationHTTPPreconditionEdges(t *testing.T) {
	h, _ := configurationFixture(t)
	id := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/zones", `{"name":"A"}`, "")))
	path := "/api/v1/config/zones/" + id
	original := `"` + id + `.1"`
	if w := configCall(h, "PUT", path, `{"name":"B"}`, original); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w := configCall(h, "PUT", path, `{"name":"A"}`, `"`+id+`.2"`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	// Content is back to the original, but the original version is stale.
	assertAPIError(t, configCall(h, "PUT", path, `{"name":"A"}`, original), 412, "PRECONDITION_FAILED")
	assertAPIError(t, configCall(h, "DELETE", path, "", original), 412, "PRECONDITION_FAILED")

	for _, repeated := range [][]string{{`"` + id + `.3"`, `"` + id + `.3"`}, {`"` + id + `.3"`, ""}} {
		r := rootRequest("PUT", path)
		r.Body = io.NopCloser(strings.NewReader(`{"name":"C"}`))
		for _, tag := range repeated {
			r.Header.Add("If-Match", tag)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		assertAPIError(t, w, 400, "INVALID_REQUEST")
	}
	if w := configCall(h, "GET", path, "", ""); !strings.Contains(w.Body.String(), `"name":"A"`) {
		t.Fatal("rejected write changed saved state")
	}

	missing := "zon_00000000-0000-4000-8000-000000000001"
	batch := fmt.Sprintf(`{"operations":[{"op":"replace","collection":"zones","id":%q,"expectedVersion":"1","value":{"name":"stale"}},{"op":"replace","collection":"zones","id":%q,"expectedVersion":"1","value":{"name":"gone"}}]}`, id, missing)
	w := configCall(h, "POST", "/api/v1/config/changes", batch, "")
	assertAPIError(t, w, 404, "NOT_FOUND")
	if !strings.Contains(w.Body.String(), "/operations/1/id") {
		t.Fatalf("404 did not point at the missing operation: %s", w.Body)
	}
}

func TestConfigurationHTTPSecretNameSchemaFailureIsRedacted(t *testing.T) {
	h, _ := configurationFixture(t)
	const sentinel = "TEST_ONLY-BAD-NAME-SENTINEL"
	link := `{"name":"ppp","kind":"pppoe","mtu":1492,"enabled":true,"parent":"lnk_00000000-0000-4000-8000-000000000001","username":"TEST_ONLY","password":{"secret":"` + sentinel + `","set":"` + sentinel + `","expectedVersion":"0"}}`
	for path, body := range map[string]string{
		"/api/v1/config/changes": `{"operations":[{"op":"create","collection":"links","value":` + link + `}]}`,
		"/api/v1/config/links":   link,
	} {
		w := configCall(h, "POST", path, body, "")
		assertAPIError(t, w, 422, "VALIDATION_FAILED")
		if strings.Contains(w.Body.String(), sentinel) {
			t.Fatalf("%s failure exposed secret material: %s", path, w.Body)
		}
	}
}

func TestConfigurationHTTPConcurrencyAndSecrets(t *testing.T) {
	h, _ := configurationFixture(t)
	raw := `{"operations":[{"op":"create","collection":"links","localId":"port","value":{"name":"port","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:00:00:01"}},{"op":"create","collection":"links","localId":"ppp","value":{"name":"ppp","kind":"pppoe","mtu":1492,"enabled":true,"parent":"@port","username":"TEST_ONLY","password":{"secret":"WAN_PASSWORD","set":"TEST_ONLY_HTTP_SECRET","expectedVersion":"0"}}}]}`
	saved := configCall(h, "POST", "/api/v1/config/changes", raw, "")
	if saved.Code != 200 || strings.Contains(saved.Body.String(), "TEST_ONLY_HTTP_SECRET") {
		t.Fatalf("batch: %d %s", saved.Code, saved.Body)
	}
	var result config.SaveResult
	if e := json.Unmarshal(saved.Body.Bytes(), &result); e != nil {
		t.Fatal(e)
	}
	id := result.Created["ppp"]
	path := "/api/v1/config/links/" + id
	read := configCall(h, "GET", path, "", "")
	v := apiObject(t, read)
	var body map[string]any
	if e := json.Unmarshal(v.Value, &body); e != nil {
		t.Fatal(e)
	}
	body["password"] = map[string]any{"secret": "WAN_PASSWORD", "set": "\x00TEST_ONLY_DO_NOT_LOG", "expectedVersion": "1"}
	invalid, _ := json.Marshal(body)
	failed := configCall(h, "PUT", path, string(invalid), read.Header().Get("ETag"))
	if failed.Code != 422 || strings.Contains(failed.Body.String(), "TEST_ONLY_DO_NOT_LOG") {
		t.Fatalf("unsafe secret failure: %d %s", failed.Code, failed.Body)
	}
	for _, p := range []string{path, "/api/v1/config", "/api/v1/versions/1"} {
		reply := configCall(h, "GET", p, "", "")
		if reply.Code != 200 || strings.Contains(reply.Body.String(), "TEST_ONLY_HTTP_SECRET") {
			t.Fatal("read exposed secret or lost unchanged saved state")
		}
	}
	results := make(chan int, 2)
	var requests sync.WaitGroup
	for i := range 2 {
		requests.Add(1)
		go func(i int) {
			defer requests.Done()
			var candidate map[string]any
			if err := json.Unmarshal(v.Value, &candidate); err != nil {
				results <- 0
				return
			}
			candidate["name"] = fmt.Sprintf("concurrent-%d", i)
			candidate["password"] = map[string]any{"secret": "WAN_PASSWORD"}
			payload, _ := json.Marshal(candidate)
			results <- configCall(h, "PUT", path, string(payload), read.Header().Get("ETag")).Code
		}(i)
	}
	requests.Wait()
	close(results)
	wins, stale := 0, 0
	for status := range results {
		if status == 200 {
			wins++
		} else if status == 412 {
			stale++
		}
	}
	if wins != 1 || stale != 1 {
		t.Fatalf("HTTP race wins=%d stale=%d", wins, stale)
	}
	second := configCall(h, "POST", "/api/v1/config/links", `{"name":"second","kind":"pppoe","mtu":1492,"enabled":true,"parent":"`+result.Created["port"]+`","username":"TEST_ONLY","password":{"secret":"WAN_PASSWORD"}}`, "")
	if second.Code != 201 {
		t.Fatal(second.Body.String())
	}
	secondID := valueID(t, apiObject(t, second))
	current := configCall(h, "GET", path, "", "")
	var candidate map[string]any
	currentView := apiObject(t, current)
	if err := json.Unmarshal(currentView.Value, &candidate); err != nil {
		t.Fatal(err)
	}
	candidate["password"] = map[string]any{"secret": "WAN_PASSWORD", "set": "TEST_ONLY_SHARED_NEW", "expectedVersion": "1"}
	payload, _ := json.Marshal(candidate)
	changed := configCall(h, "PUT", path, string(payload), current.Header().Get("ETag"))
	if changed.Code != 200 {
		t.Fatal(changed.Body.String())
	}
	for _, target := range []string{id, secondID} {
		ref := configCall(h, "GET", "/api/v1/config/links/"+target, "", "")
		view := apiObject(t, ref)
		if string(view.Version) != changed.Header().Get("Andaru-Saved-Version") || strings.Contains(ref.Body.String(), "TEST_ONLY_SHARED_NEW") {
			t.Fatal("shared HTTP referrer did not version safely")
		}
	}
	missing := rootRequest("POST", "/api/v1/config/links")
	missing = missing.WithContext(context.Background())
	missing.Body = io.NopCloser(strings.NewReader("bad"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, missing)
	assertAPIError(t, w, 403, "FORBIDDEN")
}

func TestEngineStoreFailureExit(t *testing.T) {
	requireRoot(t)
	bin := os.Getenv("ANDARU_TEST_BINARY")
	if !filepath.IsAbs(bin) {
		bin = filepath.Join(t.TempDir(), "andaru")
		build := exec.Command("go", "build", "-o", bin, "github.com/andaru-project/andaru/cmd/andaru")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build engine binary: %v\n%s", err, out)
		}
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("unshare", "--mount", "--propagation", "private", exe, "--engine-enosp")
	cmd.Env = append(os.Environ(), "ANDARU_TEST_BINARY="+bin)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("actual engine fencing proof: %v\n%s", e, out)
	}
}
func engineENOSP() error {
	bin := os.Getenv("ANDARU_TEST_BINARY")
	if !filepath.IsAbs(bin) {
		return errors.New("ANDARU_TEST_BINARY is required")
	}
	root, e := os.MkdirTemp("/var/tmp", "andaru-api-full-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(root)
	disk := filepath.Join(root, "disk")
	if e = os.Mkdir(disk, 0700); e != nil {
		return e
	}
	if e = syscall.Mount("tmpfs", disk, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=8m,mode=0700"); e != nil {
		return e
	}
	defer syscall.Unmount(disk, 0)
	sock := filepath.Join(root, "api", "engine.sock")
	state := filepath.Join(disk, "state")
	var diagnostics bytes.Buffer
	start := func() (*exec.Cmd, error) {
		cmd := exec.Command(bin, "engine", "--socket", sock, "--state-dir", state)
		cmd.Stderr = &diagnostics
		if e := cmd.Start(); e != nil {
			return nil, e
		}
		return cmd, nil
	}
	child, e := start()
	if e != nil {
		return e
	}
	defer func() {
		if child.ProcessState == nil {
			child.Process.Kill()
			child.Wait()
		}
	}()
	client := unixTestClient(sock)
	ready := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for {
			r, _ := http.NewRequestWithContext(ctx, "GET", "http://unix/api/v1/config", nil)
			response, e := client.Do(r)
			if e == nil {
				io.Copy(io.Discard, response.Body)
				response.Body.Close()
				if response.StatusCode == 200 {
					return nil
				}
			}
			if ctx.Err() != nil {
				return fmt.Errorf("engine not ready: %s", diagnostics.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if e = ready(); e != nil {
		return e
	}
	filler := filepath.Join(disk, "filler")
	f, e := os.Create(filler)
	if e != nil {
		return e
	}
	chunk := make([]byte, 65536)
	for {
		if _, e = f.Write(chunk); e != nil {
			break
		}
	}
	f.Close()
	request, _ := http.NewRequest("POST", "http://unix/api/v1/config/zones", strings.NewReader(`{"name":"full"}`))
	response, e := client.Do(request)
	if e != nil {
		return fmt.Errorf("failing response was lost: %w", e)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 503 {
		return fmt.Errorf("full store returned %d: %s", response.StatusCode, body)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	select {
	case e = <-done:
		var status *exec.ExitError
		if !errors.As(e, &status) || status.ExitCode() != 1 {
			return fmt.Errorf("fenced engine did not exit 1: %v", e)
		}
	case <-time.After(30 * time.Second):
		child.Process.Kill()
		<-done
		return errors.New("fenced engine failed to drain")
	}
	if _, e = os.Lstat(sock); !os.IsNotExist(e) {
		return errors.New("fenced engine left its socket")
	}
	os.Remove(filler)
	diagnostics.Reset()
	child, e = start()
	if e != nil {
		return e
	}
	if e = ready(); e != nil {
		return e
	}
	child.Process.Signal(syscall.SIGTERM)
	if e = child.Wait(); e != nil {
		return e
	}
	fmt.Println("engine 503, drained exit 1, complete reopen PASS")
	return nil
}

func TestPolicyRoutes(t *testing.T) {
	h, _ := configurationFixture(t)
	rule := func(name string) string {
		return `{"name":"` + name + `","enabled":true,"action":"accept","from":{"zones":[],"addresses":[]},"to":{"zones":[],"addresses":[]},"ports":[],"log":false}`
	}
	expect := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
		}
	}
	a := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/rules", rule("a"), "")))
	b := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/rules", rule("b"), "")))
	w := configCall(h, "POST", "/api/v1/config/rules?before="+a, rule("c"), "")
	expect(w, 201)
	c := valueID(t, apiObject(t, w))

	list := func() (ids []string, tag string) {
		t.Helper()
		w := configCall(h, "GET", "/api/v1/config/rules", "", "")
		expect(w, 200)
		var v struct {
			Items   []config.ObjectView
			Version string
		}
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.Version == "" {
			t.Fatalf("list %s: %v", w.Body, err)
		}
		for _, item := range v.Items {
			ids = append(ids, valueID(t, item))
		}
		return ids, w.Header().Get("ETag")
	}
	ids, tag := list()
	if !slices.Equal(ids, []string{c, a, b}) || tag == "" {
		t.Fatalf("order %v tag %q", ids, tag)
	}
	expect(configCall(h, "PUT", "/api/v1/config/rules/order", `["`+b+`","`+a+`","`+c+`"]`, ""), 428)
	expect(configCall(h, "PUT", "/api/v1/config/rules/order", `["`+b+`","`+a+`"]`, tag), 422)
	expect(configCall(h, "PUT", "/api/v1/config/rules/order", `["`+b+`","`+a+`","`+c+`"]`, tag), 200)
	expect(configCall(h, "PUT", "/api/v1/config/rules/order", `["`+c+`","`+a+`","`+b+`"]`, tag), 412)
	if ids, _ = list(); !slices.Equal(ids, []string{b, a, c}) {
		t.Fatalf("order after PUT %v", ids)
	}

	expect(configCall(h, "GET", "/api/v1/config/management", "", ""), 200)
	expect(configCall(h, "PUT", "/api/v1/config/nat/outbound", `{"mode":"automatic"}`, `"nat.outbound.0"`), 200)
	w = configCall(h, "GET", "/api/v1/config/nat/outbound", "", "")
	expect(w, 200)
	if !strings.Contains(w.Body.String(), `"automatic"`) {
		t.Fatalf("outbound %s", w.Body)
	}
	addr := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/aliases/addresses", `{"name":"nas","kind":"host","address":"192.0.2.10"}`, "")))
	expect(configCall(h, "GET", "/api/v1/config/aliases/addresses/"+addr, "", ""), 200)
	expect(configCall(h, "POST", "/api/v1/config/aliases/ports", `{"name":"dns","protocol":"udp","ports":["53"]}`, ""), 201)
	expect(configCall(h, "GET", "/api/v1/config/aliases/sideways", "", ""), 404)
}

func TestFilterRoutesMatchTheContract(t *testing.T) {
	h, _ := configurationFixture(t)
	instance, e := jsonschema.UnmarshalJSON(bytes.NewReader(configCall(h, "GET", "/api/v1/schema", "", "").Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	compiler.AssertFormat()
	if e = compiler.AddResource("https://andaru.invalid/api/v1/schema", instance); e != nil {
		t.Fatal(e)
	}
	conforms := func(def, doc string) {
		t.Helper()
		sch, e := compiler.Compile("https://andaru.invalid/api/v1/schema#/$defs/" + def)
		if e != nil {
			t.Fatal(e)
		}
		v, e := jsonschema.UnmarshalJSON(strings.NewReader(doc))
		if e != nil {
			t.Fatal(e)
		}
		if e = sch.Validate(v); e != nil {
			t.Fatalf("%s violates %s: %v", doc, def, e)
		}
	}
	rule := `{"name":"a","enabled":true,"action":"accept","from":{"zones":[],"addresses":[]},"to":{"zones":[],"addresses":[]},"ports":[],"log":false}`
	for _, body := range []string{rule, `{"name":"nas","kind":"host","address":"192.0.2.10"}`, `{"name":"dns","protocol":"udp","ports":["53"]}`,
		`{"segment":"seg_00000001-0000-4000-8000-000000000001"}`, `{"mode":"automatic"}`,
		`{"name":"Night","ranges":[{"weekdays":[1],"start":"22:00","end":"06:00"}]}`, `{"timeZone":"Europe/Amsterdam"}`} {
		conforms("objectWrite", body)
	}
	for path, body := range map[string]string{
		"/api/v1/config/rules": rule, "/api/v1/config/aliases/addresses": `{"name":"nas","kind":"host","address":"192.0.2.10"}`,
		"/api/v1/config/aliases/ports":          `{"name":"dns","protocol":"udp","ports":["53"]}`,
		"/api/v1/config/pfblockerng/hooks":      `{"name":"hook_pre_a.star","content":"def hook(ctx):\n    pass\n","timeout":60,"enabled":true}`,
		"/api/v1/config/pfblockerng/dnsFeeds":   `{"name":"Typed","kind":"custom","content":"domains","text":"ads.example\n"}`,
		"/api/v1/config/pfblockerng/dnsLists":   `{"name":"Ads","enabled":false}`,
		"/api/v1/config/pfblockerng/users":      `{"name":"Ana","identifiers":["192.0.2.10"]}`,
		"/api/v1/config/pfblockerng/userGroups": `{"name":"Children","networks":["192.0.2.0/24"]}`,
		"/api/v1/config/pfblockerng/scripts":    `{"name":"ip_pre_a.star","content":"def transform(text):\n    return text\n"}`,
		"/api/v1/config/schedules":              `{"name":"Night","ranges":[{"weekdays":[1],"start":"22:00","end":"06:00"}]}`,
	} {
		w := configCall(h, "POST", path, body, "")
		if w.Code != 201 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		conforms("objectView", w.Body.String())
	}
	w := configCall(h, "PUT", "/api/v1/config/nat/outbound", `{"mode":"automatic"}`, `"nat.outbound.0"`)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	conforms("objectView", w.Body.String())
	conforms("objectView", configCall(h, "GET", "/api/v1/config/nat/outbound", "", "").Body.String())
	conforms("objectView", configCall(h, "GET", "/api/v1/config/management", "", "").Body.String())
	// A rule list carries its own order version.
	list := configCall(h, "GET", "/api/v1/config/rules", "", "")
	if !strings.Contains(list.Body.String(), `"version"`) {
		t.Fatalf("list lacks its version: %s", list.Body)
	}
	conforms("collectionView", list.Body.String())

	var api struct {
		Paths      map[string]map[string]json.RawMessage
		Components struct {
			Schemas map[string]json.RawMessage
		}
	}
	if e := json.Unmarshal(configCall(h, "GET", "/api/v1/openapi.json", "", "").Body.Bytes(), &api); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"/api/v1/config/management", "/api/v1/config/nat/outbound"} {
		for _, method := range []string{"put", "delete"} {
			var op struct {
				Parameters []struct {
					Name     string
					Required bool
				}
			}
			if e := json.Unmarshal(api.Paths[path][method], &op); e != nil || len(op.Parameters) != 1 || op.Parameters[0].Name != "If-Match" || !op.Parameters[0].Required {
				t.Fatalf("%s %s declares no required If-Match: %s", method, path, api.Paths[path][method])
			}
		}
	}
	var changed struct {
		Properties struct{ Collection struct{ Enum []string } }
	}
	var envelope struct {
		Properties struct {
			Error struct {
				Properties struct {
					Current struct {
						Properties struct{ Collection struct{ Enum []string } }
					}
				}
			}
		}
	}
	if e := json.Unmarshal(api.Components.Schemas["ChangedObject"], &changed); e != nil {
		t.Fatal(e)
	}
	if e := json.Unmarshal(api.Components.Schemas["ErrorEnvelope"], &envelope); e != nil {
		t.Fatal(e)
	}
	for _, enum := range [][]string{changed.Properties.Collection.Enum, envelope.Properties.Error.Properties.Current.Properties.Collection.Enum} {
		for _, name := range []string{"aliases.addresses", "aliases.ports", "rules", "management", "nat.outbound"} {
			if !slices.Contains(enum, name) {
				t.Fatalf("collection enum %v lacks %s", enum, name)
			}
		}
	}
}

// An unset singleton is a resource without a value, not a missing one: 200 with a null value at version 0, the tag a
// first save names, so a client reads "not set" without an error answer.
func TestUnsetSingletonsAnswerANullValue(t *testing.T) {
	h, _ := configurationFixture(t)
	unset := func(path, tag string) {
		t.Helper()
		for _, method := range []string{"GET", "HEAD"} {
			w := configCall(h, method, path, "", "")
			if w.Code != 200 || w.Header().Get("ETag") != tag || w.Header().Get("Andaru-Saved-Version") == "" {
				t.Fatalf("%s %s: %d %q %v %s", method, path, w.Code, w.Header().Get("ETag"), w.Header(), w.Body)
			}
			if method == "GET" && w.Body.String() != `{"value":null,"version":"0"}`+"\n" {
				t.Fatalf("GET %s: %q", path, w.Body)
			}
		}
	}
	for _, path := range []string{"management", "nat/outbound", "dns", "upnp", "metrics", "logs", "system", "oidc", "clock", "pfblockerng/ipSettings", "pfblockerng/dnsSettings"} {
		unset("/api/v1/config/"+path, `"`+strings.ReplaceAll(path, "/", ".")+`.0"`)
	}
	// One deleted after a save reads as unset again, and its tag still names the first save's version.
	if w := configCall(h, "PUT", "/api/v1/config/nat/outbound", `{"mode":"automatic"}`, `"nat.outbound.0"`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w := configCall(h, "DELETE", "/api/v1/config/nat/outbound", "", `"nat.outbound.1"`); w.Code/100 != 2 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	unset("/api/v1/config/nat/outbound", `"nat.outbound.0"`)
	assertAPIError(t, configCall(h, "DELETE", "/api/v1/config/nat/outbound", "", `"nat.outbound.0"`), 404, "NOT_FOUND")
}

func TestSingletonAndOrderTagsAreNotInterchangeable(t *testing.T) {
	h, _ := configurationFixture(t)
	// Another resource's tag must not pass as "unset" (version 0).
	assertAPIError(t, configCall(h, "PUT", "/api/v1/config/nat/outbound", `{"mode":"automatic"}`, `"management.1"`), 412, "PRECONDITION_FAILED")
	assertAPIError(t, configCall(h, "PUT", "/api/v1/config/rules/order", `[]`, `"nat.outbound.0"`), 412, "PRECONDITION_FAILED")

	rule := func(name string) string {
		return `{"name":"` + name + `","enabled":true,"action":"accept","from":{"zones":[],"addresses":[]},"to":{"zones":[],"addresses":[]},"ports":[],"log":false}`
	}
	a := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/rules", rule("a"), "")))
	b := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/rules", rule("b"), "")))
	tag := configCall(h, "GET", "/api/v1/config/rules", "", "").Header().Get("ETag")
	w := configCall(h, "PUT", "/api/v1/config/rules/order", `["`+b+`","`+a+`"]`, tag)
	var reply struct {
		SavedVersion, Version string
		Order                 []string
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || !slices.Equal(reply.Order, []string{b, a}) ||
		reply.Version != reply.SavedVersion || w.Header().Get("ETag") != `"order.`+reply.Version+`"` {
		t.Fatalf("order reply %d %s %v", w.Code, w.Body, w.Header())
	}
	if got := configCall(h, "GET", "/api/v1/config/rules", "", "").Header().Get("ETag"); got != w.Header().Get("ETag") {
		t.Fatalf("order reply tag %q, list tag %q", w.Header().Get("ETag"), got)
	}
}

func TestServiceRoutesMatchTheContract(t *testing.T) {
	h, _ := configurationFixture(t)
	instance, e := jsonschema.UnmarshalJSON(bytes.NewReader(configCall(h, "GET", "/api/v1/schema", "", "").Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	if e = compiler.AddResource("https://andaru.invalid/api/v1/schema", instance); e != nil {
		t.Fatal(e)
	}
	conforms := func(def, doc string) {
		t.Helper()
		sch, e := compiler.Compile("https://andaru.invalid/api/v1/schema#/$defs/" + def)
		if e != nil {
			t.Fatal(e)
		}
		v, _ := jsonschema.UnmarshalJSON(strings.NewReader(doc))
		if e = sch.Validate(v); e != nil {
			t.Fatalf("%s violates %s: %v", doc, def, e)
		}
	}
	batch := `{"operations":[
		{"op":"create","collection":"links","localId":"l","value":{"name":"lan","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"02:00:00:00:00:02"}},
		{"op":"create","collection":"zones","localId":"z","value":{"name":"lan"}},
		{"op":"create","collection":"segments","localId":"s","value":{"name":"lan","link":"@l","zone":"@z","addressing":{"ipv4":{"mode":"static","addresses":["192.168.40.1/24"]},"ipv6":{"mode":"none"}}}}]}`
	w := configCall(h, "POST", "/api/v1/config/changes", batch, "")
	var saved config.SaveResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &saved) != nil {
		t.Fatalf("seed: %d %s", w.Code, w.Body)
	}
	seg := saved.Created["s"]
	dhcp := `{"name":"lan","segment":"` + seg + `","ranges":[{"first":"192.168.40.128","last":"192.168.40.254"}]}`
	dns := `{"mode":"recursive","segments":["` + seg + `"]}`
	conforms("objectWrite", dhcp)
	conforms("objectWrite", dns)
	if w = configCall(h, "POST", "/api/v1/config/dhcp", dhcp, ""); w.Code != 201 {
		t.Fatalf("dhcp: %d %s", w.Code, w.Body)
	}
	conforms("objectView", w.Body.String())
	if w = configCall(h, "PUT", "/api/v1/config/dns", dns, ""); w.Code != 428 {
		t.Fatalf("dns without If-Match: %d %s", w.Code, w.Body)
	}
	if w = configCall(h, "PUT", "/api/v1/config/dns", dns, `"dns.0"`); w.Code != 200 {
		t.Fatalf("dns: %d %s", w.Code, w.Body)
	}
	conforms("objectView", w.Body.String())
	conforms("collectionView", configCall(h, "GET", "/api/v1/config/dhcp", "", "").Body.String())
	if w = configCall(h, "GET", "/api/v1/config/dns", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"localDomain":"home.arpa"`) {
		t.Fatalf("dns read back: %d %s", w.Code, w.Body)
	}
}

// The NAT lists are served exactly as the rules are.
func TestNATListRoutes(t *testing.T) {
	h, store := configurationFixture(t)
	expect := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
		}
	}
	zone := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/zones", `{"name":"outside"}`, "")))
	forward := func(name, port string) string {
		return `{"name":"` + name + `","enabled":true,"ingressZones":["` + zone + `"],"protocol":"tcp","from":[],"to":{"self":true},"ports":"` + port + `","target":{"address":"192.0.2.10"}}`
	}
	created := configCall(h, "POST", "/api/v1/config/nat/port-forwards", forward("a", "8080"), "")
	a := valueID(t, apiObject(t, created))
	expect(configCall(h, "GET", created.Header().Get("Location"), "", ""), 200)
	w := configCall(h, "POST", "/api/v1/config/nat/port-forwards?before="+a, forward("b", "8081"), "")
	expect(w, 201)
	b := valueID(t, apiObject(t, w))
	w = configCall(h, "GET", "/api/v1/config/nat/port-forwards", "", "")
	expect(w, 200)
	if !strings.HasPrefix(a, "pfw_") || strings.Index(w.Body.String(), b) > strings.Index(w.Body.String(), a) {
		t.Fatalf("list %s", w.Body)
	}
	tag := w.Header().Get("ETag")
	expect(configCall(h, "PUT", "/api/v1/config/nat/port-forwards/order", `["`+a+`"]`, tag), 422)
	expect(configCall(h, "PUT", "/api/v1/config/nat/port-forwards/order", `["`+a+`","`+b+`"]`, tag), 200)
	expect(configCall(h, "PUT", "/api/v1/config/nat/port-forwards/order", `["`+b+`","`+a+`"]`, tag), 412)
	o := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/nat/one-to-one",
		`{"name":"o","enabled":true,"zone":"`+zone+`","external":"203.0.113.20","internal":"192.0.2.30","destination":[]}`, "")))
	if !strings.HasPrefix(o, "oto_") {
		t.Fatalf("1:1 id %q", o)
	}
	// The logs name a port forward, a rule, a list and a policy as they are saved.
	w = configCall(h, "POST", "/api/v1/config/rules", `{"name":"Allow in","enabled":true,"action":"accept","from":{"zones":["`+zone+`"],"addresses":[]},"to":{"zones":["zon_firewall"],"addresses":[]},"ports":[],"log":true}`, "")
	expect(w, 201)
	list := configCall(h, "POST", "/api/v1/config/pfblockerng/ipLists", `{"name":"Abuse","enabled":false,"family":"ipv4","action":"deny","inbound":{},"log":true}`, "")
	expect(list, 201)
	group := configCall(h, "POST", "/api/v1/config/pfblockerng/userGroups", `{"name":"Children","networks":["192.0.2.0/24"]}`, "")
	expect(group, 201)
	policy := configCall(h, "POST", "/api/v1/config/pfblockerng/policies", `{"name":"Night","enabled":true,"safeSearch":true,"userGroups":["`+valueID(t, apiObject(t, group))+`"]}`, "")
	expect(policy, 201)
	names, e := savedRuleNames(store)(t.Context())
	if want := map[string]string{a: "a", b: "b", valueID(t, apiObject(t, w)): "Allow in", valueID(t, apiObject(t, list)): "Abuse", valueID(t, apiObject(t, policy)): "Night"}; e != nil || !maps.Equal(names, want) {
		t.Fatalf("names %v %v, want %v", names, e, want)
	}
	// The whole snapshot, NAT lists included, still matches the served schema.
	rawSchema := configCall(h, "GET", "/api/v1/schema", "", "")
	instance, e := jsonschema.UnmarshalJSON(bytes.NewReader(rawSchema.Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	if e = compiler.AddResource("https://andaru.invalid/api/v1/schema", instance); e != nil {
		t.Fatal(e)
	}
	snapshot, e := compiler.Compile("https://andaru.invalid/api/v1/schema#/$defs/snapshotView")
	if e != nil {
		t.Fatal(e)
	}
	served, _ := jsonschema.UnmarshalJSON(bytes.NewReader(configCall(h, "GET", "/api/v1/config", "", "").Body.Bytes()))
	if e = snapshot.Validate(served); e != nil {
		t.Fatalf("snapshot with NAT lists violates the schema: %v", e)
	}
	collection, e := compiler.Compile("https://andaru.invalid/api/v1/schema#/$defs/collectionView")
	if e != nil {
		t.Fatal(e)
	}
	for _, list := range []string{"port-forwards", "one-to-one"} {
		served, _ := jsonschema.UnmarshalJSON(bytes.NewReader(configCall(h, "GET", "/api/v1/config/nat/"+list, "", "").Body.Bytes()))
		if e = collection.Validate(served); e != nil {
			t.Fatalf("%s list violates the schema: %v", list, e)
		}
	}
	w = configCall(h, "GET", "/api/v1/config/nat/port-forwards/"+b, "", "")
	expect(w, 200)
	expect(configCall(h, "DELETE", "/api/v1/config/nat/port-forwards/"+b, "", w.Header().Get("ETag")), 200)
}

func TestDHCPv6Routes(t *testing.T) {
	h, _ := configurationFixture(t)
	zone := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/zones", `{"name":"inside"}`, "")))
	link := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/links", `{"name":"lan9","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:99"}`, "")))
	seg := valueID(t, apiObject(t, configCall(h, "POST", "/api/v1/config/segments", `{"name":"lan9","link":"`+link+`","zone":"`+zone+`","addressing":{"ipv4":{"mode":"none"},"ipv6":{"mode":"static","addresses":["fd00:9::1/64"]}}}`, "")))
	created := configCall(h, "POST", "/api/v1/config/dhcp6", `{"name":"lan9","segment":"`+seg+`","ranges":[{"first":"fd00:9::1000","last":"fd00:9::1fff"}]}`, "")
	if created.Code != 201 || !strings.HasPrefix(valueID(t, apiObject(t, created)), "dh6_") {
		t.Fatalf("create %d %s", created.Code, created.Body)
	}
	if w := configCall(h, "GET", created.Header().Get("Location"), "", ""); w.Code != 200 {
		t.Fatalf("Location %d", w.Code)
	}
	rawSchema := configCall(h, "GET", "/api/v1/schema", "", "")
	instance, e := jsonschema.UnmarshalJSON(bytes.NewReader(rawSchema.Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	if e = compiler.AddResource("https://andaru.invalid/api/v1/schema", instance); e != nil {
		t.Fatal(e)
	}
	for view, path := range map[string]string{"snapshotView": "/api/v1/config", "collectionView": "/api/v1/config/dhcp6"} {
		sch, e := compiler.Compile("https://andaru.invalid/api/v1/schema#/$defs/" + view)
		if e != nil {
			t.Fatal(e)
		}
		served, _ := jsonschema.UnmarshalJSON(bytes.NewReader(configCall(h, "GET", path, "", "").Body.Bytes()))
		if e = sch.Validate(served); e != nil {
			t.Fatalf("%s violates %s: %v", path, view, e)
		}
	}
}

func TestVirtualAddressRoutes(t *testing.T) {
	h, _ := configurationFixture(t)
	created := configCall(h, "POST", "/api/v1/config/virtualAddresses", `{"name":"dns4","address":"172.16.53.53"}`, "")
	if created.Code != 201 || !strings.HasPrefix(valueID(t, apiObject(t, created)), "vip_") {
		t.Fatalf("create %d %s", created.Code, created.Body)
	}
	if w := configCall(h, "GET", created.Header().Get("Location"), "", ""); w.Code != 200 {
		t.Fatalf("Location %d", w.Code)
	}
	rawSchema := configCall(h, "GET", "/api/v1/schema", "", "")
	instance, e := jsonschema.UnmarshalJSON(bytes.NewReader(rawSchema.Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	if e = compiler.AddResource("https://andaru.invalid/api/v1/schema", instance); e != nil {
		t.Fatal(e)
	}
	for view, path := range map[string]string{"snapshotView": "/api/v1/config", "collectionView": "/api/v1/config/virtualAddresses"} {
		sch, e := compiler.Compile("https://andaru.invalid/api/v1/schema#/$defs/" + view)
		if e != nil {
			t.Fatal(e)
		}
		served, _ := jsonschema.UnmarshalJSON(bytes.NewReader(configCall(h, "GET", path, "", "").Body.Bytes()))
		if e = sch.Validate(served); e != nil {
			t.Fatalf("%s violates %s: %v", path, view, e)
		}
	}
}

func TestStaticRouteRoutes(t *testing.T) {
	h, _ := configurationFixture(t)
	batch := configCall(h, "POST", "/api/v1/config/changes", `{"operations":[{"op":"create","collection":"links","localId":"l","value":{"name":"lan0","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:00:00:01"}},{"op":"create","collection":"zones","localId":"z","value":{"name":"lan"}},{"op":"create","collection":"segments","localId":"seg","value":{"name":"lan","link":"@l","zone":"@z","addressing":{"ipv4":{"mode":"static","addresses":["192.0.2.7/24"]},"ipv6":{"mode":"none"}}}},{"op":"create","collection":"routes","localId":"r","value":{"name":"office","destination":"10.20.0.5/24","target":{"kind":"segment","id":"@seg"},"gateway":"192.0.2.254","enabled":true}}]}`, "")
	if batch.Code != 200 {
		t.Fatalf("batch %d %s", batch.Code, batch.Body)
	}
	var result config.SaveResult
	if e := json.Unmarshal(batch.Body.Bytes(), &result); e != nil || !strings.HasPrefix(result.Created["r"], "rte_") {
		t.Fatalf("batch %s %v", batch.Body, e)
	}
	routeID := result.Created["r"]
	segID := result.Created["seg"]
	route := configCall(h, "GET", "/api/v1/config/routes/"+routeID, "", "")
	if route.Code != 200 || !strings.Contains(route.Body.String(), `"destination":"10.20.0.0/24"`) {
		t.Fatalf("get %d %s", route.Code, route.Body)
	}
	created := configCall(h, "POST", "/api/v1/config/routes", `{"name":"v6","destination":"fd00:9::/64","target":{"kind":"segment","id":"`+segID+`"},"enabled":false}`, "")
	if created.Code != 201 || !strings.HasPrefix(valueID(t, apiObject(t, created)), "rte_") {
		t.Fatalf("create %d %s", created.Code, created.Body)
	}
	secondID := valueID(t, apiObject(t, created))
	// Duplicate tuple via POST returns 422 on /destination.
	dupPost := configCall(h, "POST", "/api/v1/config/routes", `{"name":"dup","destination":"10.20.0.99/24","target":{"kind":"segment","id":"`+segID+`"},"enabled":true}`, "")
	if dupPost.Code != 422 || !strings.Contains(dupPost.Body.String(), `"/destination"`) || !strings.Contains(dupPost.Body.String(), "Another route") {
		t.Fatalf("duplicate post %d %s", dupPost.Code, dupPost.Body)
	}
	// PUT without If-Match returns 428; stale If-Match returns 412; valid If-Match updates cleanly.
	if w := configCall(h, "PUT", "/api/v1/config/routes/"+routeID, `{"name":"office","destination":"10.20.0.0/24","target":{"kind":"segment","id":"`+segID+`"},"enabled":true}`, ""); w.Code != 428 {
		t.Fatalf("put without If-Match %d %s", w.Code, w.Body)
	}
	if w := configCall(h, "PUT", "/api/v1/config/routes/"+routeID, `{"name":"office","destination":"10.20.0.0/24","target":{"kind":"segment","id":"`+segID+`"},"enabled":true}`, `"`+routeID+`.999"`); w.Code != 412 {
		t.Fatalf("put stale If-Match %d %s", w.Code, w.Body)
	}
	updated := configCall(h, "PUT", "/api/v1/config/routes/"+routeID, `{"name":"office-updated","destination":"10.20.0.7/24","target":{"kind":"segment","id":"`+segID+`"},"metric":50,"enabled":true}`, route.Header().Get("ETag"))
	if updated.Code != 200 || !strings.Contains(updated.Body.String(), `"destination":"10.20.0.0/24"`) || !strings.Contains(updated.Body.String(), `"metric":50`) {
		t.Fatalf("put %d %s", updated.Code, updated.Body)
	}
	// Saved version history includes route_changes.
	var hv config.HistoryView
	if hist := configCall(h, "GET", "/api/v1/versions?limit=1", "", ""); hist.Code != 200 || json.Unmarshal(hist.Body.Bytes(), &hv) != nil || len(hv.Items) == 0 {
		t.Fatalf("versions list %d %s", hist.Code, hist.Body)
	}
	if ver := configCall(h, "GET", "/api/v1/versions/"+string(hv.Items[0].ID), "", ""); ver.Code != 200 || !strings.Contains(ver.Body.String(), routeID) {
		t.Fatalf("version history %d %s", ver.Code, ver.Body)
	}
	segment := configCall(h, "GET", "/api/v1/config/segments/"+segID, "", "")
	refused := configCall(h, "DELETE", "/api/v1/config/segments/"+segID, "", segment.Header().Get("ETag"))
	if refused.Code != 422 || !strings.Contains(refused.Body.String(), "remains referenced") {
		t.Fatalf("delete of a routed segment %d %s", refused.Code, refused.Body)
	}
	// DELETE with If-Match removes the second route.
	second := configCall(h, "GET", "/api/v1/config/routes/"+secondID, "", "")
	if del := configCall(h, "DELETE", "/api/v1/config/routes/"+secondID, "", second.Header().Get("ETag")); del.Code != 200 {
		t.Fatalf("delete route %d %s", del.Code, del.Body)
	}
	rawSchema := configCall(h, "GET", "/api/v1/schema", "", "")
	instance, e := jsonschema.UnmarshalJSON(bytes.NewReader(rawSchema.Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	if e = compiler.AddResource("https://andaru.invalid/api/v1/schema", instance); e != nil {
		t.Fatal(e)
	}
	for view, path := range map[string]string{"snapshotView": "/api/v1/config", "collectionView": "/api/v1/config/routes"} {
		sch, e := compiler.Compile("https://andaru.invalid/api/v1/schema#/$defs/" + view)
		if e != nil {
			t.Fatal(e)
		}
		served, _ := jsonschema.UnmarshalJSON(bytes.NewReader(configCall(h, "GET", path, "", "").Body.Bytes()))
		if e = sch.Validate(served); e != nil {
			t.Fatalf("%s violates %s: %v", path, view, e)
		}
	}
}

func TestNotificationChannelRoutes(t *testing.T) {
	h, _ := configurationFixture(t)
	created := configCall(h, "POST", "/api/v1/config/notifications/channels", `{"name":"ops","kind":"webhook","webhook":{"url":{"secret":"OPS_URL","set":"https://hooks.example/x","expectedVersion":"0"}}}`, "")
	if created.Code != 201 || !strings.HasPrefix(valueID(t, apiObject(t, created)), "ntf_") {
		t.Fatalf("create %d %s", created.Code, created.Body)
	}
	if w := configCall(h, "GET", created.Header().Get("Location"), "", ""); w.Code != 200 {
		t.Fatalf("Location %d", w.Code)
	}
	rawSchema := configCall(h, "GET", "/api/v1/schema", "", "")
	instance, e := jsonschema.UnmarshalJSON(bytes.NewReader(rawSchema.Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	if e = compiler.AddResource("https://andaru.invalid/api/v1/schema", instance); e != nil {
		t.Fatal(e)
	}
	for view, path := range map[string]string{"snapshotView": "/api/v1/config", "collectionView": "/api/v1/config/notifications/channels"} {
		sch, e := compiler.Compile("https://andaru.invalid/api/v1/schema#/$defs/" + view)
		if e != nil {
			t.Fatal(e)
		}
		served, _ := jsonschema.UnmarshalJSON(bytes.NewReader(configCall(h, "GET", path, "", "").Body.Bytes()))
		if e = sch.Validate(served); e != nil {
			t.Fatalf("%s violates %s: %v", path, view, e)
		}
	}
}

// The channels are the notifications' settings: changing them takes notifications.manage, on their own routes and in a
// batch alike.
func TestNotificationChannelsNeedNotificationsManage(t *testing.T) {
	for path, methods := range map[string][]string{
		"/api/v1/config/notifications/channels": {"POST"}, "/api/v1/config/notifications/channels/ntf_x": {"PUT", "DELETE"},
	} {
		for _, method := range methods {
			if route, ok := routeForRequest(method, path); !ok || route.Capability != authz.NotificationsManage {
				t.Errorf("%s %s takes %s", method, path, route.Capability)
			}
		}
	}
	_, store := configurationFixture(t)
	h, _ := auditedConfiguration(t, store)
	batch := `{"operations":[{"op":"create","collection":"notifications.channels","localId":"c","value":{"name":"ops","kind":"webhook","webhook":{"url":{"secret":"OPS_URL","set":"https://hooks.example/x","expectedVersion":"0"}}}}]}`
	for _, s := range []struct {
		capabilities []authz.Capability
		refused      bool
	}{
		{[]authz.Capability{authz.ConfigurationWrite}, true},
		// A channel is sent the applies and upgrade decisions, which configuration.read alone sees.
		{[]authz.Capability{authz.ConfigurationWrite, authz.NotificationsManage}, true},
		{[]authz.Capability{authz.ConfigurationWrite, authz.NotificationsManage, authz.ConfigurationRead}, false},
	} {
		r := httptest.NewRequest("POST", "/api/v1/config/changes", strings.NewReader(batch))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(context.WithValue(r.Context(), authenticatedActorKey{}, requestActor{
			Actor: authz.Actor{Kind: authz.ActorAccount, ID: "00000000-0000-4000-8000-000000000001"}, AccountID: "00000000-0000-4000-8000-000000000001",
			Source: "unix", Capabilities: s.capabilities}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if (w.Code == 403) != s.refused {
			t.Fatalf("capabilities %v: %d %s", s.capabilities, w.Code, w.Body)
		}
	}
	// Deleting one sends nothing, so it takes notifications.manage alone.
	listed := configCall(h, "GET", "/api/v1/config/notifications/channels", "", "")
	var collection struct {
		Items []struct {
			Value   struct{ ID string }
			Version string
		}
	}
	if e := json.Unmarshal(listed.Body.Bytes(), &collection); e != nil || len(collection.Items) != 1 {
		t.Fatalf("channels %s %v", listed.Body, e)
	}
	del := fmt.Sprintf(`{"operations":[{"op":"delete","collection":"notifications.channels","id":%q,"expectedVersion":%q}]}`,
		collection.Items[0].Value.ID, collection.Items[0].Version)
	r := httptest.NewRequest("POST", "/api/v1/config/changes", strings.NewReader(del))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(context.WithValue(r.Context(), authenticatedActorKey{}, requestActor{
		Actor: authz.Actor{Kind: authz.ActorAccount, ID: "00000000-0000-4000-8000-000000000001"}, AccountID: "00000000-0000-4000-8000-000000000001",
		Source: "unix", Capabilities: []authz.Capability{authz.ConfigurationWrite, authz.NotificationsManage}}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code/100 != 2 {
		t.Fatalf("delete %d %s", w.Code, w.Body)
	}
}
