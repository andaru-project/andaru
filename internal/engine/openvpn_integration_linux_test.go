//go:build integration

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Over the real store: instances keep their password out of every answer; status joins the running instances with
// the saved ones; disconnect is refused unless a running server has the client; profiles carry the server's CA and
// tls-crypt key, and a client key only when asked; actions and exports are audited.
func TestOpenVPNRoutes(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	stateDir := filepath.Join(privateTestDir(t), "state")
	store, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	audits, err := audit.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	runtime := generation.OpenVPNStatus{Instances: []generation.OpenVPNInstanceStatus{}}
	var kicked []string
	var kickErr error
	api := &openvpnAPI{store: store, audits: audits, stateDir: stateDir,
		status: func(_ context.Context, file string) error {
			raw, _ := json.Marshal(runtime)
			return os.WriteFile(file, raw, 0o600)
		},
		disconnect: func(_ context.Context, ifname, cid string) error {
			kicked = append(kicked, ifname+" "+cid)
			return kickErr
		}}
	pkiH := &pkiAPI{store: store, coordinator: newSecurityCoordinator(nil, audits, stateDir)}
	configuration := newSavedHandlerWithPKI(store, host.ReadLinks, host.ReadRealizerFacts, http.NotFoundHandler(), nil, pkiH)
	h := newHandlerWithDeps(handlerDeps{readLinks: host.ReadLinks, configuration: configuration, pkiAPI: pkiH, openvpnAPI: api})
	const password = "TEST_ONLY_OPENVPN_PASSWORD"
	call := func(method, path, body, tag string) *httptest.ResponseRecorder {
		r := rootRequest(method, path)
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/json")
		if tag != "" {
			r.Header.Set("If-Match", tag)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), password) {
			t.Fatalf("%s %s leaked the password: %s", method, path, w.Body)
		}
		return w
	}
	id := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var v struct {
			Value map[string]any `json:"value"`
		}
		if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("create: %d %s", w.Code, w.Body)
		}
		return v.Value["id"].(string)
	}
	caID := id(call("POST", "/api/v1/pki/cas/generate", `{"name":"VPN CA","commonName":"VPN CA","keyAlgorithm":"ecdsa-p256","validDays":365}`, ""))
	otherCA := id(call("POST", "/api/v1/pki/cas/generate", `{"name":"Other CA","commonName":"Other CA","keyAlgorithm":"ecdsa-p256","validDays":365}`, ""))
	serverCrt := id(call("POST", "/api/v1/pki/certificates/generate", `{"name":"vpn","caId":"`+caID+`","commonName":"vpn.example.com","usage":"server","keyAlgorithm":"ecdsa-p256","validDays":90}`, ""))
	laptop := id(call("POST", "/api/v1/pki/certificates/generate", `{"name":"laptop","caId":"`+caID+`","commonName":"laptop","usage":"client","keyAlgorithm":"ecdsa-p256","validDays":90}`, ""))
	stranger := id(call("POST", "/api/v1/pki/certificates/generate", `{"name":"stranger","caId":"`+otherCA+`","commonName":"stranger","usage":"client","keyAlgorithm":"ecdsa-p256","validDays":90}`, ""))
	tck := id(call("POST", "/api/v1/pki/tls-crypt-keys/generate", `{"name":"tc"}`, ""))

	batch := call("POST", "/api/v1/config/changes", `{"operations":[{"op":"create","collection":"zones","localId":"z","value":{"name":"vpn"}},`+
		`{"op":"create","collection":"vpn.openvpn","localId":"road","value":{"name":"road","enabled":true,"role":"server","ifname":"ovpn0","zone":"@z","protocol":"udp","port":1194,`+
		`"caId":"`+caID+`","certId":"`+serverCrt+`","tlsCryptKeyId":"`+tck+`","tunnelNetwork4":"10.8.0.0/24"}},`+
		`{"op":"create","collection":"vpn.openvpn","localId":"hq","value":{"name":"hq","enabled":true,"role":"client","ifname":"ovpn1","zone":"@z","protocol":"tcp","port":443,`+
		`"caId":"`+caID+`","remoteHost":"hq.example.com","serverName":"hq.example.com","username":"branch","passwordRef":{"secret":"OVPN_HQ","set":"`+password+`","expectedVersion":"0"}}},`+
		`{"op":"create","collection":"routes","value":{"name":"hq","destination":"10.70.0.0/16","target":{"kind":"openvpn","id":"@hq"},"enabled":true}}]}`, "")
	var result config.SaveResult
	if batch.Code != 200 || json.Unmarshal(batch.Body.Bytes(), &result) != nil {
		t.Fatalf("batch %d %s", batch.Code, batch.Body)
	}
	road, hq := result.Created["road"], result.Created["hq"]
	got := call("GET", "/api/v1/config/vpn/openvpn/"+hq, "", "")
	if got.Code != 200 || !strings.Contains(got.Body.String(), `"passwordRef":{"secret":"OVPN_HQ","isSet":true`) || !strings.Contains(got.Body.String(), `"dco":true`) {
		t.Fatalf("get %d %s", got.Code, got.Body)
	}
	if w := call("GET", "/api/v1/config/vpn/openvpn", "", ""); w.Code != 200 || strings.Count(w.Body.String(), `"role"`) != 2 {
		t.Fatalf("list %d %s", w.Code, w.Body)
	}
	if w := call("DELETE", "/api/v1/config/vpn/openvpn/"+hq, "", got.Header().Get("ETag")); w.Code != 422 || !strings.Contains(w.Body.String(), "remains referenced") {
		t.Fatalf("delete of a routed instance %d %s", w.Code, w.Body)
	}

	// Status.
	runtime = generation.OpenVPNStatus{Instances: []generation.OpenVPNInstanceStatus{
		{ID: road, Ifname: "ovpn0", ActiveState: "active", State: "CONNECTED", LocalAddress: "10.8.0.1", DCO: new(bool), Clients: []generation.OpenVPNClient{
			{ID: "3", CommonName: "laptop", RealAddress: "198.51.100.4:51000", VirtualAddress: "10.8.0.6", BytesReceived: 10, BytesSent: 20, ConnectedSince: 1795860000}}},
		{ID: "ovp_00000000-0000-4000-8000-000000000009", Ifname: "ovpn9", ActiveState: "active", Clients: []generation.OpenVPNClient{}},
	}}
	status := call("GET", "/api/v1/status/vpn/openvpn", "", "")
	var sv struct {
		Items []openvpnStatus `json:"items"`
	}
	if status.Code != 200 || json.Unmarshal(status.Body.Bytes(), &sv) != nil || len(sv.Items) != 2 {
		t.Fatalf("status %d %s", status.Code, status.Body)
	}
	for _, it := range sv.Items {
		switch it.ID {
		case road:
			if !it.Applied || it.ActiveState != "active" || it.State != "CONNECTED" || it.DCOEnabled == nil || len(it.Clients) != 1 || it.Clients[0].CommonName != "laptop" {
				t.Fatalf("road %+v", it)
			}
		case hq:
			if it.Applied || it.ActiveState != "inactive" || it.Clients == nil {
				t.Fatalf("hq %+v", it)
			}
		}
	}
	if entries, _ := os.ReadDir(stateDir); slices.ContainsFunc(entries, func(e os.DirEntry) bool { return strings.HasPrefix(e.Name(), "openvpn-status-") }) {
		t.Fatal("the status file stayed behind")
	}
	var openapiDoc map[string]any
	if err = json.Unmarshal(openAPIDocument, &openapiDoc); err != nil {
		t.Fatal(err)
	}
	statusSchema := openapiDoc["paths"].(map[string]any)["/api/v1/status/vpn/openvpn"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	oc := jsonschema.NewCompiler()
	if err = oc.AddResource("https://andaru.invalid/status.json", statusSchema); err != nil {
		t.Fatal(err)
	}
	statusSch, err := oc.Compile("https://andaru.invalid/status.json")
	if err != nil {
		t.Fatal(err)
	}
	statusServed, _ := jsonschema.UnmarshalJSON(bytes.NewReader(status.Body.Bytes()))
	if err = statusSch.Validate(statusServed); err != nil {
		t.Fatalf("/api/v1/status/vpn/openvpn violates OpenAPI schema: %v", err)
	}

	// Disconnect.
	kick := func(instance, cid string) *httptest.ResponseRecorder {
		return call("POST", "/api/v1/vpn/openvpn/"+instance+"/clients/"+cid+"/disconnect", "", "")
	}
	for name, c := range map[string]struct {
		instance, cid string
		code          int
		why           string
	}{
		"unknown instance":  {"ovp_00000000-0000-4000-8000-000000000000", "3", 404, "NOT_FOUND"},
		"malformed client":  {road, "x", 404, "NOT_FOUND"},
		"unknown client":    {road, "4", 404, "NOT_FOUND"},
		"client has no one": {hq, "3", 409, "OPENVPN_NOT_SERVER"},
	} {
		if w := kick(c.instance, c.cid); w.Code != c.code || !strings.Contains(w.Body.String(), c.why) {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	runtime.Instances[0].ActiveState = "activating"
	if w := kick(road, "3"); w.Code != 409 || !strings.Contains(w.Body.String(), "OPENVPN_NOT_RUNNING") {
		t.Fatalf("not running: %d %s", w.Code, w.Body)
	}
	if len(kicked) != 0 {
		t.Fatalf("a refused disconnect reached OpenVPN: %q", kicked)
	}
	runtime.Instances[0].ActiveState = "active"
	if w := kick(road, "3"); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
		t.Fatalf("disconnect %d %s", w.Code, w.Body)
	}
	kickErr = errors.New("client-kill failed")
	if w := kick(road, "3"); w.Code != 502 || !strings.Contains(w.Body.String(), "OPENVPN_CONTROL_FAILED") {
		t.Fatalf("failed disconnect %d %s", w.Code, w.Body)
	}
	if !slices.Equal(kicked, []string{"ovpn0 3", "ovpn0 3"}) {
		t.Fatalf("kicked %q", kicked)
	}

	// Profiles.
	profile := func(instance, body string) *httptest.ResponseRecorder {
		return call("POST", "/api/v1/vpn/openvpn/"+instance+"/client-profile", body, "")
	}
	w := profile(road, `{"remoteHost":"vpn.example.com","certId":"`+laptop+`"}`)
	body := w.Body.String()
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(body, "remote vpn.example.com 1194\n") || !strings.Contains(body, "proto udp\n") ||
		!strings.Contains(body, "<ca>\n-----BEGIN CERTIFICATE-----") || !strings.Contains(body, "<cert>\n") || strings.Contains(body, "<tls-crypt>") ||
		strings.Contains(body, "PRIVATE KEY") || !strings.Contains(body, "verify-x509-name \"vpn.example.com\" name\n") || !strings.Contains(body, "<key>\n# Replace this line") {
		t.Fatalf("profile %d %v %s", w.Code, w.Header(), body)
	}
	// Each profile gets a tls-crypt-v2 client key of its own.
	clientKey := func(body string) string {
		_, after, _ := strings.Cut(body, "<tls-crypt-v2>\n")
		key, _, _ := strings.Cut(after, "</tls-crypt-v2>")
		return key
	}
	again := profile(road, `{"remoteHost":"vpn.example.com","certId":"`+laptop+`"}`).Body.String()
	if key := clientKey(body); pki.TLSCryptKeyKind(secret.SecretValue(key)) != pki.TLSCryptV2Client || clientKey(again) == key {
		t.Fatalf("profile tls-crypt-v2 keys:\n%s\n%s", body, again)
	}
	// An intermediate CA comes with its root (#485).
	staffCA := id(call("POST", "/api/v1/pki/cas/generate", `{"name":"Staff CA","commonName":"Staff CA","keyAlgorithm":"ecdsa-p256","validDays":365,"parentCaId":"`+caID+`"}`, ""))
	staffCrt := id(call("POST", "/api/v1/pki/certificates/generate", `{"name":"staff vpn","caId":"`+staffCA+`","commonName":"staff.example.com","usage":"server","keyAlgorithm":"ecdsa-p256","validDays":90}`, ""))
	staff := id(call("POST", "/api/v1/config/vpn/openvpn", `{"name":"staff","enabled":true,"role":"server","ifname":"ovpn2","zone":"`+result.Created["z"]+`","protocol":"udp","port":1195,`+
		`"caId":"`+staffCA+`","certId":"`+staffCrt+`","tunnelNetwork4":"10.9.0.0/24"}`, ""))
	staffPEM, rootPEM := call("GET", "/api/v1/pki/cas/"+staffCA+"/pem", "", "").Body.String(), call("GET", "/api/v1/pki/cas/"+caID+"/pem", "", "").Body.String()
	w = profile(staff, `{"remoteHost":"vpn.example.com"}`)
	// No verify-hash: OpenVPN 3 clients refuse a profile that holds it.
	if body := w.Body.String(); w.Code != 200 || !strings.Contains(body, "<ca>\n"+strings.TrimRight(staffPEM, "\n")+"\n"+strings.TrimRight(rootPEM, "\n")+"\n</ca>\n") ||
		strings.Contains(body, "verify-hash") || !strings.Contains(body, "verify-x509-name \"staff.example.com\" name\n") {
		t.Fatalf("intermediate profile %d %s", w.Code, body)
	}
	// A private key needs certificates.manage besides vpn.control.
	controller := requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: "00000000-0000-4000-8000-000000000001"},
		AccountID: "00000000-0000-4000-8000-000000000001", Source: "unix", Capabilities: []authz.Capability{authz.VPNControl}}
	keyBody := `{"remoteHost":"vpn.example.com","certId":"` + laptop + `","includePrivateKey":true}`
	r := httptest.NewRequest("POST", "/api/v1/vpn/openvpn/"+road+"/client-profile", strings.NewReader(keyBody))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(context.WithValue(r.Context(), authenticatedActorKey{}, controller))
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, r)
	if denied.Code != 403 || strings.Contains(denied.Body.String(), "PRIVATE KEY") {
		t.Fatalf("key without certificates.manage: %d %s", denied.Code, denied.Body)
	}
	if w := profile(road, `{"remoteHost":"2001:db8::1","certId":"`+laptop+`","includePrivateKey":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), "<key>\n-----BEGIN") || !strings.Contains(w.Body.String(), "remote 2001:db8::1 1194\n") {
		t.Fatalf("profile with key %d %s", w.Code, w.Body)
	}
	for name, c := range map[string]struct {
		instance, body string
		code           int
		why            string
	}{
		"no host":      {road, `{}`, 422, "/remoteHost"},
		"host port":    {road, `{"remoteHost":"vpn.example.com:1194"}`, 422, "/remoteHost"},
		"host words":   {road, `{"remoteHost":"vpn.example.com 1194\nscript-security 2"}`, 422, "/remoteHost"},
		"key, no cert": {road, `{"remoteHost":"vpn.example.com","includePrivateKey":true}`, 422, "/includePrivateKey"},
		"other CA":     {road, `{"remoteHost":"vpn.example.com","certId":"` + stranger + `"}`, 422, "signed by the instance's CA"},
		"server cert":  {road, `{"remoteHost":"vpn.example.com","certId":"` + serverCrt + `"}`, 422, "client authentication"},
		"client":       {hq, `{"remoteHost":"vpn.example.com"}`, 409, "OPENVPN_NOT_SERVER"},
		"unknown":      {"ovp_00000000-0000-4000-8000-000000000000", `{"remoteHost":"vpn.example.com"}`, 404, "NOT_FOUND"},
	} {
		if w := profile(c.instance, c.body); w.Code != c.code || !strings.Contains(w.Body.String(), c.why) || strings.Contains(w.Body.String(), "PRIVATE KEY") {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if w := call("GET", "/api/v1/vpn/openvpn/"+road+"/client-profile", "", ""); w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatalf("GET profile %d", w.Code)
	}
	events, err := audits.ListEvents(ctx, 0, 100)
	count := map[string]int{}
	for _, e := range events {
		if (e.Action == audit.ActionOpenVPNDisconnected || e.Action == audit.ActionOpenVPNProfileExported) && e.Result != audit.ResultPending {
			count[string(e.Action)+" "+e.Target+" "+string(e.Result)]++
		}
	}
	if err != nil || count["vpn.openvpn.client_disconnected "+road+" success"] != 1 || count["vpn.openvpn.client_disconnected "+road+" failure"] != 1 ||
		count["vpn.openvpn.profile_exported "+road+" success"] != 3 || count["vpn.openvpn.profile_exported "+staff+" success"] != 1 || count["vpn.openvpn.profile_exported "+road+" failure"] != 2 {
		t.Fatalf("audit %v %v", err, count)
	}
	api.status = func(context.Context, string) error { return io.ErrUnexpectedEOF }
	if w := call("GET", "/api/v1/status/vpn/openvpn", "", ""); w.Code != 503 {
		t.Fatalf("status without realize %d %s", w.Code, w.Body)
	}
}

// A profile one Andaru exports imports into another as a client instance, in one change: its CA chain as trust
// anchors (a CA already held is used as it is), the client's certificate and key, and its tls-crypt-v2 client key.
// A refused import leaves nothing behind and never repeats a key of the profile.
func TestOpenVPNImportProfile(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	type box struct {
		store  *config.Store
		audits *audit.Store
		api    *openvpnAPI
		call   func(method, path, body string) *httptest.ResponseRecorder
		as     func(actor requestActor, method, path, body string) *httptest.ResponseRecorder
	}
	newBox := func() box {
		stateDir := filepath.Join(privateTestDir(t), "state")
		store, err := config.Open(ctx, stateDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		audits, err := audit.Open(ctx, stateDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { audits.Close() })
		api := &openvpnAPI{store: store, audits: audits, stateDir: stateDir}
		pkiH := &pkiAPI{store: store, coordinator: newSecurityCoordinator(nil, audits, stateDir)}
		configuration := newSavedHandlerWithPKI(store, host.ReadLinks, host.ReadRealizerFacts, http.NotFoundHandler(), nil, pkiH)
		h := newHandlerWithDeps(handlerDeps{readLinks: host.ReadLinks, configuration: configuration, pkiAPI: pkiH, openvpnAPI: api})
		send := func(r *http.Request, body string) *httptest.ResponseRecorder {
			r.Body = io.NopCloser(strings.NewReader(body))
			r.ContentLength = int64(len(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		}
		return box{store: store, audits: audits, api: api,
			call: func(method, path, body string) *httptest.ResponseRecorder {
				return send(rootRequest(method, path), body)
			},
			as: func(actor requestActor, method, path, body string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(method, path, nil)
				return send(r.WithContext(context.WithValue(r.Context(), authenticatedActorKey{}, actor)), body)
			}}
	}
	id := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var v struct {
			Value map[string]any `json:"value"`
		}
		if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("create: %d %s", w.Code, w.Body)
		}
		return v.Value["id"].(string)
	}

	// The server: an intermediate CA under a root, and a tls-crypt-v2 server key.
	server := newBox()
	root := id(server.call("POST", "/api/v1/pki/cas/generate", `{"name":"Root","commonName":"HQ Root","keyAlgorithm":"ecdsa-p256","validDays":365}`))
	staff := id(server.call("POST", "/api/v1/pki/cas/generate", `{"name":"Staff","commonName":"HQ Staff","keyAlgorithm":"ecdsa-p256","validDays":365,"parentCaId":"`+root+`"}`))
	serverCrt := id(server.call("POST", "/api/v1/pki/certificates/generate", `{"name":"vpn","caId":"`+staff+`","commonName":"vpn.example.com","usage":"server","keyAlgorithm":"ecdsa-p256","validDays":90}`))
	branch := id(server.call("POST", "/api/v1/pki/certificates/generate", `{"name":"branch","caId":"`+staff+`","commonName":"branch","usage":"client","keyAlgorithm":"ecdsa-p256","validDays":90}`))
	tck := id(server.call("POST", "/api/v1/pki/tls-crypt-keys/generate", `{"name":"tc"}`))
	zone := id(server.call("POST", "/api/v1/config/zones", `{"name":"vpn"}`))
	hq := id(server.call("POST", "/api/v1/config/vpn/openvpn", `{"name":"hq","enabled":true,"role":"server","ifname":"ovpn0","zone":"`+zone+`","protocol":"tcp","port":443,`+
		`"caId":"`+staff+`","certId":"`+serverCrt+`","tlsCryptKeyId":"`+tck+`","dataCiphers":["AES-256-GCM"],"tunnelNetwork4":"10.8.0.0/24"}`))
	exported := server.call("POST", "/api/v1/vpn/openvpn/"+hq+"/client-profile", `{"remoteHost":"vpn.example.com","certId":"`+branch+`","includePrivateKey":true}`)
	if exported.Code != 200 {
		t.Fatalf("export %d %s", exported.Code, exported.Body)
	}
	profile := exported.Body.String()
	keyLine := strings.Split(strings.SplitN(profile, "<key>\n", 2)[1], "\n")[1]
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }

	client := newBox()
	importProfile := func(b box, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := b.call("POST", "/api/v1/vpn/openvpn/import-profile", body)
		if strings.Contains(w.Body.String(), keyLine) || strings.Contains(w.Body.String(), "PRIVATE KEY") {
			t.Fatalf("the answer repeats the profile's key: %s", w.Body)
		}
		return w
	}
	counts := func(b box) string {
		t.Helper()
		var n []string
		for _, path := range []string{"pki/cas", "pki/certificates", "pki/tls-crypt-keys", "vpn/openvpn"} {
			w := b.call("GET", "/api/v1/config/"+path, "")
			var list struct {
				Items []json.RawMessage `json:"items"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil {
				t.Fatalf("list %s: %d %s", path, w.Code, w.Body)
			}
			n = append(n, strconv.Itoa(len(list.Items)))
		}
		return strings.Join(n, " ")
	}

	// The review: what would be created, and no key.
	w := importProfile(client, `{"preview":true,"profile":`+quote(profile)+`}`)
	var preview ovpnImportPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &preview) != nil || preview.RemoteHost != "vpn.example.com" || preview.Port != 443 || preview.Protocol != "tcp" ||
		preview.ServerName != "vpn.example.com" || len(preview.CAs) != 2 || !strings.Contains(preview.CAs[0].Subject, "HQ Staff") || preview.CAs[0].StoredName != "" ||
		preview.Certificate == nil || !strings.Contains(preview.Certificate.Subject, "branch") || preview.TLSCryptKey != "v2-client" || preview.Credentials {
		t.Fatalf("preview %d %s", w.Code, w.Body)
	}
	// A refused save, here for want of a zone, saves nothing.
	if w := importProfile(client, `{"name":"hq","profile":`+quote(profile)+`}`); w.Code != 422 || !strings.Contains(w.Body.String(), "/zone") || counts(client) != "0 0 0 0" {
		t.Fatalf("no zone %d %s, %s", w.Code, w.Body, counts(client))
	}
	// So does a profile with a directive Andaru does not import, naming it and nothing of the profile's.
	if w := importProfile(client, `{"preview":true,"profile":`+quote(profile+"up /bin/sh\n")+`}`); w.Code != 422 || !strings.Contains(w.Body.String(), `"directive":"up"`) || strings.Contains(w.Body.String(), "/bin/sh") {
		t.Fatalf("up %d %s", w.Code, w.Body)
	}
	branchZone := id(client.call("POST", "/api/v1/config/zones", `{"name":"hq"}`))
	w = importProfile(client, `{"name":"hq","zone":"`+branchZone+`","profile":`+quote(profile)+`}`)
	instance := id(w)
	if counts(client) != "2 1 1 1" {
		t.Fatalf("created %s", counts(client))
	}
	var saved map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &struct {
		Value *map[string]any `json:"value"`
	}{&saved})
	if saved["role"] != "client" || saved["remoteHost"] != "vpn.example.com" || saved["port"] != float64(443) || saved["protocol"] != "tcp" || saved["serverName"] != "vpn.example.com" ||
		saved["ifname"] != "ovpn0" || saved["zone"] != branchZone || saved["enabled"] != true || saved["certId"] == nil || saved["tlsCryptKeyId"] == nil || fmt.Sprint(saved["dataCiphers"]) != "[AES-256-GCM]" {
		t.Fatalf("instance %v", saved)
	}
	ca, err := client.store.PKIObject(ctx, "pki.cas", saved["caId"].(string))
	if err != nil || !strings.Contains(ca.CertPEM, strings.TrimSpace(server.call("GET", "/api/v1/pki/cas/"+staff+"/pem", "").Body.String())) || ca.Key != "" {
		t.Fatalf("CA %+v %v", ca, err)
	}
	if chain, complete, err := client.store.PKICAChain(ctx, ca.ID); err != nil || !complete || !strings.Contains(chain, strings.TrimSpace(server.call("GET", "/api/v1/pki/cas/"+root+"/pem", "").Body.String())) {
		t.Fatalf("chain %v %v", complete, err)
	}
	if crt, err := client.store.PKIObject(ctx, "pki.certificates", saved["certId"].(string)); err != nil || crt.Key == "" || crt.Unresolved {
		t.Fatalf("certificate %+v %v", crt, err)
	}
	if key, err := client.store.PKIObject(ctx, "pki.tlsCryptKeys", saved["tlsCryptKeyId"].(string)); err != nil || pki.TLSCryptKeyKind(key.Key) != pki.TLSCryptV2Client {
		t.Fatalf("tls-crypt key %v", err)
	}
	// A second profile from the same server uses the CAs already held.
	w = importProfile(client, `{"preview":true,"profile":`+quote(profile)+`}`)
	if json.Unmarshal(w.Body.Bytes(), &preview) != nil || preview.CAs[0].StoredName != "hq" || preview.CAs[1].StoredName != "hq (2)" {
		t.Fatalf("held CAs %s", w.Body)
	}
	if w := importProfile(client, `{"name":"hq2","zone":"`+branchZone+`","serverName":"other.example.com","profile":`+quote(profile)+`}`); w.Code != 201 || counts(client) != "2 2 2 2" ||
		!strings.Contains(w.Body.String(), `"serverName":"other.example.com"`) || !strings.Contains(w.Body.String(), `"ifname":"ovpn1"`) {
		t.Fatalf("second import %d %s %s", w.Code, w.Body, counts(client))
	}
	events, err := client.audits.ListEvents(ctx, 0, 100)
	imported := 0
	for _, e := range events {
		if e.Action == audit.ActionCertificateImported && e.Result == audit.ResultSuccess {
			imported++
		}
	}
	if err != nil || imported != 6 {
		t.Fatalf("audit %v %d", err, imported)
	}
	_ = instance

	// A password profile asks for the credentials; the instance keeps the password in the secret store.
	ca1 := strings.SplitN(strings.SplitN(profile, "<ca>\n", 2)[1], "</ca>", 2)[0]
	password := "TEST_ONLY_IMPORT_PASSWORD"
	userProfile := "client\nremote 192.0.2.10 1194 udp\nauth-user-pass\nverify-x509-name vpn.example.com name\n<ca>\n" + ca1 + "</ca>\n"
	other := newBox()
	otherZone := id(other.call("POST", "/api/v1/config/zones", `{"name":"hq"}`))
	// Credentials for a profile that asks for none are refused.
	if w := importProfile(other, `{"name":"user","zone":"`+otherZone+`","username":"branch","profile":`+quote(profile)+`}`); w.Code != 422 || !strings.Contains(w.Body.String(), "openvpn.import.credentialsUnused") {
		t.Fatalf("unused credentials %d %s", w.Code, w.Body)
	}
	// A CA above the instance's is named after the instance, by a name no stored CA holds.
	id(other.call("POST", "/api/v1/pki/cas/generate", `{"name":"user (2)","commonName":"HQ Root","keyAlgorithm":"ecdsa-p256","validDays":365}`))
	if w := importProfile(other, `{"name":"user","zone":"`+otherZone+`","username":"branch","profile":`+quote(userProfile)+`}`); w.Code != 422 || !strings.Contains(w.Body.String(), "/password") {
		t.Fatalf("no password %d %s", w.Code, w.Body)
	}
	w = importProfile(other, `{"name":" user ","zone":"`+otherZone+`","username":"branch","password":"`+password+`","profile":`+quote(userProfile)+`}`)
	if w.Code != 201 || strings.Contains(w.Body.String(), password) || !strings.Contains(w.Body.String(), `"username":"branch"`) || !strings.Contains(w.Body.String(), `"isSet":true`) || counts(other) != "3 0 0 1" {
		t.Fatalf("password import %d %s %s", w.Code, w.Body, counts(other))
	}
	if cas, _, err := other.store.PKICertificateAuthorities(ctx); err != nil || len(cas) != 3 || !slices.ContainsFunc(cas, func(c config.PKIObject) bool { return c.Name == "user (3)" }) {
		t.Fatalf("CA names %+v %v", cas, err)
	}
	// A CA stored while the import runs fails its save rather than storing a CA twice.
	other.api.importPlanned = func() {
		other.api.importPlanned = nil
		id(other.call("POST", "/api/v1/pki/cas/generate", `{"name":"meanwhile","commonName":"Meanwhile","keyAlgorithm":"ecdsa-p256","validDays":365}`))
	}
	if w := importProfile(other, `{"name":"race","zone":"`+otherZone+`","username":"branch","password":"`+password+`","profile":`+quote(userProfile)+`}`); w.Code != http.StatusPreconditionFailed || counts(other) != "4 0 0 1" {
		t.Fatalf("concurrent CA %d %s %s", w.Code, w.Body, counts(other))
	}
	// configuration.write is needed besides certificates.manage.
	keeper := requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: "00000000-0000-4000-8000-000000000001"},
		AccountID: "00000000-0000-4000-8000-000000000001", Source: "unix", Capabilities: []authz.Capability{authz.CertificatesManage}}
	if w := other.as(keeper, "POST", "/api/v1/vpn/openvpn/import-profile", `{"preview":true,"profile":`+quote(profile)+`}`); w.Code != 403 {
		t.Fatalf("without configuration.write %d %s", w.Code, w.Body)
	}
	if w := other.call("POST", "/api/v1/vpn/openvpn/import-profile", `{"profile":"`+strings.Repeat("x", 1<<20)+`"}`); w.Code != 413 {
		t.Fatalf("too large %d", w.Code)
	}
}
