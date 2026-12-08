//go:build integration

package engine

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/render"
)

// A CA Andaru generated gets its CRL from the renewer, revokes a certificate it issued once through the route, and
// renews its CRL with the revocation kept; a certificate no stored CA issued is refused.
func TestCRLRevokeRoute(t *testing.T) {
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
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	pkiH := &pkiAPI{store: store, coordinator: newSecurityCoordinator(nil, audits, stateDir), now: func() time.Time { return at }}
	configuration := newSavedHandlerWithPKI(store, host.ReadLinks, host.ReadRealizerFacts, http.NotFoundHandler(), nil, pkiH)
	h := newHandlerWithDeps(handlerDeps{readLinks: host.ReadLinks, configuration: configuration, pkiAPI: pkiH})
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := rootRequest(method, path)
		r.Body = io.NopCloser(strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	value := func(w *httptest.ResponseRecorder, code int) map[string]any {
		t.Helper()
		var v struct {
			Value map[string]any `json:"value"`
		}
		if w.Code != code || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return v.Value
	}
	ca := value(call("POST", "/api/v1/pki/cas/generate", `{"name":"Root","commonName":"Andaru Root","keyAlgorithm":"ecdsa-p256","validDays":3650}`), http.StatusCreated)
	caID := ca["id"].(string)
	crt := value(call("POST", "/api/v1/pki/certificates/generate", `{"name":"laptop","caId":"`+caID+`","commonName":"laptop","usage":"client","keyAlgorithm":"ecdsa-p256","validDays":90}`), http.StatusCreated)

	renewer := newCRLRenewer(store, nil)
	renewer.now = func() time.Time { return at }
	renewer.check(ctx)
	if due, err := store.CRLsDue(ctx, at.Add(crlRenewBefore)); err != nil || len(due) != 0 {
		t.Fatalf("due after the first check: %v %v", due, err)
	}

	revoked := value(call("POST", "/api/v1/pki/certificates/"+crt["id"].(string)+"/revoke", ""), http.StatusOK)
	crl := revoked["crl"].(map[string]any)
	list := crl["revoked"].([]any)
	if revoked["id"] != caID || len(list) != 1 || list[0].(map[string]any)["serial"] != crt["serial"] || crl["nextUpdate"] != "2027-05-30T12:00:00Z" {
		t.Fatalf("revoked %v", revoked)
	}
	if w := call("POST", "/api/v1/pki/certificates/"+crt["id"].(string)+"/revoke", ""); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "config.pki.alreadyRevoked") {
		t.Fatalf("revoked twice: %d %s", w.Code, w.Body)
	}
	if w := call("GET", "/api/v1/pki/certificates/"+crt["id"].(string)+"/revoke", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", w.Code)
	}
	events, err := audits.ListEvents(ctx, 0, 100)
	if err != nil || !slices.ContainsFunc(events, func(e audit.Event) bool {
		return e.Action == audit.ActionCertificateRevoked && e.Target == crt["id"] && e.Result == audit.ResultSuccess
	}) {
		t.Fatalf("not audited: %+v %v", events, err)
	}

	// An OpenVPN server of the CA, rendered from what an apply reads, checks the CRL that revokes the certificate.
	server := value(call("POST", "/api/v1/pki/certificates/generate", `{"name":"vpn","caId":"`+caID+`","commonName":"vpn.example.com","usage":"server","keyAlgorithm":"ecdsa-p256","validDays":90}`), http.StatusCreated)
	if w := call("POST", "/api/v1/config/changes", `{"operations":[{"op":"create","collection":"zones","localId":"z","value":{"name":"vpn"}},`+
		`{"op":"create","collection":"vpn.openvpn","value":{"name":"road","enabled":true,"role":"server","ifname":"ovpn0","zone":"@z","protocol":"udp","port":1194,`+
		`"caId":"`+caID+`","certId":"`+server["id"].(string)+`","tunnelNetwork4":"10.8.0.0/24"}}]}`); w.Code != http.StatusOK {
		t.Fatalf("server: %d %s", w.Code, w.Body)
	}
	in, err := store.ApplyInput(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := render.Network(render.Input{Declaration: in.Value, Secrets: in.Secrets, CertificateKeys: in.CertificateKeys, Catalog: in.Catalog, StateDir: stateDir})
	if err != nil {
		t.Fatal(err)
	}
	var conf, crlFile string
	for _, f := range rendered.Files {
		switch f.Path {
		case render.OpenVPNDir + "ovpn0/openvpn.conf":
			conf = f.Content
		case render.OpenVPNDir + "ovpn0/crl.pem":
			crlFile = f.Content
		}
	}
	block, _ := pem.Decode([]byte(crlFile))
	if !strings.Contains(conf, "\ncrl-verify "+render.OpenVPNDir+"ovpn0/crl.pem\n") || block == nil {
		t.Fatalf("openvpn.conf:\n%s\ncrl.pem:\n%s", conf, crlFile)
	}
	if list, err := x509.ParseRevocationList(block.Bytes); err != nil || len(list.RevokedCertificateEntries) != 1 || fmt.Sprintf("%x", list.RevokedCertificateEntries[0].SerialNumber) != crt["serial"] {
		t.Fatalf("rendered CRL %v %v", list, err)
	}

	// Four months on the CRL is due: renewed, it keeps the revocation.
	at = at.Add(130 * 24 * time.Hour)
	renewer.check(ctx)
	if due, err := store.CRLsDue(ctx, at.Add(crlRenewBefore)); err != nil || len(due) != 0 {
		t.Fatalf("still due: %v %v", due, err)
	}
	w := call("GET", "/api/v1/config/pki/cas/"+caID, "")
	if renewedCA := value(w, http.StatusOK); renewedCA["crl"].(map[string]any)["nextUpdate"] != "2027-10-07T12:00:00Z" || len(renewedCA["crl"].(map[string]any)["revoked"].([]any)) != 1 {
		t.Fatalf("renewed %v", renewedCA)
	}
}
