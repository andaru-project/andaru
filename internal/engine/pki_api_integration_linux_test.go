//go:build integration

package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/pki"
)

func TestPKIRoutes(t *testing.T) {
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
	events, err := bus.Open(bus.Options{Path: filepath.Join(t.TempDir(), "bus.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	var mu sync.Mutex
	var renewed []bus.Event
	stop, err := events.Subscribe("certificate/renewed", func(_ string, payload []byte) {
		var e bus.Event
		_ = json.Unmarshal(payload, &e)
		mu.Lock()
		renewed = append(renewed, e)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	pkiH := &pkiAPI{store: store, coordinator: newSecurityCoordinator(nil, audits, stateDir), events: events}
	configuration := newSavedHandlerWithPKI(store, host.ReadLinks, host.ReadRealizerFacts, http.NotFoundHandler(), nil, pkiH)
	h := newHandlerWithDeps(handlerDeps{readLinks: host.ReadLinks, configuration: configuration, pkiAPI: pkiH})
	call := func(method, path, body, tag string) *httptest.ResponseRecorder {
		r := rootRequest(method, path)
		r.Body = io.NopCloser(strings.NewReader(body))
		if tag != "" {
			r.Header.Set("If-Match", tag)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	created := func(w *httptest.ResponseRecorder) (string, map[string]any) {
		t.Helper()
		if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "PRIVATE KEY") {
			t.Fatalf("create: %d %s", w.Code, w.Body)
		}
		var v struct {
			Value   map[string]any `json:"value"`
			Version string         `json:"version"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v.Value["id"].(string), v.Value
	}

	rootID, root := created(call("POST", "/api/v1/pki/cas/generate", `{"name":" Root","commonName":" Andaru Root ","organization":"Lab ","keyAlgorithm":"ecdsa-p384","validDays":3650}`, ""))
	if !strings.HasPrefix(rootID, "ca_") || root["keyRef"].(map[string]any)["isSet"] != true || root["subject"] != "CN=Andaru Root,O=Lab" {
		t.Fatalf("root CA %v", root)
	}
	interID, _ := created(call("POST", "/api/v1/pki/cas/generate", `{"name":"Issuing","commonName":"Andaru Issuing","keyAlgorithm":"ecdsa-p256","validDays":365,"parentCaId":"`+rootID+`"}`, ""))
	crtID, crt := created(call("POST", "/api/v1/pki/certificates/generate", `{"name":"fw","caId":"`+interID+`","commonName":"fw.example.com ","sans":[" fw.example.com","192.0.2.1 "],"usage":"server","keyAlgorithm":"rsa-2048","validDays":90}`, ""))
	if crt["caId"] != interID || crt["keyAlgorithm"] != "rsa-2048" || !strings.Contains(crt["chainPem"].(string), "CERTIFICATE") || len(crt["sans"].([]any)) != 2 {
		t.Fatalf("certificate %v", crt)
	}
	pem := call("GET", "/api/v1/pki/certificates/"+crtID+"/pem", "", "")
	if pem.Code != 200 || pem.Header().Get("Content-Type") != "application/x-pem-file" || strings.Count(pem.Body.String(), "BEGIN CERTIFICATE") != 2 || strings.Contains(pem.Body.String(), "PRIVATE") {
		t.Fatalf("pem: %d %q %s", pem.Code, pem.Header().Get("Content-Type"), pem.Body)
	}
	if call("GET", "/api/v1/pki/cas/"+rootID+"/pem", "", "").Code != 200 || call("GET", "/api/v1/pki/cas/ca_missing/pem", "", "").Code != 404 {
		t.Fatal("CA pem")
	}

	ca, _ := pki.NewCA(pki.CARequest{CommonName: "External", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, nil)
	issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	leaf, _ := pki.NewLeaf(pki.LeafRequest{CommonName: "ext.example.com", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	other, _ := pki.NewLeaf(pki.LeafRequest{CommonName: "other.example.com", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	body, _ := json.Marshal(map[string]string{"name": "ext", "certPem": string(leaf.CertPEM), "chainPem": string(ca.CertPEM), "privateKeyPem": string(leaf.KeyPEM)})
	importedID, _ := created(call("POST", "/api/v1/pki/certificates/import", string(body), ""))
	body, _ = json.Marshal(map[string]string{"name": "mismatch", "certPem": string(leaf.CertPEM), "privateKeyPem": string(other.KeyPEM)})
	if w := call("POST", "/api/v1/pki/certificates/import", string(body), ""); w.Code != 422 || strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Fatalf("mismatched import: %d %s", w.Code, w.Body)
	}
	// An external CA is added from its certificate alone: a trust anchor, its fields read from its PEM.
	body, _ = json.Marshal(map[string]string{"name": "Remote CA", "certPem": string(ca.CertPEM)})
	extID, ext := created(call("POST", "/api/v1/pki/cas/import", string(body), ""))
	if !strings.HasPrefix(extID, "ca_") || ext["keyRef"] != nil || ext["subject"] != ca.Info.Subject || ext["fingerprintSha256"] != ca.Info.FingerprintSHA256 || ext["notAfter"] != ca.Info.NotAfter {
		t.Fatalf("external CA %v", ext)
	}
	// An intermediate is added with the stored CA that issued it as its parent (#506), and refused before it.
	inter, _ := pki.NewCA(pki.CARequest{CommonName: "External Intermediate", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, &issuer)
	body, _ = json.Marshal(map[string]string{"name": "Remote intermediate", "certPem": string(inter.CertPEM)})
	if _, v := created(call("POST", "/api/v1/pki/cas/import", string(body), "")); v["parentCaId"] != extID || v["keyRef"] != nil {
		t.Fatalf("intermediate %v", v)
	}
	otherRoot, _ := pki.NewCA(pki.CARequest{CommonName: "Unknown", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, nil)
	otherIssuer, _ := pki.ParseIssuer(otherRoot.CertPEM, otherRoot.KeyPEM)
	orphan, _ := pki.NewCA(pki.CARequest{CommonName: "Orphan", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, &otherIssuer)
	body, _ = json.Marshal(map[string]string{"name": "orphan", "certPem": string(orphan.CertPEM)})
	if w := call("POST", "/api/v1/pki/cas/import", string(body), ""); w.Code != 422 || !strings.Contains(w.Body.String(), `"key":"pki.issuerNotStored"}]`) || !strings.Contains(w.Body.String(), `"path":"/certPem"`) {
		t.Fatalf("intermediate with no stored issuer: %d %s", w.Code, w.Body)
	}
	// Its issuer added first, it is added under it: with two issuers stored, each intermediate finds its own.
	body, _ = json.Marshal(map[string]string{"name": "Unknown root", "certPem": string(otherRoot.CertPEM)})
	otherID, _ := created(call("POST", "/api/v1/pki/cas/import", string(body), ""))
	body, _ = json.Marshal(map[string]string{"name": "orphan", "certPem": string(orphan.CertPEM)})
	if _, v := created(call("POST", "/api/v1/pki/cas/import", string(body), "")); v["parentCaId"] != otherID {
		t.Fatalf("intermediate of the second root %v", v)
	}
	// A refusal keeps its own key, which the web UI renders: a key Andaru does not accept is refused before the dates.
	weakKey, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	weakTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "weak"}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	weakDER, err := x509.CreateCertificate(rand.Reader, weakTmpl, weakTmpl, weakKey.Public(), weakKey)
	if err != nil {
		t.Fatal(err)
	}
	weakCert, err := x509.ParseCertificate(weakDER)
	if err != nil {
		t.Fatal(err)
	}
	weakPEM := string(pki.Encode(weakCert))
	body, _ = json.Marshal(map[string]string{"name": "weak", "certPem": weakPEM})
	if w := call("POST", "/api/v1/pki/cas/import", string(body), ""); w.Code != 422 || !strings.Contains(w.Body.String(), `"key":"pki.caKeyUnsupported"`) {
		t.Fatalf("weak CA: %d %s", w.Code, w.Body)
	}
	for _, bad := range []map[string]string{
		{"name": "leaf", "certPem": string(leaf.CertPEM)},
		{"name": "keyed", "certPem": string(ca.CertPEM), "privateKeyPem": string(ca.KeyPEM)},
		{"name": "", "certPem": string(ca.CertPEM)},
	} {
		body, _ = json.Marshal(bad)
		if w := call("POST", "/api/v1/pki/cas/import", string(body), ""); (w.Code != 422 && w.Code != 400) || strings.Contains(w.Body.String(), "PRIVATE KEY") {
			t.Fatalf("CA import %v: %d %s", bad["name"], w.Code, w.Body)
		}
	}
	tckID, _ := created(call("POST", "/api/v1/pki/tls-crypt-keys/generate", `{"name":"tc"}`, ""))
	// A key another server issued is imported alone, and its kind is listed; never the key itself, nor a refused one.
	kind := func(id string) string {
		var v struct {
			Value struct{ Kind string } `json:"value"`
		}
		_ = json.Unmarshal(call("GET", "/api/v1/config/pki/tls-crypt-keys/"+id, "", "").Body.Bytes(), &v)
		return v.Value.Kind
	}
	serverKey, _ := pki.TLSCryptV2ServerKey()
	clientKey, _ := pki.TLSCryptV2ClientKey(serverKey)
	static := "#\r\n# 2048 bit OpenVPN static key\r\n#\r\n-----BEGIN OpenVPN Static key V1-----\r\n" + strings.Repeat("0123456789abcdef0123456789abcdef\r\n", 16) + "-----END OpenVPN Static key V1-----"
	for _, c := range []struct{ key, kind string }{{static, "static"}, {string(clientKey), "v2-client"}} {
		body, _ := json.Marshal(map[string]string{"name": c.kind, "key": c.key})
		w := call("POST", "/api/v1/pki/tls-crypt-keys/import", string(body), "")
		if id, _ := created(w); kind(id) != c.kind || strings.Contains(w.Body.String(), "BEGIN") {
			t.Fatalf("import %s: kind %q, %s", c.kind, kind(id), w.Body)
		}
	}
	if got := kind(tckID); got != "v2-server" {
		t.Fatalf("generated key kind %q", got)
	}
	profile := "client\nremote vpn.example.com 1194\n<tls-crypt-v2>\n" + string(clientKey) + "</tls-crypt-v2>\n"
	// The probe is a line of the key's base64, which a body that echoed the key would hold as it is.
	probe := strings.Split(string(clientKey), "\n")[1]
	for _, key := range []string{profile, probe, ""} {
		body, _ := json.Marshal(map[string]string{"name": "bad", "key": key})
		if w := call("POST", "/api/v1/pki/tls-crypt-keys/import", string(body), ""); w.Code != 422 || strings.Contains(w.Body.String(), probe) {
			t.Fatalf("import %q: %d %s", key, w.Code, w.Body)
		}
	}
	for _, bad := range []struct{ path, body string }{
		{"/api/v1/pki/certificates/generate", `{"name":"x","caId":"ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f","commonName":"x","usage":"server","keyAlgorithm":"ecdsa-p256","validDays":1}`},
		{"/api/v1/pki/cas/generate", `{"name":"x","commonName":"x","keyAlgorithm":"ed25519","validDays":1}`},
		{"/api/v1/pki/tls-crypt-keys/generate", `{"name":"x","extra":1}`},
	} {
		if w := call("POST", bad.path, bad.body, ""); w.Code != 422 && w.Code != 400 {
			t.Fatalf("%s %s: %d %s", bad.path, bad.body, w.Code, w.Body)
		}
	}

	// The configuration routes list the objects and refuse a delete that would leave a reference.
	if w := call("GET", "/api/v1/config/pki/certificates", "", ""); w.Code != 200 || strings.Count(w.Body.String(), `"id":"crt_`) != 2 {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	tag := func(path string) string { return call("GET", path, "", "").Header().Get("ETag") }
	if w := call("DELETE", "/api/v1/config/pki/cas/"+rootID, "", tag("/api/v1/config/pki/cas/"+rootID)); w.Code != 422 {
		t.Fatalf("delete root CA with intermediate: %d %s", w.Code, w.Body)
	}
	if w := call("DELETE", "/api/v1/config/pki/cas/"+interID, "", tag("/api/v1/config/pki/cas/"+interID)); w.Code != 422 {
		t.Fatalf("delete referenced CA: %d %s", w.Code, w.Body)
	}
	// Replacing a certificate without keyRef keeps its key and emits certificate.renewed + bus event.
	crtObj := call("GET", "/api/v1/config/pki/certificates/"+crtID, "", "")
	var crtView struct {
		Value map[string]any `json:"value"`
	}
	if err := json.Unmarshal(crtObj.Body.Bytes(), &crtView); err != nil {
		t.Fatal(err)
	}
	delete(crtView.Value, "keyRef")
	crtView.Value["name"] = "fw-renamed"
	renameBody, _ := json.Marshal(crtView.Value)
	if w := call("PUT", "/api/v1/config/pki/certificates/"+crtID, string(renameBody), crtObj.Header().Get("ETag")); w.Code != 200 {
		t.Fatalf("PUT certificate without keyRef: %d %s", w.Code, w.Body)
	}
	if w := call("DELETE", "/api/v1/config/pki/tls-crypt-keys/"+tckID, "", tag("/api/v1/config/pki/tls-crypt-keys/"+tckID)); w.Code != 200 {
		t.Fatalf("delete tls-crypt key: %d %s", w.Code, w.Body)
	}

	events.Settle()
	mu.Lock()
	defer mu.Unlock()
	if len(renewed) != 3 || renewed[0].Type != "certificate.renewed.v1" {
		t.Fatalf("renewed events %+v", renewed)
	}
	data, _ := json.Marshal(renewed[1].Data)
	if !strings.Contains(string(data), `"certificateId":"`+importedID+`"`) || !strings.Contains(string(data), `"source":"import"`) || strings.Contains(string(data), "PRIVATE") {
		t.Fatalf("import event %s", data)
	}
	list, err := audits.ListEvents(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, e := range list {
		seen[string(e.Action)+" "+e.Target+" "+string(e.Result)]++
	}
	for _, want := range []string{
		"certificate.created " + rootID + " success", "certificate.created " + crtID + " success",
		"certificate.imported " + importedID + " success", "certificate.renewed " + crtID + " success",
		"certificate.deleted " + interID + " failure", "certificate.deleted " + tckID + " success",
	} {
		if seen[want] == 0 {
			t.Errorf("audit lacks %q: %v", want, seen)
		}
	}
}
