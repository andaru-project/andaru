package generation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// webPair is a self-signed certificate and its key as PEM, and the certificate's fingerprint as browsers show it.
func webPair(t *testing.T) (certificate, key, fingerprint string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(der)), " ", ":")
}

func TestWebCertificateSHA256(t *testing.T) {
	root := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := WebCertificateSHA256(root); got != "" {
		t.Fatalf("without a web configuration: %q", got)
	}
	bootstrapCert, bootstrapKey, bootstrap := webPair(t)
	write(webConfig, "ANDARU_WEB_LISTEN=192.0.2.1:8443\nANDARU_WEB_TLS_CERT=\"/etc/andaru/tls/web.crt\"\nANDARU_WEB_TLS_KEY=/etc/andaru/tls/web.key\n")
	write("/etc/andaru/tls/web.crt", bootstrapCert)
	write("/etc/andaru/tls/web.key", bootstrapKey)
	if got := WebCertificateSHA256(root); got != bootstrap || len(got) != 95 {
		t.Fatalf("bootstrap: %q, want %q", got, bootstrap)
	}
	// A managed certificate without its key is not served: andaru-web serves the bootstrap pair.
	managedCert, managedKey, managed := webPair(t)
	chainCert, _, _ := webPair(t)
	write(WebCertificate, "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"+managedCert+chainCert)
	if got := WebCertificateSHA256(root); got != bootstrap {
		t.Fatalf("managed without key: %q", got)
	}
	// The first certificate: not a block of another type before it, nor the chain behind it.
	write(WebKey, managedKey)
	if got := WebCertificateSHA256(root); got != managed {
		t.Fatalf("managed: %q, want %q", got, managed)
	}
	// Until andaru-web has reloaded, it may still serve the previous certificate.
	write(webReloadPending, "1\n")
	if got := WebCertificateSHA256(root); got != "" {
		t.Fatalf("reload pending: %q", got)
	}
	if err := os.Remove(filepath.Join(root, webReloadPending)); err != nil {
		t.Fatal(err)
	}
	write(WebCertificate, managedKey)
	if got := WebCertificateSHA256(root); got != "" {
		t.Fatalf("no certificate block: %q", got)
	}
}
