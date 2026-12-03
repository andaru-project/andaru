package generation

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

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
	certificate := func(der string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(der)}))
	}
	if got := WebCertificateSHA256(root); got != "" {
		t.Fatalf("without a web configuration: %q", got)
	}
	write(webConfig, "ANDARU_WEB_LISTEN=192.0.2.1:8443\nANDARU_WEB_TLS_CERT=/etc/andaru/tls/web.crt\n")
	write("/etc/andaru/tls/web.crt", certificate("abc"))
	// sha256("abc")
	const bootstrap = "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
	if got := WebCertificateSHA256(root); got != bootstrap {
		t.Fatalf("bootstrap: %q", got)
	}
	// A managed certificate without its key is not served.
	write(WebCertificate, certificate("")+certificate("chain"))
	if got := WebCertificateSHA256(root); got != bootstrap {
		t.Fatalf("managed without key: %q", got)
	}
	write(WebKey, "key")
	// sha256(""): the first block, not the chain behind it.
	if got := WebCertificateSHA256(root); got != "E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:27:AE:41:E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55" {
		t.Fatalf("managed: %q", got)
	}
	write(WebCertificate, "not PEM")
	if got := WebCertificateSHA256(root); got != "" {
		t.Fatalf("unreadable managed certificate: %q", got)
	}
}
