package generation

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// webConfig is andaru-web's configuration; its ANDARU_WEB_TLS_CERT and ANDARU_WEB_TLS_KEY name the bootstrap pair.
const webConfig = "/etc/andaru/web.conf"

// WebCertificateSHA256 is the SHA-256 fingerprint of the certificate andaru-web serves, chosen under root as andaru-web
// chooses it at its start: the managed pair when it loads, otherwise the bootstrap pair web.conf names. It is written as
// upper-case hex pairs joined by colons, as browsers show it. It is read on each call, so it follows a new managed
// certificate or a replaced bootstrap one, and it is empty when it cannot be known: no pair loads, or andaru-web has
// not yet confirmed a reload onto a new managed pair.
func WebCertificateSHA256(root string) string {
	if _, err := os.Lstat(filepath.Join(root, webReloadPending)); err == nil {
		return ""
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(root, WebCertificate), filepath.Join(root, WebKey))
	if err != nil {
		config, err := os.ReadFile(filepath.Join(root, webConfig))
		if err != nil {
			return ""
		}
		var certificate, key string
		for line := range strings.Lines(string(config)) {
			name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			value = strings.Trim(value, `"'`)
			switch name {
			case "ANDARU_WEB_TLS_CERT":
				certificate = value
			case "ANDARU_WEB_TLS_KEY":
				key = value
			}
		}
		if certificate == "" || key == "" {
			return ""
		}
		if pair, err = tls.LoadX509KeyPair(filepath.Join(root, certificate), filepath.Join(root, key)); err != nil {
			return ""
		}
	}
	return strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(pair.Certificate[0])), " ", ":")
}
