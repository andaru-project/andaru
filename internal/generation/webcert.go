package generation

import (
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// webConfig is andaru-web's configuration; its ANDARU_WEB_TLS_CERT names the bootstrap certificate.
const webConfig = "/etc/andaru/web.conf"

// WebCertificateSHA256 is the SHA-256 fingerprint of the certificate andaru-web serves, chosen under root as andaru-web
// chooses it: the managed pair when both of its files exist, otherwise the bootstrap certificate web.conf names. It is
// written as upper-case hex pairs joined by colons, as browsers show it, and is empty when there is none to read. It is
// read on each call, so it follows a new managed certificate or a replaced bootstrap one.
func WebCertificateSHA256(root string) string {
	path := filepath.Join(root, WebCertificate)
	_, certErr := os.Stat(path)
	_, keyErr := os.Stat(filepath.Join(root, WebKey))
	if certErr != nil || keyErr != nil {
		config, err := os.ReadFile(filepath.Join(root, webConfig))
		if err != nil {
			return ""
		}
		path = ""
		for line := range strings.Lines(string(config)) {
			if value, ok := strings.CutPrefix(strings.TrimSpace(line), "ANDARU_WEB_TLS_CERT="); ok && value != "" {
				path = filepath.Join(root, value)
			}
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	return strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(block.Bytes)), " ", ":")
}
