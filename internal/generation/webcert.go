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
// written as upper-case hex pairs joined by colons, as browsers show it. It is read on each call, so it follows a new
// managed certificate or a replaced bootstrap one, and it is empty when it cannot be known: there is no certificate to
// read, or andaru-web has not yet confirmed a reload onto a new managed pair. It reads no key: the engine, root
// without capabilities, cannot read the managed one.
func WebCertificateSHA256(root string) string {
	if _, err := os.Lstat(filepath.Join(root, webReloadPending)); err == nil {
		return ""
	}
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
				path = filepath.Join(root, strings.Trim(value, `"'`))
			}
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	// The first certificate, as tls.LoadX509KeyPair takes it: blocks of other types before it are skipped.
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" {
			return strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(block.Bytes)), " ", ":")
		}
	}
	return ""
}
