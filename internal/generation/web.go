package generation

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// The web interface's files (render.WebConf, render.EngineWebConf): andaru-web.service runs on the first, the engine
	// reads its web arguments from the second when it starts.
	webConf       = "/run/andaru-web/web.conf"
	engineWebConf = "/run/andaru-web/engine-web.conf"
	engineUnit    = "andaru-engine.service"
	// The web interface's own certificate (render.WebTLSCertificate), kept across generations so its fingerprint stays.
	webTLSCertificate = "/etc/andaru/tls/web.crt"
	webTLSKey         = "/etc/andaru/tls/web.key"
)

// web runs andaru-web on the generation's files and restarts the engine when its web arguments changed, after making
// sure the certificate names every address andaru-web listens on. It goes last: the engine that asked for this verb
// may be restarted, which never stops the verb.
func (r Realizer) web(ctx context.Context, from, to []placed) error {
	if conf, ok := find(to, webConf); ok {
		if err := r.webCertificate(webListenAddresses(conf.data)); err != nil {
			return fmt.Errorf("the web interface's certificate: %w", err)
		}
	}
	errs := []error{r.runOn(ctx, webUnit, from, to, webConf, engineWebConf)}
	prev, had := find(from, engineWebConf)
	next, has := find(to, engineWebConf)
	if had != has || had && (placedDigest(prev) == "" || placedDigest(prev) != placedDigest(next)) {
		// try-restart: an engine that is not running reads the file when it starts.
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", engineUnit); err != nil {
			errs = append(errs, fmt.Errorf("restart %s: %w", engineUnit, err))
		}
	}
	return errors.Join(errs...)
}

// webListenAddresses are the addresses web.conf's --listen arguments name.
func webListenAddresses(conf []byte) []netip.Addr {
	var out []netip.Addr
	for line := range strings.Lines(string(conf)) {
		args, ok := strings.CutPrefix(strings.TrimSpace(line), "ANDARU_WEB_ARGS=")
		if !ok {
			continue
		}
		fields := strings.Fields(args)
		for i, f := range fields {
			if f == "--listen" && i+1 < len(fields) {
				if ap, err := netip.ParseAddrPort(fields[i+1]); err == nil {
					out = append(out, ap.Addr())
				}
			}
		}
	}
	return out
}

// webCertificate generates a self-signed ECDSA P-256 certificate, valid for ten years, for addrs and the host name,
// unless the one in place already names every address. The key is andaru-web's, 0400; the certificate is public.
func (r Realizer) webCertificate(addrs []netip.Addr) error {
	if data, err := os.ReadFile(r.Root + webTLSCertificate); err == nil {
		if block, _ := pem.Decode(data); block != nil {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil && slices.IndexFunc(addrs, func(a netip.Addr) bool {
				return !slices.ContainsFunc(c.IPAddresses, func(ip net.IP) bool { return ip.Equal(net.IP(a.AsSlice())) })
			}) < 0 {
				if _, err := os.Stat(r.Root + webTLSKey); err == nil {
					return nil
				}
			}
		}
	}
	uid, gid, err := lookupWebUser()
	if err != nil {
		return fmt.Errorf("look up andaru-web: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	name, _ := os.Hostname()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cmp.Or(name, "andaru")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if name != "" {
		template.DNSNames = []string{name}
	}
	for _, a := range addrs {
		template.IPAddresses = append(template.IPAddresses, net.IP(a.AsSlice()))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(r.Root+webTLSCertificate), 0o755); err != nil {
		return err
	}
	// The key first: andaru-web, restarted after this, never finds a certificate without its key.
	if _, err = writeOwned(r.Root+webTLSKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o400, uid, gid, ""); err != nil {
		return err
	}
	return writeAtomic(r.Root+webTLSCertificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}
