package generation

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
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
	// The web interface's own certificate, as render names it in web.conf, kept across generations so its fingerprint stays.
	webTLSCertificate = "/etc/andaru/tls/web.crt"
	webTLSKey         = "/etc/andaru/tls/web.key"
)

// web runs andaru-web on the generation's files and restarts the engine when its web arguments changed, after making
// sure the certificate names every address andaru-web listens on. It goes last: the engine that asked for this verb
// may be restarted, which never stops the verb.
func (r Realizer) web(ctx context.Context, from, to []placed) error {
	renewed := false
	if conf, ok := find(to, webConf); ok {
		var err error
		// The management zones' addresses too, which the address sync has andaru-web listen on. The filter loaded them
		// before this web.conf was written: one it names now is left out of the zone file.
		zones, _ := os.ReadFile(r.Root + ZoneEnv)
		var names []string
		if m := zonesComment.FindSubmatch(zones); m != nil && json.Unmarshal(m[1], &names) == nil {
			if beside := r.zoneFileBeside(names, webListenAddresses(zones), conf.data); !bytes.Equal(beside, zones) {
				if err := r.writeZoneFile(beside); err != nil {
					return fmt.Errorf("the management zones' listeners: %w", err)
				}
				zones = beside
			}
		}
		if renewed, err = r.webCertificate(append(webListenAddresses(conf.data), webListenAddresses(zones)...)); err != nil {
			return fmt.Errorf("the web interface's certificate: %w", err)
		}
	}
	errs := []error{r.runOn(ctx, webUnit, from, to, webConf, engineWebConf)}
	// A new certificate under an unchanged web.conf: runOn left andaru-web serving the old one.
	if renewed && !differs(from, to, webConf) {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", webUnit); err != nil {
			errs = append(errs, fmt.Errorf("restart %s: %w", webUnit, err))
		}
	}
	if differs(from, to, engineWebConf) {
		// try-restart: an engine that is not running reads the file when it starts.
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", engineUnit); err != nil {
			errs = append(errs, fmt.Errorf("restart %s: %w", engineUnit, err))
		}
	}
	return errors.Join(errs...)
}

// differs says whether path was added, removed or changed between from and to.
func differs(from, to []placed, path string) bool {
	prev, had := find(from, path)
	next, has := find(to, path)
	return had != has || had && (placedDigest(prev) == "" || placedDigest(prev) != placedDigest(next))
}

// webListenAddresses are the addresses the --listen arguments of web.conf or of the zone file name.
func webListenAddresses(conf []byte) []netip.Addr {
	var out []netip.Addr
	for line := range strings.Lines(string(conf)) {
		key, args, _ := strings.Cut(strings.TrimSpace(line), "=")
		if key != "ANDARU_WEB_ARGS" && key != "ANDARU_WEB_ZONE_ARGS" {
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
// unless the one in place already names every address, and says whether it did. The key is andaru-web's, 0400; the
// certificate is public.
func (r Realizer) webCertificate(addrs []netip.Addr) (bool, error) {
	if data, err := os.ReadFile(r.Root + webTLSCertificate); err == nil {
		if block, _ := pem.Decode(data); block != nil {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil && slices.IndexFunc(addrs, func(a netip.Addr) bool {
				return !slices.ContainsFunc(c.IPAddresses, func(ip net.IP) bool { return ip.Equal(net.IP(a.AsSlice())) })
			}) < 0 {
				// The key must still be the certificate's: a renewal cut short may have replaced only the key.
				if _, err := tls.LoadX509KeyPair(r.Root+webTLSCertificate, r.Root+webTLSKey); err == nil {
					return false, nil
				}
			}
		}
	}
	uid, gid, err := lookupWebUser()
	if err != nil {
		return false, fmt.Errorf("look up andaru-web: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return false, err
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
		return false, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return false, err
	}
	if err = os.MkdirAll(filepath.Dir(r.Root+webTLSCertificate), 0o755); err != nil {
		return false, err
	}
	// The key first: andaru-web, restarted after this, never finds a certificate without its key.
	if _, err = writeOwned(r.Root+webTLSKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o400, uid, gid, ""); err != nil {
		return false, err
	}
	return true, writeAtomic(r.Root+webTLSCertificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}
