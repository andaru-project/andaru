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
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/host"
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

// WebDynamicEnv holds andaru-web's and the engine's web arguments while the management segment holds an address
// from DHCP, SLAAC, DHCPv6 or a delegated prefix: every listener and origin, the static ones of web.conf included.
// Both units read it after the generation's file, so its arguments win; recovery.env still wins over it.
const WebDynamicEnv = "/run/andaru-web/dynamic.env"

// web runs andaru-web on the generation's files and restarts the engine when its web arguments changed, after making
// sure the certificate names every address andaru-web listens on. It goes last: the engine that asked for this verb
// may be restarted, which never stops the verb.
func (r Realizer) web(ctx context.Context, from, to []placed) error {
	// First, so andaru-web and the engine, restarted below for new files, read the dynamic file that goes with them.
	// A failure waits for the next network change or the timer: it never fails the apply.
	if err := r.followWeb(ctx); err != nil {
		slog.Error("follow the management addresses for the web interface", "error", err)
	}
	renewed := false
	if conf, ok := find(to, webConf); ok {
		var err error
		if renewed, err = r.webCertificate(webListenAddresses(conf.data)); err != nil {
			return fmt.Errorf("the web interface's certificate: %w", err)
		}
	}
	errs := []error{r.runOn(ctx, webUnit, from, to, webConf, engineWebConf)}
	// A new certificate under an unchanged web.conf: runOn left andaru-web serving the old one.
	if renewed && !differs(from, to, webConf) {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", webUnit); err != nil {
			errs = append(errs, fmt.Errorf("try-restart %s: %w", webUnit, err))
		}
	}
	if differs(from, to, engineWebConf) {
		// try-restart: an engine that is not running reads the file when it starts.
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", engineUnit); err != nil {
			errs = append(errs, fmt.Errorf("try-restart %s: %w", engineUnit, err))
		}
	}
	return errors.Join(errs...)
}

// FollowWeb keeps WebDynamicEnv in step with the addresses the management segment holds, when its generation asks
// for that (web.conf's ANDARU_WEB_INTERFACE), and removes it otherwise. It runs on each network change and timer.
func (r Realizer) FollowWeb(ctx context.Context) error {
	conf, _ := os.ReadFile(r.Root + webConf)
	if _, err := os.Stat(r.Root + WebDynamicEnv); webConfValue(conf, "ANDARU_WEB_INTERFACE") == "" && errors.Is(err, fs.ErrNotExist) {
		return nil // nothing to follow: the timer's run takes no lock
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return r.followWeb(ctx)
}

// followWeb holds the lock. It writes the listeners and origins of the static addresses web.conf names and of those the
// interface holds now, renews the certificate to name them, and restarts the engine and andaru-web when they changed.
// While the interface holds no address (its carrier lost for a moment, or its card gone), the file written for the
// same interface and static arguments stays: removing it would restart both, ending every browser session, and the
// address usually comes back; it stays until one is. Otherwise it lists exactly what is held, so an address lost for
// good while another is held stops being trusted as an origin. A family that returns before the other is a change too.
func (r Realizer) followWeb(ctx context.Context) error {
	conf, err := os.ReadFile(r.Root + webConf)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var want []byte
	renewed := false
	if iface := webConfValue(conf, "ANDARU_WEB_INTERFACE"); iface != "" {
		out, err := r.Run(ctx, "/usr/bin/ip", "-d", "-j", "address", "show")
		if err != nil {
			return err
		}
		links, err := host.ParseLinks(out)
		if err != nil {
			return err
		}
		addrs := webListenAddresses(conf)
		var held []netip.Addr
		var found []host.AddressStatus
		if i := slices.IndexFunc(links, func(l host.LinkStatus) bool { return l.Name == iface }); i >= 0 {
			found = links[i].Addresses
		}
		for _, a := range found {
			addr, err := netip.ParseAddr(a.Address)
			// An IPv6 address that is link-local, temporary, not yet or no longer usable is no place to serve from.
			if err != nil || addr.Is6() && (addr.IsLinkLocalUnicast() || a.Temporary || a.Tentative || a.DADFailed || a.Deprecated) ||
				slices.Contains(addrs, addr) || slices.Contains(held, addr) {
				continue
			}
			held = append(held, addr)
		}
		slices.SortFunc(held, netip.Addr.Compare) // the order ip lists them in is not a change
		static := webConfValue(conf, "ANDARU_WEB_ARGS")
		if len(held) == 0 {
			have, _ := os.ReadFile(r.Root + WebDynamicEnv)
			if webConfValue(have, "ANDARU_WEB_INTERFACE") == iface && webConfValue(have, "# static") == static {
				return nil
			}
		} else {
			addrs = append(addrs, held...)
			want = webDynamicEnv(iface, static, addrs)
			if renewed, err = r.webCertificate(addrs); err != nil {
				return fmt.Errorf("the web interface's certificate: %w", err)
			}
		}
	}
	have, err := os.ReadFile(r.Root + WebDynamicEnv)
	switch {
	case errors.Is(err, fs.ErrNotExist) && want == nil, err == nil && bytes.Equal(have, want):
		if renewed { // a renewal cut short before its restart: andaru-web still serves the old certificate
			if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", webUnit); err != nil {
				return fmt.Errorf("try-restart %s: %w", webUnit, err)
			}
		}
		return nil
	case want == nil:
		err = os.Remove(r.Root + WebDynamicEnv)
	default:
		err = writeAtomic(r.Root+WebDynamicEnv, want, 0o644)
	}
	if err != nil || conf == nil {
		return err // with no web.conf, web() has stopped andaru-web and restarted the engine
	}
	var errs []error
	// try-restart: an engine that is not running reads the file when it starts. andaru-web is started: with no static
	// address it did not run before (its ExecCondition), and with no web.conf its ConditionPathExists keeps it off.
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", engineUnit); err != nil {
		errs = append(errs, fmt.Errorf("try-restart %s: %w", engineUnit, err))
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "restart", "--no-block", webUnit); err != nil {
		errs = append(errs, fmt.Errorf("restart %s: %w", webUnit, err))
	}
	return errors.Join(errs...)
}

// webDynamicEnv is WebDynamicEnv's content for addrs on iface, recording web.conf's own arguments (static) in a comment,
// which neither unit's environment takes.
func webDynamicEnv(iface, static string, addrs []netip.Addr) []byte {
	var listen, origins, engine []string
	for _, a := range addrs {
		hostPort := netip.AddrPortFrom(a, 8443).String()
		listen = append(listen, "--listen "+hostPort)
		origins = append(origins, "--origin https://"+hostPort)
		engine = append(engine, "--web-origin https://"+hostPort)
	}
	return []byte("# Andaru: the management segment's addresses as it holds them now.\nANDARU_WEB_INTERFACE=" + iface + "\n" +
		"# static=" + static + "\n" +
		"ANDARU_WEB_ARGS=" + strings.Join(append(listen, origins...), " ") + "\n" +
		"ANDARU_ENGINE_WEB_ARGS=--web-socket /run/andaru-web/engine.sock " + strings.Join(engine, " ") + "\n")
}

// webConfValue is the value of name in web.conf, "" when it has none.
func webConfValue(conf []byte, name string) string {
	for line := range strings.Lines(string(conf)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), name+"="); ok {
			return v
		}
	}
	return ""
}

// differs says whether path was added, removed or changed between from and to.
func differs(from, to []placed, path string) bool {
	prev, had := find(from, path)
	next, has := find(to, path)
	return had != has || had && (placedDigest(prev) == "" || placedDigest(prev) != placedDigest(next))
}

// webListenAddresses are the addresses web.conf's --listen arguments name.
func webListenAddresses(conf []byte) []netip.Addr {
	var out []netip.Addr
	fields := strings.Fields(webConfValue(conf, "ANDARU_WEB_ARGS"))
	for i, f := range fields {
		if f == "--listen" && i+1 < len(fields) {
			if ap, err := netip.ParseAddrPort(fields[i+1]); err == nil {
				out = append(out, ap.Addr())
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
