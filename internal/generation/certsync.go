package generation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/andaru-project/andaru/internal/addon"
)

const (
	// WebCertificate and WebKey are the managed certificate andaru-web serves instead of its bootstrap one.
	WebCertificate   = "/run/andaru-web/tls.crt"
	WebKey           = "/run/andaru-web/tls.key"
	webReloadPending = "/run/andaru-web/.reload-pending"
	webUnit          = "andaru-web.service"
	// MaxCertSyncBytes is the shared size bound for staged cert-sync payloads (covers up to 64 add-ons with max PEM chains).
	MaxCertSyncBytes = 16 << 20
)

// certFileName is a certificate binding's file, or one of a certificate a settings list names (cert-<id>).
var certFileName = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_]{0,63}|cert-(crt|ca)_[0-9a-f-]{36})\.(crt|key|pem)$`)

// CertSync is what andaru realize cert-sync places: the certificates the applied generation's services name, as the
// saved head holds them now. Each consumer is one field, so the VPN services add theirs beside these.
type CertSync struct {
	// ExpectedLive, when set, checks under the generations lock that Pointers.Live still matches before writing,
	// preventing a stale payload from overwriting a concurrent activation or rollback.
	ExpectedLive *int `json:"expectedLive,omitempty"`
	// KeepWeb leaves any existing /run/andaru-web managed certificate untouched (e.g., when the live generation
	// bound a certificate that was subsequently deleted in saved head before an Apply).
	KeepWeb bool `json:"keepWeb,omitempty"`
	// Web is the certificate andaru-web serves; nil removes the managed one unless KeepWeb is true.
	Web *CertPair `json:"web"`
	// Addons are, by slug, the files of each add-on's certs directory, by file name.
	Addons map[string]map[string]string `json:"addons"`
	// IPsec are the IPsec connections' certificates, keys and CRLs, by path under /run/andaru-ipsec
	// (x509/<id>.pem, private/<id>.key, x509crl/<id>.crl).
	IPsec map[string]string `json:"ipsec,omitempty"`
	// OpenVPN are, by interface name, each instance's ca.crt, crl.pem, cert.crt and cert.key.
	OpenVPN map[string]map[string]string `json:"openvpn,omitempty"`
	// Metrics is the certificate the metrics listener serves; nil leaves its files as they are.
	Metrics *CertPair `json:"metrics,omitempty"`
	// SyslogCA is the CA a TLS log forwarding checks its server against; empty leaves its file as it is.
	SyslogCA string `json:"syslogCa,omitempty"`
}

// CertPair is a PEM certificate, its chain appended, and its private key.
type CertPair struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// lookupWebUser is the andaru-web account the managed certificate belongs to; tests replace it.
var lookupWebUser = func() (uid, gid int, err error) {
	u, err := user.Lookup("andaru-web")
	if err != nil {
		return 0, 0, err
	}
	uid, err = strconv.Atoi(u.Uid)
	if err == nil {
		gid, err = strconv.Atoi(u.Gid)
	}
	return uid, gid, err
}

// Validate refuses a payload naming a file or add-on outside what cert-sync may write.
func (s CertSync) Validate() error {
	if s.Metrics != nil && (s.Metrics.Cert == "" || s.Metrics.Key == "") {
		return errors.New("cert-sync: the metrics certificate needs a certificate and a key")
	}
	if s.Web != nil && (s.Web.Cert == "" || s.Web.Key == "") {
		return errors.New("cert-sync: the web certificate needs a certificate and a key")
	}
	for slug, files := range s.Addons {
		if !addon.ValidSlug(slug) {
			return fmt.Errorf("cert-sync: invalid add-on slug %q", slug)
		}
		for name := range files {
			if !certFileName.MatchString(name) {
				return fmt.Errorf("cert-sync: invalid certificate file %q for add-on %q", name, slug)
			}
		}
	}
	for name := range s.IPsec {
		if !ipsecCredential.MatchString(ipsecDir + "/" + name) {
			return fmt.Errorf("cert-sync: invalid IPsec credential %q", name)
		}
	}
	for ifname, files := range s.OpenVPN {
		for name := range files {
			if !validOpenVPNIfname.MatchString(ifname) || !slices.Contains([]string{"ca.crt", "crl.pem", "cert.crt", "cert.key"}, name) {
				return fmt.Errorf("cert-sync: invalid OpenVPN credential %q", ifname+"/"+name)
			}
		}
	}
	return nil
}

// SyncCertificates places the certificates of s, rewriting only files whose content, owner, or SELinux label changed,
// and reloads what serves them. It runs under the generations lock, so it never interleaves with an activation placing files.
func (r Realizer) SyncCertificates(ctx context.Context, s CertSync) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if r.StateDir != "" {
		if _, err := os.Stat(r.dir()); err == nil {
			unlock, err := r.lock()
			if err != nil {
				return err
			}
			defer unlock()
			if s.ExpectedLive != nil {
				p, err := ReadPointers(r.dir())
				if err != nil {
					return err
				}
				if *s.ExpectedLive == 0 {
					if p.Live != nil {
						return nil
					}
				} else if p.Live == nil || *p.Live != *s.ExpectedLive {
					return nil
				}
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	// One limit for every reload and restart, within the engine's wait for this verb and the lock's other waiters.
	ctx, cancel := context.WithTimeout(ctx, certSyncLimit)
	defer cancel()
	return errors.Join(r.syncWebCertificate(ctx, s.Web, s.KeepWeb), r.syncAddonCertificates(s.Addons), r.syncIPsecCertificates(ctx, s.IPsec), r.syncOpenVPNCertificates(ctx, s.OpenVPN), r.syncMetricsCertificate(ctx, s.Metrics), r.syncSyslogCA(ctx, s.SyslogCA))
}

func (r Realizer) syncWebCertificate(ctx context.Context, pair *CertPair, keepWeb bool) error {
	if keepWeb {
		return nil
	}
	webDir := filepath.Dir(r.Root + WebCertificate)
	if info, err := os.Lstat(webDir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("managed web certificate directory %s is not a real directory", webDir)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat managed web certificate directory: %w", err)
	}
	// Written before the files change, the marker keeps the reload due until it is asked for, though a retry finds them
	// matching.
	pendingMarker := r.Root + webReloadPending
	mark := func() error {
		if err := writeAtomic(pendingMarker, []byte("1\n"), 0o600); err != nil {
			return fmt.Errorf("mark %s's reload pending: %w", webUnit, err)
		}
		return nil
	}
	if pair == nil {
		for _, path := range []string{WebCertificate, WebKey} {
			if _, err := os.Lstat(r.Root + path); errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err := mark(); err != nil {
				return err
			}
			if err := os.Remove(r.Root + path); err != nil {
				return fmt.Errorf("remove the managed web certificate: %w", err)
			}
		}
	} else {
		uid, gid, err := lookupWebUser()
		if err != nil {
			return fmt.Errorf("look up andaru-web: %w", err)
		}
		// The key first: a reload between the two writes then finds a pair that does not match and keeps the old one.
		// The certificate is public and readable to all, so the engine (root without capabilities) can fingerprint it.
		for _, f := range []struct {
			path, data string
			mode       fs.FileMode
		}{{WebKey, pair.Key, 0o400}, {WebCertificate, pair.Cert, 0o444}} {
			if sameOwnedRegularFile(r.Root+f.path, []byte(f.data), f.mode, uid, gid, "") {
				continue
			}
			if err := mark(); err != nil {
				return err
			}
			if err := writeOwned(r.Root+f.path, []byte(f.data), f.mode, uid, gid, ""); err != nil {
				return fmt.Errorf("place the managed web certificate: %w", err)
			}
		}
	}
	if _, err := os.Lstat(pendingMarker); err != nil {
		return nil
	}
	// Only a running andaru-web is told; one that starts later reads the files itself.
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-reload-or-restart", webUnit); err != nil {
		return fmt.Errorf("reload %s: %w", webUnit, err)
	}
	_ = os.Remove(pendingMarker)
	return nil
}

// syncAddonCertificates rewrites certificate files in the certs directories of add-ons the applied generation
// placed; an add-on without one is not realized and is skipped. Each file keeps the owner and SELinux label Podman's
// :U and :Z gave the directory, so the running container still reads it.
func (r Realizer) syncAddonCertificates(addons map[string]map[string]string) error {
	var errs []error
	for _, slug := range slices.Sorted(maps.Keys(addons)) {
		if _, err := os.Lstat(r.Root + addonRuntimeDir + slug + "/certs"); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := r.syncAddonCertificatesOf(slug, addons[slug]); err != nil {
			errs = append(errs, fmt.Errorf("place add-on %s certificates: %w", slug, err))
		}
	}
	return errors.Join(errs...)
}

func (r Realizer) syncAddonCertificatesOf(slug string, files map[string]string) error {
	root, err := r.addonRuntime(slug)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := openIn(root, "certs", os.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return fmt.Errorf("certificate directory is not a directory: %w", err)
	}
	_, uid, gid, err := fileOwner(dir)
	_ = dir.Close()
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(files)) {
		data := []byte(files[name])
		if sameIn(root, "certs/"+name, data, 0o400, uid, gid) {
			continue
		}
		if err := r.writeIn(root, "certs/"+name, data, 0o400, uid, gid); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func sameOwnedRegularFile(path string, want []byte, mode fs.FileMode, uid, gid int, labelFrom string) bool {
	if !sameRegularFile(path, want, mode) {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != uid || int(st.Gid) != gid {
			return false
		}
	}
	if labelFrom != "" {
		wantBuf := make([]byte, 256)
		if wn, err := syscall.Getxattr(labelFrom, "security.selinux", wantBuf); err == nil && wn > 0 {
			gotBuf := make([]byte, 256)
			gn, err := syscall.Getxattr(path, "security.selinux", gotBuf)
			if err != nil || gn != wn || string(gotBuf[:gn]) != string(wantBuf[:wn]) {
				return false
			}
		}
	}
	return true
}

// writeOwned atomically replaces path with data, mode mode, owned by uid:gid and labelled as labelFrom when set.
func writeOwned(path string, data []byte, mode fs.FileMode, uid, gid int, labelFrom string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".cert-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Chown(uid, gid)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if labelFrom != "" {
		copySELinuxLabel(labelFrom, tmp)
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncIPsecCertificates rewrites IPsec leaf certs, intermediate chains, CAs, and private keys that changed while a
// generation runs strongSwan, persists a reload-pending marker across transient failures, and reloads strongSwan with
// swanctl --load-all --clear so updated local.certs and CA chains take effect without dropping live SAs. Only a CRL
// that revokes another certificate ends them, those an apply of it would: the next apply finds the CRL in place, and an
// SA is not checked again while it lives (#603).
func (r Realizer) syncIPsecCertificates(ctx context.Context, files map[string]string) error {
	if len(files) == 0 {
		return nil
	}
	if _, err := os.Lstat(r.Root + ipsecConf); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", ipsecConf, err)
	}
	for _, dir := range []string{ipsecDir, ipsecDir + "/x509", ipsecDir + "/x509ca", ipsecDir + "/x509crl", ipsecDir + "/private"} {
		info, err := os.Lstat(r.Root + dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return fmt.Errorf("stat %s: %w", dir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("cert-sync: %s is not a real directory", dir)
		}
	}
	pendingPath := r.Root + ipsecReloadPending
	_, pendingErr := os.Lstat(pendingPath)
	reloadPending := pendingErr == nil

	// Determine whether any credential or chain file differs before mutating disk so we persist .reload-pending
	// before the first write/removal (matching syncWebCertificate's crash/failure recovery invariant).
	syncedCertIDs := map[string]bool{}
	var toWrite []string
	for _, name := range slices.Sorted(maps.Keys(files)) {
		// A leaf's certificate or a CA's: its staged chain files are its whole chain (#507).
		if dir, file := filepath.Split(name); (dir == "x509/" || dir == "x509ca/") && !strings.Contains(file, "-chain-") {
			syncedCertIDs[strings.TrimSuffix(file, ".pem")] = true
		}
		path, mode := r.Root+ipsecDir+"/"+name, fs.FileMode(0o644)
		if strings.HasPrefix(name, "private/") {
			mode = 0o400
		}
		if !sameRegularFile(path, []byte(files[name]), mode) {
			toWrite = append(toWrite, name)
		}
	}
	var toRemove []string
	if len(syncedCertIDs) > 0 {
		entries, err := os.ReadDir(r.Root + ipsecDir + "/x509ca")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			if idx := strings.Index(name, "-chain-"); idx > 0 {
				certID := name[:idx]
				rel := "x509ca/" + name
				if syncedCertIDs[certID] && files[rel] == "" && ipsecCredential.MatchString(ipsecDir+"/"+rel) {
					toRemove = append(toRemove, rel)
				}
			}
		}
	}
	if len(toWrite) == 0 && len(toRemove) == 0 && !reloadPending {
		return nil
	}
	if err := writeAtomic(pendingPath, []byte("1\n"), 0o600); err != nil {
		return fmt.Errorf("mark IPsec reload pending: %w", err)
	}
	revoked, kept, starts, err := r.revokedConnections(files)
	if err != nil {
		return err
	}
	if len(revoked) > 0 {
		// Before the CRL, as the reload's marker; an unreadable one ends every SA as it is.
		if pending, err := r.readPendingTerminations(); err == nil {
			if err := r.writePendingTerminations(append(pending, revoked...)); err != nil {
				return fmt.Errorf("mark the IPsec SAs to end: %w", err)
			}
		}
	}
	for _, name := range toWrite {
		path, mode := r.Root+ipsecDir+"/"+name, fs.FileMode(0o644)
		if strings.HasPrefix(name, "private/") {
			mode = 0o400
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := writeAtomic(path, []byte(files[name]), mode); err != nil {
			return fmt.Errorf("place IPsec credential %s: %w", name, err)
		}
	}
	for _, rel := range toRemove {
		if err := os.Remove(r.Root + ipsecDir + "/" + rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := r.ipsecCredentialDirs(ctx); err != nil {
		return err
	}
	stateOut, stateErr := r.Run(ctx, "/usr/bin/systemctl", "is-active", strongswanUnit)
	state := strings.TrimSpace(string(stateOut))
	switch state {
	case "inactive", "dead", "deactivating", "failed", "unknown":
		// Confirmed inactive: charon will load the updated credentials when next started, and holds no SA.
		if err := r.writePendingTerminations(nil); err != nil {
			return err
		}
		if err := os.Remove(pendingPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	case "active":
		if stateErr != nil {
			return fmt.Errorf("probe strongSwan state: %w", stateErr)
		}
	default:
		if stateErr != nil {
			return fmt.Errorf("probe strongSwan state: %w", stateErr)
		}
		return fmt.Errorf("strongSwan is %q; deferring credential reload", state)
	}
	if _, err := r.Run(ctx, swanctl, "--load-all", "--clear", "--file", ipsecConf, "--noprompt"); err != nil {
		return fmt.Errorf("reload the IPsec credentials: %w", err)
	}
	if _, err := os.Lstat(r.Root + ipsecTerminatePending); err == nil {
		if err := r.endSAs(ctx, nil, false, kept, starts); err != nil {
			return err
		}
	}
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// revokedConnections names the connections whose peers a CRL among files newly revokes, with the fingerprints and start
// actions of all of them once files are in place.
func (r Realizer) revokedConnections(files map[string]string) (revoked []string, kept, starts map[string]string, err error) {
	conf, err := os.ReadFile(r.Root + ipsecConf)
	if err != nil {
		return nil, nil, nil, err
	}
	// The CRLs alone: a renewed certificate or chain ends no SA.
	before := []placed{{path: ipsecConf, data: conf}}
	after := slices.Clone(before)
	for name, body := range files {
		if !strings.HasPrefix(name, "x509crl/") {
			continue
		}
		path := ipsecDir + "/" + name
		if old, err := os.ReadFile(r.Root + path); err == nil {
			before = append(before, placed{path: path, data: old})
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil, err
		}
		after = append(after, placed{path: path, data: []byte(body)})
	}
	old, _ := ipsecConnectionFingerprints(before)
	kept, starts = ipsecConnectionFingerprints(after)
	for id, digest := range kept {
		if old[id] != digest {
			revoked = append(revoked, id)
		}
	}
	return revoked, kept, starts, nil
}
