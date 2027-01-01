package generation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const (
	leaseNamesFile = leasesDir + "/leases.conf"
	// platformLimit is how long Core has to take that the platform changed.
	platformLimit = 2 * time.Second
)

// staticMark ends the record of a static lease in the file that the lease sync writes, in Unbound's format, where it is a comment.
const staticMark = " # static"

// leaseNames are the names in conf, that file: those of static leases, and those that DHCP clients gave.
func leaseNames(conf string) (static, leases []pfblockerng.Name) {
	for line := range strings.Lines(conf) {
		record, ok := strings.CutPrefix(strings.TrimSpace(line), "local-data: ")
		if !ok {
			continue
		}
		record, isStatic := strings.CutSuffix(record, staticMark)
		// "name. TTL IN A address"
		f := strings.Fields(strings.Trim(record, `"`))
		if len(f) != 5 {
			continue
		}
		fqdn, address := f[0], f[4]
		host, domain, _ := strings.Cut(strings.TrimSuffix(fqdn, "."), ".")
		name := pfblockerng.Name{Hostname: host, Domain: domain, Address: address}
		if isStatic {
			static = append(static, name)
		} else {
			leases = append(leases, name)
		}
	}
	return static, leases
}

// withLeaseNames is set with the names that no generation holds in its platform document, those of the lease sync's file: of the
// DHCP clients, and of static leases in a delegated prefix.
func (r Realizer) withLeaseNames(set []placed) ([]placed, error) {
	i := slices.IndexFunc(set, func(f placed) bool { return f.path == pfblockerng.PlatformFile })
	if i < 0 {
		return set, nil
	}
	conf, err := os.ReadFile(r.Root + leaseNamesFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	set = slices.Clone(set)
	set[i].sha256 = ""
	static, leases := leaseNames(string(conf))
	set[i].data, err = pfblockerng.WithLeases(set[i].data, static, leases)
	return set, err
}

// placePlatform brings the platform document of set, a generation's files, up to date with the names of withLeaseNames, and
// says whether set has one. The caller holds the lock.
func (r Realizer) placePlatform(set []placed) (bool, error) {
	f, ok := find(set, pfblockerng.PlatformFile)
	if !ok {
		return false, nil
	}
	set, err := r.withLeaseNames([]placed{f})
	if err != nil {
		return true, err
	}
	if on, err := os.ReadFile(r.Root + f.path); err == nil && string(on) == string(set[0].data) {
		return true, nil
	}
	return true, r.place(nil, set)
}

// tellPlatform has a Core that runs read the platform document again and try its listeners whose addresses the box lacked. It
// is told each time, whatever it was told before: what did not change costs Core next to nothing, and only Core knows what it
// read and bound since its start. With pfB-DNS on it reads its settings again too, which it may have missed: a restore goes on
// without a Core that does not take them. A Core that does not run reads the document when it starts. A fault is only logged, and the
// address sync, a minute later at most, tries again.
func (r Realizer) tellPlatform(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, platformLimit)
	defer cancel()
	core := pfblockerng.Client{Socket: r.Root + pfblockerng.CoreSocket}
	var err error
	if settings, unread := os.ReadFile(r.Root + pfblockerng.SettingsFile); unread == nil && turnsDNSOn(settings) {
		_, err = core.SettingsChanged(ctx) // has it read both
		if _, refused := errors.AsType[pfblockerng.Refusal](err); refused {
			err = errors.Join(err, core.PlatformChanged(ctx))
		}
	} else {
		err = core.PlatformChanged(ctx)
	}
	if err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ECONNREFUSED) {
		slog.Warn("tell pfBlockerNG's Core that the platform changed", "error", err)
	}
}

// syncDNSCertificate rewrites the certificate of DNS over TLS, HTTPS and QUIC when it changed, and tells Core, which then serves
// it without a restart. A live generation without the file has none to rewrite. A Core that did not hear of it is told by the
// address sync, a minute later at most.
func (r Realizer) syncDNSCertificate(ctx context.Context, pem string) error {
	path := r.Root + pfblockerng.DNSCertificateFile
	on, err := os.ReadFile(path)
	if pem == "" || errors.Is(err, fs.ErrNotExist) || err == nil && string(on) == pem {
		return nil
	}
	if err != nil {
		return err
	}
	gid, err := r.group(filepath.Dir(pfblockerng.SettingsFile), coreGroup)
	if err != nil {
		return err
	}
	if err := writeAtomicOwned(path, []byte(pem), 0o640, func(tmp string) error { return r.Chown(tmp, 0, gid) }); err != nil {
		return fmt.Errorf("place the DNS service's certificate: %w", err)
	}
	r.tellPlatform(ctx)
	return nil
}

// followPlatform keeps the live generation's platform document, and Core, up to date with the names of withLeaseNames and
// the box's addresses.
func (r Realizer) followPlatform(ctx context.Context) error {
	if _, err := os.Stat(r.Root + pfblockerng.PlatformFile); errors.Is(err, fs.ErrNotExist) {
		return nil // no DNS service: the lock and the generation are left alone
	}
	served, err := r.livePlatform()
	if err != nil {
		return fmt.Errorf("follow the platform document: %w", err)
	}
	if served {
		r.tellPlatform(ctx) // without the lock, which others wait for
	}
	return nil
}

func (r Realizer) livePlatform() (bool, error) {
	unlock, err := r.lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	p, err := readPointers(r.dir())
	if err != nil || p.Live == nil {
		return false, err
	}
	g, err := read(r.dir(), *p.Live, p)
	if err != nil {
		return false, err
	}
	g.Files = slices.DeleteFunc(g.Files, func(f FileEntry) bool { return f.Path != pfblockerng.PlatformFile })
	set, err := r.files(g)
	if err != nil {
		return false, err
	}
	return r.placePlatform(set)
}
