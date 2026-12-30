package generation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const (
	leaseNamesFile = leasesDir + "/leases.conf"
	// platformTold says what Core was last told of: the platform document's digest, and those of its listeners whose
	// addresses the box had.
	platformTold = leasesDir + "/platform-told"
	// platformLimit is how long Core has to take that the platform changed.
	platformLimit = 2 * time.Second
)

// leaseNames are the names in conf, the file that the lease sync writes for Unbound.
func leaseNames(conf string) (names []pfblockerng.Name) {
	for line := range strings.Lines(conf) {
		record, ok := strings.CutPrefix(strings.TrimSpace(line), "local-data: ")
		if !ok {
			continue
		}
		// "name. TTL IN A address"
		f := strings.Fields(strings.Trim(record, `"`))
		if len(f) != 5 {
			continue
		}
		fqdn, address := f[0], f[4]
		host, domain, _ := strings.Cut(strings.TrimSuffix(fqdn, "."), ".")
		names = append(names, pfblockerng.Name{Hostname: host, Domain: domain, Address: address})
	}
	return names
}

// withLeaseNames is set with the DHCP clients' names, which no generation holds, in its platform document: those that Unbound has.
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
	set[i].data, err = pfblockerng.WithLeases(set[i].data, leaseNames(string(conf)))
	return set, err
}

// placePlatform brings the platform document of set, a generation's files, up to date with the DHCP clients' names, and
// returns it; nil without one. The caller holds the lock.
func (r Realizer) placePlatform(set []placed) ([]byte, error) {
	f, ok := find(set, pfblockerng.PlatformFile)
	if !ok {
		return nil, nil
	}
	set, err := r.withLeaseNames([]placed{f})
	if err != nil {
		return nil, err
	}
	want := set[0].data
	if on, err := os.ReadFile(r.Root + f.path); err == nil && string(on) == string(want) {
		return want, nil
	}
	return want, r.place(nil, set)
}

// tellPlatform tells a Core that runs when the platform document changed, or which of its listeners' addresses the box has:
// Core binds no other, and does not look again by itself. A Core that does not run reads the document when it starts. A fault
// is only logged, and the address sync, a minute later at most, tries again.
func (r Realizer) tellPlatform(ctx context.Context, document []byte) {
	if err := r.toldPlatform(ctx, document); err != nil {
		slog.Warn("tell pfBlockerNG's Core that the platform changed", "error", err)
	}
}

func (r Realizer) toldPlatform(ctx context.Context, document []byte) error {
	listeners, err := pfblockerng.Listeners(document)
	if err != nil {
		return err
	}
	held, err := r.heldAddresses(ctx)
	if err != nil {
		return err
	}
	var usable []netip.Addr
	for _, h := range held {
		if !h.tentative && slices.Contains(listeners, h.addr.String()) {
			usable = append(usable, h.addr)
		}
	}
	now := sum(document) + " " + addrList(union(usable)) + "\n"
	if was, err := os.ReadFile(r.Root + platformTold); err == nil && string(was) == now {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, platformLimit)
	defer cancel()
	err = pfblockerng.Client{Socket: r.Root + pfblockerng.CoreSocket}.PlatformChanged(ctx)
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil
	}
	if err != nil {
		return err
	}
	return writeAtomic(r.Root+platformTold, []byte(now), 0o644)
}

// followPlatform keeps the live generation's platform document, and Core, up to date with the DHCP clients' names and the
// box's addresses.
func (r Realizer) followPlatform(ctx context.Context) error {
	if _, err := os.Stat(r.Root + pfblockerng.PlatformFile); errors.Is(err, fs.ErrNotExist) {
		return nil // no DNS service
	}
	document, err := r.livePlatform()
	if err != nil {
		return fmt.Errorf("follow the platform document: %w", err)
	}
	if document != nil {
		r.tellPlatform(ctx, document) // without the lock, which others wait for
	}
	return nil
}

func (r Realizer) livePlatform() ([]byte, error) {
	unlock, err := r.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	p, err := readPointers(r.dir())
	if err != nil || p.Live == nil {
		return nil, err
	}
	g, err := read(r.dir(), *p.Live, p)
	if err != nil {
		return nil, err
	}
	g.Files = slices.DeleteFunc(g.Files, func(f FileEntry) bool { return f.Path != pfblockerng.PlatformFile })
	set, err := r.files(g)
	if err != nil {
		return nil, err
	}
	return r.placePlatform(set)
}
