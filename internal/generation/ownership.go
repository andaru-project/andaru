package generation

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/andaru-project/andaru/internal/kept"
)

const denyAllComment = "andaru deny-all"

// DenyAll replaces table inet andaru with one that drops all input except loopback and all forwarding.
// It is the filter of a box that was set up and runs no generation: nothing is reachable but the console.
func (r Realizer) DenyAll(ctx context.Context) error {
	return r.loadStatic(ctx, denyAllComment, "", "deny-all")
}

// factoryFilter is DenyAll that still lets a box never set up take DHCPv4, DHCPv6 and SLAAC on its factory network.
func (r Realizer) factoryFilter(ctx context.Context) error {
	return r.loadStatic(ctx, "andaru factory", "\t\tct state established,related accept\n"+
		"\t\tudp sport 67 udp dport 68 accept\n\t\tudp sport 547 udp dport 546 accept\n"+
		"\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n", "factory")
}

// loadStatic replaces table inet andaru with a drop-all one whose input chain also runs accept, and switches forwarding off.
func (r Realizer) loadStatic(ctx context.Context, comment, accept, what string) error {
	script := "table inet andaru\ndelete table inet andaru\ntable inet andaru {\n\tcomment \"" + comment + "\"\n" +
		"\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiif \"lo\" accept\n" + accept + "\t}\n" +
		"\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n"
	// Under /run, never the state tree, which may be missing and must not be created.
	f, err := os.CreateTemp(filepath.Join(r.Root, "/run"), "andaru-"+what+"-*.nft")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(string(r.flushRanges(ctx)) + script)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = errors.Join(r.sysctl(ipv4Forwarding, "0\n"), r.sysctl(ipv6Forwarding, "0\n")); err != nil {
		return err
	}
	if _, err := r.Run(ctx, "/usr/sbin/nft", "-f", f.Name()); err != nil {
		return fmt.Errorf("load the %s filter: %w", what, err)
	}
	// Nothing in it opens the recovery segments, nor the management zones.
	r.setRecovery(ctx, nil)
	r.setZoneListeners(ctx, nil)
	r.markLists(false, false)
	return nil
}

// FactoryNetwork is the image's DHCP on every en* link before setup.
const FactoryNetwork = "/usr/lib/systemd/network/99-andaru-factory.network"

// catchAllPath is render.UnclassifiedPath; render's tests import this package, so it cannot import render.
const catchAllPath = "/run/systemd/network/51-andaru-unclassified.network"

// catchAll is render.Unclassified, which a test keeps equal: it keeps every en* link no generation names down.
var catchAll = placed{path: catchAllPath, mode: 0o644, uid: -1,
	data: []byte("[Match]\nName=en*\n\n[Link]\nActivationPolicy=down\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\nIPv6AcceptRA=no\n")}

// setUp reports a box that was set up: a kept copy exists or a generation was confirmed. Kept copies alone are not
// enough: they are best-effort. Only absence proves a box never set up; any other error counts as set up, so the factory network's DHCP never reaches WAN.
func (r Realizer) setUp() bool {
	root := cmp.Or(r.KeptRoot, filepath.Join(r.Root, kept.Root))
	for _, name := range []kept.Name{"last-lan", "first"} {
		if _, err := os.Lstat(filepath.Join(root, string(name))); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	p, err := readPointers(r.dir())
	return err != nil || p.Confirmed != nil || p.LastKnownGood != nil
}

// bareFilter loads the filter of a host on which no generation runs: deny-all once set up, else the factory filter.
func (r Realizer) bareFilter(ctx context.Context) error {
	if r.setUp() {
		return r.DenyAll(ctx)
	}
	return r.factoryFilter(ctx)
}

// bare is what runs with no generation: the catch-all, once the box is set up.
func (r Realizer) bare() []placed {
	if r.setUp() {
		return []placed{catchAll}
	}
	return nil
}

// fence leaves a host on which no generation runs with its bare filter and, once set up, the catch-all:
// DHCPv4 uses packet sockets that bypass the filter, so only the catch-all keeps WAN from taking a lease. It comes first:
// nft may hang until the boot unit's time is over.
func (r Realizer) fence(ctx context.Context) error {
	return errors.Join(r.place(nil, r.bare()), r.bareFilter(ctx))
}
