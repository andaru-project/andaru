package generation

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const (
	coreUnit = "pfblockerng-core.service"
	// OutpostUnit runs the part of pfBlockerNG that changes the packet filter's sets.
	OutpostUnit = "pfblockerng-outpost.service"
	// outpostSocket takes Core's jobs, one message each.
	outpostSocket = "/run/pfblockerng-outpost/jobs.sock"
	coreGroup     = "pfb-core"
)

// pfblockerngStep runs a step of pfBlockerNG's, whose fault fails an apply but no restore: that would lose the configuration
// that ran for an older one, and a long wait would leave the add-ons' check no time. systemd goes on with a restart or a stop
// that it took and nobody waits for, and Core is told of its settings until it takes them, by the engine while a list is on and
// by the address sync while pfB-DNS is. A stop that takes longer than it may leaves Unbound without port 53: the restore fails
// then, and is tried again.
// shortcut: a stop that never reaches systemd leaves both units running without a file until lists are on again or a reboot;
// have an apply without lists stop them when that is seen to happen.
func (r Realizer) pfblockerngStep(ctx context.Context, step func(context.Context) error) error {
	if !r.restoring {
		return step(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, restorePfBlockerNG)
	defer cancel()
	if err := step(ctx); err != nil {
		slog.Warn("a generation is restored despite a fault of pfBlockerNG", "error", err)
	}
	return nil
}

// servesDNS says whether pfBlockerNG's Core answers DNS by set's settings file.
func servesDNS(set []placed) bool {
	f, ok := find(set, pfblockerng.SettingsFile)
	return ok && turnsDNSOn(f.data)
}

// turnsDNSOn says whether Core answers DNS by a settings file with this content.
func turnsDNSOn(settings []byte) bool {
	state, err := pfblockerng.ReadFile(settings)
	return err == nil && state.ServesDNS
}

// stopPfBlockerNG stops Core and its Outpost when to has no settings file, and when to has Unbound answer DNS, which cannot
// start while Core may have the port. Unbound answers in a generation from before pfB-DNS did, which can still be restored.
// With no DNS service Unbound does not start. It comes before the box's settings file goes, which says whether Core has it:
// systemd does not look at the units' condition again when it restarts a program that ended.
func (r Realizer) stopPfBlockerNG(ctx context.Context, from, to []placed) error {
	held, ok := find(from, pfblockerng.SettingsFile)
	if !ok {
		return nil
	}
	if has(to, pfblockerng.SettingsFile) {
		if !has(to, unboundFile) || servesDNS(to) {
			return nil
		}
		// A recovery does not know which file Core was last told of.
		if placedDigest(held) != "" {
			if settings, err := os.ReadFile(r.Root + pfblockerng.SettingsFile); err == nil && !turnsDNSOn(settings) {
				return nil
			}
		}
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "stop", coreUnit, OutpostUnit); err != nil {
		return fmt.Errorf("stop pfBlockerNG: %w", err)
	}
	return nil
}

// onUnboundPort is the line of a rendered file that has SSH, WireGuard, an OpenVPN server or an add-on's socket listen on the
// port that Unbound has behind pfB-DNS.
var onUnboundPort = regexp.MustCompile(fmt.Sprintf(`(?m)^(Port |ListenPort=|port |Listen(Stream|Datagram)=.*:)%d$`, pfblockerng.UnboundProxyPort))

// freeUnboundPort stops what has the port behind pfB-DNS in the box's files and gives it up for Unbound, or the other way
// round, where its own step comes only after the one of who takes the port. That step starts it again on its new files.
func (r Realizer) freeUnboundPort(ctx context.Context, held, to []placed) error {
	backend := fmt.Appendf(nil, "%s@%d\n", pfblockerng.UnboundAddress, pfblockerng.UnboundProxyPort)
	had, _ := os.ReadFile(r.Root + unboundFile)
	next, _ := find(to, unboundFile)
	has, will := bytes.Contains(had, backend), bytes.Contains(next.data, backend)
	units := map[string]bool{}
	switch {
	case has && !will:
		units[unboundUnit] = slices.ContainsFunc(to, func(f placed) bool { return onUnboundPort.Match(f.data) })
	case will && !has:
		for _, f := range held {
			slug, addon := addonSlugFromPath(f.path)
			if f.path != sshConf && !addon || !differs(held, to, f.path) {
				continue // WireGuard and OpenVPN leave the port before Unbound starts
			}
			if data, err := os.ReadFile(r.Root + f.path); err != nil || !onUnboundPort.Match(data) {
				continue
			}
			if addon {
				units[addonUnitName(slug)] = true
			} else {
				units[sshUnit] = true
			}
		}
	}
	for unit, stop := range units {
		if !stop {
			continue
		}
		if err := r.stopUnit(ctx, unit); err != nil {
			return fmt.Errorf("stop %s: %w", unit, err)
		}
	}
	return nil
}

// pfblockerng has Core and its Outpost run on the settings file: started when one does not run, and told of the file when
// that changed. Their programs change with the image alone, which is another boot. A Core that does not answer, or does not
// take the file, fails the apply, and so does a pfB-DNS that does not follow it.
func (r Realizer) pfblockerng(ctx context.Context, from, to []placed) error {
	next, ok := find(to, pfblockerng.SettingsFile)
	if !ok {
		return nil
	}
	prev, had := find(from, pfblockerng.SettingsFile)
	same := had && placedDigest(prev) != "" && placedDigest(prev) == placedDigest(next)
	dns := servesDNS(to)
	var down []string
	for _, unit := range []string{OutpostUnit, coreUnit} {
		if !r.runs(ctx, unit) {
			down = append(down, unit)
		}
	}
	if len(down) > 0 {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", append([]string{"restart"}, down...)...); err != nil {
			return fmt.Errorf("start pfBlockerNG: %w", err)
		}
	} else if same && !dns { // the addresses that DNS is served on are in the platform document
		return nil
	}
	core := pfblockerng.Client{Socket: r.Root + pfblockerng.CoreSocket}
	if err := r.waitFor(ctx, r.outpostListens); err != nil {
		return fmt.Errorf("pfBlockerNG's Outpost is not ready: %w", err)
	}
	if err := r.waitFor(ctx, func() error {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return core.Version(ctx)
	}); err != nil {
		return fmt.Errorf("pfBlockerNG's Core is not answering: %w", err)
	}
	// One just started has read the file; being told again changes nothing. Settings that it
	// finds invalid stay so.
	var told pfblockerng.DNSChange
	var invalid error
	err := r.waitFor(ctx, func() (err error) {
		told, err = core.SettingsChanged(ctx)
		if errors.Is(err, pfblockerng.InvalidArgument) {
			invalid = err
			return nil
		}
		return err
	})
	if err = cmp.Or(err, invalid); err != nil {
		return fmt.Errorf("pfBlockerNG's Core does not take its settings: %w", err)
	}
	if !dns {
		return nil
	}
	if err := r.waitFor(ctx, func() error {
		_, err := r.dnsFollows(ctx, core, told)
		if errors.Is(err, errTellAgain) {
			r.tellPlatform(ctx)
		}
		return err
	}); err != nil {
		return fmt.Errorf("the DNS service is not answering: %w", err)
	}
	return nil
}

// errTellAgain is a fault of pfB-DNS that being told again of the platform may end, sooner than Core tries again itself.
var errTellAgain = errors.New("pfB-DNS does not serve")

// dnsFollows is what a pfB-DNS does that follows told and serves, and an error for one that does not.
func (r Realizer) dnsFollows(ctx context.Context, core pfblockerng.Client, told pfblockerng.DNSChange) (pfblockerng.DNSStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	status, err := core.DNSStatus(ctx)
	switch {
	case err != nil:
		return status, err
	case status.State == pfblockerng.DNSFailed:
		return status, fmt.Errorf("%w: it did not start", errTellAgain)
	case status.State != pfblockerng.DNSServing:
		return status, fmt.Errorf("pfB-DNS is %s", status.State)
	case !status.Follows(told):
		return status, errors.New("pfB-DNS does not follow its settings yet")
	}
	return status, nil
}

// dnsServes fails unless pfB-DNS serves on each address of set's platform document that the box has. Without pfB-DNS in set
// there is nothing to look at.
func (r Realizer) dnsServes(ctx context.Context, set []placed) error {
	platform, ok := find(set, pfblockerng.PlatformFile)
	if !ok || !servesDNS(set) {
		return nil
	}
	listen, err := pfblockerng.ListenAddresses(platform.data)
	if err != nil {
		return err
	}
	// Core always listens on loopback too, where the firewall itself asks.
	listen = append(listen, netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback())
	status, err := r.dnsFollows(ctx, pfblockerng.Client{Socket: r.Root + pfblockerng.CoreSocket}, pfblockerng.DNSChange{})
	if err != nil {
		return err
	}
	links, err := r.links(ctx)
	if err != nil {
		return err
	}
	for _, l := range links {
		for _, a := range l.Addresses {
			// Nothing can be served on an address that another host may have.
			if at, err := netip.ParseAddr(a.Address); err == nil && !a.Tentative && !a.DADFailed && slices.Contains(listen, at) && !slices.Contains(status.Listening, at) {
				return fmt.Errorf("%w on %s", errTellAgain, at)
			}
		}
	}
	return nil
}

// dnsUnserved is why DNS is not served as set has it, nil when it is.
func (r Realizer) dnsUnserved(ctx context.Context, set []placed) *msg.Error {
	err := r.dnsServes(ctx, set)
	if err == nil {
		return nil
	}
	if errors.Is(err, errTellAgain) {
		r.tellPlatform(ctx) // an address may have come after Core tried it
	}
	return msg.Wrap(activateFailed, err)
}

// outpostListens asks the kernel whether the Outpost's socket takes connections. It makes none: the Outpost talks to Core's
// user only, and logs any other's as refused. The socket's file says nothing, as one that was killed leaves it behind.
func (r Realizer) outpostListens() error {
	const acceptsConnections = "00010000" // __SO_ACCEPTCON, of a socket that listens
	raw, err := os.ReadFile(r.Root + "/proc/net/unix")
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(raw)) {
		// Num RefCount Protocol Flags Type St Inode Path
		f := strings.Fields(line)
		if len(f) != 8 {
			continue
		}
		if flags, path := f[3], f[7]; flags == acceptsConnections && path == outpostSocket {
			return nil
		}
	}
	return errors.New("nothing listens on " + outpostSocket)
}

// PfBlockerNGNotRunning lists the units of Core and its Outpost that systemd does not report running, none while there is no
// settings file under root.
func PfBlockerNGNotRunning(ctx context.Context, root string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (down []string, err error) {
	if _, err := os.Stat(root + pfblockerng.SettingsFile); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	for _, unit := range []string{coreUnit, OutpostUnit} {
		ok, err := unitRunning(ctx, run, unit)
		if err != nil {
			return down, fmt.Errorf("ask systemd about %s: %w", unit, err)
		} else if !ok {
			down = append(down, unit)
		}
	}
	return down, nil
}

// keepToken is target with the token that the box's settings file has beside target's very settings: an apply that changes
// nothing of them leaves the file, and so Core, alone.
func keepToken(held, target []placed) []placed {
	i := slices.IndexFunc(target, func(f placed) bool { return f.path == pfblockerng.SettingsFile })
	on, ok := find(held, pfblockerng.SettingsFile)
	if i < 0 || !ok {
		return target
	}
	next := target[i]
	var err error
	if next.data, err = pfblockerng.WithToken(next.data); err != nil {
		return target
	}
	next.sha256 = ""
	if placedDigest(next) != placedDigest(on) {
		return target
	}
	target = slices.Clone(target)
	target[i] = next
	return target
}

// FollowLists writes the pending token into the settings file of generation id, by which Core puts the settings into effect
// in an Update. It does nothing unless the generation runs and none awaits its confirmation: the lists never follow settings
// that are taken back, whose sets no rollback restores. The generation's own file has no token, so a rollback, a boot and each
// apply that changes the settings place it without one.
func (r Realizer) FollowLists(ctx context.Context, id int) error {
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	p, err := readPointers(r.dir())
	if err != nil || p.Pending != nil || !is(p.Live, id) {
		return err
	}
	g, err := read(r.dir(), id, p)
	if err != nil {
		return err
	}
	set, err := r.files(g)
	if err != nil {
		return err
	}
	f, ok := find(set, pfblockerng.SettingsFile)
	if !ok {
		return nil
	}
	if f.data, err = pfblockerng.WithToken(f.data); err != nil {
		return err
	}
	return r.place(nil, []placed{f})
}
