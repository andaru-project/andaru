package generation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// ErrWrongState means the pointers do not name this generation for this verb; nothing was done.
var ErrWrongState = errors.New("generation is not in the expected state")

const (
	activateLimit = 45 * time.Second
	verbLimit     = 60 * time.Second
	restoreLimit  = 20 * time.Second
	// restorePfBlockerNG is how long a restore waits for pfBlockerNG.
	restorePfBlockerNG = 5 * time.Second
	// Verbs that restart units, which a tool otherwise waits on for a minute (#604).
	certSyncLimit     = 20 * time.Second
	addonControlLimit = 25 * time.Second
)

// Realizer runs the privileged verbs. Everything it touches outside StateDir
// lives under Root, so tests run it against a temporary tree.
type Realizer struct {
	StateDir string
	Root     string
	Run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	Chown    func(path string, uid, gid int) error
	Now      func() time.Time
	// Uptime reads the clock the confirmation window is measured by; nil reads the kernel's.
	Uptime func() (Instant, error)
	// VerifyWait is how long networkd gets to apply a generation; Poll is the interval between looks.
	VerifyWait, Poll time.Duration
	LockWait         time.Duration
	// LeaseSettle is how long the lease sync waits for more lease events before it reads.
	LeaseSettle time.Duration
	// DeprecateAfter is how long the prefix sync waits before advertising a prefix it just saw replaced, so
	// networkd's own advertisement listing it, which would undo the deprecation, goes first.
	DeprecateAfter time.Duration
	// SendRA sends a router advertisement on an interface; nil sends it for real.
	SendRA func(ifname string, body []byte) error
	// RenderDisaster renders a kept LAN closure. Nil records the selected copy without rendering.
	RenderDisaster func(body []byte) error
	// KeptRoot is the test seam. Production leaves it empty and uses kept.Root.
	KeptRoot string
	// Activating, when set, hears that a generation is activating, before the wait for networkd: until then the
	// generation reads as never started.
	Activating func(id int)
	// failAt lets tests stop a verb before a named write, as a kill would.
	failAt func(step string) error
	// afterLeaseRead lets tests act while a lease sync is running.
	afterLeaseRead func()
	// keaUID lets unprivileged tests name a Kea user other than their own; nil: the owner of /run/kea.
	keaUID func() uint32
	// networkGID lets tests name systemd-network's group; nil: the group of /run/systemd/netif.
	networkGID func() (int, error)
	// HealthGet lets tests intercept loopback HTTP health probes for add-ons; nil uses a loopback HTTP client.
	HealthGet func(ctx context.Context, url string) (int, error)
	// fchown lets unprivileged tests record the owner given to an open add-on file, by its name; nil: fchown.
	fchown func(name string, uid, gid int) error
	// restoring is set while files that ran before come back: a reload that fails then restarts the add-on, and pfBlockerNG
	// that fails does not fail it.
	restoring bool
	// emptyLists is set while a boot or a rollback loads a filter without filling pfBlockerNG's lists.
	emptyLists bool
	// listsDamaged says that it does so for a list's file that does not read.
	listsDamaged bool
	// Script runs an add-on's handler; nil runs it in the sandboxed helper. AddonHost carries out the actions it returns.
	Script    func(ctx context.Context, slug string, req addonscript.Request) (addonscript.Answer, error)
	AddonHost addonscript.Host
}

// placed is one file as it must exist under /run.
type placed struct {
	path     string
	mode     fs.FileMode
	uid, gid int // -1: leave as created
	data     []byte
	sha256   string
}

// links are the box's links with their addresses, as the kernel has them now.
func (r Realizer) links(ctx context.Context) ([]host.LinkStatus, error) {
	data, err := r.Run(ctx, "/usr/bin/ip", "-d", "-j", "address", "show")
	if err != nil {
		return nil, err
	}
	return host.ParseLinks(data)
}

func (r Realizer) dir() string { return Dir(r.StateDir) }

func (r Realizer) at(step string) error {
	if r.failAt != nil {
		return r.failAt(step)
	}
	return nil
}

// lock serialises every verb. The engine takes it only for bounded backup observation,
// so it cannot retain the lock for its process lifetime.
func (r Realizer) lock() (func(), error) {
	f, err := os.OpenFile(filepath.Join(r.dir(), "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(r.LockWait); ; time.Sleep(100 * time.Millisecond) {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("lock generations: %w", err)
		}
	}
}

func generationAuthorizationDigest(dir string, p Pointers, id *int) (string, error) {
	if id == nil {
		return "", nil
	}
	g, err := read(dir, *id, p)
	if err != nil {
		return "", err
	}
	return g.AuthorizationDigest, nil
}

func requireAuthorizationTransition(lock *authz.StateLock, g Generation, id int, phase string) error {
	pending, found, err := lock.Pending()
	if err != nil {
		return err
	}
	// Revision 0 with no pending file is a pre-identity generation. A recorded pending file, including the initial store revision, must match.
	if g.IdentityRevision == 0 && !found {
		return nil
	}
	if !found || pending != (authz.PendingTransition{
		GenerationID: id, Phase: phase, IdentityRevision: g.IdentityRevision, AuthorizationDigest: g.AuthorizationDigest,
	}) {
		return authz.ErrTransitionInProgress
	}
	return nil
}

// writePointers is the commit point. A write whose rename landed but whose directory sync failed did commit: the
// pointers name p, so the verb goes on as if it succeeded (#596).
func (r Realizer) writePointers(step string, p Pointers) error {
	p.Takeover = nil // read from older trees, never written
	err := r.at(step)
	if err == nil {
		err = writeJSON(filepath.Join(r.dir(), "pointers.json"), p)
	}
	if err != nil && r.landed(p) {
		slog.Warn("the pointers moved, but their directory was not synced", "step", step, "error", err)
		return nil
	}
	return err
}

// landed says whether pointers.json reads as p after a write of it failed: one whose directory sync failed after the
// rename did land (#596).
func (r Realizer) landed(p Pointers) bool {
	var got Pointers
	found, err := readJSON(filepath.Join(r.dir(), "pointers.json"), &got)
	return found && err == nil && reflect.DeepEqual(got, p)
}

func (r Realizer) writeState(step string, id int, s State) error {
	if err := r.at(step); err != nil {
		return err
	}
	return writeJSON(filepath.Join(r.dir(), strconv.Itoa(id), "state.json"), s)
}

// uptime is the present Instant.
func (r Realizer) uptime() (Instant, error) {
	if r.Uptime != nil {
		return r.Uptime()
	}
	return Uptime()
}

// Uptime is the present Instant by the kernel's clock.
func Uptime() (Instant, error) {
	boot, err := os.ReadFile(bootID)
	if err != nil {
		return Instant{}, err
	}
	var now unix.Timespec
	if err = unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
		return Instant{}, fmt.Errorf("read the monotonic clock: %w", err)
	}
	return Instant{Boot: strings.TrimSpace(string(boot)), Since: time.Duration(now.Nano())}, nil
}

// windowOpen says whether s's confirmation window has not ended.
func (r Realizer) windowOpen(s State) bool { return r.WindowLeft(s) > 0 }

// WindowLeft is how long s's confirmation window stays open, 0 once it has ended. A window of another boot has, as has
// one that cannot be judged: the generation is then rolled back, never confirmed.
func (r Realizer) WindowLeft(s State) time.Duration {
	if s.WindowEnd == nil {
		return 0
	}
	now, err := r.uptime()
	if err != nil {
		slog.Error("the confirmation window cannot be judged and counts as ended", "error", err)
		return 0
	}
	if now.Boot != s.WindowEnd.Boot {
		return 0
	}
	return max(0, s.WindowEnd.Since-now.Since)
}

// Non-root unit proofs predate the authorization store. The engine process is root, so production always takes the lock.
func (r Realizer) authorization(ctx context.Context) (*authz.StateLock, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	return authz.Acquire(ctx, r.StateDir)
}

// authorizationPending is lock's staged transition; there is none without a lock.
func authorizationPending(lock *authz.StateLock) (authz.PendingTransition, bool, error) {
	if lock == nil {
		return authz.PendingTransition{}, false, nil
	}
	return lock.Pending()
}

func advanceAuthorization(lock *authz.StateLock, digest string) error {
	if lock == nil {
		return nil
	}
	_, err := lock.Advance(digest)
	return err
}

// files loads a generation's content, checked against its manifest.
func (r Realizer) files(g Generation) ([]placed, error) {
	out := make([]placed, 0, len(g.Files))
	for _, f := range g.Files {
		if f.Path == filterEntry {
			continue // loaded with nft, never placed
		}
		data, err := g.content(r.dir(), f)
		if err != nil {
			return nil, err
		}
		if isAddonSecret(f.Path) { // an add-on's reload script may log it back
			learn(string(data))
		}
		mode, uid, gid := fs.FileMode(0o644), -1, -1
		switch f.Mode {
		case "0600":
			mode = 0o600
		case "0400":
			mode = 0o400
		case "0640":
			// A WireGuard key: networkd reads it as the systemd-network group. Core reads its files as its own.
			if coreFile.MatchString(f.Path) {
				gid, err = r.group(filepath.Dir(pfblockerng.SettingsFile), coreGroup)
			} else {
				gid, err = r.networkGroup()
			}
			if err != nil {
				return nil, err
			}
			mode, uid = 0o640, 0
		}
		out = append(out, placed{path: f.Path, mode: mode, uid: uid, gid: gid, data: data, sha256: f.SHA256})
	}
	return out, nil
}

// networkGroup is systemd-networkd's group.
func (r Realizer) networkGroup() (int, error) {
	if r.networkGID != nil {
		return r.networkGID()
	}
	return r.group("/run/systemd/netif", "systemd-network")
}

// group is the number of a service's group: the group of its runtime directory, or the one the group files name.
// /usr/lib/group is read too: an image keeps its system groups there (nss-altfiles), which a binary built without cgo
// does not see through os/user.
func (r Realizer) group(dir, name string) (int, error) {
	if info, err := os.Stat(r.Root + dir); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Gid != 0 {
			return int(st.Gid), nil
		}
	}
	for _, file := range []string{"/etc/group", "/usr/lib/group"} {
		data, _ := os.ReadFile(r.Root + file)
		for line := range strings.SplitSeq(string(data), "\n") {
			if f := strings.Split(line, ":"); len(f) >= 3 && f[0] == name {
				if gid, err := strconv.Atoi(f[2]); err == nil {
					return gid, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("the group %s, which reads a secret file, is unknown", name)
}

func has(set []placed, path string) bool {
	return slices.ContainsFunc(set, func(f placed) bool { return f.path == path })
}

// place swaps files only. It writes before it removes, so /run never holds less than one complete configuration.
func (r Realizer) place(from, to []placed) error {
	// Before overwriting or removing add-on files, invalidate started stamps for changed or removed
	// add-ons so an interrupted activation or rollback never mistakes an old stamp for a matching container. One that
	// will reload is marked as reloading instead.
	toSlugs := addonSlugs(to)
	for _, slug := range toSlugs {
		stamp := r.Root + addonStampPath(slug)
		started, err := os.ReadFile(stamp)
		switch {
		case err != nil || string(started) == addonSum(slug, to):
		case addonReloads(slug, string(started), from, to):
			// It may read the new files before it is reloaded (a crash restarts it): from now on a reload is due.
			if !strings.HasPrefix(string(started), addonReloading) && writeAtomic(stamp, []byte(addonReloading+string(started)), 0o600) != nil {
				_ = os.Remove(stamp)
			}
		default:
			_ = os.Remove(stamp)
		}
	}
	for _, slug := range addonSlugs(from) {
		if !slices.Contains(toSlugs, slug) {
			_ = os.Remove(r.Root + addonStampPath(slug))
		}
	}
	for _, f := range to {
		target := r.Root + f.path
		if _, _, ok := addonRuntimePath(f.path); ok {
			if err := r.placeAddonFile(f, false); err != nil {
				return err
			}
			continue
		}
		// Saved traffic simulations use placement times to establish which settings and hooks Core applied.
		if f.path == pfblockerng.SettingsFile || strings.HasPrefix(f.path, pfblockerng.HookDir+"/") {
			if old, ok := find(from, f.path); ok && old.sha256 != "" && old.sha256 == placedDigest(f) &&
				old.mode == f.mode && old.uid == f.uid && old.gid == f.gid {
				continue
			}
		}
		dirMode := fs.FileMode(0o755)
		if strings.HasPrefix(f.path, ipsecDir+"/") {
			if err := os.MkdirAll(r.Root+ipsecDir, 0o700); err != nil {
				return err
			}
			dirMode = 0o700
		} else if strings.HasPrefix(f.path, openvpnDir) {
			dirMode = 0o700
		}
		if err := os.MkdirAll(filepath.Dir(target), dirMode); err != nil {
			return err
		}
		var chown func(string) error
		if f.uid >= 0 {
			uid, gid := f.uid, f.gid
			chown = func(p string) error { return r.Chown(p, uid, gid) }
		}
		if err := writeAtomicOwned(target, f.data, f.mode, chown); err != nil {
			return err
		}
	}
	if err := r.at("place:remove"); err != nil {
		return err
	}
	for _, f := range from {
		if has(to, f.path) {
			continue
		}
		if _, _, ok := addonRuntimePath(f.path); ok {
			if err := r.placeAddonFile(f, true); err != nil {
				return err
			}
			continue
		}
		if err := os.Remove(r.Root + f.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Recreated reports whether realize deletes and recreates the device of a rendered .netdev when its files change, so
// an apply may change it.
func Recreated(path string) bool {
	_, ok := wireguardOwner(path)
	return ok
}

// wireguardOwner extracts the WireGuard device name (wg0..wg99) for a rendered .netdev, .key, or .psk file, or the
// XFRM device name (ipsec0..ipsec99) for a rendered .netdev: networkctl reload changes neither device in place.
func wireguardOwner(path string) (string, bool) {
	if filepath.Dir(path) != "/run/systemd/network" {
		return "", false
	}
	rest, ok := strings.CutPrefix(filepath.Base(path), "50-andaru-")
	if !ok {
		return "", false
	}
	var name string
	switch {
	case strings.HasSuffix(rest, ".netdev"):
		name = strings.TrimSuffix(rest, ".netdev")
	case strings.HasSuffix(rest, ".key"):
		name = strings.TrimSuffix(rest, ".key")
	case strings.HasSuffix(rest, ".psk"):
		i := strings.IndexByte(rest, '-')
		if i < 0 {
			return "", false
		}
		name = rest[:i]
	default:
		return "", false
	}
	if !strings.HasPrefix(name, "wg") && !(strings.HasPrefix(name, "ipsec") && strings.HasSuffix(path, ".netdev")) {
		return "", false
	}
	return name, true
}

// placedDigest returns the hex SHA-256 of a placed file from its manifest metadata or in-memory bytes.
func placedDigest(f placed) string {
	if f.sha256 != "" {
		return f.sha256
	}
	if f.data != nil {
		sum := sha256.Sum256(f.data)
		return hex.EncodeToString(sum[:])
	}
	return ""
}

// changedWireGuard returns the sorted names of WireGuard devices present in both from and to whose .netdev, .key, or
// .psk files differ. A recovering converge holds every file without a digest, so it recreates the device even after a
// converge that stopped part-way already placed its files.
func (r Realizer) changedWireGuard(from, to []placed) []string {
	toNetdev := map[string]bool{}
	toFiles := map[string]map[string]string{}
	for _, f := range to {
		name, ok := wireguardOwner(f.path)
		if !ok {
			continue
		}
		if strings.HasSuffix(f.path, ".netdev") {
			toNetdev[name] = true
		}
		if toFiles[name] == nil {
			toFiles[name] = map[string]string{}
		}
		toFiles[name][f.path] = placedDigest(f)
	}
	fromNetdev := map[string]bool{}
	fromFiles := map[string]map[string]string{}
	for _, f := range from {
		name, ok := wireguardOwner(f.path)
		if !ok {
			continue
		}
		if strings.HasSuffix(f.path, ".netdev") {
			fromNetdev[name] = true
		}
		if fromFiles[name] == nil {
			fromFiles[name] = map[string]string{}
		}
		fromFiles[name][f.path] = placedDigest(f)
	}
	var changed []string
	for name := range toNetdev {
		if !fromNetdev[name] {
			continue
		}
		want := toFiles[name]
		cur := fromFiles[name]
		if len(cur) != len(want) {
			changed = append(changed, name)
			continue
		}
		diff := false
		for p, curDigest := range cur {
			wantDigest, ok := want[p]
			if !ok || curDigest == "" || wantDigest == "" || curDigest != wantDigest {
				diff = true
				break
			}
		}
		if diff {
			changed = append(changed, name)
		}
	}
	slices.Sort(changed)
	return changed
}

// settle removes the devices only from holds (plus changed WireGuard devices) and makes networkd read the files. from is
// what the box held before place, never an assumed generation. reordered are the files of to whose IPv4 addresses changed.
func (r Realizer) settle(ctx context.Context, from, to []placed, recreateWG []string, reordered []placed) error {
	// networkctl reload keeps an existing WireGuard netdev's stale peers/keys; delete it so reload recreates it.
	gone := slices.Clone(recreateWG)
	for _, f := range from {
		name, isDevice := strings.CutSuffix(filepath.Base(f.path), ".netdev")
		name, own := strings.CutPrefix(name, "50-andaru-")
		if isDevice && own && filepath.Dir(f.path) == "/run/systemd/network" && !has(to, f.path) {
			gone = append(gone, name) // networkd keeps a device whose .netdev is gone
		}
	}
	// Before the reload: a parent port holds one VLAN device per tag, so while a dropped VLAN still has the tag a new
	// one takes over, networkd cannot create that one and gives up on the port (#614).
	for _, name := range gone {
		if _, err := r.Run(ctx, "/usr/bin/networkctl", "delete", name); err != nil {
			// One never created is not an error worth stopping for, but one still there would keep running what the
			// target dropped.
			if _, statErr := os.Stat("/sys/class/net/" + name); r.Root == "" && errors.Is(statErr, fs.ErrNotExist) {
				continue
			}
			// The WireGuard devices deleted before it come back from their files; the error fails the activation.
			_, _ = r.Run(ctx, "/usr/bin/networkctl", "reload")
			return fmt.Errorf("delete network device %s: %w", name, err)
		}
	}
	if _, err := r.Run(ctx, "/usr/bin/networkctl", "reload"); err != nil {
		return err
	}
	r.applyOffloads(ctx, to)
	r.dropStaleIPv6(ctx, to)
	r.orderIPv4(ctx, reordered)
	if err := r.sessions(ctx, from, to); err != nil {
		return err
	}
	if err := r.openvpn(ctx, from, to); err != nil {
		return err
	}
	if err := r.services(ctx, from, to); err != nil {
		return err
	}
	// The services may have changed the DHCP clients' names. With pfB-DNS on, the step below tells Core.
	if served, err := r.placePlatform(to); err != nil {
		return err
	} else if served && !servesDNS(to) {
		r.tellPlatform(ctx)
	}
	// Unbound may have left port 53 to Core just now: nothing answers DNS until Core does.
	if err := r.pfblockerngStep(ctx, func(ctx context.Context) error { return r.pfblockerng(ctx, from, to) }); err != nil {
		return err
	}
	if err := r.ipsec(ctx, from, to); err != nil {
		return err
	}
	if err := r.upnp(ctx, from, to); err != nil {
		return err
	}
	if err := r.metrics(ctx, from, to); err != nil {
		return err
	}
	if err := r.ssh(ctx, from, to); err != nil {
		return err
	}
	if err := r.journal(ctx, from, to); err != nil {
		return err
	}
	if err := r.syslog(ctx, from, to); err != nil {
		return err
	}
	if err := r.addons(ctx, from, to); err != nil {
		return err
	}
	return r.web(ctx, from, to)
}

// dropStaleIPv6 removes the dynamic IPv6 addresses, and their prefix routes, left on a link whose new file takes none.
// networkd keeps a delegated address after the file that asked for it is replaced, through reload and reconfigure
// alike, until its lifetime ends (#45). It removes addresses it did not configure itself, so on such a link any dynamic
// address the file does not declare is stale. A failure is only logged: the address still expires.
func (r Realizer) dropStaleIPv6(ctx context.Context, to []placed) {
	links, err := r.addressed(ctx, to, "-6", "address", "show", "scope", "global", "dynamic")
	if err != nil {
		slog.Warn("find stale IPv6 addresses", "error", err)
		return
	}
	for _, l := range links {
		if takesDynamicIPv6(l.file) {
			continue
		}
		declared, declaredRoutes := declaredPrefixes(l.file)
		routes := map[netip.Prefix]bool{}
		for _, a := range l.addresses {
			address := a.Prefix
			if slices.ContainsFunc(declared, func(p netip.Prefix) bool { return p.Addr() == address.Addr() }) { // networkd may not have made it static yet
				continue
			}
			r.ip(ctx, l.name, address, "address", "del", address.String(), "dev", l.name)
			// A /128 has no prefix route, and the prefix of an address the new file declares keeps its own.
			if route := address.Masked(); route.Bits() < 128 && !routes[route] && !slices.Contains(declaredRoutes, route) {
				routes[route] = true
				r.ip(ctx, l.name, address, "route", "del", route.String(), "dev", l.name)
			}
		}
	}
}

// changedIPv4 lists the .network files of to that declare other IPv4 addresses, or another order of them, than one of ran has.
func changedIPv4(to []placed, ran ...[]placed) []placed {
	declared := func(f placed) []netip.Prefix {
		all, _ := declaredPrefixes(f.data)
		return slices.DeleteFunc(all, func(p netip.Prefix) bool { return !p.Addr().Is4() })
	}
	var out []placed
	for _, f := range to {
		if !strings.HasSuffix(f.path, ".network") {
			continue
		}
		if slices.ContainsFunc(ran, func(set []placed) bool {
			before, _ := find(set, f.path)
			return !slices.Equal(declared(before), declared(f))
		}) {
			out = append(out, f)
		}
	}
	return out
}

// orderIPv4 makes the first address each of files declares in a subnet the one that the kernel holds as its primary there,
// which the firewall's own traffic and the masquerade leave from. A reload leaves the addresses a link has in the order
// they were added, so a new order would hold only from the next boot. files are those whose addresses changed: on another
// link the primary may differ from its file's until that boot, and an apply of something else is no reason to move it. The
// others of the subnet go, which makes the first one the primary, and come back behind it. networkd takes them for its
// own; its reconfigure would do the same, but drops the link's DHCPv6 lease and IPv6 default route for it, so it is only
// asked for an address that did not come back. A failure is only logged: an order that the next boot sets anyway is no
// reason to undo an apply or to give up a boot.
func (r Realizer) orderIPv4(ctx context.Context, files []placed) {
	if len(files) == 0 {
		return
	}
	links, err := r.addressed(ctx, files, "-4", "address", "show")
	if err != nil {
		slog.Warn("find the order of IPv4 addresses", "error", err)
		return
	}
	ctx = context.WithoutCancel(ctx) // an address taken away comes back, even when time is up
	for _, l := range links {
		holds := func(p netip.Prefix) bool {
			return slices.ContainsFunc(l.addresses, func(a liveAddress) bool { return a.Prefix == p })
		}
		run := func(tool string, argv ...string) bool {
			_, err := r.Run(ctx, tool, argv...)
			if err != nil {
				slog.Warn("order IPv4 addresses", "interface", l.name, "error", err)
			}
			return err == nil
		}
		declared, _ := declaredPrefixes(l.file)
		for _, live := range l.addresses {
			var subnet []netip.Prefix // the declared addresses of the same subnet, in the file's order
			for _, p := range declared {
				if p.Masked() == live.Masked() {
					subnet = append(subnet, p)
				}
			}
			if live.secondary || len(subnet) == 0 || subnet[0] == live.Prefix {
				continue
			}
			replace := func(p netip.Prefix) bool {
				argv := []string{"-4", "address", "replace", p.String()}
				if live.broadcast { // a /31, a /32 and a WireGuard link have none
					argv = append(argv, "broadcast", "+")
				}
				return run("/usr/bin/ip", append(argv, "dev", l.name)...)
			}
			// networkd may not have added a new first address yet, and a subnet without any address loses its routes.
			if !holds(subnet[0]) && !replace(subnet[0]) {
				continue
			}
			behind := slices.DeleteFunc(subnet[1:], func(p netip.Prefix) bool { return !holds(p) })
			for _, p := range behind {
				run("/usr/bin/ip", "-4", "address", "del", p.String(), "dev", l.name)
			}
			back := true
			for _, p := range behind {
				back = replace(p) && back
			}
			if !back {
				run("/usr/bin/networkctl", "reconfigure", l.name)
			}
		}
	}
}

// liveAddress is an address a link has. An IPv4 one is secondary behind another of its subnet.
type liveAddress struct {
	netip.Prefix
	secondary, broadcast bool
}

// addressedLink is a link networkd manages by one of the placed files, with the addresses it has.
type addressedLink struct {
	name      string
	file      []byte
	addresses []liveAddress
}

// addressed lists the links networkd manages by the files of to, with the addresses that the ip command query shows.
func (r Realizer) addressed(ctx context.Context, to []placed, query ...string) ([]addressedLink, error) {
	data, err := r.Run(ctx, "/usr/bin/networkctl", "list", "--json=short")
	if err != nil {
		return nil, err
	}
	managed, err := host.ParseManaged(data)
	if err != nil {
		return nil, err
	}
	if data, err = r.Run(ctx, "/usr/bin/ip", append([]string{"-j"}, query...)...); err != nil {
		return nil, err
	}
	var links []struct {
		Name      string `json:"ifname"`
		Addresses []struct {
			Local        string `json:"local"`
			PrefixLength int    `json:"prefixlen"`
			Secondary    bool   `json:"secondary"`
			Broadcast    string `json:"broadcast"`
		} `json:"addr_info"`
	}
	if len(data) > 0 {
		if err = json.Unmarshal(data, &links); err != nil {
			return nil, err
		}
	}
	var out []addressedLink
	for _, l := range links {
		i := slices.IndexFunc(managed, func(m host.Managed) bool { return m.Name == l.Name })
		if i < 0 {
			continue
		}
		f := slices.IndexFunc(to, func(f placed) bool { return f.path == managed[i].NetworkFile })
		if f < 0 {
			continue
		}
		found := addressedLink{name: l.Name, file: to[f].data}
		for _, a := range l.Addresses {
			if ip, err := netip.ParseAddr(a.Local); err == nil { // ip lists an empty object for each address the filter left out
				found.addresses = append(found.addresses, liveAddress{netip.PrefixFrom(ip, a.PrefixLength), a.Secondary, a.Broadcast != ""})
			}
		}
		out = append(out, found)
	}
	return out, nil
}

// ip runs one ip -6 command of dropStaleIPv6 and logs its failure.
func (r Realizer) ip(ctx context.Context, link string, address netip.Prefix, argv ...string) {
	if _, err := r.Run(ctx, "/usr/bin/ip", append([]string{"-6"}, argv...)...); err != nil {
		slog.Warn("remove stale IPv6 configuration", "interface", link, "address", address, "error", err)
	}
}

// declaredPrefixes lists the static addresses a rendered .network file declares, and the routes it gets from them and
// from its [Route] sections.
func declaredPrefixes(data []byte) (addresses, routes []netip.Prefix) {
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, _ := strings.Cut(line, "=")
		p, err := netip.ParsePrefix(value)
		switch {
		case err != nil:
		case key == "Address":
			addresses, routes = append(addresses, p), append(routes, p.Masked())
		case key == "Destination":
			routes = append(routes, p.Masked())
		}
	}
	return addresses, routes
}

// takesDynamicIPv6 says whether a rendered .network file may get IPv6 addresses from DHCPv6, delegation or router
// advertisements, which networkd accepts unless told not to, or belongs to a PPP session. It errs towards true: a
// stale address it keeps only lives until its lifetime ends.
func takesDynamicIPv6(data []byte) bool {
	lines := strings.Split(string(data), "\n")
	return pppNetwork(data) || !slices.Contains(lines, "IPv6AcceptRA=no") ||
		slices.ContainsFunc(lines, func(l string) bool { return l == "DHCPPrefixDelegation=yes" || l == "DHCP=yes" || l == "DHCP=ipv6" })
}

type observation struct {
	links   []host.LinkStatus
	managed []host.Managed
	routes  []string // interfaces the IPv4 default routes leave by, a multipath route's every hop
	// dns is what systemd-resolved reports per interface; nil when it was not asked.
	dns map[string][]netip.Addr
}

func (r Realizer) observe(ctx context.Context, withDNS bool) (observation, error) {
	o := observation{managed: []host.Managed{}}
	// networkctl fails outright while networkd is stopped. A systemd that does not answer, or a networkd starting or
	// stopping, says nothing of what networkd manages (#592, #596).
	running, err := r.active(ctx, "systemd-networkd.service")
	if err != nil {
		return o, err
	}
	if running {
		data, err := r.Run(ctx, "/usr/bin/networkctl", "list", "--json=short")
		if err == nil {
			o.managed, err = host.ParseManaged(data)
		}
		if err != nil {
			return o, err
		}
	}
	data, err := r.Run(ctx, "/usr/bin/ip", "-d", "-j", "address", "show")
	if err == nil {
		o.links, err = host.ParseLinks(data)
	}
	if err != nil {
		return o, err
	}
	if data, err = r.Run(ctx, "/usr/bin/ip", "-j", "route", "show", "default"); err != nil {
		return o, err
	}
	var routes []struct {
		Dev      string `json:"dev"`
		Nexthops []struct {
			Dev string `json:"dev"`
		} `json:"nexthops"`
	}
	if err := json.Unmarshal(data, &routes); err != nil {
		return o, fmt.Errorf("decode default routes: %w", err)
	}
	for _, route := range routes {
		o.routes = append(o.routes, route.Dev)
		for _, hop := range route.Nexthops {
			o.routes = append(o.routes, hop.Dev)
		}
	}
	o.routes = slices.DeleteFunc(o.routes, func(dev string) bool { return dev == "" })
	if withDNS {
		if data, err = r.Run(ctx, "/usr/bin/resolvectl", "dns"); err == nil {
			o.dns, err = host.ParseResolvedDNS(data)
		}
		if err != nil {
			return o, fmt.Errorf("ask systemd-resolved for its servers: %w", err)
		}
	}
	return o, nil
}

func (o observation) link(name string) (host.LinkStatus, bool) {
	i := slices.IndexFunc(o.links, func(l host.LinkStatus) bool { return l.Name == name })
	if i < 0 {
		return host.LinkStatus{}, false
	}
	return o.links[i], true
}

func globalIPv4(l host.LinkStatus) bool {
	return slices.ContainsFunc(l.Addresses, func(a host.AddressStatus) bool { return a.Family == "ipv4" && a.Scope == "global" })
}

// connected lists the physical interfaces and PPPoE sessions networkd manages with carrier and a global IPv4 address,
// and the links it manages with carrier that a default route leaves by: each must still have its address, and some
// link with carrier a default route, after a change. A link without carrier reaches nothing, and a change may leave
// it waiting for a cable (#592).
func (o observation) connected() (names, routes []string) {
	carried := o.carried()
	for _, m := range o.managed {
		if !slices.Contains(carried, m.Name) {
			continue
		}
		if l, ok := o.link(m.Name); ok && (l.Kind == "" || l.Kind == "ppp") && globalIPv4(l) {
			names = append(names, m.Name)
		}
		if slices.Contains(o.routes, m.Name) {
			routes = append(routes, m.Name)
		}
	}
	return names, routes
}

// routed says whether a default route leaves by a link with carrier: one on an unplugged link reaches nothing (#596).
func (o observation) routed() bool {
	carried := o.carried()
	return slices.ContainsFunc(o.routes, func(dev string) bool { return slices.Contains(carried, dev) })
}

// carried lists the links with carrier: one that loses it in a change is cut off, not waiting for a cable.
func (o observation) carried() (names []string) {
	for _, l := range o.links {
		if slices.Contains(l.Flags, "LOWER_UP") {
			names = append(names, l.Name)
		}
	}
	return names
}

// takesDHCPv4 says whether a rendered .network file gets its IPv4 address by DHCP.
func takesDHCPv4(data []byte) bool {
	return slices.ContainsFunc(strings.Split(string(data), "\n"), func(l string) bool { return l == "DHCP=yes" || l == "DHCP=ipv4" })
}

// asksIPv4 says whether a rendered .network file gives its interface an IPv4 address of its own.
func asksIPv4(data []byte) bool {
	for line := range strings.SplitSeq(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "DHCP="); ok && (value == "yes" || value == "ipv4") {
			return true
		}
		if value, ok := strings.CutPrefix(line, "Address="); ok {
			if p, err := netip.ParsePrefix(value); err != nil || p.Addr().Is4() {
				return true
			}
		}
	}
	return false
}

// givesRoute says whether a set gives the host an IPv4 default route: a DHCPv4 lease, an IPv4 gateway, a declared
// 0.0.0.0/0 route, a PPPoE session that negotiates IPv4 or an OpenVPN client that takes the routes its server pushes.
func givesRoute(set []placed) bool {
	if len(pppIPv4(set)) > 0 {
		return true
	}
	for _, f := range set {
		if openvpnFile.MatchString(f.path) && strings.HasSuffix(f.path, "/openvpn.conf") && openvpnClient(f.data) &&
			!slices.Contains(strings.Split(string(f.data), "\n"), "route-nopull") {
			return true
		}
		section := ""
		for line := range strings.SplitSeq(string(f.data), "\n") {
			if strings.HasPrefix(line, "[") {
				section = line
			}
			if value, ok := strings.CutPrefix(line, "DHCP="); ok && (value == "yes" || value == "ipv4") {
				return true
			}
			if value, ok := strings.CutPrefix(line, "Gateway="); ok && section == "[Network]" {
				if a, err := netip.ParseAddr(value); err == nil && a.Is4() {
					return true
				}
			}
			if value, ok := strings.CutPrefix(line, "Destination="); ok && section == "[Route]" {
				if p, err := netip.ParsePrefix(value); err == nil && p.Addr().Is4() && p.Bits() == 0 {
					return true
				}
			}
		}
	}
	return false
}

// Why an activation failed. A verification reason is shown once the wait for the network is over.
const (
	activateFailed          msg.Key = "generation.activateFailed"
	nothingToRestore        msg.Key = "generation.nothingToRestore"
	verifyNotObserved       msg.Key = "generation.verify.notObserved"
	verifyObserveFailed     msg.Key = "generation.verify.observeFailed"
	verifyUnbound           msg.Key = "generation.verify.unbound"
	verifyLinkState         msg.Key = "generation.verify.linkState"
	verifyAddressMissing    msg.Key = "generation.verify.addressMissing"
	verifyDNS               msg.Key = "generation.verify.dns"
	verifyLostIPv4          msg.Key = "generation.verify.lostIPv4"
	verifyRouteGone         msg.Key = "generation.verify.routeGone"
	verifyRouteGoneSessions msg.Key = "generation.verify.routeGoneSessions"
	verifyNotRunning        msg.Key = "generation.verify.notRunning"
)

// addrList is addresses as text: a, b.
func addrList(as []netip.Addr) string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return strings.Join(out, ", ")
}

// unmetFile is a network file that the host does not run yet: on which interface, or the file's path when on none.
type unmetFile struct {
	target string
	why    *msg.Error
}

// unmetFiles says of each network file of set why the host does not run it yet. patient takes a link that waits for others'
// addresses, by DHCP or a router's advertisement, for one that runs: only the static ones are looked at.
func (o observation) unmetFiles(set []placed, carried []string, patient bool) (unmet []unmetFile) {
	for _, f := range set {
		// The catch-all binds only links no generation names, and there may be none. A PPPoE interface exists only while its session is up; connected decides whether it had to be.
		// An OpenVPN interface exists once openvpn makes it, a client's only once connected.
		if !strings.HasSuffix(f.path, ".network") || f.path == catchAllPath || pppNetwork(f.data) || openvpnNetwork.MatchString(f.path) {
			continue
		}
		i := slices.IndexFunc(o.managed, func(m host.Managed) bool { return m.NetworkFile == f.path })
		if i < 0 {
			unmet = append(unmet, unmetFile{f.path, msg.New(verifyUnbound).With(map[string]any{"file": f.path})})
			continue
		}
		m := o.managed[i]
		l, ok := o.link(m.Name)
		if !ok {
			// networkd binds the file to a link the listing does not show: nothing there runs it.
			unmet = append(unmet, unmetFile{f.path, msg.New(verifyUnbound).With(map[string]any{"file": f.path})})
			continue
		}
		// networkd holds a link without carrier configuring until a cable is plugged in: a file configured without carrier
		// leaves a static IPv6 address tentative (#576), and any other file its addresses unset and its DHCP or SLAAC
		// waiting (#580). Nothing is reachable there meanwhile. Only a link that had no carrier before the change gets
		// through: one that lost it was cut off.
		unplugged := slices.Contains(l.Flags, "UP") && !slices.Contains(l.Flags, "LOWER_UP") && !slices.Contains(carried, m.Name)
		waits := patient && m.State == "configuring" && (takesDynamicIPv6(f.data) || takesDHCPv4(f.data))
		if m.State != "configured" && (m.State != "configuring" || !unplugged) && !waits {
			unmet = append(unmet, unmetFile{m.Name, msg.New(verifyLinkState).With(map[string]any{"interface": m.Name, "state": m.State})})
			continue
		}
		// networkd sets no address and hands no DNS server before carrier on a file not configured without it: a link
		// still configuring there with no global address is waiting for a cable, so there is nothing more to check.
		// The flag is matched as the renderer writes it.
		if unplugged && m.State == "configuring" && !strings.Contains(string(f.data), "\nConfigureWithoutCarrier=yes\n") &&
			!slices.ContainsFunc(l.Addresses, func(a host.AddressStatus) bool { return a.Scope == "global" }) {
			continue
		}
		// The path alone cannot tell a rewritten file from the old one; its static addresses can.
		var missing *msg.Error
		for line := range strings.SplitSeq(string(f.data), "\n") {
			value, ok := strings.CutPrefix(line, "Address=")
			want, err := netip.ParsePrefix(value)
			if !ok || err != nil {
				continue
			}
			if !slices.ContainsFunc(l.Addresses, func(a host.AddressStatus) bool {
				return a.Address == want.Addr().String() && a.PrefixLength == want.Bits()
			}) {
				missing = msg.New(verifyAddressMissing).With(map[string]any{"interface": m.Name, "address": value})
				break
			}
		}
		// Exactly the declared servers, in order: leftover offered ones mean the change did not take effect.
		if want := DeclaredDNS(f.data); missing == nil && !waits && o.dns != nil && len(want) > 0 && !slices.Equal(o.dns[m.Name], want) {
			missing = msg.New(verifyDNS).With(map[string]any{"interface": m.Name, "servers": addrList(o.dns[m.Name]), "declared": addrList(want)})
		}
		if missing != nil {
			unmet = append(unmet, unmetFile{m.Name, missing})
		}
	}
	return unmet
}

// unmet says why the host does not yet run the generation; nil means it does.
func (o observation) unmet(set []placed, names []string, route bool, carried []string) *msg.Error {
	if files := o.unmetFiles(set, carried, false); len(files) > 0 {
		return files[0].why
	}
	// An address kept on a link that lost carrier reaches nothing (#596).
	for _, name := range names {
		if l, ok := o.link(name); !ok || !globalIPv4(l) || !slices.Contains(l.Flags, "LOWER_UP") {
			return msg.New(verifyLostIPv4).With(map[string]any{"interface": name})
		}
	}
	if route && !o.routed() {
		// The PPPoE sessions that are down say why.
		var down []string
		for _, name := range pppIPv4(set) {
			if l, ok := o.link(name); !ok || !globalIPv4(l) {
				down = append(down, name)
			}
		}
		if len(down) > 0 {
			return msg.New(verifyRouteGoneSessions).With(map[string]any{"sessions": strings.Join(down, ", ")})
		}
		return msg.New(verifyRouteGone)
	}
	return nil
}

// Activate makes a stored generation live and leaves it awaiting confirmation,
// or restores what was live and records why.
func (r Realizer) Activate(ctx context.Context, id int) (result error) {
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	authorization, err := r.authorization(ctx)
	if err != nil {
		return err
	}
	if authorization != nil {
		defer authorization.Close()
	}
	ctx, cancel := context.WithTimeout(ctx, activateLimit)
	defer cancel()
	dir := r.dir()
	p, err := readPointers(dir)
	if err != nil {
		return err
	}
	g, err := read(dir, id, p)
	if err != nil {
		return err
	}
	if authorization != nil {
		if err = requireAuthorizationTransition(authorization, g, id, authz.TransitionActivate); err != nil {
			return err
		}
		defer func() { result = errors.Join(result, authorization.ClearPending(id, authz.TransitionActivate)) }()
	}
	previousDigest, err := generationAuthorizationDigest(dir, p, p.Live)
	if err != nil {
		return err
	}
	if authorization != nil {
		if err = advanceAuthorization(authorization, previousDigest); err != nil {
			return err
		}
	}
	if _, err := os.Stat(filepath.Join(dir, strconv.Itoa(id), "state.json")); err == nil || p.Pending != nil {
		return fmt.Errorf("activate %d: %w", id, ErrWrongState)
	}
	next, err := r.files(g)
	if err != nil {
		return err
	}
	// Each service's own checker judges the new files before anything changes (#600).
	if err := r.preflight(ctx, g, next); err != nil {
		if refused, ok := errors.AsType[*msg.Error](err); ok {
			return r.failed(id, p, refused)
		}
		return err
	}
	// A networkd starting or stopping says nothing of what it manages: the apply is refused before it changes anything,
	// rather than wait out a restart within its own time limit (#596).
	before, err := r.observe(ctx, false)
	if err != nil {
		return err
	}
	names, routes := before.connected()
	names = slices.DeleteFunc(names, func(name string) bool {
		// A session the new set drops is stopped, and one it makes IPv6-only negotiates no IPv4: neither address is
		// expected back.
		if l, _ := before.link(name); l.Kind == "ppp" {
			return !slices.Contains(pppIPv4(next), name)
		}
		// Nor is the address of an interface a session now runs over, unless its own file still asks for one.
		if !slices.Contains(pppParents(next), name) {
			return false
		}
		i := slices.IndexFunc(next, func(f placed) bool { return filepath.Base(f.path) == "50-andaru-"+name+".network" })
		return i >= 0 && !asksIPv4(next[i].data)
	})
	// A link only the factory network ran, for which the new set has no file of its kernel name, goes down on purpose
	// once the catch-all takes it: the install seed's first apply does that (#454), and a standby configuration, which
	// keeps the management segment's link alone: the only applies the gates let leave a connected link out.
	hasFile := func(name string) bool {
		return slices.ContainsFunc(next, func(f placed) bool { return filepath.Base(f.path) == "50-andaru-"+name+".network" })
	}
	leftOut := func(name string) bool {
		i := slices.IndexFunc(before.managed, func(m host.Managed) bool { return m.Name == name })
		return i >= 0 && (before.managed[i].NetworkFile == FactoryNetwork || g.Standby) && !hasFile(name)
	}
	names = slices.DeleteFunc(names, leftOut)
	// Nor is the address the factory network's DHCP gave a port that the new set puts under a bridge, a bond or a VLAN, as
	// the seed of a factory reset does with the LAN it kept (#688): the address that counts is on the link above.
	names = slices.DeleteFunc(names, func(name string) bool {
		return slices.ContainsFunc(before.managed, func(m host.Managed) bool { return m.Name == name && m.NetworkFile == FactoryNetwork }) &&
			slices.ContainsFunc(next, func(f placed) bool {
				return filepath.Base(f.path) == "50-andaru-"+name+".network" && carriesOther(f.data)
			})
	})
	// Nor is a default route the factory network's DHCP gave, on any link, when the new set gives none: the seed carries
	// no gateway and makes the management port static, so the route its lease gave goes too (#559). Nor is that of a
	// PPPoE session, which such a set stops, or of a link the set has no file for, as a tunnel it removes (#603). A
	// default route on any other link with carrier still holds the apply to one (#596).
	gives := givesRoute(next)
	routes = slices.DeleteFunc(routes, func(name string) bool {
		l, _ := before.link(name)
		return leftOut(name) || (!gives && (l.Kind == "ppp" || !hasFile(name) || slices.ContainsFunc(before.managed, func(m host.Managed) bool {
			return m.Name == name && m.NetworkFile == FactoryNetwork
		})))
	})
	route := len(routes) > 0

	// State first: a kill before the pointer moves leaves a generation that was never pending.
	if err := r.writeState("activate:state-activating", id, State{State: Activating, Previous: p.Live}); err != nil {
		return err
	}
	p.Pending = &id
	if err := r.writePointers("activate:pointers-pending", p); err != nil {
		return err
	}
	if r.Activating != nil {
		r.Activating(id)
	}

	r.noteOffloadDefaults(ctx)
	// The filter goes in before anything forwards or listens on the new files; the reason is why it did not.
	var reason *msg.Error
	if err := r.toward(ctx, &g, func() error {
		if why := r.swapAndVerify(ctx, next, names, route, before.carried()); why != nil {
			return why
		}
		return nil
	}); err != nil && !errors.As(err, &reason) {
		reason = msg.Wrap(activateFailed, err)
	}
	var end Instant
	if reason == nil {
		if end, err = r.uptime(); err != nil {
			reason = msg.Wrap(activateFailed, err)
		}
	}
	if reason == nil {
		window := time.Duration(g.ConfirmTimeoutSeconds) * time.Second
		deadline := r.Now().Add(window)
		end.Since += window
		if err := r.writeState("activate:state-awaiting", id, State{State: Awaiting, Previous: p.Live, Deadline: &deadline, WindowEnd: &end}); err != nil {
			return err
		}
		if err = advanceAuthorization(authorization, g.AuthorizationDigest); err != nil {
			return err
		}
		p.Live = &id
		if err := r.writePointers("activate:pointers-live", p); err != nil {
			restoreErr := advanceAuthorization(authorization, previousDigest)
			return errors.Join(err, restoreErr)
		}
		return nil
	}

	restore, stop := context.WithTimeout(context.WithoutCancel(ctx), restoreLimit)
	defer stop()
	var earlier *Generation
	restored := r.bare()
	err = nil
	if p.Live != nil {
		var ran Generation
		if ran, err = read(dir, *p.Live, p); err == nil {
			earlier = &ran
			restored, err = r.files(ran)
			r.renameMetrics(restore, ran, restored)
		}
	}
	if err == nil {
		err = r.toward(restore, earlier, func() error {
			back := r
			back.restoring = true
			// Until a reload succeeds networkd may still run the new files: the timer keeps this generation. Only the
			// new generation and the live one can have run since the last settled converge.
			return back.converge(restore, restored, r.chain(p, p.Pending, p.Live))
		})
	}
	if err == nil {
		// An add-on restored that then fails is not restored either, as in a rollback.
		if why := r.verifyAddons(restore, restored); why != nil {
			err = why
		}
	}
	if err != nil {
		// What was live could not be fully restored; the armed timer still owns this generation, and records why it
		// failed once a rollback completes it.
		return errors.Join(fmt.Errorf("activate %d: %s; restoring what ran before failed: %w", id, reason, err),
			r.writeState("activate:state-unrestored", id, State{State: Activating, Previous: p.Live, Reason: reason}))
	}
	return r.failed(id, p, reason)
}

// failed records an activation that was undone.
func (r Realizer) failed(id int, p Pointers, reason *msg.Error) error {
	live := p.Live
	p.Pending = nil
	if err := r.writePointers("activate:pointers-failed", p); err != nil {
		return err
	}
	if err := r.writeState("activate:state-failed", id, State{State: Failed, Previous: live, Reason: reason}); err != nil {
		return err
	}
	return fmt.Errorf("activate %d: %s", id, reason)
}

// carriesOther says whether a rendered .network file puts its interface under a bridge, a bond or a VLAN, and gives it no
// IPv4 address of its own.
func carriesOther(data []byte) bool {
	return !asksIPv4(data) && slices.ContainsFunc(strings.Split(string(data), "\n"), func(line string) bool {
		return strings.HasPrefix(line, "Bridge=") || strings.HasPrefix(line, "Bond=") || strings.HasPrefix(line, "VLAN=")
	})
}

// DeclaredDNS returns the servers a .network file names, in order.
func DeclaredDNS(data []byte) []netip.Addr {
	var servers []netip.Addr
	section := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(line, "[") {
			section = line
		}
		// [IPv6SendRA] also has DNS=: the servers advertised to clients.
		if value, ok := strings.CutPrefix(line, "DNS="); ok && section == "[Network]" {
			if a, err := netip.ParseAddr(value); err == nil {
				servers = append(servers, a)
			}
		}
	}
	return servers
}

func (r Realizer) swapAndVerify(ctx context.Context, next []placed, names []string, route bool, carried []string) *msg.Error {
	if err := r.converge(ctx, next, nil); err != nil {
		return msg.Wrap(activateFailed, err)
	}
	// networkd hands DNS servers to systemd-resolved only; where resolved does not manage resolv.conf there is nothing to check.
	withDNS := host.ResolvedInCharge(r.Root) && slices.ContainsFunc(next, func(f placed) bool { return len(DeclaredDNS(f.data)) > 0 })
	verify, cancel := context.WithTimeout(ctx, r.VerifyWait)
	defer cancel()
	reason := msg.New(verifyNotObserved)
	for {
		if o, err := r.observe(verify, withDNS); err != nil {
			reason = msg.Wrap(verifyObserveFailed, err)
		} else if reason = o.unmet(next, names, route, carried); reason == nil {
			if reason = r.notRunning(verify, next); reason == nil {
				// networkd has set the addresses by now. The outer ctx: the end of the wait is no reason of its own.
				reason = r.dnsUnserved(ctx, next)
			}
			if reason == nil {
				// Pass the outer activate ctx so slow networkd convergence does not starve add-on readiness;
				// verifyAddons applies its own bounded timeout within ctx.
				return r.verifyAddons(ctx, next)
			}
		}
		select {
		case <-verify.Done():
			return reason
		case <-time.After(r.Poll):
		}
	}
}

// Rollback restores what ran before a pending generation. It acts only while
// the pointers name that generation, so a timer firing late does nothing.
func (r Realizer) Rollback(ctx context.Context, id int, reason string) (result error) {
	if rollbackReasons[reason] == nil {
		return fmt.Errorf("roll back %d: unknown reason %q", id, reason)
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	authorization, err := r.authorization(ctx)
	if err != nil {
		return err
	}
	if authorization != nil {
		defer authorization.Close()
		if pending, found, pendingErr := authorization.Pending(); pendingErr != nil {
			return pendingErr
		} else if found && pending.GenerationID == id {
			defer func() {
				// A refusal inside the window leaves a confirmation the API has staged to go through.
				if !errors.Is(result, errWindowOpen) {
					result = errors.Join(result, authorization.ClearPending(id, ""))
				}
			}()
		}
	}
	// Each candidate fallback tries has a verb's time of its own: a slow previous generation leaves last-known-good
	// its chance. Both fit in the engine's rollbackRuntime.
	ctx, cancel := context.WithTimeout(ctx, 2*verbLimit)
	defer cancel()
	dir := r.dir()
	p, err := readPointers(dir)
	if err != nil {
		return err
	}
	if !is(p.Pending, id) {
		return fmt.Errorf("roll back %d: %w", id, ErrWrongState)
	}
	g, err := read(dir, id, p)
	if err != nil {
		return err
	}
	// The timer is armed before activation, so it can fire inside the window the operator was shown; it retries until the window ends.
	if reason == "deadline" && g.State.State == Awaiting && r.windowOpen(g.State) {
		return fmt.Errorf("roll back %d: %w", id, errWindowOpen)
	}
	// A live record that cannot be read leaves its digest unknown: fallback passes it for last-known-good, whose digest
	// the rollback then advances to.
	currentDigest, currentErr := generationAuthorizationDigest(dir, p, p.Live)
	if currentErr == nil {
		if err = advanceAuthorization(authorization, currentDigest); err != nil {
			return err
		}
	}
	// Once a try may have changed what runs, Confirm, which needs the window, is refused: the box could keep a daemon
	// a try left running.
	if g.WindowEnd != nil {
		started := g.State
		started.Deadline, started.WindowEnd = nil, nil
		if err := r.writeState("rollback:started", id, started); err != nil {
			return err
		}
	}
	r.noteOffloadDefaults(ctx)
	// Files first: once they are back, any later reload or boot is correct. But only a reload makes networkd stop
	// running the unconfirmed files, so until one succeeds the generation stays pending and the timer retries.
	// fallback already loaded the restored generation's filter; going back to none, the bare filter goes first.
	// Each try converges from what the box holds, so one that fails leaves nothing the next must know of.
	chain := r.chain(p, p.Pending, p.Live, p.LastKnownGood, g.Previous)
	restore := func(ctx context.Context, set []placed, restored *Generation, loaded bool) error {
		converge := func() error {
			back := r
			back.restoring = true
			return back.converge(ctx, set, chain)
		}
		var err error
		if loaded {
			err = converge()
		} else {
			// A restored generation without a filter runs without the table; only no generation at all (nil) gets the
			// bare filter.
			err = r.toward(ctx, restored, converge)
		}
		if err == nil {
			// systemd takes an add-on's start before it runs: one that then fails is not restored, and the next
			// candidate is tried. Only when none is restored does the rollback stay pending for a later try.
			if why := r.verifyAddons(ctx, set); why != nil {
				err = why
			}
		}
		if err != nil {
			return fmt.Errorf("%w: %w", errNotRestored, err)
		}
		return nil
	}
	live, what, err := r.fallback(ctx, p, g.Previous, restore)
	if err != nil {
		if errors.Is(err, errFilterLoad) || errors.Is(err, errNotRestored) {
			return fmt.Errorf("roll back %d: %w", id, err) // still pending: the timer tries again
		}
		// What runs now stays as it is: no generation is known to have run on the box as it stands. Failed is written
		// before the pointer lets go of it: a state left Awaiting off the pointer would read as rolled back.
		if e := r.writeState("rollback:state-failed", id, State{State: Failed, Previous: g.Previous, Reason: msg.Wrap(nothingToRestore, err)}); e != nil {
			return e
		}
		p.Pending = nil
		if e := r.writePointers("rollback:pointers", p); e != nil {
			return e
		}
		return fmt.Errorf("roll back %d: nothing to restore: %w", id, err)
	}
	targetDigest, err := generationAuthorizationDigest(dir, p, live)
	if err != nil {
		return err
	}
	if err = advanceAuthorization(authorization, targetDigest); err != nil {
		return err
	}
	p.Pending, p.Live = nil, live
	if err := r.writePointers("rollback:pointers", p); err != nil {
		if currentErr != nil {
			return err
		}
		return errors.Join(err, advanceAuthorization(authorization, currentDigest))
	}
	why := rollbackReasons[reason][what]
	// The timer completing an activation that failed and could not restore what ran before says why it failed, not that
	// nobody confirmed it (#604).
	if reason == "deadline" && g.State.State == Activating && g.Reason != nil {
		why = g.Reason
	}
	return r.writeState("rollback:state", id, State{State: RolledBack, Previous: g.Previous, Reason: why})
}

// fallback restores the previous generation, else last-known-good, else the bare set. A generation is tried only once its
// filter has loaded (loaded true), so one whose filter fails gives way to the next, as does one restore cannot settle.
// what is empty when the choice is the one the generation recorded.
func (r Realizer) fallback(ctx context.Context, p Pointers, previous *int, restore func(ctx context.Context, set []placed, g *Generation, loaded bool) error) (live *int, what string, err error) {
	var failures []error
	var listsFailed error
	for _, candidate := range []struct {
		id   *int
		what string
	}{{previous, ""}, {p.LastKnownGood, "last-known-good"}} {
		// Last-known-good is often the previous generation itself: one failed try is enough.
		if candidate.id == nil || candidate.what != "" && previous != nil && *candidate.id == *previous {
			continue
		}
		g, err := read(r.dir(), *candidate.id, p)
		var set []placed
		if err == nil {
			set, err = r.files(g)
		}
		var path, comment string
		var ok bool
		if err == nil {
			path, comment, ok, err = r.filter(g)
		}
		try, cancel := context.WithTimeout(ctx, verbLimit)
		if err == nil && ok {
			if err = r.loadRestored(try, path, comment, rollbackListsLimit, &listsFailed); err != nil {
				err = fmt.Errorf("%w: %w", errFilterLoad, err)
			}
		}
		if err == nil {
			r.renameMetrics(try, g, set)
			err = restore(try, set, &g, ok)
		}
		cancel()
		if err == nil {
			return candidate.id, candidate.what, nil
		}
		failures = append(failures, fmt.Errorf("generation %d: %w", *candidate.id, err))
		slog.Warn("rollback could not restore a generation", "generation", *candidate.id, "error", err)
	}
	if previous != nil {
		// Removing every file would take the host off the network; what runs now at least works.
		return nil, "", errors.Join(failures...)
	}
	// A generation a later try may restore is no reason to give up on it for the bare set: the rollback stays pending.
	if err := errors.Join(failures...); errors.Is(err, errNotRestored) {
		return nil, "", err
	}
	// The rollback of the first apply goes back to no generation.
	if err := restore(ctx, r.bare(), nil, false); err != nil {
		return nil, "", errors.Join(append(failures, err)...)
	}
	return nil, "", nil
}

// errWindowOpen refuses the timer's rollback while the generation can still be confirmed; the timer tries again.
var errWindowOpen = errors.New("the confirmation window has not ended")

// errFilterLoad marks a generation whose filter nft did not take, which a later try may: rollback stays pending.
var errFilterLoad = errors.New("its packet filter does not load")

// errNotRestored marks a generation whose files, filter or services a restore could not bring back, which a later try
// may: rollback stays pending.
var errNotRestored = errors.New("it could not be restored")
