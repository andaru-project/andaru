package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

// ZoneEnv holds andaru-web's listeners and origins on the addresses of the management zones' interfaces, which the
// configuration does not hold (a tunnel's, which its add-on is given at runtime). andaru-web.service reads it beside
// web.conf; the engine reads it to trust those origins too.
const ZoneEnv = "/run/andaru-web/zones.env"

// zonePending marks a change to the zone file that andaru-web has not been restarted for: it holds the zone file
// andaru-web was last told, whose addresses it may still listen on. The next sync restarts it again.
const zonePending = ZoneEnv + ".pending"

// zonesComment is the renderer's management-zones line: the interfaces of the management zones, quoted.
var zonesComment = regexp.MustCompile(`(?m)^# management-zones (\[.*\])$`)

// heldAddress is an address the kernel holds on iface; tentative until IPv6 knows that no other host has it, and for
// good when one does: nothing can bind it then.
type heldAddress struct {
	iface     string
	addr      netip.Addr
	tentative bool
}

// heldAddresses returns the IPv4 and IPv6 addresses the kernel holds on interfaces that are administratively up,
// IPv6 link-local ones left out. A tunnel's operational state is often UNKNOWN, so only the UP flag counts.
func (r Realizer) heldAddresses(ctx context.Context) ([]heldAddress, error) {
	out, err := r.Run(ctx, "/usr/sbin/ip", "-j", "address", "show")
	if err != nil {
		return nil, fmt.Errorf("list the box's addresses: %w", err)
	}
	var ifaces []struct {
		Name  string   `json:"ifname"`
		Flags []string `json:"flags"`
		Addrs []struct {
			Local     string `json:"local"`
			Tentative bool   `json:"tentative"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(out, &ifaces); err != nil {
		return nil, fmt.Errorf("read the box's addresses: %w", err)
	}
	var held []heldAddress
	for _, ifc := range ifaces {
		if !slices.Contains(ifc.Flags, "UP") {
			continue
		}
		for _, a := range ifc.Addrs {
			if addr, err := netip.ParseAddr(a.Local); err == nil && !(addr.Is6() && addr.IsLinkLocalUnicast()) {
				held = append(held, heldAddress{ifc.Name, addr, a.Tentative})
			}
		}
	}
	return held, nil
}

// zoneAddresses returns the addresses held on the interfaces names, sorted.
func (r Realizer) zoneAddresses(ctx context.Context, names []string) ([]netip.Addr, error) {
	held, err := r.heldAddresses(ctx)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, h := range held {
		if slices.Contains(names, h.iface) {
			addrs = append(addrs, h.addr)
		}
	}
	return union(addrs), nil
}

// union returns the addresses of lists once each, sorted.
func union(lists ...[]netip.Addr) []netip.Addr {
	out := slices.Concat(lists...)
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// zoneSets returns the nft commands that give mgmt_zone_4 and mgmt_zone_6 addrs. They add elements in a table block,
// as add element has nft first read every set of ranges that is loaded, however large. The flush before it fails
// without the set, so the block never makes one.
func zoneSets(addrs []netip.Addr) []byte {
	var v4, v6 []string
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	var b strings.Builder
	for _, set := range []struct {
		name, typ string
		addrs     []string
	}{{"mgmt_zone_4", "ipv4_addr", v4}, {"mgmt_zone_6", "ipv6_addr", v6}} {
		b.WriteString("flush set inet andaru " + set.name + "\n")
		if len(set.addrs) > 0 {
			b.WriteString("table inet andaru { set " + set.name + " { type " + set.typ + "; elements = { " + strings.Join(set.addrs, ", ") + " }; }; }\n")
		}
	}
	return []byte(b.String())
}

// zonesHeld returns what the loaded sets mgmt_zone_4 and mgmt_zone_6 hold, sorted; an element that is not a plain
// address stands as the zero address, which matches no list of addresses.
func (r Realizer) zonesHeld(ctx context.Context) ([]netip.Addr, error) {
	var held []netip.Addr
	for _, name := range []string{"mgmt_zone_4", "mgmt_zone_6"} {
		out, err := r.Run(ctx, "/usr/sbin/nft", "-j", "list", "set", "inet", "andaru", name)
		if err != nil {
			return nil, err
		}
		var listing struct {
			Nftables []struct {
				Set struct{ Elem []json.RawMessage } `json:"set"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal(out, &listing); err != nil {
			return nil, err
		}
		for _, item := range listing.Nftables {
			for _, e := range item.Set.Elem {
				var text string
				_ = json.Unmarshal(e, &text)
				a, _ := netip.ParseAddr(text)
				held = append(held, a)
			}
		}
	}
	return union(held), nil
}

// zoneFile is the zone file that has andaru-web listen on addrs, the addresses of the interfaces names; nil without
// addresses. Its management-zones line says which interfaces it was written for.
func zoneFile(names []string, addrs []netip.Addr) []byte {
	if len(addrs) == 0 {
		return nil
	}
	var args []string
	for _, a := range addrs {
		hostPort := netip.AddrPortFrom(a, webPort).String()
		args = append(args, "--listen "+hostPort+" --origin https://"+hostPort)
	}
	raw, _ := json.Marshal(names) // strings only
	return []byte("# Andaru: the management zones' addresses, followed at runtime.\n# management-zones " + string(raw) +
		"\nANDARU_WEB_ZONE_ARGS=" + strings.Join(args, " ") + "\n")
}

// zoneFileBeside is the zone file for the addresses addrs of the interfaces names, but those andaru-web already listens
// on by conf (web.conf's content) or recovery.env, as a tunnel may hold the management address: andaru-web would fail
// to bind one twice, and stop.
func (r Realizer) zoneFileBeside(names []string, addrs []netip.Addr, conf []byte) []byte {
	recovery, _ := os.ReadFile(r.Root + RecoveryEnv)
	taken := append(webListenAddresses(conf), webListenAddresses(recovery)...)
	return zoneFile(names, slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return slices.Contains(taken, a) }))
}

// zoneTarget returns the zone file andaru-web should have for a renamed filter's management zones; ok is false without
// them. When their addresses cannot be read, the zone file stays as it is if it was written for the same interfaces,
// and goes if not: only a read changes the listeners, and an apply that changed the zones drops the old ones.
func (r Realizer) zoneTarget(ctx context.Context, script []byte) (env []byte, ok bool) {
	m := zonesComment.FindSubmatch(script)
	if m == nil {
		return nil, false
	}
	var names []string
	if err := json.Unmarshal(m[1], &names); err != nil {
		slog.Error("read the filter's management zones", "error", err)
		return nil, true
	}
	addrs, err := r.zoneAddresses(ctx, names)
	if err == nil {
		conf, _ := os.ReadFile(r.Root + webConf)
		return r.zoneFileBeside(names, addrs, conf), true
	}
	current, _ := os.ReadFile(r.Root + ZoneEnv)
	had := zonesComment.FindSubmatch(current)
	if had == nil {
		// No listener to keep or to drop.
		slog.Warn("the management zones' addresses cannot be read", "error", err)
		return nil, true
	}
	var was []string
	if json.Unmarshal(had[1], &was) == nil && slices.Equal(was, names) {
		slog.Warn("the management zones' listeners are kept until their addresses can be read", "error", err)
		return current, true
	}
	slog.Warn("the management zones changed and their addresses cannot be read: no listener there yet", "error", err)
	return nil, true
}

// listening are the addresses andaru-web may listen on in the management zones: the zone file's, and while a
// restart for a change is pending, those of the file it was last told.
func (r Realizer) listening() []netip.Addr {
	var out []netip.Addr
	for _, path := range []string{r.Root + ZoneEnv, r.Root + zonePending} {
		raw, _ := os.ReadFile(path)
		out = append(out, webListenAddresses(raw)...)
	}
	return union(out)
}

// restartOwed says whether andaru-web has not been restarted for a change to the zone file.
func (r Realizer) restartOwed() bool {
	_, err := os.Lstat(r.Root + zonePending)
	return !errors.Is(err, fs.ErrNotExist)
}

// followZones has andaru-web listen as env says, the sets already holding pre: env's addresses and those andaru-web
// may still listen on. Once andaru-web was told, or failed to be, the sets are narrowed to where it may listen now.
func (r Realizer) followZones(ctx context.Context, env []byte, pre []netip.Addr) {
	r.setZoneListeners(ctx, env)
	if post := r.listening(); !slices.Equal(post, pre) {
		if err := r.loadScript(ctx, zoneSets(post)); err != nil {
			slog.Error("fill the management zones' addresses", "error", err)
		}
	}
}

// setZoneListeners writes or removes the zone file. When it changed, or an earlier restart failed, it makes sure the
// web interface's certificate names its addresses, and restarts andaru-web. A failure is logged: the next sync, a
// minute later at most, tries again.
func (r Realizer) setZoneListeners(ctx context.Context, want []byte) {
	path, pending := r.Root+ZoneEnv, r.Root+zonePending
	have, err := os.ReadFile(path)
	unchanged := want == nil && errors.Is(err, fs.ErrNotExist) || want != nil && err == nil && bytes.Equal(have, want)
	told := !r.restartOwed()
	if unchanged && told {
		return
	}
	// Marked before the file changes, so a failure at any later step leaves the restart to the next sync. The marker
	// keeps every file andaru-web may have read since its last restart: an apply may have restarted it on one in between.
	if err = nil; !unchanged {
		owed, _ := os.ReadFile(pending)
		err = os.WriteFile(pending, zoneFile(nil, union(webListenAddresses(owed), webListenAddresses(have))), 0o600)
	}
	if err == nil {
		err = r.writeZoneFile(want)
	}
	if err == nil {
		// restart, not try-restart, which succeeds on a failed unit: then nothing would listen as the file says. Without
		// web.conf the unit's condition keeps it from starting.
		_, err = r.Run(ctx, "/usr/bin/systemctl", "restart", webUnit)
	}
	if err == nil {
		err = os.Remove(pending)
	}
	if err != nil {
		slog.Error("follow the management zones' addresses", "error", err)
	}
}

// writeZoneFile removes the zone file for nil, or writes it, the web certificate first naming its addresses too.
func (r Realizer) writeZoneFile(want []byte) error {
	path := r.Root + ZoneEnv
	if want == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	// Without web.conf andaru-web does not run; the apply's web step names these addresses when it renders one.
	if conf, err := os.ReadFile(r.Root + webConf); err == nil {
		if _, err := r.webCertificate(append(webListenAddresses(conf), webListenAddresses(want)...)); err != nil {
			return err
		}
	}
	return writeAtomic(path, want, 0o644)
}

// FollowManagementZones follows the addresses of the management zones' interfaces: the filter's sets that narrow
// them to the allowed sources, and the listeners and origins of the web interface. It runs with the prefix sync, on
// networkd's link changes and every minute. It does nothing unless the live generation's filter, with management
// zones, is the one loaded: a deny-all or factory filter has no such sets.
func (r Realizer) FollowManagementZones(ctx context.Context) error {
	// Looked at before the lock, so a box without management zones, and no restart owed for them, never waits on an
	// apply here.
	if data, _, err := r.liveFilter(); err != nil || !zonesComment.Match(data) && !r.restartOwed() {
		return err
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	data, comment, err := r.liveFilter()
	if err != nil {
		return err
	}
	loaded, err := r.loadedComment(ctx)
	if err != nil || loaded != comment {
		return err
	}
	if !zonesComment.Match(data) {
		// An apply removed every management zone, and andaru-web's restart for it failed: it is tried again.
		r.setZoneListeners(ctx, nil)
		return nil
	}
	// Every change to the live filter holds the lock. Should a boot that went wrong load a filter without these sets
	// (deny-all, factory) outside it, this read fails before anything changes.
	held, err := r.zonesHeld(ctx)
	if err != nil {
		return fmt.Errorf("read the management zones' sets: %w", err)
	}
	renamed, err := r.currentNames(ctx, data)
	if err != nil {
		return err
	}
	env, _ := r.zoneTarget(ctx, renamed)
	// The sets hold every address andaru-web listens on before it is told, and after: never one it serves unnarrowed.
	pre := union(webListenAddresses(env), r.listening())
	if !slices.Equal(pre, held) {
		if err := r.loadScript(ctx, zoneSets(pre)); err != nil {
			return fmt.Errorf("fill the management zones' addresses: %w", err)
		}
	}
	r.followZones(ctx, env, pre)
	return nil
}

// liveFilter returns the live generation's filter script and its table comment; nil without a live generation, or one
// without a filter.
func (r Realizer) liveFilter() ([]byte, string, error) {
	p, err := readPointers(r.dir())
	if err != nil || p.Live == nil {
		return nil, "", err
	}
	g, err := read(r.dir(), *p.Live, p)
	if err != nil {
		return nil, "", err
	}
	path, comment, ok, err := r.filter(g)
	if err != nil || !ok {
		return nil, "", err
	}
	data, err := os.ReadFile(path)
	return data, comment, err
}

// uplinkSet is the renderer's set of the interfaces it counts as uplinks, and quotedName one of its elements.
var (
	uplinkSet  = regexp.MustCompile(`(?m)^\tset uplinks \{ type ifname;(.*) \}$`)
	quotedName = regexp.MustCompile(`"([^"]+)"`)
)

// Uplinks are the interfaces the live filter counts as uplinks, by the names the kernel calls them now. It only reads.
func (r Realizer) Uplinks(ctx context.Context) ([]string, error) {
	script, _, err := r.liveFilter()
	if err != nil {
		return nil, err
	}
	if script, err = r.currentNames(ctx, script); err != nil {
		return nil, err
	}
	set := uplinkSet.FindSubmatch(script)
	if set == nil {
		return nil, errors.New("no live filter names the uplinks")
	}
	names := []string{}
	for _, m := range quotedName.FindAllSubmatch(set[1], -1) {
		names = append(names, string(m[1]))
	}
	return names, nil
}

// ZoneListens are the addresses and ports andaru-web listens on in the management zones: those of the zone file, and
// while a restart for a change is pending, those it was last told.
func ZoneListens(root string) []string {
	var out []string
	for _, a := range (Realizer{Root: root}).listening() {
		out = append(out, netip.AddrPortFrom(a, webPort).String())
	}
	return out
}
