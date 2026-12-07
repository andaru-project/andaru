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

// zoneAddresses returns the IPv4 and IPv6 addresses the kernel holds on the interfaces a renamed filter's
// management-zones line names that are administratively up, link-local ones left out, sorted; ok is false without
// such a line. A tunnel's operational state is often UNKNOWN, so only the UP flag counts.
func (r Realizer) zoneAddresses(ctx context.Context, script []byte) (addrs []netip.Addr, ok bool, err error) {
	m := zonesComment.FindSubmatch(script)
	if m == nil {
		return nil, false, nil
	}
	var names []string
	if err := json.Unmarshal(m[1], &names); err != nil {
		return nil, true, fmt.Errorf("read the filter's management zones: %w", err)
	}
	out, err := r.Run(ctx, "/usr/sbin/ip", "-j", "address", "show")
	if err != nil {
		return nil, true, fmt.Errorf("list the management zones' addresses: %w", err)
	}
	var ifaces []struct {
		Name  string   `json:"ifname"`
		Flags []string `json:"flags"`
		Addrs []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(out, &ifaces); err != nil {
		return nil, true, fmt.Errorf("read the management zones' addresses: %w", err)
	}
	for _, ifc := range ifaces {
		if !slices.Contains(names, ifc.Name) || !slices.Contains(ifc.Flags, "UP") {
			continue
		}
		for _, a := range ifc.Addrs {
			if addr, err := netip.ParseAddr(a.Local); err == nil && !addr.IsLinkLocalUnicast() && !slices.Contains(addrs, addr) {
				addrs = append(addrs, addr)
			}
		}
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return addrs, true, nil
}

// zoneFill returns the nft commands that give mgmt_zone_4 and mgmt_zone_6 addrs, and the zone file that has
// andaru-web listen there; nil without addresses.
func zoneFill(addrs []netip.Addr) (fill, env []byte) {
	var v4, v6, args []string
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
		hostPort := netip.AddrPortFrom(a, webPort).String()
		args = append(args, "--listen "+hostPort+" --origin https://"+hostPort)
	}
	var b strings.Builder
	for _, set := range []struct {
		name  string
		addrs []string
	}{{"mgmt_zone_4", v4}, {"mgmt_zone_6", v6}} {
		b.WriteString("flush set inet andaru " + set.name + "\n")
		if len(set.addrs) > 0 {
			b.WriteString("add element inet andaru " + set.name + " { " + strings.Join(set.addrs, ", ") + " }\n")
		}
	}
	if len(args) > 0 {
		env = []byte("# Andaru: the management zones' addresses, followed at runtime.\nANDARU_WEB_ZONE_ARGS=" + strings.Join(args, " ") + "\n")
	}
	return []byte(b.String()), env
}

// managementZones reads the addresses of a renamed filter's management zones and returns the commands that fill their
// sets and the zone file; ok is false without management zones. When the addresses cannot be read, the sets are filled
// with the addresses the zone file holds now and changed is false: the listeners stay as they are.
func (r Realizer) managementZones(ctx context.Context, script []byte) (fill, env []byte, ok, changed bool) {
	addrs, ok, err := r.zoneAddresses(ctx, script)
	if !ok {
		return nil, nil, false, false
	}
	if err != nil {
		slog.Warn("the management zones' listeners are kept until their addresses can be read", "error", err)
		current, _ := os.ReadFile(r.Root + ZoneEnv)
		fill, _ = zoneFill(webListenAddresses(current))
		return fill, nil, true, false
	}
	fill, env = zoneFill(addrs)
	return fill, env, true, true
}

// setZoneListeners writes or removes the zone file. When it changed, or an earlier restart failed, it makes sure the
// web interface's certificate names its addresses, and restarts a running andaru-web. A failure is logged: the next
// sync, a minute later at most, tries again.
func (r Realizer) setZoneListeners(ctx context.Context, want []byte) {
	path, pending := r.Root+ZoneEnv, r.Root+zonePending
	have, err := os.ReadFile(path)
	unchanged := want == nil && errors.Is(err, fs.ErrNotExist) || want != nil && err == nil && bytes.Equal(have, want)
	_, err = os.Lstat(pending)
	told := errors.Is(err, fs.ErrNotExist)
	if unchanged && told {
		return
	}
	// Marked before the file changes, so a failure at any later step leaves the restart to the next sync.
	if err = nil; told {
		err = os.WriteFile(pending, have, 0o600)
	}
	if err == nil {
		err = r.writeZoneFile(want)
	}
	if err == nil {
		// Only a running andaru-web is told; one that starts later reads the file itself.
		_, err = r.Run(ctx, "/usr/bin/systemctl", "try-restart", webUnit)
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
	// Looked at before the lock, so a box without management zones never waits on an apply here.
	if data, _, err := r.liveFilter(); err != nil || !zonesComment.Match(data) {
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
	if loaded, err := r.loadedComment(ctx); err != nil || loaded != comment {
		return err
	}
	renamed, err := r.currentNames(ctx, data)
	if err != nil {
		return err
	}
	fill, env, ok, changed := r.managementZones(ctx, renamed)
	if !ok || !changed {
		return nil // an address read that failed is logged, and the listeners kept
	}
	if err := r.loadScript(ctx, fill); err != nil {
		return fmt.Errorf("fill the management zones' addresses: %w", err)
	}
	r.setZoneListeners(ctx, env)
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

// ZoneListens are the addresses and ports andaru-web listens on in the management zones: those of the zone file, and
// while a restart for a change is pending, those it was last told.
func ZoneListens(root string) []string {
	var out []string
	for _, path := range []string{root + ZoneEnv, root + zonePending} {
		raw, _ := os.ReadFile(path)
		for _, a := range webListenAddresses(raw) {
			out = append(out, netip.AddrPortFrom(a, webPort).String())
		}
	}
	return out
}
