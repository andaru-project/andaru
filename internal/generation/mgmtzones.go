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

// zonesComment is the renderer's management-zones line: the interfaces of the management zones, quoted.
var zonesComment = regexp.MustCompile(`(?m)^# management-zones (\[.*\])$`)

// zoneAddresses returns the IPv4 and IPv6 addresses the kernel holds on the interfaces a renamed filter's
// management-zones line names, link-local ones left out, sorted; ok is false without such a line.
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
		Name  string `json:"ifname"`
		Addrs []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(out, &ifaces); err != nil {
		return nil, true, fmt.Errorf("read the management zones' addresses: %w", err)
	}
	for _, ifc := range ifaces {
		if !slices.Contains(names, ifc.Name) {
			continue
		}
		for _, a := range ifc.Addrs {
			if addr, err := netip.ParseAddr(a.Local); err == nil && addr.Zone() == "" && !addr.IsLinkLocalUnicast() && !slices.Contains(addrs, addr) {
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
	sets := map[bool][]string{}
	var args []string
	for _, a := range addrs {
		sets[a.Is4()] = append(sets[a.Is4()], a.String())
		hostPort := netip.AddrPortFrom(a, 8443).String()
		args = append(args, "--listen "+hostPort+" --origin https://"+hostPort)
	}
	var b strings.Builder
	for _, fam := range []struct {
		set string
		v4  bool
	}{{"mgmt_zone_4", true}, {"mgmt_zone_6", false}} {
		b.WriteString("flush set inet andaru " + fam.set + "\n")
		if len(sets[fam.v4]) > 0 {
			b.WriteString("add element inet andaru " + fam.set + " { " + strings.Join(sets[fam.v4], ", ") + " }\n")
		}
	}
	if len(args) > 0 {
		env = []byte("# Andaru: the management zones' addresses, followed at runtime.\nANDARU_WEB_ZONE_ARGS=" + strings.Join(args, " ") + "\n")
	}
	return []byte(b.String()), env
}

// setZoneListeners writes or removes the zone file. When it changed, it makes sure the web interface's certificate
// names its addresses too, and restarts a running andaru-web. A failure is logged and the file removed, so the next
// sync, a minute later at most, tries again.
func (r Realizer) setZoneListeners(ctx context.Context, want []byte) {
	path := r.Root + ZoneEnv
	have, err := os.ReadFile(path)
	if want == nil && errors.Is(err, fs.ErrNotExist) || want != nil && err == nil && bytes.Equal(have, want) {
		return
	}
	if want == nil {
		if err = os.Remove(path); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	} else {
		err = writeAtomic(path, want, 0o644)
	}
	if err == nil && want != nil {
		// Without web.conf andaru-web does not run; the apply's web step names these addresses when it renders one.
		if conf, readErr := os.ReadFile(r.Root + webConf); readErr == nil {
			_, err = r.webCertificate(append(webListenAddresses(conf), webListenAddresses(want)...))
		}
	}
	if err == nil {
		// Only a running andaru-web is told; one that starts later reads the file itself.
		_, err = r.Run(ctx, "/usr/bin/systemctl", "try-restart", webUnit)
	}
	if err != nil {
		slog.Error("follow the management zones' addresses", "error", err)
		if want != nil {
			_ = os.Remove(path)
		}
	}
}

// FollowManagementZones follows the addresses of the management zones' interfaces: the filter's sets that narrow
// them to the allowed sources, and the listeners and origins of the web interface. It runs with the prefix sync, on
// networkd's link changes and every minute. Without the table, or a live filter with management zones, it does nothing.
func (r Realizer) FollowManagementZones(ctx context.Context) error {
	// Looked at before the lock, so a box without management zones never waits on an apply here.
	if data, err := r.liveFilter(); err != nil || !zonesComment.Match(data) {
		return err
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if loaded, err := r.tableLoaded(ctx); err != nil || !loaded {
		return err
	}
	data, err := r.liveFilter()
	if err != nil {
		return err
	}
	renamed, err := r.currentNames(ctx, data)
	if err != nil {
		return err
	}
	addrs, ok, err := r.zoneAddresses(ctx, renamed)
	if err != nil || !ok {
		return err
	}
	fill, env := zoneFill(addrs)
	if err := r.loadScript(ctx, fill); err != nil {
		return fmt.Errorf("fill the management zones' addresses: %w", err)
	}
	r.setZoneListeners(ctx, env)
	return nil
}

// liveFilter returns the live generation's filter script; nil without a live generation, or one without a filter.
func (r Realizer) liveFilter() ([]byte, error) {
	p, err := readPointers(r.dir())
	if err != nil || p.Live == nil {
		return nil, err
	}
	g, err := read(r.dir(), *p.Live, p)
	if err != nil {
		return nil, err
	}
	path, _, ok, err := r.filter(g)
	if err != nil || !ok {
		return nil, err
	}
	return os.ReadFile(path)
}

// ZoneListens are the addresses and ports the zone file under root has andaru-web listen on.
func ZoneListens(root string) []string {
	raw, _ := os.ReadFile(root + ZoneEnv)
	var out []string
	for _, a := range webListenAddresses(raw) {
		out = append(out, netip.AddrPortFrom(a, 8443).String())
	}
	return out
}
