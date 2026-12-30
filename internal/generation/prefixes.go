package generation

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/delegation"
)

const (
	// kea6Template holds the delegated segments' DHCPv6 subnets, filled with the WAN's prefix into kea6File.
	kea6Template = "/run/andaru-kea/kea-dhcp6.template.json"
	// delegatedState is what the prefix sync last saw each WAN receive; the engine reads it too.
	delegatedState = "/var/lib/andaru/engine/delegated-prefixes.json"
)

// delegatedLink is a delegated segment as its rendered networkd file describes it.
type delegatedLink struct {
	Interface, Uplink string
	SubnetID          uint64
	// Announce: networkd advertises the delegated /64 here, so a replaced one is deprecated here.
	Announce       bool
	RouterLifetime uint16
	Managed, Other bool
	Preference     string
}

// readDelegatedLinks parses Andaru's networkd files for the delegated segments and each uplink's requested length.
func (r Realizer) readDelegatedLinks() ([]delegatedLink, map[string]int, map[string]bool) {
	paths, _ := filepath.Glob(r.Root + "/run/systemd/network/50-andaru-*.network")
	var links []delegatedLink
	hints, wans := map[string]int{}, map[string]bool{}
	for _, path := range paths {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "50-andaru-"), ".network")
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		l := delegatedLink{Interface: name, RouterLifetime: 1800, Preference: "medium"}
		section, delegated, sends := "", false, false
		for line := range strings.SplitSeq(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") {
				section = line
				if line == "[DHCPv6]" {
					wans[name] = true // a DHCPv6 client, which may receive a prefix of its own
				}
				continue
			}
			key, value, _ := strings.Cut(line, "=")
			switch section + key {
			case "[DHCPv6]PrefixDelegationHint":
				if n, err := strconv.Atoi(strings.TrimPrefix(value, "::/")); err == nil {
					hints[name] = n
				}
			case "[DHCPPrefixDelegation]UplinkInterface":
				l.Uplink, delegated = value, true
			case "[DHCPPrefixDelegation]SubnetId":
				l.SubnetID, _ = strconv.ParseUint(strings.TrimPrefix(value, "0x"), 16, 64)
			case "[DHCPPrefixDelegation]Announce":
				l.Announce = value == "yes"
			case "[IPv6SendRA]RouterLifetimeSec":
				if n, err := strconv.ParseUint(value, 10, 16); err == nil {
					l.RouterLifetime = uint16(n)
				}
			case "[IPv6SendRA]Managed":
				l.Managed = value == "yes"
			case "[IPv6SendRA]OtherInformation":
				l.Other = value == "yes"
			case "[IPv6SendRA]RouterPreference":
				l.Preference = value
			case "[Network]IPv6SendRA":
				sends = value == "yes"
			}
		}
		l.Announce = l.Announce && sends
		if delegated {
			links = append(links, l)
		}
	}
	return links, hints, wans
}

// seenPrefix is a delegated prefix networkd holds and the lifetimes of the LAN addresses numbered from it.
type seenPrefix struct {
	prefix             netip.Prefix
	preferred, valid   int
	numbersOneOfOurLAN bool
}

// readKernel returns the prefixes networkd holds per uplink: its unreachable route for each, matched to an
// uplink through the delegated LANs numbered from it.
func (r Realizer) readKernel(ctx context.Context, links []delegatedLink, wans map[string]bool) (map[string][]seenPrefix, error) {
	out, err := r.Run(ctx, "/usr/sbin/ip", "-j", "-6", "route", "show", "type", "unreachable", "proto", "dhcp")
	if err != nil {
		return nil, fmt.Errorf("list the delegated prefixes: %w", err)
	}
	var routes []struct {
		Dst string `json:"dst"`
	}
	if err := json.Unmarshal(out, &routes); err != nil {
		return nil, fmt.Errorf("read the delegated prefixes: %w", err)
	}
	if out, err = r.Run(ctx, "/usr/sbin/ip", "-j", "-6", "addr", "show", "scope", "global"); err != nil {
		return nil, fmt.Errorf("list the LAN addresses: %w", err)
	}
	var ifaces []struct {
		Name  string `json:"ifname"`
		Addrs []struct {
			Local     string `json:"local"`
			Preferred int    `json:"preferred_life_time"`
			Valid     int    `json:"valid_life_time"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(out, &ifaces); err != nil {
		return nil, fmt.Errorf("read the LAN addresses: %w", err)
	}
	uplinks := map[string]bool{}
	for _, l := range links {
		uplinks[l.Uplink] = true
	}
	seen := map[string][]seenPrefix{}
	for _, rt := range routes {
		p, err := netip.ParsePrefix(rt.Dst)
		// A delegation longer than /64 numbers no segment.
		if err != nil || !p.Addr().Is6() || p.Bits() > 64 {
			continue
		}
		matched := false
		for _, l := range links {
			for _, ifc := range ifaces {
				if ifc.Name != l.Interface {
					continue
				}
				for _, a := range ifc.Addrs {
					if addr, err := netip.ParseAddr(a.Local); err == nil && p.Contains(addr) && !matched {
						seen[l.Uplink] = append(seen[l.Uplink], seenPrefix{p, a.Preferred, a.Valid, true})
						matched = true
					}
				}
			}
		}
		// A prefix numbering none of the LANs (none fits it) is placed only when the host has a single DHCPv6
		// client, which is then the only one that can hold it: so the view and the apply can say it does not fit.
		if !matched && len(uplinks) == 1 && len(wans) == 1 {
			for up := range uplinks {
				seen[up] = append(seen[up], seenPrefix{prefix: p})
			}
		}
	}
	return seen, nil
}

// currentPrefixes decides each uplink's current prefix, updates the saved state, and returns the prefixes to
// serve: the preferred one networkd holds, else the saved one while it is valid. Without kernel only the saved
// state counts, as at boot before networkd runs.
func (r Realizer) currentPrefixes(ctx context.Context, links []delegatedLink, hints map[string]int, wans map[string]bool, kernel bool) (map[string]delegation.Held, delegation.State, error) {
	state, err := delegation.ReadState(r.Root + delegatedState)
	if err != nil {
		slog.Warn("read the saved delegated prefixes", "error", err)
	}
	seen := map[string][]seenPrefix{}
	if kernel {
		if seen, err = r.readKernel(ctx, links, wans); err != nil {
			return nil, state, err
		}
	}
	now := r.Now()
	uplinks := map[string]bool{}
	for _, l := range links {
		uplinks[l.Uplink] = true
	}
	serve := map[string]delegation.Held{}
	for up := range uplinks {
		w := state.WANs[up]
		w.Requested = hints[up]
		var best *seenPrefix
		for _, s := range seen[up] {
			// The current prefix follows what networkd reports, also once it is no longer preferred.
			if s.numbersOneOfOurLAN && w.Current != nil && s.prefix == w.Current.Prefix {
				w.Current = &delegation.Held{Prefix: s.prefix, Preferred: now.Add(time.Duration(s.preferred) * time.Second), Valid: now.Add(time.Duration(s.valid) * time.Second)}
			}
		}
		for i, s := range seen[up] {
			// Graceful renumbering keeps the old prefix valid but not preferred: the preferred one is current.
			if s.numbersOneOfOurLAN && s.preferred > 0 && (best == nil || s.preferred > best.preferred) {
				best = &seen[up][i]
			}
		}
		if best == nil {
			for i, s := range seen[up] {
				if !s.numbersOneOfOurLAN {
					best = &seen[up][i]
				}
			}
		}
		if best != nil {
			held := &delegation.Held{Prefix: best.prefix, Preferred: now.Add(time.Duration(best.preferred) * time.Second), Valid: now.Add(time.Duration(best.valid) * time.Second)}
			if !best.numbersOneOfOurLAN && w.Current != nil && w.Current.Prefix == best.prefix {
				held = w.Current // no LAN carries its lifetimes; keep what was last seen
			} else if !best.numbersOneOfOurLAN {
				held.Preferred, held.Valid = now.Add(time.Hour), now.Add(time.Hour)
			}
			if w.Current != nil && w.Current.Prefix != held.Prefix {
				w.Replaced = append(w.Replaced, *w.Current)
			}
			w.Current = held
		}
		w.Replaced = slices.DeleteFunc(w.Replaced, func(h delegation.Held) bool {
			return !h.Valid.After(now) || w.Current != nil && h.Prefix == w.Current.Prefix
		})
		if w.Current != nil && w.Current.Valid.After(now) {
			serve[up] = *w.Current
		}
		state.WANs[up] = w
	}
	return serve, state, nil
}

// fillKea6 returns Kea's DHCPv6 file with the template's subnets filled under prefixes, replacing any filled
// before; false when there is no template.
func (r Realizer) fillKea6(prefixes map[string]delegation.Held) ([]byte, bool, error) {
	raw, err := os.ReadFile(r.Root + kea6Template)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var tpl delegation.Template
	if err := json.Unmarshal(raw, &tpl); err != nil {
		return nil, false, fmt.Errorf("read the DHCPv6 template: %w", err)
	}
	subnets, skipped := delegation.FillTemplate(tpl, prefixes)
	for _, s := range skipped {
		slog.Warn("the delegated prefix has no room; not served", "what", s)
	}
	base, err := os.ReadFile(r.Root + kea6File)
	if err != nil {
		return nil, false, err
	}
	var conf map[string]map[string]any
	if err := json.Unmarshal(base, &conf); err != nil {
		return nil, false, fmt.Errorf("read the DHCPv6 server's configuration: %w", err)
	}
	if conf["Dhcp6"] == nil {
		return nil, false, errors.New("the DHCPv6 server's configuration has no Dhcp6 object")
	}
	ours := map[float64]bool{}
	for _, s := range tpl.Subnets {
		ours[float64(s.ID)] = true
	}
	kept := []any{}
	if old, ok := conf["Dhcp6"]["subnet6"].([]any); ok {
		for _, s := range old {
			if m, ok := s.(map[string]any); !ok || !ours[toFloat(m["id"])] {
				kept = append(kept, s)
			}
		}
	}
	for _, s := range subnets {
		kept = append(kept, s)
	}
	conf["Dhcp6"]["subnet6"] = kept
	data, err := json.MarshalIndent(conf, "", "  ")
	return append(data, '\n'), true, err
}

// SyncPrefixes follows the prefixes the WANs receive: Kea's DHCPv6 subnets on delegated segments, and the state
// the engine shows. It runs on networkd's link changes, on a timer, and after the apply. It also reconciles the
// delegated-prefix routes, so a route whose install failed is retried within a minute, not at the router's renewal.
func (r Realizer) SyncPrefixes(ctx context.Context) error {
	// The same link changes move the management zones' addresses. andaru-web is started first: a unit at its start
	// limit refuses the zones' restart too. SSH follows after the zones' listeners, which it shares. The route to
	// the IPv6 internet comes and goes with them as well. Core is told last, so that nothing waits for it.
	return errors.Join(r.startFailedWeb(ctx), r.FollowManagementZones(ctx), r.followSSH(ctx), r.followIPv6Route(ctx), r.syncDelegated(ctx), r.followPlatform(ctx))
}

// keaUnbound names the interface in Kea's errors for a port it could not bind.
var keaUnbound = regexp.MustCompile(`interface ([^\s,:]+)`)

// keaCarrier, beside Kea's files, lists each link that has run since boot with the ifindex it last ran on, and
// "stopped" after one that runs no longer: only a link that starts running, or runs on a new ifindex, asks Kea, since
// Kea logs every command it is sent. A line without an ifindex, from a release that kept names only, is unknown.
const keaCarrier = "/run/andaru-kea/carrier"

// keaLink is what keaCarrier holds of a link: the ifindex it last ran on (0 when unknown), and whether it runs.
type keaLink struct {
	index   int
	running bool
}

// rebindKea has a Kea daemon reload its configuration, which reopens its sockets, when a port it gave up binding
// starts running, or a port runs on a new ifindex. Kea binds only a running interface, and retries for a minute
// after it starts. A daemon still retrying binds the port itself, so for a gain only one past its retries reloads,
// and a flapping port reloads it at most once per retry window. A port removed and added again under its name (a USB
// adapter re-enumerating, a VM's NIC detached and attached) gets a new ifindex, and Kea keeps its socket on the old
// one while it reports it ready (#619): a port Kea serves that does so reloads it whatever its status, once the port
// has the addresses Kea binds to (else Kea opens no socket on it); a port it does not serve only has its ifindex saved.
// Kea refuses a configuration naming a missing interface, so while a port it serves is missing nothing reloads it.
// A port that waits keeps what was saved of it, and the list is saved only once Kea answered, so a port Kea missed is
// asked again next run.
func (r Realizer) rebindKea(ctx context.Context) error {
	_, err4 := os.Stat(r.Root + keaFile)
	_, err6 := os.Stat(r.Root + kea6File)
	if err4 != nil && err6 != nil {
		return nil // no DHCP server
	}
	links, err := r.runningLinks(ctx)
	if err != nil {
		return err
	}
	served, err := r.keaServed()
	if err != nil {
		return err
	}
	missing := false
	for name := range served {
		_, ok := links[name]
		missing = missing || !ok
	}
	old, _ := os.ReadFile(r.Root + keaCarrier)
	was := map[string]keaLink{}
	for line := range strings.Lines(string(old)) {
		if f := strings.Fields(line); len(f) > 0 {
			l := keaLink{running: len(f) < 3}
			if len(f) > 1 {
				l.index, _ = strconv.Atoi(f[1])
			}
			was[f[0]] = l
		}
	}
	now := map[string]keaLink{}
	for name, l := range was {
		now[name] = keaLink{index: l.index} // the index it last ran on, kept until it runs again
	}
	var gained, recreated []string
	for name, p := range links {
		if !p.running {
			continue
		}
		s, serves := served[name]
		switch l := was[name]; {
		case l.index != 0 && l.index != p.index && !serves:
			// Kea has no socket on it (a tunnel restarting): only its ifindex is saved.
		case l.index != 0 && l.index != p.index:
			if missing || s.v4 && !p.v4 || s.v6 && !p.linkLocal {
				now[name] = l // not ready to bind yet: the old ifindex makes a later sync see it again
				continue
			}
			recreated = append(recreated, name)
		case !l.running:
			if missing {
				continue // what was saved of it is kept, so a later sync sees the gain again
			}
			gained = append(gained, name)
		}
		now[name] = keaLink{index: p.index, running: true}
	}
	if len(gained)+len(recreated) > 0 {
		if err := errors.Join(r.rebindKeaServer(ctx, keaSocket, "DHCP server", gained, len(recreated) > 0), r.rebindKeaServer(ctx, kea6Socket, "DHCPv6 server", gained, len(recreated) > 0)); err != nil {
			// The losses are saved still, so a port that stopped running now is a gain when it runs again.
			for _, name := range slices.Concat(gained, recreated) {
				if l, ok := was[name]; ok {
					now[name] = l
				} else {
					delete(now, name)
				}
			}
			return errors.Join(err, writeKeaCarrier(r.Root, old, now))
		}
	}
	return writeKeaCarrier(r.Root, old, now)
}

// writeKeaCarrier saves links in keaCarrier, unless it holds them already.
func writeKeaCarrier(root string, old []byte, links map[string]keaLink) error {
	var data []byte
	for _, name := range slices.Sorted(maps.Keys(links)) {
		data = fmt.Appendf(data, "%s %d", name, links[name].index)
		if !links[name].running {
			data = append(data, " stopped"...)
		}
		data = append(data, '\n')
	}
	if bytes.Equal(data, old) {
		return nil
	}
	return writeAtomic(root+keaCarrier, data, 0o644)
}

// rebindKeaServer reloads the Kea daemon on socket when a port runs on a new ifindex (recreated), whatever its status,
// or else when it is past its retries on a port gained names.
func (r Realizer) rebindKeaServer(ctx context.Context, socket, what string, gained []string, recreated bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var status struct {
		Sockets struct {
			Status string   `json:"status"`
			Errors []string `json:"errors"`
		} `json:"sockets"`
	}
	result, text, err := r.keaCommand(ctx, socket, `{"command":"status-get"}`, &status)
	switch {
	case errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED):
		return nil // not running: it binds what runs when it starts
	case err != nil:
		return fmt.Errorf("ask the %s for its sockets: %w", what, err)
	case result != 0:
		return fmt.Errorf("the %s refused status-get (%d): %s", what, result, text)
	case !recreated && status.Sockets.Status != "failed":
		return nil // bound, or still retrying, which binds the port itself
	case !recreated && !slices.ContainsFunc(status.Sockets.Errors, func(e string) bool {
		m := keaUnbound.FindStringSubmatch(e)
		return m != nil && slices.Contains(gained, m[1])
	}):
		return nil // it did not fail on a port that started running
	}
	result, text, err = r.keaCommand(ctx, socket, `{"command":"config-reload"}`, nil)
	if err != nil {
		return fmt.Errorf("reload the %s: %w", what, err)
	}
	if result != 0 {
		return fmt.Errorf("the %s refused to reload (%d): %s", what, result, text)
	}
	return nil
}

// keaPort is what ip reports of a link for Kea: its ifindex, whether it runs (up with carrier, as Kea needs to bind
// it), and the addresses Kea binds to: an IPv4 one for DHCPv4, a link-local IPv6 one past its duplicate address
// detection for DHCPv6.
type keaPort struct {
	index                  int
	running, v4, linkLocal bool
}

// runningLinks gives every link, by name, and what Kea needs of it.
func (r Realizer) runningLinks(ctx context.Context) (map[string]keaPort, error) {
	out, err := r.Run(ctx, "/usr/sbin/ip", "-j", "addr", "show")
	if err != nil {
		return nil, err
	}
	var links []struct {
		Index     int      `json:"ifindex"`
		Name      string   `json:"ifname"`
		Flags     []string `json:"flags"`
		OperState string   `json:"operstate"`
		Addresses []struct {
			Family    string `json:"family"`
			Scope     string `json:"scope"`
			Tentative bool   `json:"tentative"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(out, &links); err != nil {
		return nil, fmt.Errorf("read the links: %w", err)
	}
	ports := map[string]keaPort{}
	for _, l := range links {
		p := keaPort{index: l.Index, running: slices.Contains(l.Flags, "LOWER_UP") && (l.OperState == "UP" || l.OperState == "UNKNOWN")}
		for _, a := range l.Addresses {
			p.v4 = p.v4 || a.Family == "inet"
			p.linkLocal = p.linkLocal || a.Family == "inet6" && a.Scope == "link" && !a.Tentative
		}
		ports[l.Name] = p
	}
	return ports, nil
}

// keaServed names the interfaces Kea's files serve, with the families each serves there.
func (r Realizer) keaServed() (map[string]struct{ v4, v6 bool }, error) {
	served := map[string]struct{ v4, v6 bool }{}
	for _, f := range []struct{ file, key, what string }{{keaFile, "Dhcp4", "DHCP server"}, {kea6File, "Dhcp6", "DHCPv6 server"}} {
		raw, err := os.ReadFile(r.Root + f.file)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var conf map[string]struct {
			Config struct {
				Interfaces []string `json:"interfaces"`
			} `json:"interfaces-config"`
		}
		if err := json.Unmarshal(raw, &conf); err != nil {
			return nil, fmt.Errorf("read the %s's configuration: %w", f.what, err)
		}
		for _, name := range conf[f.key].Config.Interfaces {
			name, _, _ = strings.Cut(name, "/") // name/address binds one address of it
			s := served[name]
			if f.key == "Dhcp4" {
				s.v4 = true
			} else {
				s.v6 = true
			}
			served[name] = s
		}
	}
	return served, nil
}

// startFailedWeb starts andaru-web again when its unit failed while web.conf exists, as after a bind that failed until
// systemd's start limit: nothing else would start it, and the box would stay without its web interface.
func (r Realizer) startFailedWeb(ctx context.Context) error {
	if _, err := os.Stat(r.Root + webConf); err != nil {
		return nil
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "is-failed", "--quiet", webUnit); err != nil {
		return nil // not failed, or systemd does not say: nothing to do
	}
	for _, action := range []string{"reset-failed", "start"} {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", action, webUnit); err != nil {
			return fmt.Errorf("%s %s: %w", action, webUnit, err)
		}
	}
	return nil
}

// syncDelegated follows the delegated prefixes and then carrier for Kea (rebindKea), under the generations' lock: a
// reload rereads Kea's files, which an apply places before its checker judges them, and which this sync writes only
// after Kea took them with config-set.
func (r Realizer) syncDelegated(ctx context.Context) error {
	links, _, _ := r.readDelegatedLinks()
	_, err4 := os.Stat(r.Root + keaFile)
	_, err6 := os.Stat(r.Root + kea6File)
	delegated := len(links) > 0 || !os.IsNotExist(err6)
	if !delegated && os.IsNotExist(err4) {
		return nil // nothing delegated and no DHCP server: the timer's run touches nothing
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	var routes error
	if delegated {
		err = r.syncPrefixes(ctx, true)
		// Only the routes matter here: the lease sync publishes the names.
		var k6 kea6Sync
		if k6, routes = r.syncKea6(ctx, nil); k6.silent != nil {
			slog.Warn("reconcile the delegated-prefix routes", "error", k6.silent)
		}
	}
	return errors.Join(err, routes, r.rebindKea(ctx))
}

// syncPrefixes holds the lock. Kea's step and the deprecation with the saved state do not depend on each other:
// a refusing or wedged Kea never holds back the deprecation, and a state that cannot be written never keeps the
// new prefix from Kea; their errors are joined. Kea goes first, so it does not wait for the deprecation's pause.
func (r Realizer) syncPrefixes(ctx context.Context, reconfigure bool) error {
	links, hints, wans := r.readDelegatedLinks()
	if len(links) == 0 {
		return nil
	}
	before, _ := delegation.ReadState(r.Root + delegatedState)
	prefixes, state, err := r.currentPrefixes(ctx, links, hints, wans, true)
	if err != nil {
		return err
	}
	now := r.Now() // one reading: sendDeprecations tells this run's fresh entries by it
	list, recordErr := r.recordReplaced(links, before, state, now)
	keaErr := r.serveKea6(ctx, prefixes, reconfigure)
	if reconfigure {
		r.sendDeprecations(links, list, now)
	}
	if recordErr != nil {
		// Unsaved, the change is seen again next run and recorded then; saved, it would be deprecated only once.
		return errors.Join(keaErr, recordErr)
	}
	return errors.Join(keaErr, r.saveState(before, state))
}

// serveKea6 fills Kea's file with prefixes. A running Kea is handed the new configuration first, and the file
// written only once Kea took it, so a refused one is offered again on the next run. One that does not listen yet may
// have read the old file already, as when the prefix changes at boot: unless it is stopped, it restarts on the new
// file (#603). The apply passes reconfigure false, since it restarts Kea on the file itself.
func (r Realizer) serveKea6(ctx context.Context, prefixes map[string]delegation.Held, reconfigure bool) error {
	data, ok, err := r.fillKea6(prefixes)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	old, err := os.ReadFile(r.Root + kea6File)
	if err != nil {
		return err
	}
	if bytes.Equal(old, data) {
		return nil
	}
	var listening bool
	if reconfigure {
		if listening, err = r.keaConfigSet(ctx, data); err != nil {
			return err
		}
	}
	if err := writeAtomic(r.Root+kea6File, data, 0o644); err != nil {
		return err
	}
	if reconfigure {
		if !listening {
			if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", "kea-dhcp6.service"); err != nil {
				// With the old file back, the next run finds the change again.
				return errors.Join(fmt.Errorf("restart the DHCPv6 server: %w", err), writeAtomic(r.Root+kea6File, old, 0o644))
			}
		}
		// Names and pool routes follow the new prefix; Kea's reconfiguration fires no lease event.
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "start", "--no-block", "andaru-leases.service"); err != nil {
			slog.Warn("start the lease sync", "error", err)
		}
	}
	return nil
}

// bootPrefixes fills Kea's file from the saved prefixes before networkd and Kea start, so Kea's first lease
// sync still finds the delegated pools and keeps their next hops.
func (r Realizer) bootPrefixes() error {
	links, hints, wans := r.readDelegatedLinks()
	prefixes, _, _ := r.currentPrefixes(context.Background(), links, hints, wans, false)
	data, ok, err := r.fillKea6(prefixes)
	if err != nil || !ok {
		return err
	}
	return writeAtomic(r.Root+kea6File, data, 0o644)
}

func toFloat(v any) float64 { f, _ := v.(float64); return f }

func (r Realizer) saveState(before, s delegation.State) error {
	data, _ := json.Marshal(s)
	if old, _ := json.Marshal(before); bytes.Equal(old, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(r.Root+delegatedState), 0o700); err != nil {
		return err
	}
	return writeAtomic(r.Root+delegatedState, data, 0o644)
}

// keaConfigSet hands Kea its new configuration, and says whether it listens for one.
func (r Realizer) keaConfigSet(ctx context.Context, conf []byte) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	result, text, err := r.keaCommand(ctx, kea6Socket, `{"command":"config-set","arguments":`+string(conf)+`}`, nil)
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("reconfigure the DHCPv6 server: %w", err)
	}
	if result != 0 {
		return true, fmt.Errorf("the DHCPv6 server refused the new prefix's configuration (%d): %s", result, text)
	}
	return true, nil
}

// kea6Check is where the apply has Kea's checker judge the delegated subnets, filled with a documentation prefix.
const kea6Check = "/run/andaru-kea/kea-dhcp6.check.conf"

// checkTemplate fills the delegated subnets under 2001:db8::/<requested length> and has Kea's checker judge them,
// so a template Kea refuses fails the apply even before any prefix is known.
func (r Realizer) checkTemplate(ctx context.Context) error {
	data, ok, err := r.documentationFill()
	if err != nil || !ok {
		return err
	}
	if err := writeAtomic(r.Root+kea6Check, data, 0o644); err != nil {
		return err
	}
	defer os.Remove(r.Root + kea6Check)
	return r.keaCheck(ctx, "/usr/sbin/kea-dhcp6", kea6Check, "DHCPv6 server")
}

// documentationFill is the DHCPv6 configuration with its delegated subnets filled under 2001:db8::/<requested length>,
// for Kea's checker to judge; ok is false without a template.
func (r Realizer) documentationFill() ([]byte, bool, error) {
	links, hints, _ := r.readDelegatedLinks()
	doc := map[string]delegation.Held{}
	for _, l := range links {
		doc[l.Uplink] = delegation.Held{Prefix: netip.PrefixFrom(netip.MustParseAddr("2001:db8::"), cmp.Or(hints[l.Uplink], 48))}
	}
	return r.fillKea6(doc)
}
