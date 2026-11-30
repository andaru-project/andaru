package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
)

// maxAddonSockets is how many sockets one add-on's ports may take: each port of a range on each place is one.
const maxAddonSockets = 512

// last is the port's last port: LastPort for a range, else Port.
func (p addonPort) last() int { return max(p.Port, p.LastPort) }

// sockets is how many sockets the port takes.
func (p addonPort) sockets() int { return (p.last() - p.Port + 1) * (len(p.Interfaces) + len(p.Addresses)) }

// addonListenInterfaces are what an add-on's port may listen on by interface, by whether they are up: segments, and
// WireGuard interfaces, which only an enabled one is.
func addonListenInterfaces(d *declaration) map[string]bool {
	ids := map[string]bool{}
	for _, s := range d.Segments {
		ids[s.ID] = true
	}
	for _, w := range d.VPN.WireGuard {
		ids[w.ID] = w.Enabled
	}
	return ids
}

// firewallAddresses are the firewall's own addresses an add-on's port may listen on: the segments' and WireGuard
// interfaces' static addresses, and the virtual addresses it holds.
func firewallAddresses(d *declaration) map[netip.Addr]bool {
	own := map[netip.Addr]bool{}
	for _, s := range d.Segments {
		for _, p := range staticPrefixes(s) {
			own[p.Addr()] = true
		}
	}
	for _, w := range d.VPN.WireGuard {
		for _, raw := range w.Addresses {
			if p, err := netip.ParsePrefix(raw); err == nil {
				own[p.Addr()] = true
			}
		}
	}
	for _, v := range d.VirtualAddresses {
		if p, ok := vipPrefix(v); ok && v.held() && p.IsSingleIP() {
			own[p.Addr()] = true
		}
	}
	return own
}

// validateAddonPortShapes checks add-on i's ports on their own: name, protocol, range, and places.
func validateAddonPortShapes(d *declaration, i int, bad func(string, string)) {
	a := &d.Addons[i]
	if len(a.Ports) == 0 {
		return
	}
	ifaces, own := addonListenInterfaces(d), firewallAddresses(d)
	names, sockets := map[string]bool{}, 0
	for j, port := range a.Ports {
		p := fmt.Sprintf("/addons/%d/ports/%d", i, j)
		if !addon.ValidPortName(port.Name) {
			bad(p+"/name", "A port name is 1 to 32 lowercase letters, digits and underscores, starting with a letter.")
		} else if names[port.Name] {
			bad(p+"/name", "Another port of this add-on has this name.")
		}
		names[port.Name] = true
		// ANDARU_PORT_<NAME>_<port> of a range must not be another port's ANDARU_PORT_<NAME>.
		for _, other := range a.Ports {
			if rest, ok := strings.CutPrefix(port.Name, other.Name+"_"); ok && other.LastPort != 0 {
				if n, err := strconv.Atoi(rest); err == nil && strconv.Itoa(n) == rest && n >= other.Port && n <= other.last() {
					bad(p+"/name", "Port "+other.Name+"'s range already uses this name; choose another.")
				}
			}
		}
		if port.Protocol != "tcp" && port.Protocol != "udp" {
			bad(p+"/protocol", "Expected tcp or udp.")
		}
		if port.Port < 1 || port.Port > 65535 {
			bad(p+"/port", "Expected a port from 1 to 65535.")
		} else if port.LastPort != 0 && (port.LastPort <= port.Port || port.LastPort > 65535 || port.LastPort-port.Port+1 > addon.MaxPortRange) {
			bad(p+"/lastPort", fmt.Sprintf("The last port must be above the first, at most 65535, with at most %d ports in the range.", addon.MaxPortRange))
		}
		switch {
		case len(port.Interfaces) == 0 && len(port.Addresses) == 0:
			bad(p, "Choose the interfaces or the addresses this port listens on.")
		case len(port.Interfaces) > 0 && len(port.Addresses) > 0:
			// A socket on an interface takes the port from every address, so the two would collide.
			bad(p, "A port listens on interfaces or on addresses, not both.")
		}
		for k, id := range port.Interfaces {
			// A disabled add-on may keep a port on a disabled WireGuard interface; an enabled one needs it up.
			if up, known := ifaces[id]; !known || !up && a.Enabled {
				bad(fmt.Sprintf("%s/interfaces/%d", p, k), "Expected a segment or an enabled WireGuard interface.")
			} else if slices.Contains(port.Interfaces[:k], id) {
				bad(fmt.Sprintf("%s/interfaces/%d", p, k), "This interface is listed twice.")
			}
		}
		var addrs []netip.Addr
		for k, raw := range port.Addresses {
			// As typed, like the segment's address it names: render parses it.
			if a, err := netip.ParseAddr(raw); err != nil || !own[a] {
				bad(fmt.Sprintf("%s/addresses/%d", p, k), "Expected an address of this firewall.")
			} else if slices.Contains(addrs, a) {
				bad(fmt.Sprintf("%s/addresses/%d", p, k), "This address is listed twice.")
			} else {
				addrs = append(addrs, a)
			}
		}
		if port.Port >= 1 && port.last() <= 65535 {
			sockets += port.sockets()
		}
	}
	if sockets > maxAddonSockets {
		bad(fmt.Sprintf("/addons/%d/ports", i), fmt.Sprintf("An add-on listens on at most %d sockets.", maxAddonSockets))
	}
}

// hostListener is a port the firewall's own services listen on: on addrs, or on every address when addrs is nil.
type hostListener struct {
	protocol string
	port     int
	what     string
	addrs    []netip.Addr
}

// hostListeners are the ports the firewall's own services take. Like OpenVPN's check, the services that listen on
// every address count as taking the port everywhere.
func hostListeners(d *declaration) []hostListener {
	every := func(protocol string, port int, what string) hostListener { return hostListener{protocol, port, what, nil} }
	out := []hostListener{every("tcp", 22, "SSH"), every("tcp", 53, "DNS"), every("udp", 53, "DNS"), every("udp", 67, "DHCP"), every("udp", 547, "DHCPv6")}
	// The web interface listens on the management segment's addresses only, or everywhere when it has none.
	web := hostListener{"tcp", 8443, "the web interface", nil}
	if d.Management != nil {
		for _, s := range d.Segments {
			if s.ID == d.Management.Segment {
				for _, p := range staticPrefixes(s) {
					web.addrs = append(web.addrs, p.Addr())
				}
			}
		}
	}
	out = append(out, web)
	for _, w := range d.VPN.WireGuard {
		if w.Enabled {
			out = append(out, every("udp", w.ListenPort, "WireGuard"))
		}
	}
	if slices.ContainsFunc(d.VPN.IPsec, func(c ipsecConnection) bool { return c.Enabled }) {
		out = append(out, every("udp", 500, "IPsec"), every("udp", 4500, "IPsec"))
	}
	for _, o := range d.VPN.OpenVPN {
		if o.Enabled && o.Role == "server" {
			out = append(out, every(o.Protocol, o.Port, "OpenVPN"))
		}
	}
	if d.UPnP != nil && d.UPnP.Enabled {
		out = append(out, every("tcp", 2869, "UPnP"), every("udp", 1900, "UPnP"))
		if d.UPnP.NATPMP {
			out = append(out, every("udp", 5351, "NAT-PMP"))
		}
	}
	if slices.ContainsFunc(d.ACME.Orders, func(o acmeOrder) bool { return o.Challenge.HTTP01 != nil }) {
		out = append(out, every("tcp", 8480, "the ACME HTTP-01 responder"))
	}
	return out
}

// portBind is where one socket listens: on an interface (a socket bound to it, on every address), or on one address.
type portBind struct {
	iface string
	addr  netip.Addr
}

// collides reports whether two sockets on one port and protocol cannot both bind: the kernel lets a socket bound to an
// interface take the port only where no other socket, on any address, holds it unless that one is bound to another
// interface.
func (b portBind) collides(o portBind) bool {
	switch {
	case b.iface != "" && o.iface != "":
		return b.iface == o.iface
	case b.iface != "" || o.iface != "":
		return true
	}
	return b.addr == o.addr
}

func (p addonPort) binds() []portBind {
	var out []portBind
	for _, id := range p.Interfaces {
		out = append(out, portBind{iface: id})
	}
	for _, raw := range p.Addresses {
		if a, err := netip.ParseAddr(raw); err == nil {
			out = append(out, portBind{addr: a})
		}
	}
	return out
}

// collision is where two ports collide: they share a protocol and a port, on places the kernel cannot bind both on, or
// anywhere for UDP ports of two add-ons, as the output rule tells their datagrams apart by source port alone. at is the
// address they share, when both are on addresses.
func collision(a, b addonPort, sameAddon bool) (at netip.Addr, ok bool) {
	if a.Protocol != b.Protocol || a.Port > b.last() || b.Port > a.last() {
		return netip.Addr{}, false
	}
	if a.Protocol == "udp" && !sameAddon {
		return netip.Addr{}, true
	}
	for _, x := range a.binds() {
		for _, y := range b.binds() {
			if x.collides(y) {
				if x.iface != "" || y.iface != "" {
					return netip.Addr{}, true
				}
				return x.addr, true
			}
		}
	}
	return netip.Addr{}, false
}

// hostConflict is the firewall's own service a port collides with, or "".
func hostConflict(listeners []hostListener, port addonPort) string {
	for _, l := range listeners {
		if l.protocol != port.Protocol || l.port < port.Port || l.port > port.last() {
			continue
		}
		if l.addrs == nil || slices.ContainsFunc(port.binds(), func(b portBind) bool { return b.iface != "" || slices.Contains(l.addrs, b.addr) }) {
			return fmt.Sprintf("Port %d/%s is taken by %s.", l.port, port.Protocol, l.what)
		}
	}
	return ""
}

// validateAddonPortConflicts refuses a port of an enabled add-on that the firewall's own services take, and both ports
// when two enabled add-ons, or one twice, take a port on places that collide: whichever entry is saved hears of it.
func validateAddonPortConflicts(d *declaration, bad func(string, string)) {
	type held struct {
		addon, index int
		port         addonPort
	}
	path := func(h held) string { return fmt.Sprintf("/addons/%d/ports/%d/port", h.addon, h.index) }
	// takenBy says, on a's port, that b's port takes it.
	takenBy := func(a, b held, at netip.Addr) string {
		msg := fmt.Sprintf("Port %d/%s is taken", max(a.port.Port, b.port.Port), a.port.Protocol)
		if at.IsValid() {
			msg += " on " + at.String()
		}
		if a.addon == b.addon {
			return fmt.Sprintf("%s by port %s of this add-on.", msg, b.port.Name)
		}
		return fmt.Sprintf("%s by port %s of %s.", msg, b.port.Name, d.Addons[b.addon].ID)
	}
	var seen []held
	reported := map[string]bool{}
	report := func(h held, msg string) {
		if !reported[path(h)] {
			reported[path(h)] = true
			bad(path(h), msg)
		}
	}
	listeners := hostListeners(d)
	for i, a := range d.Addons {
		if !a.Enabled || !a.installed() {
			continue
		}
		for j, port := range a.Ports {
			cur := held{i, j, port}
			if msg := hostConflict(listeners, port); msg != "" {
				report(cur, msg)
			}
			for _, h := range seen {
				if at, ok := collision(h.port, port, h.addon == i); ok {
					report(cur, takenBy(cur, h, at))
					report(h, takenBy(h, cur, at))
				}
			}
			seen = append(seen, cur)
		}
	}
}

// validateAddonPortsAgainstManifest checks an add-on's ports against its manifest: an enabled add-on places every port
// the manifest fixes, as the manifest declares it, and has ports of its administrator's only when the manifest lets it.
func validateAddonPortsAgainstManifest(m *addon.Manifest, a *addonConfig, p string, bad func(string, string)) {
	var fixed []addon.PortSpec
	userDefined := false
	if m.Ports != nil {
		fixed, userDefined = m.Ports.Fixed, m.Ports.UserDefined
	}
	for j, port := range a.Ports {
		k := slices.IndexFunc(fixed, func(f addon.PortSpec) bool { return f.Name == port.Name })
		switch {
		case k >= 0 && (fixed[k].Protocol != port.Protocol || fixed[k].Port != port.Port || fixed[k].LastPort != port.LastPort):
			want := fmt.Sprintf("%d", fixed[k].Port)
			if fixed[k].LastPort != 0 {
				want += fmt.Sprintf("-%d", fixed[k].LastPort)
			}
			bad(fmt.Sprintf("%s/ports/%d/port", p, j), fmt.Sprintf("Port %s is %s/%s.", port.Name, want, fixed[k].Protocol))
		case k < 0 && !userDefined:
			bad(fmt.Sprintf("%s/ports/%d/name", p, j), "This add-on takes no ports of your own.")
		}
	}
	if !a.Enabled {
		return
	}
	var missing []string
	for _, f := range fixed {
		if !slices.ContainsFunc(a.Ports, func(port addonPort) bool { return port.Name == f.Name }) {
			missing = append(missing, f.Name)
		}
	}
	switch len(missing) {
	case 0:
	case 1:
		bad(p+"/ports", fmt.Sprintf("Choose where port %s listens.", missing[0]))
	default:
		bad(p+"/ports", fmt.Sprintf("Choose where ports %s listen.", strings.Join(missing, ", ")))
	}
}
