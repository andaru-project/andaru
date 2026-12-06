package render

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of add-on port findings.
const (
	addonsListenUnavailable msg.Key = "render.addons.listenUnavailable"
	addonsPortMismatch      msg.Key = "render.addons.portMismatch"
)

type addonPort struct {
	Name     string   `json:"name"`
	Protocol string   `json:"protocol"`
	Port     int      `json:"port"`
	LastPort int      `json:"lastPort"`
	Listen   []string `json:"listen"`
}

// last is the port's last port: LastPort for a range, else Port.
func (p addonPort) last() int { return max(p.Port, p.LastPort) }

// socketDevice is a kernel interface name a socket unit may bind to and be named after.
var socketDevice = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

// addonSocketUnit is one of an add-on's socket units: the one for its ports on addresses (device ""), or the one for
// an interface. Its sockets are in its Listen lines' order, which systemd keeps within one unit.
type addonSocketUnit struct {
	device  string
	sockets []addonSocket
}

// addonSocket is one listening socket: a port of a range, on an address or on its unit's interface.
type addonSocket struct {
	name     string
	protocol string
	port     int
	address  netip.Addr
	device   string
	fd       int
}

func (u addonSocketUnit) unitName(slug string) string {
	if u.device == "" {
		return "andaru-addon-" + slug + ".socket"
	}
	return "andaru-addon-" + slug + "@" + u.device + ".socket"
}

// fdName is the unit's FileDescriptorName=, by which andaru addon-sockets puts its descriptors in order.
func (u addonSocketUnit) fdName() string {
	if u.device == "" {
		return "addresses"
	}
	return "if-" + u.device
}

// listenDevices are the kernel names of what an add-on's port may listen on by interface: usable segments and
// enabled WireGuard interfaces.
func (r *renderer) listenDevices() map[string]string {
	out := map[string]string{}
	for _, s := range r.d.Segments {
		if name, ok := r.name[s.Link]; ok && r.usable[s.Link] {
			out[s.ID] = name
		}
	}
	for _, w := range r.wireguards() {
		out[w.ID] = w.Ifname
	}
	return out
}

// addonSocketUnits lays out an enabled add-on's ports as socket units: the addresses' unit first, then one unit per
// interface by name. Descriptors are numbered from 3 in that order, as andaru addon-sockets passes them on. problems
// are the ports it could not lay out.
func (r *renderer) addonSocketUnits(idx int, a addonEntry, m *addon.Manifest) (units []addonSocketUnit, problems []Finding) {
	devices := r.listenDevices()
	vips := map[string]netip.Addr{}
	for _, v := range r.d.VirtualAddresses {
		if p, err := netip.ParsePrefix(v.Address); err == nil && p.IsSingleIP() && v.held() {
			vips[v.ID] = p.Addr()
		} else if a, err := netip.ParseAddr(v.Address); err == nil && v.held() {
			vips[v.ID] = a
		}
	}
	addresses := addonSocketUnit{}
	byDevice := map[string]*addonSocketUnit{}
	for j, port := range a.Ports {
		p := fmt.Sprintf("/addons/%d/ports/%d", idx, j)
		// A fixed port as the manifest declares it, or one of the administrator's where the manifest allows them.
		valid := false
		if m.Ports != nil {
			k := slices.IndexFunc(m.Ports.Fixed, func(f addon.PortSpec) bool { return f.Name == port.Name })
			valid = k < 0 && m.Ports.UserDefined ||
				k >= 0 && m.Ports.Fixed[k] == addon.PortSpec{Name: port.Name, Protocol: port.Protocol, Port: port.Port, LastPort: port.LastPort}
		}
		if !valid || port.Port < 1 || port.last() > 65535 || port.last()-port.Port >= addon.MaxPortRange ||
			port.Protocol != "tcp" && port.Protocol != "udp" {
			problems = append(problems, finding("error", "ADDON_PORT_INVALID", p, msg.New(addonsPortMismatch).
				With(map[string]any{"port": port.Name, "name": m.Name})))
			continue
		}
		for n := port.Port; n <= port.last(); n++ {
			for k, place := range port.Listen {
				// A virtual address by its ID, at its current address; an address as written; else an interface.
				addr, err := netip.ParseAddr(place)
				if v, ok := vips[place]; ok {
					addr, err = v, nil
				}
				if err == nil {
					addresses.sockets = append(addresses.sockets, addonSocket{name: port.Name, protocol: port.Protocol, port: n, address: addr})
					continue
				}
				dev, found := devices[place]
				if !found && r.unbound(place) {
					continue // a segment not bound on this node: the port listens there where it is bound
				}
				if !found || !socketDevice.MatchString(dev) {
					if n == port.Port {
						problems = append(problems, finding("error", "ADDON_PORT_UNAVAILABLE", fmt.Sprintf("%s/listen/%d", p, k), msg.New(addonsListenUnavailable).
							With(map[string]any{"place": place})))
					}
					continue
				}
				if byDevice[dev] == nil {
					byDevice[dev] = &addonSocketUnit{device: dev}
				}
				byDevice[dev].sockets = append(byDevice[dev].sockets, addonSocket{name: port.Name, protocol: port.Protocol, port: n, device: dev})
			}
		}
	}
	if len(addresses.sockets) > 0 {
		units = append(units, addresses)
	}
	for _, dev := range slices.Sorted(maps.Keys(byDevice)) {
		units = append(units, *byDevice[dev])
	}
	fd := 3
	for i := range units {
		for j := range units[i].sockets {
			units[i].sockets[j].fd = fd
			fd++
		}
	}
	return units, problems
}

// addonPortEnv is the descriptor map in the environment: ANDARU_PORT_<NAME> lists every descriptor of the port, as
// fd@<n> separated by commas, which HAProxy takes as one bind line; a range also has ANDARU_PORT_<NAME>_<port>.
func addonPortEnv(a addonEntry, units []addonSocketUnit, env map[string]string) {
	all := map[string][]string{}
	for _, u := range units {
		for _, s := range u.sockets {
			fd := "fd@" + strconv.Itoa(s.fd)
			all[s.name] = append(all[s.name], fd)
			if i := slices.IndexFunc(a.Ports, func(p addonPort) bool { return p.Name == s.name }); i >= 0 && a.Ports[i].LastPort != 0 {
				key := fmt.Sprintf("ANDARU_PORT_%s_%d", strings.ToUpper(s.name), s.port)
				env[key] = strings.TrimPrefix(env[key]+","+fd, ",")
			}
		}
	}
	for name, fds := range all {
		env["ANDARU_PORT_"+strings.ToUpper(name)] = strings.Join(fds, ",")
	}
}

// addonPortsJSON is /run/andaru/settings/ports.json: each descriptor with its port's name, protocol and port, and the
// address or interface it listens on, in descriptor order.
func addonPortsJSON(units []addonSocketUnit) string {
	type entry struct {
		Name      string `json:"name"`
		Protocol  string `json:"protocol"`
		Port      int    `json:"port"`
		FD        int    `json:"fd"`
		Address   string `json:"address,omitempty"`
		Interface string `json:"interface,omitempty"`
	}
	out := []entry{}
	for _, u := range units {
		for _, s := range u.sockets {
			e := entry{Name: s.name, Protocol: s.protocol, Port: s.port, FD: s.fd, Interface: s.device}
			if s.address.IsValid() {
				e.Address = s.address.String()
			}
			out = append(out, e)
		}
	}
	raw, _ := json.Marshal(out)
	return string(raw) + "\n"
}

// renderAddonSockets renders an add-on's socket units, owned by root, which bind its ports and hand them to its
// service, and for each interface a drop-in that starts the add-on when the interface appears. A unit is part of the
// service, so stopping the add-on closes its ports, and carries the service's conditions, so safe mode and the boot
// hold keep it closed. An interface's unit binds to the interface: it closes, and the add-on stops, while the interface
// is gone. The addresses' unit binds with FreeBind=, so it opens before networkd sets the address, or a virtual one.
func (r *renderer) renderAddonSockets(m *addon.Manifest, units []addonSocketUnit, conditions, sources []string) {
	slug := m.Slug
	service := addonServiceName(slug)
	for _, u := range units {
		unit := append([]string{"Description=Andaru Add-on ports: " + sanitizeUnitLine(m.Name)}, conditions...)
		sock := []string{}
		for _, s := range u.sockets {
			listen := "ListenStream="
			if s.protocol == "udp" {
				listen = "ListenDatagram="
			}
			if u.device == "" {
				sock = append(sock, listen+netip.AddrPortFrom(s.address, uint16(s.port)).String())
			} else {
				sock = append(sock, listen+"[::]:"+strconv.Itoa(s.port))
			}
		}
		if u.device == "" {
			sock = append(sock, "FreeBind=yes")
		} else {
			dev := deviceUnit(u.device)
			unit = append(unit, "BindsTo="+dev, "After="+dev)
			sock = append(sock, "BindIPv6Only=both", "BindToDevice="+u.device)
			r.file(addonServiceDir+dev+".d/andaru-addon-"+slug+".conf", "0644", ini(section{"Unit", []string{"Wants=" + service}}), sources)
		}
		unit = append(unit, "PartOf="+service)
		// Traffic on these sockets counts to this unit, never to the service it hands them to.
		sock = append(sock, "FileDescriptorName="+u.fdName(), "Service="+service, "IPAccounting=yes")
		r.file(addonServiceDir+u.unitName(slug), "0644", ini(section{"Unit", unit}, section{"Socket", sock}), sources)
	}
}

func addonServiceName(slug string) string { return "andaru-addon-" + slug + ".service" }

// inheritedOutput keeps add-ons' inherited ports, which root opened and so no skuid rule matches, off the box: nothing
// new leaves one of them, TCP or UDP, for the box's own addresses, loopback, broadcast or multicast. Replies to the
// box's own clients are established and pass. It matches the protocol and source port alone, since a socket bound to
// an address may send from another (IP_PKTINFO), and has no exceptions: an inherited socket only answers its clients,
// and the add-on's own lookups and connections use sockets of its own, which the skuid rules cover. It is the same for
// every add-on, so one rule per protocol holds all their ports, a port two add-ons share once. For TCP it matches a
// connection's opening only: conntrack may take a lost connection's next segment for a new one (tcp_loose).
// shortcut: while an add-on is down its ports are free, and a root client given one as its ephemeral port cannot reach
// the box from it; mark the inherited sockets (systemd's Mark=) if that ever matters.
func inheritedOutput(ports map[string][]int) []string {
	var out []string
	for _, proto := range []string{"tcp", "udp"} {
		opening := ""
		if proto == "tcp" {
			opening = " tcp flags & (syn | ack) == syn"
		}
		if len(ports[proto]) > 0 {
			out = append(out, fmt.Sprintf("meta skuid 0 %s sport { %s }%s ct state new fib daddr type { local, broadcast, multicast } drop comment %q", proto, portSpans(ports[proto]), opening, "inherited ports"))
		}
	}
	return out
}

// portSpans is ports as an nft set's elements, sorted, with each run of consecutive ports as one range.
func portSpans(ports []int) string {
	slices.Sort(ports)
	ports = slices.Compact(ports)
	var out []string
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		if j > i {
			out = append(out, fmt.Sprintf("%d-%d", ports[i], ports[j]))
		} else {
			out = append(out, strconv.Itoa(ports[i]))
		}
		i = j + 1
	}
	return strings.Join(out, ", ")
}
