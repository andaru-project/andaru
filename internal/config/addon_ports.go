package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of add-ons' ports.
const (
	addonPortsFixedMismatch      msg.Key = "config.addonPorts.fixedMismatch"
	addonPortsLastPortRange      msg.Key = "config.addonPorts.lastPortRange"
	addonPortsListenRequired     msg.Key = "config.addonPorts.listenRequired"
	addonPortsNameInRange        msg.Key = "config.addonPorts.nameInRange"
	addonPortsNameInvalid        msg.Key = "config.addonPorts.nameInvalid"
	addonPortsNameTaken          msg.Key = "config.addonPorts.nameTaken"
	addonPortsNoUserPorts        msg.Key = "config.addonPorts.noUserPorts"
	addonPortsPlaceDuplicate     msg.Key = "config.addonPorts.placeDuplicate"
	addonPortsPlaceInvalid       msg.Key = "config.addonPorts.placeInvalid"
	addonPortsPlacesMissing      msg.Key = "config.addonPorts.placesMissing"
	addonPortsPortRange          msg.Key = "config.addonPorts.portRange"
	addonPortsPortTakenByACME    msg.Key = "config.addonPorts.portTakenByACME"
	addonPortsPortTakenByMetrics msg.Key = "config.addonPorts.portTakenByMetrics"
	addonPortsPortTakenByUnbound msg.Key = "config.addonPorts.portTakenByUnbound"
	addonPortsPortTakenByService msg.Key = "config.addonPorts.portTakenByService"
	addonPortsPortTakenByWeb     msg.Key = "config.addonPorts.portTakenByWeb"
	addonPortsProtocolInvalid    msg.Key = "config.addonPorts.protocolInvalid"
	addonPortsSocketLimit        msg.Key = "config.addonPorts.socketLimit"
	addonPortsUdpTakenOther      msg.Key = "config.addonPorts.udpTakenOther"
	addonPortsUdpTakenOwn        msg.Key = "config.addonPorts.udpTakenOwn"
	addonPortsWireguardDisabled  msg.Key = "config.addonPorts.wireguardDisabled"
)

// maxAddonSockets is how many sockets one add-on's ports may take: each port of a range on each place is one.
const maxAddonSockets = 512

// last is the port's last port: LastPort for a range, else Port.
func (p addonPort) last() int { return max(p.Port, p.LastPort) }

// sockets is how many sockets the port takes.
func (p addonPort) sockets() int { return (p.last() - p.Port + 1) * len(p.Listen) }

// portBind is where one socket listens: on an interface (a socket bound to it, on every address), or on one address.
type portBind struct {
	iface string
	addr  netip.Addr
}

// listenIndex is what an add-on's port may listen on: by ID, segments and WireGuard interfaces (down for a disabled
// WireGuard interface) and the virtual addresses the firewall holds as single addresses; as written, the segments' and
// WireGuard interfaces' own static addresses.
type listenIndex struct {
	ids  map[string]portBind
	down map[string]bool
	own  map[netip.Addr]bool
}

func newListenIndex(d *declaration) listenIndex {
	x := listenIndex{ids: map[string]portBind{}, down: map[string]bool{}, own: map[netip.Addr]bool{}}
	for _, s := range d.Segments {
		x.ids[s.ID] = portBind{iface: s.ID}
		for _, p := range staticPrefixes(s) {
			x.own[p.Addr()] = true
		}
	}
	for _, w := range d.VPN.WireGuard {
		x.ids[w.ID], x.down[w.ID] = portBind{iface: w.ID}, !w.Enabled
		for _, raw := range w.Addresses {
			if p, err := netip.ParsePrefix(raw); err == nil {
				x.own[p.Addr()] = true
			}
		}
	}
	for _, v := range d.VirtualAddresses {
		if p, ok := vipPrefix(v); ok && v.held() && p.IsSingleIP() {
			x.ids[v.ID] = portBind{addr: p.Addr()}
		}
	}
	return x
}

// bind is where a listen place puts a socket, if it names one.
func (x listenIndex) bind(place string) (portBind, bool) {
	if b, ok := x.ids[place]; ok {
		return b, true
	}
	if a, err := netip.ParseAddr(place); err == nil && x.own[a] {
		return portBind{addr: a}, true
	}
	return portBind{}, false
}

// validateAddonPortShapes checks add-on i's ports on their own: name, protocol, range, and places.
func validateAddonPortShapes(d *declaration, i int, bad func(string, *msg.Error)) {
	a := &d.Addons[i]
	if len(a.Ports) == 0 {
		return
	}
	places := newListenIndex(d)
	names, sockets := map[string]bool{}, 0
	for j, port := range a.Ports {
		p := fmt.Sprintf("/addons/%d/ports/%d", i, j)
		if !addon.ValidPortName(port.Name) {
			bad(p+"/name", msg.New(addonPortsNameInvalid))
		} else if names[port.Name] {
			bad(p+"/name", msg.New(addonPortsNameTaken))
		}
		names[port.Name] = true
		// ANDARU_PORT_<NAME>_<port> of a range must not be another port's ANDARU_PORT_<NAME>.
		for _, other := range a.Ports {
			if rest, ok := strings.CutPrefix(port.Name, other.Name+"_"); ok && other.LastPort != 0 {
				if n, err := strconv.Atoi(rest); err == nil && strconv.Itoa(n) == rest && n >= other.Port && n <= other.last() {
					bad(p+"/name", msg.New(addonPortsNameInRange).With(map[string]any{"port": other.Name}))
				}
			}
		}
		if port.Protocol != "tcp" && port.Protocol != "udp" {
			bad(p+"/protocol", msg.New(addonPortsProtocolInvalid))
		}
		if port.Port < 1 || port.Port > 65535 {
			bad(p+"/port", msg.New(addonPortsPortRange))
		} else if port.LastPort != 0 && (port.LastPort <= port.Port || port.LastPort > 65535 || port.LastPort-port.Port+1 > addon.MaxPortRange) {
			bad(p+"/lastPort", msg.New(addonPortsLastPortRange).With(map[string]any{"count": addon.MaxPortRange}))
		}
		if len(port.Listen) == 0 {
			bad(p, msg.New(addonPortsListenRequired))
		}
		var binds []portBind
		for k, place := range port.Listen {
			lp := fmt.Sprintf("%s/listen/%d", p, k)
			b, ok := places.bind(place)
			switch {
			case !ok:
				bad(lp, msg.New(addonPortsPlaceInvalid))
			case places.down[place] && a.Enabled: // a disabled add-on may keep it
				bad(lp, msg.New(addonPortsWireguardDisabled))
			case slices.Contains(binds, b):
				bad(lp, msg.New(addonPortsPlaceDuplicate))
			default:
				binds = append(binds, b)
			}
		}
		if port.Port >= 1 && port.last() <= 65535 {
			sockets += port.sockets()
		}
	}
	if sockets > maxAddonSockets {
		bad(fmt.Sprintf("/addons/%d/ports", i), msg.New(addonPortsSocketLimit).With(map[string]any{"count": maxAddonSockets}))
	}
}

// hostListener is a port the firewall's own services listen on: on addrs, or, when addrs is nil, on every address unless
// offLoopback is set.
type hostListener struct {
	protocol string
	port     int
	what     string
	addrs    []netip.Addr
	// idle: the configuration does not run the service, whose port is reserved all the same.
	idle bool
	// offLoopback: the service listens on addresses that are not known here, none of them 127.0.0.1.
	offLoopback bool
}

// The listeners named in English words; the others are named by their protocol's name.
const (
	webListener  = "the web interface"
	acmeListener = "the ACME HTTP-01 responder"
	sshListener  = "SSH"
	// Unbound behind pfB-DNS.
	unboundListener = "Unbound"
)

// UnboundPortTaken are the services in value, a saved configuration as RealizationInput has it, on the port that Unbound has on
// loopback behind pfB-DNS. An apply is refused for them, not a save: a configuration saved before Unbound had that port still
// opens. The metrics are not among them: they listen on the addresses of their segments only.
func UnboundPortTaken(value []byte) []FieldError {
	var d declaration
	if json.Unmarshal(value, &d) != nil || !d.unboundBehindPfB() {
		return nil
	}
	d.reserveUnbound = true
	var out []FieldError
	validateAddonPortConflicts(&d, func(path string, m *msg.Error) { out = append(out, fieldError(path, m)) })
	return slices.Concat(out, validateWireGuard(&d), validateSSH(&d), validateOpenVPN(&d))
}

// unboundBehindPfB is whether Unbound has its port on loopback.
func (d *declaration) unboundBehindPfB() bool { return d.DNS != nil && d.DNS.Mode != render.DNSForward }

// AddonEndpointPortsTaken are the endpoints of enabled add-ons in value, a saved configuration as RealizationInput has it,
// on a port that one of the firewall's own services has where the endpoint listens. As with UnboundPortTaken, an apply is
// refused for them, not a save. An add-on without its manifest in catalog is the renderer's to refuse.
func AddonEndpointPortsTaken(value []byte, catalog *addon.Catalog) (out []FieldError) {
	var d declaration
	if json.Unmarshal(value, &d) != nil {
		return nil
	}
	d.reserveUnbound = d.unboundBehindPfB()
	listeners := hostListeners(&d)
	for i, a := range d.Addons {
		m, ok := catalog.ByID(a.ID)
		if !ok || catalog.PinUnavailable(a.ID) || !a.Enabled || !a.installed() {
			continue
		}
		for _, ep := range m.Endpoints {
			port, _ := m.EndpointPort(ep.Name, a.Settings)
			protocol := "tcp"
			if ep.Protocol == "udp" {
				protocol = "udp"
			}
			j := slices.IndexFunc(listeners, func(l hostListener) bool {
				return l.protocol == protocol && l.port == port && !l.idle && (ep.Exposure != addon.ExposureInternal || l.onLoopback())
			})
			if j < 0 {
				continue
			}
			path := fmt.Sprintf("/addons/%d", i)
			if ep.PortSetting != "" {
				path += "/settings" + ep.PortSetting
			}
			out = append(out, fieldError(path, portTaken(listeners[j], protocol)))
		}
	}
	return out
}

// unboundListeners are Unbound's, behind pfB-DNS.
func unboundListeners() []hostListener {
	addrs := []netip.Addr{netip.MustParseAddr(pfblockerng.UnboundAddress)}
	return []hostListener{{protocol: "tcp", port: pfblockerng.UnboundProxyPort, what: unboundListener, addrs: addrs}, {protocol: "udp", port: pfblockerng.UnboundProxyPort, what: unboundListener, addrs: addrs}}
}

// meets is whether l and o take a port on the same address.
func (l hostListener) meets(o hostListener) bool {
	return l.protocol == o.protocol && l.port == o.port && !l.idle &&
		(l.addrs == nil || o.addrs == nil || slices.ContainsFunc(l.addrs, func(a netip.Addr) bool { return slices.Contains(o.addrs, a) }))
}

// onLoopback is whether l takes its port there.
func (l hostListener) onLoopback() bool {
	return l.addrs == nil && !l.offLoopback || slices.ContainsFunc(l.addrs, netip.Addr.IsLoopback)
}

// hostListeners are the ports the firewall's own services take. The services that listen on every address count
// as taking the port everywhere.
func hostListeners(d *declaration) []hostListener {
	every := func(protocol string, port int, what string) hostListener {
		return hostListener{protocol: protocol, port: port, what: what}
	}
	at := func(protocol string, port int, what string, addrs ...netip.Addr) hostListener {
		return hostListener{protocol: protocol, port: port, what: what, addrs: addrs}
	}
	loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	out := []hostListener{
		// Reserved everywhere, whether or not the DNS service, a DHCP server or networkd's DHCP clients run: of the
		// add-ons' own endpoints, only those with system access can have a port this low.
		every("tcp", 53, "DNS"), every("udp", 53, "DNS"), every("udp", 67, "DHCP"), every("udp", 547, "DHCPv6"),
		every("udp", 68, "DHCP"), every("udp", 546, "DHCPv6"),
		// chronyd's command port, on loopback (#615): an add-on's port binds beside it.
		at("udp", 323, "chrony", loopback, netip.IPv6Loopback()),
	}
	if d.reserveUnbound {
		out = append(out, unboundListeners()...)
	}
	if port, ok := d.Management.sshPort(); ok {
		out = append(out, every("tcp", port, sshListener))
	}
	// The web interface listens on the management segment's addresses only; in management recovery, on a recovery
	// segment's.
	web := every("tcp", 8443, webListener)
	if d.Management != nil {
		for _, s := range d.Segments {
			if s.ID == d.Management.Segment {
				for _, p := range staticPrefixes(s) {
					web.addrs = append(web.addrs, p.Addr())
				}
			}
		}
		for _, s := range d.Segments {
			if web.addrs != nil && slices.Contains(d.Management.RecoverySegments, s.ID) {
				for _, p := range staticPrefixes(s) {
					web.addrs = append(web.addrs, p.Addr())
				}
			}
		}
	}
	web.idle = web.addrs == nil // it runs on addresses that it is given only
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
		if d.UPnP.UPnP {
			out = append(out, every("tcp", 2869, "UPnP"), every("udp", 1900, "UPnP"))
		}
		if d.UPnP.NATPMP {
			out = append(out, hostListener{protocol: "udp", port: 5351, what: "NAT-PMP", offLoopback: true})
		}
	}
	if d.Metrics != nil && d.Metrics.Enabled {
		out = append(out, hostListener{protocol: "tcp", port: d.Metrics.Port, what: metricsListener, offLoopback: true})
		if d.Metrics.NodeExporter {
			// On loopback, which a socket bound to an interface's wildcard address still collides with.
			out = append(out, at("tcp", MetricsNodeExporterPort, nodeExporterListener, loopback))
		}
	}
	if slices.ContainsFunc(d.ACME.Orders, func(o acmeOrder) bool { return o.Enabled && o.Challenge.HTTP01 != nil }) {
		out = append(out, every("tcp", 8480, acmeListener))
	}
	return append(out, d.DNS.encryptedListeners(d)...)
}

// portTaken says which of the firewall's own services takes l's port.
func portTaken(l hostListener, protocol string) *msg.Error {
	params := map[string]any{"port": l.port, "protocol": protocol}
	switch l.what {
	case webListener:
		return msg.New(addonPortsPortTakenByWeb).With(params)
	case acmeListener:
		return msg.New(addonPortsPortTakenByACME).With(params)
	case metricsListener:
		return msg.New(addonPortsPortTakenByMetrics).With(params)
	case unboundListener:
		return msg.New(addonPortsPortTakenByUnbound).With(params)
	}
	params["service"] = l.what
	return msg.New(addonPortsPortTakenByService).With(params)
}

// hostConflict is the firewall's own service a port collides with, and whether there is one. A socket bound to an
// interface takes the port on every address, so it collides with any of them, but for a UDP service on an address: the
// kernel lets both bind (SO_REUSEADDR) and gives that address's datagrams to the service. One on an address collides
// with a service on every address or on that one.
func hostConflict(listeners []hostListener, port addonPort, places listenIndex) (hostListener, bool) {
	for _, l := range listeners {
		if l.protocol != port.Protocol || l.port < port.Port || l.port > port.last() {
			continue
		}
		if l.addrs == nil || slices.ContainsFunc(port.Listen, func(place string) bool {
			b, ok := places.bind(place)
			return ok && (b.iface != "" && l.protocol == "tcp" || slices.Contains(l.addrs, b.addr))
		}) {
			return l, true
		}
	}
	return hostListener{}, false
}

// collides reports whether two sockets on one port and protocol take the same place: a socket bound to an interface
// takes the port on every address, so it collides with any socket not bound to another interface.
func (b portBind) collides(o portBind) bool {
	switch {
	case b.iface != "" && o.iface != "":
		return b.iface == o.iface
	case b.iface != "" || o.iface != "":
		return true
	}
	return b.addr == o.addr
}

// validateAddonPortConflicts refuses a port of an enabled add-on that the firewall's own services take. TCP ports of
// add-ons that clash are the kernel's to refuse: the socket unit fails, and with it the apply. UDP ports are not: two
// sockets systemd opened both bind one place (SO_REUSEADDR) and split its datagrams, so those are refused here.
func validateAddonPortConflicts(d *declaration, bad func(string, *msg.Error)) {
	type held struct {
		addon, index int
		port         addonPort
		binds        []portBind
	}
	listeners, places := hostListeners(d), newListenIndex(d)
	var udp []held
	reported := map[string]bool{}
	for i, a := range d.Addons {
		if !a.Enabled || !a.installed() {
			continue
		}
		for j, port := range a.Ports {
			path := fmt.Sprintf("/addons/%d/ports/%d/port", i, j)
			if l, ok := hostConflict(listeners, port, places); ok {
				bad(path, portTaken(l, port.Protocol))
				continue
			}
			if port.Protocol != "udp" {
				continue
			}
			cur := held{i, j, port, nil}
			for _, place := range port.Listen {
				if b, ok := places.bind(place); ok {
					cur.binds = append(cur.binds, b)
				}
			}
			for _, h := range udp {
				if h.port.Port > port.last() || port.Port > h.port.last() ||
					!slices.ContainsFunc(cur.binds, func(b portBind) bool { return slices.ContainsFunc(h.binds, b.collides) }) {
					continue
				}
				// Both hear of it, so whichever entry is saved shows it.
				takenBy := func(a, b held) {
					at := fmt.Sprintf("/addons/%d/ports/%d/port", a.addon, a.index)
					if reported[at] {
						return
					}
					reported[at] = true
					port := max(a.port.Port, b.port.Port)
					if a.addon == b.addon {
						bad(at, msg.New(addonPortsUdpTakenOwn).With(map[string]any{"port": port, "name": b.port.Name}))
					} else {
						bad(at, msg.New(addonPortsUdpTakenOther).With(map[string]any{"port": port, "name": b.port.Name, "addon": d.Addons[b.addon].ID}))
					}
				}
				takenBy(cur, h)
				takenBy(h, cur)
			}
			udp = append(udp, cur)
		}
	}
}

// validateAddonPortsAgainstManifest checks an add-on's ports against its manifest: an enabled add-on places every port
// the manifest fixes, as the manifest declares it, and has ports of its administrator's only when the manifest lets it.
func validateAddonPortsAgainstManifest(m *addon.Manifest, a *addonConfig, p string, bad func(string, *msg.Error)) {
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
			bad(fmt.Sprintf("%s/ports/%d/port", p, j), msg.New(addonPortsFixedMismatch).With(map[string]any{"name": port.Name, "ports": want, "protocol": fixed[k].Protocol}))
		case k < 0 && !userDefined:
			bad(fmt.Sprintf("%s/ports/%d/name", p, j), msg.New(addonPortsNoUserPorts))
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
		bad(p+"/ports", msg.New(addonPortsPlacesMissing).With(map[string]any{"count": 1, "ports": missing[0]}))
	default:
		bad(p+"/ports", msg.New(addonPortsPlacesMissing).With(map[string]any{"count": len(missing), "ports": strings.Join(missing, ", ")}))
	}
}
