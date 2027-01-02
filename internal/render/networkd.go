package render

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// Message keys of networkd findings.
const (
	segmentsDnsNotApplied               msg.Key = "render.segments.dnsNotApplied"
	segmentsRaDnsUnavailable            msg.Key = "render.segments.raDnsUnavailable"
	segmentsRaOnUpstream                msg.Key = "render.segments.raOnUpstream"
	segmentsRaPrefixNot64               msg.Key = "render.segments.raPrefixNot64"
	segmentsUpstreamUnavailable         msg.Key = "render.segments.upstreamUnavailable"
	virtualAddressesBlockOverlapsSubnet msg.Key = "render.virtualAddresses.blockOverlapsSubnet"
	virtualAddressesHeldOnLearnedSubnet msg.Key = "render.virtualAddresses.heldOnLearnedSubnet"
	virtualAddressesProxyNdpHeld        msg.Key = "render.virtualAddresses.proxyNdpHeld"
	virtualAddressesProxyNdpOffSubnet   msg.Key = "render.virtualAddresses.proxyNdpOffSubnet"
)

const networkDir = "/run/systemd/network/50-andaru-"

// UnclassifiedPath keeps every en* link no declaration names down: it sorts after each 50-andaru- file and before
// the image's 99-andaru-factory.network, whose DHCP must never reach WAN once the box is set up.
const UnclassifiedPath = "/run/systemd/network/51-andaru-unclassified.network"

// Unclassified is UnclassifiedPath's content: no address of any kind, and the link stays down.
var Unclassified = ini(section{"Match", []string{"Name=en*"}}, section{"Link", []string{"ActivationPolicy=down", "RequiredForOnline=no"}},
	section{"Network", []string{"LinkLocalAddressing=no", "DHCP=no", "IPv6AcceptRA=no"}})

type section struct {
	name  string
	lines []string
}

func ini(sections ...section) string {
	var b strings.Builder
	for _, s := range sections {
		if len(s.lines) == 0 {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("[" + s.name + "]\n")
		for _, line := range s.lines {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// offered says what a segment takes from DHCP and router advertisements. NTP, hostname and domains
// are later areas. DNS servers are taken unless the segment declares its own or the DNS service resolves for the host.
func offered(useDNS string) []string {
	return []string{"UseDNS=" + useDNS, "UseNTP=no", "UseHostname=no", "UseDomains=no"}
}

// mergeAddresses is both families' addresses in one list, each family in its own order, which decides its primary
// address. The two are merged by their text, as they were when every address was sorted, so that addresses in that order
// give the file they gave then.
func mergeAddresses(v4, v6 []string) (out []string) {
	for _, a := range v4 {
		for len(v6) > 0 && v6[0] < a {
			out, v6 = append(out, v6[0]), v6[1:]
		}
		out = append(out, a)
	}
	return append(out, v6...)
}

// addressing renders one link's segment. ppp marks a pppd-owned interface:
// IPv4 comes from pppd and DHCPv6 must not wait for a router advertisement.
func (r *renderer) addressing(id string, ppp bool) (sections []section, sources []string) {
	network := []string{}
	none := func() ([]section, []string) {
		return []section{{"Network", []string{"LinkLocalAddressing=no", "IPv6AcceptRA=no"}}}, sources
	}
	si, ok := r.segment[id]
	if !ok || !r.usable[id] {
		return none()
	}
	s := r.d.Segments[si]
	sources = append(sources, fmt.Sprintf("/segments/%d", si))
	v4, v6 := s.Addressing.IPv4, s.Addressing.IPv6
	base := fmt.Sprintf("/segments/%d/addressing/ipv6", si)
	if v6.Mode == IPv6Delegated {
		up, found := r.segmentByID(v6.From)
		if !found || !r.usable[up.Link] {
			r.find("warning", "DEPENDENCY_UNAVAILABLE", base+"/from", msg.New(segmentsUpstreamUnavailable))
			v6 = ipv6{Mode: IPv6None}
		}
	}
	dhcp := map[[2]bool]string{{true, true}: "yes", {true, false}: "ipv4", {false, true}: "ipv6"}[[2]bool{v4.Mode == IPv4DHCP, v6.Mode == IPv6DHCP6}]
	if dhcp != "" {
		network = append(network, "DHCP="+dhcp)
	}
	for _, a := range mergeAddresses(v4.Addresses, v6.Addresses) {
		network = append(network, "Address="+a)
	}
	for _, g := range []string{v4.Gateway, v6.Gateway} {
		if g != "" {
			network = append(network, "Gateway="+g)
		}
	}
	// A segment that learns nothing from its wire is configured without carrier, so an apply verifies with its port
	// unplugged (#576). Losing carrier still drops its addresses and routes; until a cable is plugged in, the kernel
	// does not use its routes (packaging/sysctl.d/50-andaru-carrier.conf), so a route through it fails over.
	if !ppp && dhcp == "" && v6.Mode != IPv6SLAAC && v4.Gateway == "" && v6.Gateway == "" && len(v4.Addresses)+len(v6.Addresses) > 0 {
		network = append(network, "ConfigureWithoutCarrier=yes", "IgnoreCarrierLoss=no")
	}
	useDNS := yesNo(r.d.DNS == nil)
	if dns := s.Addressing.DNS; dns != nil {
		if !r.In.Facts.ResolvedInCharge {
			r.find("warning", "DNS_NOT_APPLIED", fmt.Sprintf("/segments/%d/addressing/dns", si), msg.New(segmentsDnsNotApplied))
		}
		// Declared order is the order servers are tried in.
		for _, server := range dns.Servers {
			network = append(network, "DNS="+server)
		}
		if len(dns.SearchDomains) > 0 {
			network = append(network, "Domains="+strings.Join(dns.SearchDomains, " "))
		}
		useDNS = "no"
	}
	var dhcp4, dhcp6, accept, delegation, send []string
	var prefixes []section
	if v4.Mode == IPv4DHCP {
		dhcp4 = append(dhcp4, offered(useDNS)...)
	}
	mode := v6.RA.mode()
	sendRA := mode != RADisabled
	// A stable /64 on a static or delegated segment is announced unless the mode announces no prefix.
	announce := func(addresses []string) bool {
		ok := true
		for _, a := range addresses {
			p, e := netip.ParsePrefix(a)
			if e == nil && p.Addr().IsLinkLocalUnicast() {
				continue // every link already has fe80::/64; announcing it is meaningless
			}
			if e == nil && p.Bits() == 64 {
				prefixes = append(prefixes, section{"IPv6Prefix", []string{"Prefix=" + p.Masked().String()}})
			} else {
				ok = false
			}
		}
		return ok
	}
	switch v6.Mode {
	case IPv6None:
		network = append(network, "LinkLocalAddressing=no", "IPv6AcceptRA=no")
	case IPv6Static:
		network = append(network, "IPv6AcceptRA=no")
		if !announce(v6.Addresses) && sendRA && mode != RARouter {
			r.find("warning", "RA_PREFIX_UNSUPPORTED", base+"/ra", msg.New(segmentsRaPrefixNot64))
		}
	case IPv6SLAAC, IPv6DHCP6:
		network = append(network, "IPv6AcceptRA=yes")
		accept = []string{"UseDNS=" + useDNS, "UseDomains=no"}
		if v6.Mode == IPv6DHCP6 {
			// networkd otherwise follows the advertisement's flags, and an information request brings no prefix.
			accept = append(accept, "DHCPv6Client=always")
		}
		if v6.Mode == IPv6DHCP6 && (ppp || v6.WithoutRA) {
			// Some providers send no router advertisement on PPP and expect a bare solicit.
			dhcp6 = append(dhcp6, "WithoutRA=solicit")
		}
		if v6.Mode == IPv6DHCP6 && v6.DUID != "" {
			raw, _ := hex.DecodeString(strings.ReplaceAll(v6.DUID, ":", ""))
			dhcp6 = append(dhcp6, fmt.Sprintf("DUIDType=%d", binary.BigEndian.Uint16(raw)), "DUIDRawData="+v6.DUID[6:])
		}
		// Also for SLAAC: a router advertisement with the managed or other flag starts DHCPv6 by itself.
		dhcp6 = append(dhcp6, offered(useDNS)...)
		if v6.Mode == IPv6DHCP6 {
			if v6.RequestPrefixLength != nil {
				dhcp6 = append(dhcp6, fmt.Sprintf("PrefixDelegationHint=::/%d", *v6.RequestPrefixLength))
			}
			if v6.PrefixOnly {
				dhcp6 = append(dhcp6, "UseAddress=no")
			}
			// A release makes many providers hand out a new prefix, renumbering the LAN.
			dhcp6 = append(dhcp6, "SendRelease="+yesNo(v6.SendRelease))
		}
		if sendRA {
			r.find("warning", "RA_PREFIX_UNSUPPORTED", base+"/ra", msg.New(segmentsRaOnUpstream))
			sendRA = false
		}
	case IPv6Delegated:
		up, _ := r.segmentByID(v6.From)
		network = append(network, "IPv6AcceptRA=no", "DHCPPrefixDelegation=yes")
		announce(v6.Addresses)
		delegation = []string{"UplinkInterface=" + r.name[up.Link], "SubnetId=0x" + v6.SubnetID, "Assign=yes", "Announce=" + yesNo(sendRA && mode != RARouter)}
	}
	if !sendRA || mode == RARouter {
		prefixes = nil
	}
	if sendRA {
		ra := v6.RA
		network = append(network, "IPv6SendRA=yes")
		send = []string{
			"RouterPreference=" + cmp.Or(ra.Priority, "medium"),
			fmt.Sprintf("RouterLifetimeSec=%d", deref(ra.RouterLifetime, 1800)),
			"Managed=" + yesNo(mode == RAManaged || mode == RAAssisted),
			"OtherInformation=" + yesNo(mode == RAAssisted || mode == RAStateless),
		}
		for i := range prefixes {
			if v6.Mode == IPv6Static {
				prefixes[i].lines = append(prefixes[i].lines, fmt.Sprintf("ValidLifetimeSec=%d", deref(ra.ValidLifetime, 86400)), fmt.Sprintf("PreferredLifetimeSec=%d", deref(ra.PreferredLifetime, 14400)))
			}
			if mode == RAManaged {
				prefixes[i].lines = append(prefixes[i].lines, "AddressAutoconfiguration=no")
			}
		}
		var servers, domains []string
		if ra.DNS != nil {
			servers, domains = ra.DNS.Servers, ra.DNS.SearchDomains
		} else if r.d.DNS != nil && slices.Contains(r.d.DNS.Segments, s.ID) {
			_, vip6, vipOnly := r.resolverVIPs()
			if vip6 != nil {
				servers = append(servers, vip6.Address)
			}
			if !vipOnly {
				if _, own, _, ok := r.servedV6(s.ID); ok {
					servers = append(servers, own.Addr().String())
				} else if vip6 == nil {
					r.find("warning", "RA_DNS_UNAVAILABLE", base+"/addresses", msg.New(segmentsRaDnsUnavailable))
				}
			}
			domains = append([]string{r.d.DNS.LocalDomain}, r.d.DNS.SearchDomains...)
		}
		send = append(send, "EmitDNS="+yesNo(len(servers) > 0))
		if len(servers) > 0 {
			send = append(send, "DNS="+strings.Join(servers, " "))
		}
		send = append(send, "EmitDomains="+yesNo(len(domains) > 0))
		if len(domains) > 0 {
			send = append(send, "Domains="+strings.Join(domains, " "))
		}
		slices.SortFunc(prefixes, func(a, b section) int { return strings.Compare(a.lines[0], b.lines[0]) })
		if ra.PREF64 != "" {
			prefixes = append(prefixes, section{"IPv6PREF64Prefix", []string{"Prefix=" + ra.PREF64}})
		}
	}
	sections = []section{{"Network", network}, {"DHCPv4", dhcp4}, {"DHCPv6", dhcp6}, {"IPv6AcceptRA", accept}, {"DHCPPrefixDelegation", delegation}, {"IPv6SendRA", send}}
	// A delegation pool's unleased parts are refused here, not sent out of the WAN by the default route.
	for _, e := range r.d.DHCP6 {
		if e.Segment == s.ID && e.PrefixDelegation != nil && e.PrefixDelegation.Prefix != "" {
			prefixes = append(prefixes, section{"Route", []string{"Destination=" + e.PrefixDelegation.Prefix, "Type=unreachable"}})
			sources = append(sources, "/dhcp6")
		}
	}
	if routes := r.routes("segment", s.ID); len(routes) > 0 {
		prefixes = append(prefixes, routes...)
		sources = append(sources, "/routes")
	}
	return append(sections, prefixes...), sources
}

// routes renders the enabled static routes through one target as [Route] sections, in one order whatever the
// declaration's. Every networkd-owned target kind renders its routes with it.
func (r *renderer) routes(kind, id string) []section {
	var through []route
	for _, x := range r.d.Routes {
		if x.Enabled && x.Target.Kind == kind && x.Target.ID == id {
			through = append(through, x)
		}
	}
	slices.SortFunc(through, func(a, b route) int {
		px, _ := netip.ParsePrefix(a.Destination)
		py, _ := netip.ParsePrefix(b.Destination)
		gx, _ := netip.ParseAddr(a.Gateway)
		gy, _ := netip.ParseAddr(b.Gateway)
		return cmp.Or(px.Compare(py), cmp.Compare(a.Metric, b.Metric), gx.Compare(gy), strings.Compare(a.ID, b.ID))
	})
	out := make([]section, 0, len(through))
	for _, x := range through {
		lines := []string{"Destination=" + x.Destination}
		if x.Gateway != "" {
			lines = append(lines, "Gateway="+x.Gateway)
		}
		if x.Metric != 0 {
			lines = append(lines, fmt.Sprintf("Metric=%d", x.Metric))
		}
		out = append(out, section{"Route", lines})
	}
	return out
}

func (r *renderer) segmentByID(id string) (segment, bool) {
	for _, s := range r.d.Segments {
		if s.ID == id {
			return s, true
		}
	}
	return segment{}, false
}

// unbound says whether id names a segment with no link on this node, which settings sync shares from another.
func (r *renderer) unbound(id string) bool {
	s, ok := r.segmentByID(id)
	return ok && s.Link == ""
}

func (r *renderer) file(path, mode, content string, sources []string) {
	slices.Sort(sources)
	r.result.Files = append(r.result.Files, File{Path: path, Mode: mode, Content: content, Sources: sources})
}

// networkd renders the .netdev and .network of one Ethernet, VLAN, bridge or bond link.
func (r *renderer) networkd(i int) {
	l := r.d.Links[i]
	name := r.name[l.ID]
	self := linkPath(i, "")
	match := "Name=" + name
	if l.Kind == LinkEthernet {
		// Never match or rename by kernel name: it follows the slot, not the card.
		match = "PermanentMACAddress=" + l.PermanentMac
		// The declared name survives a reboot once whatever named the card before (netplan) is gone.
		keys := []string{"Name=" + name}
		for _, o := range host.Offloads {
			if on, ok := l.Offloads[o.Key]; ok {
				keys = append(keys, o.Networkd+"="+yesNo(on))
			}
		}
		r.file(networkDir+name+".link", "0644", ini(section{"Match", []string{match}}, section{"Link", keys}), []string{self})
	} else {
		var kind []section
		switch l.Kind {
		case LinkVLAN:
			kind = []section{{"VLAN", []string{fmt.Sprintf("Id=%d", *l.VLANID)}}}
		case LinkBridge:
			var bridge []string
			if l.STP != nil {
				bridge = append(bridge, "STP="+yesNo(*l.STP))
			}
			if l.STPPriority != nil {
				bridge = append(bridge, fmt.Sprintf("Priority=%d", *l.STPPriority))
			}
			if l.ForwardDelay != nil {
				bridge = append(bridge, fmt.Sprintf("ForwardDelaySec=%ds", *l.ForwardDelay))
			}
			if l.HelloTime != nil {
				bridge = append(bridge, fmt.Sprintf("HelloTimeSec=%ds", *l.HelloTime))
			}
			if l.MaxAge != nil {
				bridge = append(bridge, fmt.Sprintf("MaxAgeSec=%ds", *l.MaxAge))
			}
			if l.MulticastSnooping != nil {
				bridge = append(bridge, "MulticastSnooping="+yesNo(*l.MulticastSnooping))
			}
			if len(bridge) > 0 {
				kind = []section{{"Bridge", bridge}}
			}
		case LinkBond:
			bond := []string{"Mode=" + l.Mode}
			if l.TransmitHashPolicy != "" {
				bond = append(bond, "TransmitHashPolicy="+l.TransmitHashPolicy)
			}
			if l.LACPRate != "" {
				bond = append(bond, "LACPTransmitRate="+l.LACPRate)
			}
			if l.MIIMonitorMs != nil {
				if *l.MIIMonitorMs == 0 {
					bond = append(bond, "MIIMonitorSec=0")
				} else {
					bond = append(bond, fmt.Sprintf("MIIMonitorSec=%dms", *l.MIIMonitorMs))
				}
			}
			kind = []section{{"Bond", bond}}
		}
		r.file(networkDir+name+".netdev", "0644", ini(append([]section{{"NetDev", []string{"Name=" + name, "Kind=" + string(l.Kind)}}}, kind...)...), []string{self})
	}
	settings := []string{"RequiredForOnline=no", fmt.Sprintf("MTUBytes=%d", l.MTU)}
	if !l.Enabled {
		settings = append(settings, "ActivationPolicy=always-down")
	}
	lldpValue := "no"
	emitValue := ""
	if l.Kind == LinkEthernet {
		switch l.LLDP {
		case "receive":
			lldpValue = "yes"
		case "routers-only":
			lldpValue = "routers-only"
		}
		switch l.EmitLLDP {
		case "nearest-bridge", "non-tpmr-bridge", "customer-bridge":
			emitValue = l.EmitLLDP
		}
	}
	network := []string{"LLDP=" + lldpValue}
	if emitValue != "" {
		network = append(network, "EmitLLDP="+emitValue)
	}
	var vlans []string
	for _, child := range r.d.Links {
		if child.Kind == LinkVLAN && child.Parent == l.ID && r.rendered[child.ID] {
			vlans = append(vlans, "VLAN="+r.name[child.ID])
		}
	}
	slices.Sort(vlans)
	network = append(network, vlans...)
	if m, ok := r.master[l.ID]; ok && r.rendered[m] && r.usable[l.ID] {
		key := map[LinkKind]string{LinkBridge: "Bridge=", LinkBond: "Bond="}[r.d.Links[r.index[m]].Kind]
		network = append(network, key+r.name[m])
	}
	sections, sources := r.addressing(l.ID, false)
	seg, segmented := r.segment[l.ID]
	if segmented && r.d.filtered() {
		// Forwarding only together with the filter: nothing may route unfiltered.
		network = append(network, "IPv4Forwarding=yes", "IPv6Forwarding=yes")
	}
	if segmented && r.proxiesARP(r.d.Segments[seg].ID) {
		// Scoped by medium_id (packaging/sysctl.d) to the routes on andaru-vip.
		network = append(network, "IPv4ProxyARP=yes")
		sources = append(sources, "/virtualAddresses")
	}
	if segmented {
		// The firewall answers neighbour discovery on the uplink for each inside host, and routes it to the host's link.
		id, ndp := r.d.Segments[seg].ID, false
		for _, v := range r.d.VirtualAddresses {
			a, e := netip.ParseAddr(v.Address)
			switch {
			case !v.proxyNDP() || e != nil || r.unbound(v.Segment) || r.unbound(v.HostSegment):
			case v.Segment == id:
				network, ndp = append(network, "IPv6ProxyNDPAddress="+a.String()), true
			case v.HostSegment == id:
				sections, ndp = append(sections, section{"Route", []string{"Destination=" + netip.PrefixFrom(a, 128).String()}}), true
			}
		}
		if ndp && !slices.Contains(sources, "/virtualAddresses") {
			sources = append(sources, "/virtualAddresses")
		}
	}
	sections[0].lines = append(network, sections[0].lines...)
	r.file(networkDir+name+".network", "0644", ini(append([]section{{"Match", []string{match}}, {"Link", settings}}, sections...)...), append(sources, self))
}

// deref is *p, or fallback when p is nil.
func deref(p *int, fallback int) int {
	if p == nil {
		return fallback
	}
	return *p
}

// virtualAddresses renders the dummy device holding the virtual addresses: networkd owns it entirely, on any
// host kind. Without virtual addresses there are no files, and the apply deletes the device.
func (r *renderer) virtualAddresses() {
	r.proxyNDPOnLink()
	vip4, vip6, _ := r.resolverVIPs()
	var autoVIPs []string
	if vip4 != nil && vip4.Auto {
		autoVIPs = append(autoVIPs, vip4.Address+"/32")
	}
	if vip6 != nil && vip6.Auto {
		autoVIPs = append(autoVIPs, vip6.Address+"/128")
	}
	// A proxy NDP entry is not the firewall's, and is on no andaru-vip.
	if len(autoVIPs) == 0 && !slices.ContainsFunc(r.d.VirtualAddresses, func(v virtualAddress) bool { return !v.proxyNDP() }) {
		return
	}
	var addresses []string
	var routes []section
	for _, v := range r.d.VirtualAddresses {
		x := prefixOf(v.Address)
		switch {
		case !x.IsValid() || v.proxyNDP() || r.unbound(v.Segment):
		case v.proxied():
			// The route that leaves by another interface, without which the kernel proxies no ARP for it.
			routes = append(routes, section{"Route", []string{"Destination=" + x.String()}})
		case x.IsSingleIP():
			addresses = append(addresses, "Address="+x.String())
		default:
			// A held block: a local route makes every address of it the firewall's own, in the local table.
			routes = append(routes, section{"Route", []string{"Destination=" + x.String(), "Type=local"}})
		}
	}
	for _, raw := range autoVIPs {
		addresses = append(addresses, "Address="+raw)
	}
	r.heldOnLearned()
	sources := []string{"/virtualAddresses"}
	if len(autoVIPs) > 0 {
		sources = append(sources, "/dns")
	}
	r.file(networkDir+vipDevice+".netdev", "0644", ini(section{"NetDev", []string{"Name=" + vipDevice, "Kind=dummy"}}), sources)
	network := append([]string{"LinkLocalAddressing=no", "LLDP=no"}, addresses...)
	r.file(networkDir+vipDevice+".network", "0644", ini(append([]section{{"Match", []string{"Name=" + vipDevice}}, {"Link", []string{"RequiredForOnline=no"}}, {"Network", network}}, routes...)...), sources)
}

// heldOnLearned warns about a held address or block on a subnet the firewall has at run time, on an interface or
// delegated to a WAN, which validation could not see: its local route would take that traffic.
// shortcut: a learned gateway is seen only inside its learned subnet; a PPP peer off it is not, read routes if it matters.
func (r *renderer) heldOnLearned() {
	var learned []netip.Prefix
	links := 0 // learned[:links] are the interfaces' subnets, the rest delegated prefixes
	for _, l := range r.In.Links {
		for _, a := range l.Addresses {
			if v, e := netip.ParseAddr(a.Address); e == nil && l.Name != vipDevice && a.Scope == "global" {
				learned = append(learned, netip.PrefixFrom(v, a.PrefixLength).Masked())
			}
		}
	}
	links = len(learned)
	for _, name := range slices.Sorted(maps.Keys(r.In.Facts.Delegated.WANs)) { // in a stable order, as the finding names the first
		w := r.In.Facts.Delegated.WANs[name]
		if w.Current != nil {
			learned = append(learned, w.Current.Prefix)
		}
		for _, h := range w.Replaced {
			learned = append(learned, h.Prefix)
		}
	}
	for i, v := range r.d.VirtualAddresses {
		x := prefixOf(v.Address)
		if !v.held() || !x.IsValid() {
			continue
		}
		// A single address takes one host's traffic, harmless inside a delegated prefix no segment uses.
		pool := learned
		if x.IsSingleIP() {
			pool = learned[:links]
		}
		j := slices.IndexFunc(pool, x.Overlaps)
		switch {
		case j < 0:
		case x.IsSingleIP():
			r.find("warning", "HELD_ADDRESS_ON_LEARNED_SUBNET", fmt.Sprintf("/virtualAddresses/%d/address", i), msg.New(virtualAddressesHeldOnLearnedSubnet).With(map[string]any{"subnet": pool[j].String()}))
		default:
			r.find("warning", "HELD_ADDRESS_ON_LEARNED_SUBNET", fmt.Sprintf("/virtualAddresses/%d/address", i), msg.New(virtualAddressesBlockOverlapsSubnet).With(map[string]any{"subnet": pool[j].String()}))
		}
	}
	vip4, vip6, _ := r.resolverVIPs()
	for _, item := range []struct {
		rv   *pfblockerng.ResolverVIP
		path string
	}{{vip4, "/dns/resolverVip/ipv4/address"}, {vip6, "/dns/resolverVip/ipv6/address"}} {
		if item.rv == nil || !item.rv.Auto {
			continue
		}
		if x := prefixOf(item.rv.Address); x.IsValid() {
			if j := slices.IndexFunc(learned[:links], x.Overlaps); j >= 0 {
				r.find("warning", "HELD_ADDRESS_ON_LEARNED_SUBNET", item.path, msg.New(virtualAddressesHeldOnLearnedSubnet).With(map[string]any{"subnet": learned[j].String()}))
			}
		}
	}
}

// proxyNDPOnLink warns about a proxy NDP entry on no subnet its segment's link has, declared or at run time: nothing
// on the uplink would ask for it there.
func (r *renderer) proxyNDPOnLink() {
	for i, v := range r.d.VirtualAddresses {
		a, e := netip.ParseAddr(v.Address)
		s, found := r.segmentByID(v.Segment)
		if !v.proxyNDP() || e != nil || !found || s.Link == "" {
			continue
		}
		var subnets []netip.Prefix
		for _, raw := range s.Addressing.IPv6.Addresses {
			if p, e := netip.ParsePrefix(raw); e == nil {
				subnets = append(subnets, p)
			}
		}
		known := len(subnets) > 0 // a DHCPv6 address alone is a /128: the on-link prefix comes as a route, unseen here
		for _, l := range r.In.Links {
			if l.Name != r.name[s.Link] {
				continue
			}
			for _, x := range l.Addresses {
				if y, e := netip.ParseAddr(x.Address); e == nil {
					if y == a { // given to the firewall by DHCPv6 or SLAAC, which validation could not see
						r.find("warning", "PROXY_NDP_ADDRESS_HELD", fmt.Sprintf("/virtualAddresses/%d/address", i), msg.New(virtualAddressesProxyNdpHeld))
					}
					subnets = append(subnets, netip.PrefixFrom(y, x.PrefixLength))
					// Only a global prefix tells the provider's: every link has its fe80::/64, and a ULA says nothing either.
					known = known || y.Is6() && y.IsGlobalUnicast() && !y.IsPrivate() && x.PrefixLength < 128
				}
			}
		}
		if known && !slices.ContainsFunc(subnets, func(p netip.Prefix) bool { return p.Contains(a) }) {
			r.find("warning", "PROXY_NDP_OFF_SUBNET", fmt.Sprintf("/virtualAddresses/%d/address", i), msg.New(virtualAddressesProxyNdpOffSubnet))
		}
	}
}

// proxiesARP says whether a proxy ARP entry names the segment with this ID.
func (r *renderer) proxiesARP(segment string) bool {
	return slices.ContainsFunc(r.d.VirtualAddresses, func(v virtualAddress) bool { return v.proxied() && v.Segment == segment })
}

// vipDevice is the dummy interface that holds the virtual addresses.
const vipDevice = "andaru-vip"
