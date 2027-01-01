package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of firewall findings.
const (
	addonsInterfaceZoneConflict       msg.Key = "render.addons.interfaceZoneConflict"
	filterForeignFilter               msg.Key = "render.filter.foreignFilter"
	filterManagementRequiredIpsec     msg.Key = "render.filter.managementRequiredIpsec"
	filterManagementRequiredLists     msg.Key = "render.filter.managementRequiredLists"
	filterManagementRequiredMetrics   msg.Key = "render.filter.managementRequiredMetrics"
	filterManagementRequiredOpenvpn   msg.Key = "render.filter.managementRequiredOpenvpn"
	filterManagementRequiredRules     msg.Key = "render.filter.managementRequiredRules"
	filterManagementRequiredUpnp      msg.Key = "render.filter.managementRequiredUpnp"
	filterManagementRequiredWireGuard msg.Key = "render.filter.managementRequiredWireGuard"
	filterManagementUnavailable       msg.Key = "render.filter.managementUnavailable"
	filterNftMissing                  msg.Key = "render.filter.nftMissing"
)

// nftPath labels the packet filter in a generation; it is loaded with nft, never written to /run.
const nftPath = "nft:inet/andaru"

// acmeMark is the conntrack bit on the connections the HTTP-01 redirect took, so only those reach the responder's port.
const acmeMark = "0x40000000"

// The conntrack mark of a connection an allow rule opened, and the packet mark of a packet a block rule refuses, hold
// the rule's slot in ruleSlotMask: port forwards hold the low 16 bits, UPnP bit 27, IPsec's packet marks bits 28 and
// 29, ACME bit 30, a connection that a Schedule ended bit 31, with the packets of it that are held against the rules. The slot names the rule's named counters, through the attempts and connections maps.
const (
	slotBits = 0x07ff0000
	// ruleSlots is how many rules have a slot; the two above are the default policies'.
	ruleSlots         = 2045
	policySlotForward = 2046
	policySlotInput   = 2047
)

// ruleSlotMask selects a slot in a mark; ruleSlotKeep keeps every other bit when a slot is set.
var ruleSlotMask, ruleSlotKeep = fmt.Sprintf("0x%08x", slotBits), fmt.Sprintf("0x%08x", ^uint32(slotBits))

// policyCounter starts the ID the counters of a chain's default policy are kept by, as a rule's are by its ID; the
// chain's name follows it. It is generation.PolicyCounter, which reads them.
const policyCounter = "policy:"

// ipsecPolicyInMark and ipsecPolicyOutMark tag policy-based IPsec packets in filter chains so interface-based
// uplink zone rules never bypass or shadow a policy-based tunnel's own zone.
const (
	ipsecPolicyInMark  = "0x10000000"
	ipsecPolicyOutMark = "0x20000000"
)

// zoneMatches are the matches that put a packet in zone z by iface ("iifname" or "oifname"): its interfaces, and the
// policies of its policy-based IPsec connections.
func (f *filter) zoneMatches(z, iface string) []string {
	policyPrefix, nonPolicyGuard := "ipsec out", "meta mark & "+ipsecPolicyOutMark+" == 0 "
	if iface == "iifname" {
		policyPrefix, nonPolicyGuard = "meta ipsec exists ipsec in", "meta mark & "+ipsecPolicyInMark+" == 0 "
	}
	if !f.tagged {
		nonPolicyGuard = ""
	}
	out := []string{fmt.Sprintf("%s%s @%s", nonPolicyGuard, iface, setName(z))}
	// A policy-based IPsec connection's traffic is in its zone by the policy it matched, whatever the interface.
	for _, reqid := range f.policies[z] {
		// Only a decrypted packet has a secpath; one to encrypt matches its output policy alone.
		out = append(out, fmt.Sprintf("%s reqid %d", policyPrefix, reqid))
	}
	return out
}

func formatReqidMatch(reqids []int) string {
	if len(reqids) == 1 {
		return fmt.Sprintf("reqid %d", reqids[0])
	}
	parts := make([]string, len(reqids))
	for i, id := range reqids {
		parts[i] = fmt.Sprintf("%d", id)
	}
	return "reqid { " + strings.Join(parts, ", ") + " }"
}

// ACMEHTTP01Prefix starts the filter's comment line naming each enabled HTTP-01 order's interfaces, which the engine
// opens the redirect on while the order's challenge runs.
const ACMEHTTP01Prefix = "# acme-http01 "

// setName turns an object ID, which already names its kind, into an nft identifier; nft allows no "-".
func setName(id string) string { return strings.ReplaceAll(id, "-", "_") }

// family is 4 or 6; 0 means a line that matches both.
type family int

// filter renders table inet andaru: fixed rules, the rules in order, and outbound NAT.
type filter struct {
	R        *renderer // exported: the renderer holds secret values, which internal/secretcheck keeps out of unexported fields
	sets     []string
	families map[string]map[family][]string // address ID -> family -> nft elements; a family it has no set for is absent
	lists    map[string]map[family]string   // pfBlockerNG's sets by what names them, as List.ID, and their family
	services map[string]service
	// reflection is set once any NAT entry reflects; it adds the internal sets and the hairpin masquerade.
	reflection bool
	// tagged: the chains mark policy-based IPsec packets, which belong to their connection's zone, not their interface's.
	tagged bool
	// policies are, by zone, the reqids of the policy-based IPsec connections in it.
	policies map[string][]int
	// unbound are the zones that hold nothing on this node but unbound segments.
	unbound map[string]bool
	// slots are the rules' slots by ID; counters and the maps' elements are the named counters they name.
	slots                 map[string]int
	counters              []string
	attempts, connections []string
}

// filterChains renders the packet filter, or reports why it cannot; without a management segment there is none.
func (r *renderer) filterChains() {
	d := r.d
	if !d.filtered() {
		if len(d.Rules) > 0 || d.NAT.Outbound.Mode == "automatic" || len(d.NAT.PortForwards)+len(d.NAT.OneToOne) > 0 {
			r.find("error", "MANAGEMENT_REQUIRED", "/management", msg.New(filterManagementRequiredRules))
		}
		if r.In.Lists != nil {
			r.find("error", "MANAGEMENT_REQUIRED", "/management", msg.New(filterManagementRequiredLists))
		}
		// A tunnel forwards, and only the packet filter keeps forwarding in its zone.
		if slices.ContainsFunc(d.VPN.WireGuard, func(w wireguardInterface) bool { return w.Enabled }) {
			r.find("error", "MANAGEMENT_REQUIRED", "/management", msg.New(filterManagementRequiredWireGuard))
		}
		if slices.ContainsFunc(d.VPN.IPsec, func(c ipsecConnection) bool { return c.Enabled }) {
			r.find("error", "MANAGEMENT_REQUIRED", "/management", msg.New(filterManagementRequiredIpsec))
		}
		if d.UPnP != nil && d.UPnP.Enabled {
			r.find("error", "MANAGEMENT_REQUIRED", "/management", msg.New(filterManagementRequiredUpnp))
		}
		if d.Metrics != nil && d.Metrics.Enabled {
			r.find("error", "MANAGEMENT_REQUIRED", "/management", msg.New(filterManagementRequiredMetrics))
		}
		if slices.ContainsFunc(d.VPN.OpenVPN, func(o openvpnInstance) bool { return o.Enabled }) {
			r.find("error", "MANAGEMENT_REQUIRED", "/management", msg.New(filterManagementRequiredOpenvpn))
		}
		return
	}
	if !r.In.Facts.NftTool {
		r.find("error", "TOOL_MISSING", "", msg.New(filterNftMissing))
	}
	for _, unit := range r.In.Facts.FilterUnits {
		r.find("error", "FOREIGN_FILTER", unit, msg.New(filterForeignFilter).With(map[string]any{"unit": unit}))
	}
	f := &filter{R: r, families: map[string]map[family][]string{}, services: map[string]service{}, slots: ruleSlotsOf(d.Rules)}
	for _, s := range d.Aliases.Ports {
		f.services[s.ID] = s
	}
	f.addresses()

	// Zones are sets of interface names, so an interface that appears later is matched too.
	zones := map[string][]string{}
	segmentZone := map[string]string{}
	uplinks := []string{}
	for _, s := range d.Segments {
		name, ok := r.name[s.Link]
		if !ok || !r.usable[s.Link] {
			continue
		}
		zones[s.Zone] = append(zones[s.Zone], name)
		segmentZone[name] = s.Zone
		l := d.Links[r.index[s.Link]]
		if s.Addressing.IPv4.Gateway != "" || s.Addressing.IPv4.Mode == IPv4DHCP ||
			s.Addressing.IPv6.Gateway != "" || s.Addressing.IPv6.Mode == IPv6DHCP6 || s.Addressing.IPv6.Mode == IPv6SLAAC ||
			l.Kind == LinkPPPoE {
			uplinks = append(uplinks, name)
		}
	}
	for _, w := range r.wireguards() {
		segmentZone[w.Ifname] = w.Zone
		zones[w.Zone] = append(zones[w.Zone], w.Ifname)
	}
	openvpns := r.openvpns()
	for _, o := range openvpns {
		segmentZone[o.Ifname] = o.Zone
		zones[o.Zone] = append(zones[o.Zone], o.Ifname)
		// A client used as an uplink is masqueraded like one.
		if o.Role == "client" && o.UplinkNAT {
			uplinks = append(uplinks, o.Ifname)
		}
	}
	ipsecConns, reqids := r.ipsecs()
	f.tagged = len(reqids) > 0
	f.policies = map[string][]int{}
	for _, c := range ipsecConns {
		if c.xfrm() {
			segmentZone[c.Ifname] = c.Zone
			zones[c.Zone] = append(zones[c.Zone], c.Ifname)
		} else if reqid, ok := reqids[c.ID]; ok {
			f.policies[c.Zone] = append(f.policies[c.Zone], reqid)
		}
	}
	hasAddonZones := false
	for i, a := range d.Addons {
		if !a.Enabled || r.In.Catalog == nil {
			continue
		}
		m, ok := r.In.Catalog.ByID(a.ID)
		if !ok || r.In.Catalog.PinUnavailable(a.ID) { // one without a manifest to run with has no part in the rules
			continue
		}
		for j, ifc := range a.Interfaces {
			if ifc.Zone == "" || !addon.ValidInterfaceName(ifc.Name) {
				continue
			}
			if !slices.ContainsFunc(m.Interfaces, func(spec addon.InterfaceSpec) bool { return spec.Name == ifc.Name }) {
				continue
			}
			if existingZone, conflict := segmentZone[ifc.Name]; conflict {
				if existingZone != ifc.Zone {
					r.find("error", "ADDON_INTERFACE_CONFLICT", fmt.Sprintf("/addons/%d/interfaces/%d/name", i, j), msg.New(addonsInterfaceZoneConflict).With(map[string]any{"name": ifc.Name}))
				}
				continue
			}
			segmentZone[ifc.Name] = ifc.Zone
			zones[ifc.Zone] = append(zones[ifc.Zone], ifc.Name)
			hasAddonZones = true
		}
	}
	f.unbound = map[string]bool{}
	for _, s := range d.Segments {
		if s.Link == "" && len(zones[s.Zone]) == 0 && len(f.policies[s.Zone]) == 0 {
			f.unbound[s.Zone] = true
		}
	}
	for _, z := range d.Zones {
		f.set(setName(z.ID), "ifname", "", quoted(zones[z.ID]), "")
	}
	f.set("uplinks", "ifname", "", quoted(uplinks), "")
	f.declareLists()
	place := ListsFirst
	if r.In.Lists != nil {
		place = r.In.Lists.Place
	}

	mgmt, mgmtZone := "", ""
	for _, s := range d.Segments {
		if s.ID == d.Management.Segment && r.usable[s.Link] {
			mgmt, mgmtZone = r.name[s.Link], s.Zone
		}
	}
	if mgmt == "" {
		r.find("error", "MANAGEMENT_REQUIRED", "/management/segment", msg.New(filterManagementUnavailable))
		return
	}
	allowed := map[family][]string{}
	for _, id := range d.Management.AllowedSources {
		if fams, ok := f.families[id]; ok {
			for _, fam := range []family{4, 6} {
				allowed[fam] = append(allowed[fam], fams[fam]...)
			}
		} else if fam, elem := parseAddrLiteral(id); fam != 0 {
			allowed[fam] = append(allowed[fam], elem)
		}
	}
	allPolicyReqids := slices.Sorted(maps.Values(reqids))
	var inputTags, forwardTags []string
	if f.tagged {
		in := "meta ipsec exists ipsec in " + formatReqidMatch(allPolicyReqids) + " meta mark set meta mark | " + ipsecPolicyInMark
		inputTags = []string{in}
		forwardTags = []string{in, "ipsec out " + formatReqidMatch(allPolicyReqids) + " meta mark set meta mark | " + ipsecPolicyOutMark}
	}
	input, inputChains := f.establishedLines("input", inputTags)
	input = append(input,
		"ct state invalid drop",
		"iif lo accept",
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept",
		"ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept",
		// Multicast listener discovery never leaves the link, and RFC 4890 says not to drop it.
		"ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept",
	)
	// Decrypted policy-based IPsec packets are tagged before anything matches an interface, management included: they
	// belong to their connection's zone, whichever interface they arrived on.
	inGuard := ""
	if f.tagged {
		input = append(input, inputTags...)
		inGuard = "meta mark & " + ipsecPolicyInMark + " == 0 "
	}
	// DHCP requests come from clients without an address yet, which no rule could name.
	for _, e := range d.DHCP {
		if name, _, ok := r.served(e.Segment); ok {
			input = append(input, fmt.Sprintf("iifname %q udp sport 68 udp dport 67 accept", name))
		}
	}
	for _, e := range d.DHCP6 {
		name, _, ok := r.served6(e.Segment)
		if !ok {
			name, _, _, ok = r.delegated6(e.Segment)
		}
		if ok {
			input = append(input, fmt.Sprintf("iifname %q ip6 saddr fe80::/10 udp sport 546 udp dport 547 accept", name))
		}
	}
	// Empty, the set matches nothing: the filter's loader fills it while every card of the management path is missing.
	// It comes first, as the management segment's allowed sources do not apply to it.
	sshPort, ssh := r.sshPort()
	portSet := func(ports ...int) string {
		if len(ports) == 1 {
			return strconv.Itoa(ports[0])
		}
		var s []string
		for _, p := range ports {
			s = append(s, strconv.Itoa(p))
		}
		return "{ " + strings.Join(s, ", ") + " }"
	}
	recovery := r.recoveryLine()
	if recovery != "" {
		f.set("recovery", "ifname", "", nil, "")
		recoveryPorts := []int{8443}
		if ssh {
			recoveryPorts = []int{sshPort, 8443}
		}
		input = append(input, inGuard+"iifname @recovery tcp dport "+portSet(recoveryPorts...)+" accept")
	}
	// The management segment answers by its interface, and so do the policy-based IPsec connections of its zone, by
	// their reqids.
	mgmtIn := []string{fmt.Sprintf("%siifname %q", inGuard, mgmt)}
	for _, reqid := range f.policies[mgmtZone] {
		mgmtIn = append(mgmtIn, fmt.Sprintf("meta ipsec exists ipsec in reqid %d", reqid))
	}
	// The web interface listens on management whenever it renders, and SSH while it is on: the anti-lockout rule.
	web := r.webAddresses()
	var managed []int
	if ssh {
		managed = append(managed, sshPort)
	}
	if len(web) > 0 {
		managed = append(managed, 8443)
	}
	ports := ""
	if len(managed) > 0 {
		ports = portSet(managed...)
	}
	for _, fam := range []family{4, 6} {
		if len(allowed[fam]) > 0 {
			set := fmt.Sprintf("mgmt_%d", fam)
			// The set is there for the allowed-sources drops below even when nothing here takes it.
			f.set(set, map[family]string{4: "ipv4_addr", 6: "ipv6_addr"}[fam], "interval", allowed[fam], "")
			for _, in := range mgmtIn {
				if ports == "" {
					break
				}
				input = append(input, fmt.Sprintf("%s %s saddr @%s tcp dport %s accept", in, ipKey(fam), set, ports))
			}
		}
	}
	// The management zones' interfaces answer as the management segment does. Their addresses are learnt at runtime:
	// the loader and the address sync fill mgmt_zone_4/6 with them, and andaru-web listens there (generation's
	// management zones), so the line names the interfaces, quoted for the loader to rename them as it renames the cards.
	zoneIfaces := []string{}
	for _, id := range d.Management.Zones {
		for _, in := range f.zoneMatches(id, "iifname") {
			if ports == "" {
				continue
			}
			for _, fam := range []family{4, 6} {
				if len(allowed[fam]) > 0 {
					input = append(input, fmt.Sprintf("%s %s saddr @mgmt_%d tcp dport %s accept", in, ipKey(fam), fam, ports))
				}
			}
			if len(d.Management.AllowedSources) == 0 {
				input = append(input, fmt.Sprintf("%s tcp dport %s accept", in, ports))
			}
		}
		for _, name := range zones[id] {
			if !slices.Contains(zoneIfaces, name) {
				zoneIfaces = append(zoneIfaces, name)
			}
		}
	}
	managementZones := ""
	if len(d.Management.Zones) > 0 && len(web) > 0 {
		f.set("mgmt_zone_4", "ipv4_addr", "", nil, "")
		f.set("mgmt_zone_6", "ipv6_addr", "", nil, "")
		raw, _ := json.Marshal(zoneIfaces) // strings only
		managementZones = "# management-zones " + string(raw) + "\n"
	}
	// Allowed sources narrow management for every rule: no later rule, such as one from the LAN to this firewall, opens
	// it to another host. Linux answers on any of its addresses from any interface, so this holds on every interface, for
	// SSH at any address. Both listen on the management addresses, or in recovery on a recovery segment's, which only
	// the recovery accept above opens. Without allowed sources, every host on the management
	// segment may manage, and a rule may open management to others.
	if len(d.Management.AllowedSources) > 0 {
		listeners := slices.Clone(web)
		if recovery != "" {
			for _, id := range d.Management.RecoverySegments {
				if s, ok := r.segmentByID(id); ok && r.usable[s.Link] {
					if a, err := netip.ParseAddr(staticAddress(s)); err == nil {
						listeners = append(listeners, a)
					}
				}
			}
		}
		for _, fam := range []family{4, 6} {
			outside := fmt.Sprintf("meta nfproto ipv%d", fam)
			if len(allowed[fam]) > 0 {
				outside = fmt.Sprintf("%s saddr != @mgmt_%d", ipKey(fam), fam)
			}
			if ssh {
				input = append(input, fmt.Sprintf("%s tcp dport %d drop", outside, sshPort))
			}
			var daddrs []string
			for _, a := range listeners {
				if familyOf(a) == fam {
					daddrs = append(daddrs, a.String())
				}
			}
			if len(daddrs) > 0 {
				input = append(input, fmt.Sprintf("%s %s daddr { %s } tcp dport 8443 drop", outside, ipKey(fam), strings.Join(daddrs, ", ")))
			}
			if managementZones != "" {
				input = append(input, fmt.Sprintf("%s %s daddr @mgmt_zone_%d tcp dport 8443 drop", outside, ipKey(fam), fam))
			}
		}
	} else if ports != "" {
		for _, in := range mgmtIn {
			input = append(input, fmt.Sprintf("%s tcp dport %s accept", in, ports))
		}
	}
	// Every line above decides before pfBlockerNG's lists do: no list, also not one with the administrator's own address,
	// takes management away.
	listsAt := len(input)
	inputLists := f.listRules(true, false, "")
	inputLists.permit = nil // an accept rule for a whole list would open every service of the firewall that the uplink reaches: an own rule that names a list opens one
	listsBefore, listsAfter := inputLists.placed(place)
	input = append(input, r.wireguardListeners()...)
	input = append(input, r.ipsecListeners()...)
	upnpInput, upnpForward, upnpMarkLine := r.upnpFilter(len(reqids) > 0)
	input = append(input, upnpInput...)
	metricsInput := r.metricsFilter()
	input = append(input, metricsInput...)
	input = append(input, r.openvpnListeners()...)
	// While an HTTP-01 challenge runs, the engine fills acme_http01_active with its segments' interfaces: port 80 to
	// the firewall there goes to andaru-outbound's responder. Empty, it redirects nothing.
	acmeLines, acmeHTTP01 := r.acmeHTTP01()
	var acmeRedirect []string
	if len(acmeLines) > 0 {
		f.set("acme_http01_active", "ifname", "", nil, "")
		acmeRedirect = []string{"iifname @acme_http01_active fib daddr . iif type local tcp dport 80 ct mark set ct mark | " + acmeMark + " redirect to :8480"}
		accept := "iifname @acme_http01_active ct mark & " + acmeMark + " == " + acmeMark + " tcp dport 8480 accept"
		if len(listsBefore) > 0 {
			// Ahead of the lists: it is open only while a challenge runs, whose servers a list of a country may hold.
			listsBefore = append([]string{accept}, listsBefore...)
		} else {
			input = append(input, accept)
		}
	}
	input = slices.Insert(input, listsAt, listsBefore...)
	prerouting, boundForward, boundInput := f.portForwards()
	prerouting = append(acmeRedirect, prerouting...)
	binat, postrouting := f.oneToOne()
	prerouting = append(prerouting, binat...)
	if f.reflection {
		names, prefixes, owners := r.internalSegments()
		var own []string
		for i, p := range prefixes {
			own = append(own, p.Addr().String())
			// Replies to a hairpin connection must come back through the firewall, not straight from the server.
			postrouting = append(postrouting, fmt.Sprintf("oifname %q ct status dnat ip saddr %s masquerade comment %q", owners[i], p.Masked(), "reflection"))
		}
		f.set("internal", "ifname", "", quoted(names), "")
		// A virtual address belongs to its service: reflection never takes it.
		v := f.virtual4()
		// A held block is a prefix, which only an interval set takes.
		flags := ""
		if slices.ContainsFunc(r.held4(), func(x netip.Prefix) bool { return !x.IsSingleIP() }) {
			flags = "interval"
		}
		f.set("internal_4", "ipv4_addr", flags, append(own, v...), "")
		if len(v) > 0 {
			f.set("virtual_4", "ipv4_addr", flags, v, "")
		}
	}
	// Last: only a connection no rule above translated may be miniupnpd's.
	prerouting = append(prerouting, upnpMarkLine...)
	// Tag decrypted policy-based IPsec packets before port-forward translation/acceptance and user rules so
	// interface-based uplink matches never apply to policy-based tunnels (the input chain tags them at its start).
	if len(allPolicyReqids) > 0 && len(prerouting) > 0 {
		inTag := "meta ipsec exists ipsec in " + formatReqidMatch(allPolicyReqids) + " meta mark set meta mark | " + ipsecPolicyInMark
		prerouting = append([]string{inTag}, prerouting...)
	}
	// A forward's own rule comes before the rules, so no later rule can shadow it.
	input = append(input, boundInput...)
	// The clamp comes first: conntrack counts a SYN-ACK as established, and the accept would skip it.
	established, forwardChains := f.establishedLines("forward", forwardTags)
	forward := slices.Concat(f.clampMSS(), established, []string{"ct state invalid drop"}, forwardTags)
	listsBefore, forwardListsAfter := f.listRules(true, true, "").placed(place)
	forward = append(forward, listsBefore...)
	forward = append(forward, boundForward...)
	forward = append(forward, upnpForward...)
	// One list, two chains: a rule to the firewall is an input rule, any other a forward rule. A packet meets
	// only one chain, so each chain keeps the list's order and nothing else of it matters.
	for _, rule := range d.Rules {
		if slices.Contains(rule.To.Zones, firewallZone) {
			input = append(input, f.rule(rule)...)
		} else {
			forward = append(forward, f.rule(rule)...)
		}
	}
	input = append(input, listsAfter...)
	forward = append(forward, forwardListsAfter...)

	// What the rules leave the default policy drops: it counts as a rule does, by its own ID.
	logged := d.Logs != nil && d.Logs.Firewall != nil && d.Logs.Firewall.DefaultPolicy
	input = append(input, f.policyDrop("input", policySlotInput, logged)...)
	forward = append(forward, f.policyDrop("forward", policySlotForward, logged)...)

	schedules := f.schedules()

	var body strings.Builder
	for _, s := range f.sets {
		body.WriteString("\t" + s + "\n")
	}
	for _, c := range f.counters {
		body.WriteString("\t" + c + "\n")
	}
	fmt.Fprintf(&body, "\tmap attempts { type mark : counter;%s }\n", setElements(f.attempts))
	fmt.Fprintf(&body, "\tmap connections { type mark : counter;%s }\n", setElements(f.connections))
	for _, fam := range []family{4, 6} {
		fmt.Fprintf(&body, "\tset attempted_%d { type %s . %[2]s . inet_proto . inet_service . inet_service; flags dynamic, timeout; timeout 2m; size 65536; }\n",
			fam, map[family]string{4: "ipv4_addr", 6: "ipv6_addr"}[fam])
	}
	chain := func(name, hook string, lines []string) {
		fmt.Fprintf(&body, "\tchain %s {\n", name)
		if hook != "" {
			body.WriteString("\t\t" + hook + "\n")
		}
		for _, l := range lines {
			body.WriteString("\t\t" + l + "\n")
		}
		body.WriteString("\t}\n")
	}
	// A refused connection attempt is retried with the same addresses and ports: it counts once while it is retried,
	// and until 2 minutes after its last try. Its key is the connection's original tuple, as conntrack keeps it:
	// before any translation, for ICMP the echo ID and the type, not the checksum a payload read would give, and for
	// a protocol conntrack knows no ports of (ESP, GRE) its addresses alone. It
	// counts before it is remembered, so a full set counts every retry rather than none.
	// shortcut: a reload empties the sets, so an attempt retried across one counts again; keep their elements
	// should reloads ever come often enough to matter.
	var attempt []string
	for _, fam := range []family{4, 6} {
		key := fmt.Sprintf("ct original %[1]s saddr . ct original %[1]s daddr . meta l4proto . ct original proto-src . ct original proto-dst", ipKey(fam))
		attempt = append(attempt,
			fmt.Sprintf("ct state new %s != @attempted_%d counter name meta mark & %s map @attempts", key, fam, ruleSlotMask),
			fmt.Sprintf("ct state new update @attempted_%d { %s }", fam, key))
	}
	chain("count_attempt", "", attempt)
	for _, b := range []struct{ name, verdict string }{{"block_drop", "drop"}, {"block_reject", "reject"}, {"block_reset", "reject with tcp reset"}} {
		chain(b.name, "", []string{"jump count_attempt", b.verdict})
	}
	for _, c := range slices.Concat(inputChains, forwardChains) {
		chain(c.name, c.hook, c.lines)
	}
	chain("input", "type filter hook input priority filter; policy drop;", input)
	chain("forward", "type filter hook forward priority filter; policy drop;", forward)
	// The firewall's own replies are traffic of the connections the input rules allowed.
	output := r.addonOutput()
	policyOut := ""
	if f.tagged {
		policyOut = "ipsec out " + formatReqidMatch(allPolicyReqids) + " meta mark set meta mark | " + ipsecPolicyOutMark
	}
	// The lists come after the add-ons' lines, which no list may open.
	chain("output", "type filter hook output priority filter; policy accept;", slices.Concat([]string{connectionCount}, output, f.listsOutput(policyOut)))
	if len(prerouting) > 0 {
		chain("prerouting", "type nat hook prerouting priority dstnat;", prerouting)
	}
	if d.NAT.Outbound.Mode == "automatic" {
		// fib saddr type != local keeps host-originated traffic out of the masquerade. It comes last, so a 1:1 snat wins.
		postrouting = append(postrouting, "fib saddr type != local oifname @uplinks meta nfproto ipv4 masquerade")
	}
	if len(postrouting) > 0 {
		// A policy-based IPsec connection's traffic leaves by an uplink, but its policy matched its own addresses.
		if len(allPolicyReqids) > 0 {
			postrouting = append([]string{"ipsec out " + formatReqidMatch(allPolicyReqids) + " accept"}, postrouting...)
		}
		chain("postrouting", "type nat hook postrouting priority srcnat;", postrouting)
	}
	// Created, deleted and defined in one file, which nft -f applies as one transaction.
	head := "table inet andaru {}\ndelete table inet andaru\ntable inet andaru {\n"
	sum := sha256.Sum256([]byte(head + body.String() + "}\n"))
	// Each card's name now and its MAC, so the filter can follow a card the kernel names differently at boot.
	var cards strings.Builder
	for _, l := range d.Links {
		cards.WriteString(r.card(l))
	}
	script := cards.String() + recovery + managementZones + acmeHTTP01 + schedules + head + "\tcomment \"sha256:" + hex.EncodeToString(sum[:]) + "\"\n" + body.String() + "}\n"
	nftSources := []string{"/rules", "/aliases", "/nat", "/management"}
	if hasAddonZones || len(output) > 0 {
		nftSources = append(nftSources, "/addons")
	}
	if schedules != "" {
		nftSources = append(nftSources, "/schedules", "/clock")
	}
	if len(acmeLines) > 0 {
		nftSources = append(nftSources, "/acme")
	}
	if len(r.wireguards()) > 0 || len(ipsecConns) > 0 || len(openvpns) > 0 {
		nftSources = append(nftSources, "/vpn")
	}
	if len(upnpForward) > 0 {
		nftSources = append(nftSources, "/upnp")
	}
	if r.In.Lists != nil {
		nftSources = append(nftSources, "/pfblockerng")
	}
	if len(metricsInput) > 0 {
		nftSources = append(nftSources, "/metrics")
		if len(r.d.Metrics.VirtualAddresses) > 0 {
			nftSources = append(nftSources, "/virtualAddresses")
		}
	}
	r.file(nftPath, "0644", script, nftSources)
}

// recoveryLine is the filter's recovery comment, "" without a recovery segment: the cards of the management path
// and, for each recovery segment realized now, its interface, its cards and the static
// address the web interface takes there. The names are quoted, so the loader renames them as it renames the cards.
func (r *renderer) recoveryLine() string {
	type recoverySegment struct {
		Interface string   `json:"interface"`
		Cards     []string `json:"cards"`
		Listen    string   `json:"listen,omitempty"`
	}
	var segments []recoverySegment
	var management []string
	if s, ok := r.segmentByID(r.d.Management.Segment); ok {
		management = r.cards(s.Link)
	}
	for _, id := range r.d.Management.RecoverySegments {
		if s, ok := r.segmentByID(id); ok && r.usable[s.Link] {
			segments = append(segments, recoverySegment{r.name[s.Link], r.cards(s.Link), staticAddress(s)})
		}
	}
	if len(segments) == 0 || len(management) == 0 {
		return ""
	}
	raw, err := json.Marshal(struct {
		Management []string          `json:"management"`
		Segments   []recoverySegment `json:"segments"`
	}{management, segments})
	if err != nil {
		panic(err) // strings only
	}
	return "# recovery " + string(raw) + "\n"
}

// cards are the rendered Ethernet cards a link stands on: itself, its parent's, or every member's. A VLAN or PPPoE
// link needs its one card; a bridge or bond needs any of its members'.
func (r *renderer) cards(id string) []string {
	i, ok := r.index[id]
	if !ok {
		return nil
	}
	l := r.d.Links[i]
	switch l.Kind {
	case LinkEthernet:
		if r.rendered[id] {
			return []string{r.name[id]}
		}
		return nil
	case LinkBridge, LinkBond:
		var out []string
		for _, m := range l.Members {
			out = append(out, r.cards(m)...)
		}
		return out
	}
	return r.cards(l.Parent)
}

// staticAddress is a segment's first static address, IPv4 first, without its prefix length; "" when it has none.
func staticAddress(s segment) string {
	for _, a := range [][]string{s.Addressing.IPv4.Addresses, s.Addressing.IPv6.Addresses} {
		for _, cidr := range a {
			// An IPv6 link-local address cannot be bound without its zone, nor named by a browser.
			if p, err := netip.ParsePrefix(cidr); err == nil && !(p.Addr().Is6() && p.Addr().IsLinkLocalUnicast()) {
				return p.Addr().String()
			}
		}
	}
	return ""
}

// clampMSS lowers the MSS of TCP handshakes through each PPPoE session to fit its MTU, both ways: many hosts
// behind a firewall never learn the smaller path MTU, as ICMP is dropped on the way.
func (f *filter) clampMSS() []string {
	var lines []string
	for _, l := range f.R.d.Links {
		if l.Kind != LinkPPPoE || !f.R.usable[l.ID] {
			continue
		}
		for _, side := range []string{"iifname", "oifname"} {
			for _, v := range []struct {
				proto    string
				overhead int // IP and TCP headers
			}{{"ipv4", 40}, {"ipv6", 60}} {
				mss := l.MTU - v.overhead
				lines = append(lines, fmt.Sprintf("%s %q meta nfproto %s tcp flags syn / syn,rst tcp option maxseg size > %d tcp option maxseg size set %d",
					side, f.R.name[l.ID], v.proto, mss, mss))
			}
		}
	}
	return lines
}

// card is the line that names l now and its MAC, by which the realizer finds a card the kernel names differently at
// boot; empty for a link that is no card.
func (r *renderer) card(l link) string {
	if l.Kind != LinkEthernet || !r.rendered[l.ID] {
		return ""
	}
	return "# interface " + r.name[l.ID] + " " + l.PermanentMac + "\n"
}

func quoted(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = fmt.Sprintf("%q", n)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// set declares a set; a comment, such as an alias's source, is kept in the kernel with it.
func (f *filter) set(name, typ, flags string, elements []string, comment string) {
	s := "set " + name + " { type " + typ + ";"
	if flags != "" {
		s += " flags " + flags + ";"
	}
	if flags == "interval" {
		// Overlapping elements, such as a host inside a network of the same group, are merged rather than refused.
		s += " auto-merge;"
	}
	if comment != "" {
		s += fmt.Sprintf(" comment %q;", comment)
	}
	f.sets = append(f.sets, s+setElements(elements)+" }")
}

// addresses renders each address object as one interval set per family it holds.
func (f *filter) addresses() {
	for _, a := range f.R.d.Aliases.Addresses {
		elements := f.R.aliasElements(a)
		comment := ""
		if source := a.source(); source != "" {
			// Filled after each load from the last list fetched from this source; one never fetched matches nothing.
			elements[4], elements[6] = []string{}, []string{}
			comment = "feed:" + source
		}
		f.families[a.ID] = elements
		for _, fam := range []family{4, 6} {
			if f.has(a.ID, fam) {
				f.set(setName(a.ID)+fmt.Sprintf("_%d", fam), map[family]string{4: "ipv4_addr", 6: "ipv6_addr"}[fam], "interval", elements[fam], comment)
			}
		}
	}
}

// aliasElements are the members of an address alias by family, each an address, a network or a range; none of one whose
// members are fetched or resolved.
func (r *renderer) aliasElements(a address) map[family][]string {
	single := func(a address) (family, string) {
		switch a.Kind {
		case "host":
			v, _ := netip.ParseAddr(a.Address)
			return familyOf(v), v.String()
		case "network":
			p, _ := netip.ParsePrefix(a.Prefix)
			return familyOf(p.Addr()), p.String()
		case "range":
			v, _ := netip.ParseAddr(a.First)
			return familyOf(v), a.First + "-" + a.Last
		}
		return 0, ""
	}
	elements := map[family][]string{}
	if a.Kind != "group" {
		if fam, e := single(a); fam != 0 {
			elements[fam] = append(elements[fam], e)
		}
		return elements
	}
	for _, m := range a.Members {
		if i := slices.IndexFunc(r.d.Aliases.Addresses, func(a address) bool { return a.ID == m }); i >= 0 {
			if fam, e := single(r.d.Aliases.Addresses[i]); fam != 0 {
				elements[fam] = append(elements[fam], e)
			}
		} else if fam, e := parseAddrLiteral(m); fam != 0 {
			elements[fam] = append(elements[fam], e)
		}
	}
	return elements
}

// has reports that an address object renders a set of this family.
func (f *filter) has(id string, fam family) bool {
	_, ok := f.families[id][fam]
	return ok
}

// addrExpr returns the nftables RHS for an address alias (@set) or inline address literal matching fam.
func (f *filter) addrExpr(ref string, fam family) (string, bool) {
	if f.has(ref, fam) {
		return fmt.Sprintf("@%s_%d", setName(ref), fam), true
	}
	if name := f.lists[ref][fam]; name != "" {
		return "@" + name, true
	}
	if lfam, elem := parseAddrLiteral(ref); lfam == fam {
		return elem, true
	}
	return "", false
}

// negatedAddrMatches renders negated matches for refs of fam on dir ("saddr" or "daddr").
// Multiple inline literals are grouped into one anonymous set so negated non-byte-aligned CIDRs
// stay well within the kernel's per-rule expression-byte limit (config.maxLeftOut).
// When failClosed is true (NAT), an unresolved ref emits @<id>_<fam> so nft refuses it loudly.
func (f *filter) negatedAddrMatches(refs []string, fam family, dir string, failClosed bool) []string {
	var parts, lits []string
	prefix := fmt.Sprintf("%s %s != ", ipKey(fam), dir)
	for _, ref := range refs {
		if f.has(ref, fam) {
			parts = append(parts, fmt.Sprintf("%s@%s_%d", prefix, setName(ref), fam))
		} else if lfam, elem := parseAddrLiteral(ref); lfam == fam {
			if !slices.Contains(lits, elem) {
				lits = append(lits, elem)
			}
		} else if failClosed {
			parts = append(parts, fmt.Sprintf("%s@%s_%d", prefix, setName(ref), fam))
		}
	}
	if len(lits) == 1 {
		parts = append(parts, prefix+lits[0])
	} else if len(lits) > 1 {
		parts = append(parts, prefix+"{ "+strings.Join(lits, ", ")+" }")
	}
	return parts
}

func (f *filter) resolveService(ref string) (service, bool) {
	if s, ok := f.services[ref]; ok {
		return s, true
	}
	return parsePortLiteralService(ref)
}

func parseAddrLiteral(s string) (family, string) {
	if s == "" {
		return 0, ""
	}
	if strings.Contains(s, "/") {
		p, e := netip.ParsePrefix(s)
		if e != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" || p != p.Masked() {
			return 0, ""
		}
		return familyOf(p.Addr()), p.String()
	}
	if lo, hi, isRange := strings.Cut(s, "-"); isRange {
		first, e1 := netip.ParseAddr(lo)
		last, e2 := netip.ParseAddr(hi)
		if e1 != nil || e2 != nil || first.Zone() != "" || last.Zone() != "" ||
			first.Is4In6() || last.Is4In6() || first.Is4() != last.Is4() || last.Less(first) {
			return 0, ""
		}
		return familyOf(first), first.String() + "-" + last.String()
	}
	a, e := netip.ParseAddr(s)
	if e != nil || a.Zone() != "" || a.Is4In6() {
		return 0, ""
	}
	return familyOf(a), a.String()
}

var renderICMPTypes = map[string][]string{
	"icmp":   {"echo-request", "echo-reply", "destination-unreachable", "time-exceeded", "parameter-problem", "timestamp-request", "timestamp-reply"},
	"icmpv6": {"echo-request", "echo-reply", "destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem"},
}

func parsePortLiteralService(s string) (service, bool) {
	if s == "icmp" || s == "icmpv6" {
		return service{Protocol: s}, true
	}
	proto, rest, ok := strings.Cut(s, "/")
	if !ok || rest == "" {
		return service{}, false
	}
	switch proto {
	case "tcp", "udp":
		parts := strings.Split(rest, ",")
		if len(parts) > 64 {
			return service{}, false
		}
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			a, b := spanOf(part)
			canonical := fmt.Sprintf("%d", a)
			if b != a {
				canonical = fmt.Sprintf("%d-%d", a, b)
			}
			want := part
			if a < 1 || b > 65535 || a > b || (want != canonical && want != fmt.Sprintf("%d-%d", a, b)) {
				return service{}, false
			}
			if !slices.Contains(out, canonical) {
				out = append(out, canonical)
			}
		}
		return service{Protocol: proto, Ports: out}, true
	case "icmp", "icmpv6":
		parts := strings.Split(rest, ",")
		if len(parts) > 32 {
			return service{}, false
		}
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			if !slices.Contains(renderICMPTypes[proto], part) {
				return service{}, false
			}
			if !slices.Contains(out, part) {
				out = append(out, part)
			}
		}
		return service{Protocol: proto, Types: out}, true
	default:
		return service{}, false
	}
}

func familyOf(a netip.Addr) family {
	if a.Is4() {
		return 4
	}
	return 6
}

func ipKey(f family) string {
	if f == 4 {
		return "ip"
	}
	return "ip6"
}

// match is a part of a line, which matches packets of one family, or of any (0).
type match struct {
	expr string
	fam  family
}

// side renders one side of a rule: a match for each of its zones and addresses. iface and dir are nft's words for it.
func (f *filter) side(s ruleSide, iface, dir string) []match {
	var addresses []match
	switch {
	case len(s.Addresses) == 0:
		addresses = []match{{}}
	case s.Not:
		for _, fam := range []family{4, 6} {
			none := f.negatedAddrMatches(s.Addresses, fam, dir, false)
			if len(none) == 0 {
				// Nothing of this family is left out, so all of it matches.
				none = []string{fmt.Sprintf("meta nfproto ipv%d", fam)}
			}
			addresses = append(addresses, match{strings.Join(none, " "), fam})
		}
	default:
		for _, ref := range s.Addresses {
			for _, fam := range []family{4, 6} {
				if expr, ok := f.addrExpr(ref, fam); ok {
					addresses = append(addresses, match{fmt.Sprintf("%s %s %s", ipKey(fam), dir, expr), fam})
				}
			}
		}
	}
	var zones []string
	unbound := 0
	for _, z := range s.Zones {
		if f.unbound[z] {
			unbound++
			continue
		}
		// The firewall is no interface: the input chain is what makes a rule one to it.
		if z != firewallZone {
			zones = append(zones, f.zoneMatches(z, iface)...)
		}
	}
	if unbound > 0 && unbound == len(s.Zones) {
		return nil // every zone it names is unbound here: it matches nothing on this node
	}
	if len(zones) == 0 {
		zones = []string{""}
	}
	var out []match
	for _, z := range zones {
		for _, a := range addresses {
			out = append(out, match{strings.TrimSpace(z + " " + a.expr), a.fam})
		}
	}
	return out
}

// servicesOf are the services a rule's ports name, the members of each group among them; one of no protocol, which matches
// anything, when it names none.
func (f *filter) servicesOf(ports []string) []service {
	if len(ports) == 0 {
		return []service{{}}
	}
	var services []service
	for _, id := range ports {
		s, ok := f.resolveService(id)
		if !ok {
			continue
		}
		if s.Protocol != "group" {
			services = append(services, s)
			continue
		}
		for _, m := range s.Members {
			if ms, ok := f.resolveService(m); ok {
				services = append(services, ms)
			}
		}
	}
	return services
}

// rule renders one rule as nft lines: one per zone, address alias and port alias of each side, and family.
// Within a side the zone and the address must both match, so they share a line; the zones are alternatives, and
// so are the addresses, unless the side says "not": then one line names them all.
func (f *filter) rule(r rule) []string {
	lines := f.ruleLines(r, "")
	if slot := f.slots[r.ID]; len(lines) > 0 && slot > 0 {
		if r.Action == "accept" {
			f.namedCounter("connections", slot, r.ID)
		} else {
			f.namedCounter("attempts", slot, r.ID)
		}
	}
	return lines
}

// ruleLines are the rule's lines. again is "" but for connections that are open already: it is then what ends a line that
// accepts, and what a line that refuses does first.
func (f *filter) ruleLines(r rule, again string) []string {
	if !r.Enabled {
		return nil
	}
	when := ""
	if r.Schedule != "" {
		when = "meta nfproto @" + setName(r.Schedule) // the last match: nft takes no tcp or udp dport after it
	}
	from, to := f.side(r.From, "iifname", "saddr"), f.side(r.To, "oifname", "daddr")
	services := f.servicesOf(r.Ports)
	var lines []string
	for _, a := range from {
		for _, b := range to {
			if a.fam != 0 && b.fam != 0 && a.fam != b.fam {
				continue
			}
			fam := max(a.fam, b.fam)
			for _, s := range services {
				expr, ok := serviceMatch(s, fam)
				if !ok {
					continue
				}
				// The counter's totals are kept by the rule's ID, its comment, across replacements of the table.
				parts := slices.DeleteFunc([]string{a.expr, b.expr, expr, when}, func(p string) bool { return p == "" })
				if r.Action == "accept" && again != "" {
					lines = append(lines, strings.Join(append(parts, again), " "))
					continue
				}
				parts = append(parts, "counter")
				if r.Log {
					parts = append(parts, logPacket(r.Action, r.ID))
				}
				mark := slotMark(f.slots[r.ID])
				if r.Action == "accept" {
					// The connection's mark names the rule, whose connections counter counts the rest of its traffic.
					parts = append(parts, "ct mark set ct mark & "+ruleSlotKeep+" | "+mark, "accept")
				} else {
					chain := "block_" + r.Action
					if r.Action == "reject" && s.Protocol == "tcp" {
						chain = "block_reset"
					}
					if again != "" {
						parts = append(parts, again)
					}
					parts = append(parts, "meta mark set meta mark & "+ruleSlotKeep+" | "+mark, "goto "+chain)
				}
				parts = append(parts, fmt.Sprintf("comment %q", r.ID))
				lines = append(lines, strings.Join(parts, " "))
			}
		}
	}
	return lines
}

// logPacket logs a packet, with what was done with it and the ID of what did it, to the netlink group that
// andaru-firewall-log reads (internal/firewalllog, Group). It logs no packet with another form of prefix.
func logPacket(action, id string) string {
	return fmt.Sprintf(`log prefix "andaru %s %s" group 1`, action, id)
}

// connectionCount counts a packet of a connection to the rule that allowed it, which its conntrack mark names; a
// connection no rule allowed has no counter in the map, and the line ends there.
var connectionCount = "ct state established,related counter name ct mark & " + ruleSlotMask + " map @connections"

// policyDrop is a chain's end: its last line counts what the default policy drops, as a block rule's line counts what it
// refuses. With logged, a line before it logs them. Anyone on the internet can fill that log, so it has a limit, which a
// rule's does not; the counter counts every packet.
func (f *filter) policyDrop(chain string, slot int, logged bool) []string {
	id := policyCounter + chain
	f.namedCounter("attempts", slot, id)
	var lines []string
	if logged {
		lines = []string{"limit rate 100/second burst 500 packets " + logPacket("drop", id)}
	}
	return append(lines, fmt.Sprintf("counter meta mark set meta mark & %s | %s goto block_drop comment %q", ruleSlotKeep, slotMark(slot), id))
}

// namedCounter declares the counter of kind, attempts or connections, of the rule in slot, and the map element that
// names it; its comment is the rule's ID, which its totals are kept by.
func (f *filter) namedCounter(kind string, slot int, id string) {
	name := fmt.Sprintf("%s_%d", kind, slot)
	f.counters = append(f.counters, fmt.Sprintf("counter %s { comment %q; }", name, id))
	element := fmt.Sprintf("%s : %q", slotMark(slot), name)
	if kind == "attempts" {
		f.attempts = append(f.attempts, element)
	} else {
		f.connections = append(f.connections, element)
	}
}

func slotMark(slot int) string { return fmt.Sprintf("0x%08x", slot<<16) }

// setElements declares a set's or map's elements, none for none.
func setElements(e []string) string {
	if len(e) == 0 {
		return ""
	}
	return " elements = { " + strings.Join(e, ", ") + " };"
}

// ruleSlotsOf gives each rule a slot from 1 to ruleSlots that stays with its ID while other rules come and go, so a
// connection opened before a reload is counted to its rule after it: its ID's hash, or the next free slot after it.
// shortcut: a rule whose hash another takes moves when that rule comes or goes, and its connections open across the
// reload count to the slot's new owner, whose Schedule then ends them, or to none, and then the end of no Schedule does; keep slots in state
// should that ever matter. Rules past ruleSlots, in the order of their IDs, have none: they count no attempts or connection traffic, though what they refuse still counts as blocked; widen the
// mask if anyone ever has that many.
func ruleSlotsOf(rules []rule) map[string]int {
	ids := make([]string, 0, len(rules))
	for _, r := range rules {
		ids = append(ids, r.ID)
	}
	slices.Sort(ids)
	slots, taken := map[string]int{}, map[int]bool{}
	for _, id := range slices.Compact(ids) {
		if len(taken) == ruleSlots {
			break
		}
		h := fnv.New32a()
		h.Write([]byte(id))
		slot := int(h.Sum32()%ruleSlots) + 1
		for taken[slot] {
			slot = slot%ruleSlots + 1
		}
		taken[slot], slots[id] = true, slot
	}
	return slots
}

// serviceMatch renders a service for a line of the given family; false when the service cannot match it.
func serviceMatch(s service, fam family) (string, bool) {
	switch s.Protocol {
	case "":
		return "", true
	case "tcp", "udp":
		return s.Protocol + " dport { " + strings.Join(s.Ports, ", ") + " }", true
	case "icmp", "icmpv6":
		if s.Protocol == "icmp" && fam == 6 || s.Protocol == "icmpv6" && fam == 4 {
			return "", false
		}
		if len(s.Types) == 0 {
			return "meta l4proto " + map[string]string{"icmp": "icmp", "icmpv6": "ipv6-icmp"}[s.Protocol], true
		}
		return s.Protocol + " type { " + strings.Join(s.Types, ", ") + " }", true
	}
	return "", false
}

// acmeHTTP01 is each enabled HTTP-01 order with the interfaces of its segments, as comment lines.
func (r *renderer) acmeHTTP01() ([]string, string) {
	var lines []string
	for _, o := range r.d.ACME.Orders {
		if !o.Enabled || o.Challenge.Type != "http-01" || o.Challenge.HTTP01 == nil {
			continue
		}
		var names []string
		for _, id := range o.Challenge.HTTP01.ListenSegments {
			for _, s := range r.d.Segments {
				if s.ID == id && r.usable[s.Link] {
					names = append(names, r.name[s.Link])
				}
			}
		}
		slices.Sort(names)
		lines = append(lines, ACMEHTTP01Prefix+o.ID+" "+strings.Join(slices.Compact(names), " "))
	}
	if len(lines) == 0 {
		return nil, ""
	}
	return lines, strings.Join(lines, "\n") + "\n"
}

// addonOutput keeps rootless add-ons, which share the host's network, away from the box's own services: a connection
// from an add-on's user, or any UID of its subordinate range (a program that switches users in the container), to
// the box's own addresses, loopback, broadcast or multicast (local or not: the box hears it too) is refused, except DNS,
// which an add-on resolves through the box, its own endpoints on loopback, and the ports its manifest declares. Unicast off the
// box, replies, and Unix sockets are untouched. Its inherited ports, which root opened, get inheritedOutput's rules,
// with no exceptions.
func (r *renderer) addonOutput() []string {
	var out []string
	inherited := map[string][]int{}
	for i, a := range r.d.Addons {
		if !a.Enabled || r.In.Catalog == nil {
			continue
		}
		m, ok := r.In.Catalog.ByID(a.ID)
		if !ok || m.SystemAccess != nil || r.In.Catalog.PinUnavailable(a.ID) {
			continue
		}
		units, _ := r.addonSocketUnits(i, a, m)
		for _, unit := range units {
			for _, s := range unit.sockets {
				inherited[s.protocol] = append(inherited[s.protocol], s.port)
			}
		}
		u, ok := r.In.Facts.AddonUsers[m.Slug]
		if !ok {
			continue // not realized: its render reports the missing user
		}
		match := fmt.Sprintf("meta skuid { %d, %d-%d } ct state new fib daddr type { local, broadcast, multicast }", u.UID, u.SubUID, u.SubUID+addon.SubIDCount-1)
		comment := fmt.Sprintf("comment %q", "addon "+m.Slug)
		out = append(out, match+" meta l4proto { tcp, udp } th dport 53 accept "+comment)
		declared, own := map[string][]int{}, map[string][]int{}
		for _, h := range m.Runtime.HostAccess {
			declared[h.Protocol] = append(declared[h.Protocol], h.Port)
		}
		for _, ep := range m.Endpoints {
			proto := "tcp"
			if ep.Protocol == "udp" {
				proto = "udp"
			}
			if port, ok := m.EndpointPort(ep.Name, a.Settings); ok {
				own[proto] = append(own[proto], port)
			}
		}
		for _, proto := range []string{"tcp", "udp"} {
			if list := portList(declared[proto]); list != "" {
				out = append(out, fmt.Sprintf("%s %s dport { %s } accept %s", match, proto, list, comment))
			}
			// Its own endpoints only on loopback: the add-on talks to itself there, never to the box on that port.
			if list := portList(own[proto]); list != "" {
				out = append(out,
					fmt.Sprintf("%s ip daddr 127.0.0.0/8 %s dport { %s } accept %s", match, proto, list, comment),
					fmt.Sprintf("%s ip6 daddr ::1 %s dport { %s } accept %s", match, proto, list, comment))
			}
		}
		out = append(out, match+" reject "+comment)
	}
	return append(out, inheritedOutput(inherited)...)
}

// portList is ports, sorted and without duplicates, as an nft set's elements; "" when there are none.
func portList(ports []int) string {
	slices.Sort(ports)
	var list []string
	for _, p := range slices.Compact(ports) {
		list = append(list, strconv.Itoa(p))
	}
	return strings.Join(list, ", ")
}
