package traffic

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"

	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
)

// IP protocol numbers passed to fwsim.
const (
	ipProtoICMP   uint8 = 1
	ipProtoTCP    uint8 = 6
	ipProtoUDP    uint8 = 17
	ipProtoICMPv6 uint8 = 58
)

// Non-zero internal ICMP type codes for fwsim (which rejects 0).
// Standard IANA codes are used wherever non-zero; sentinels cover IPv4 echo-reply (0), unknown, and omitted.
const (
	icmpTypeUnknown     uint8 = 253
	icmpV4EchoReply     uint8 = 254
	icmpTypeUnspecified uint8 = 255
)

var icmpV4Types = map[string]uint8{
	"echo-reply":              icmpV4EchoReply,
	"destination-unreachable": 3,
	"echo-request":            8,
	"time-exceeded":           11,
	"parameter-problem":       12,
	"timestamp-request":       13,
	"timestamp-reply":         14,
}

var icmpV6Types = map[string]uint8{
	"destination-unreachable": 1,
	"packet-too-big":          2,
	"time-exceeded":           3,
	"parameter-problem":       4,
	"echo-request":            128,
	"echo-reply":              129,
	"mld-listener-query":      130,
	"mld-listener-report":     131,
	"mld-listener-done":       132,
	"nd-router-solicit":       133,
	"nd-router-advert":        134,
	"nd-neighbor-solicit":     135,
	"nd-neighbor-advert":      136,
	"mld2-listener-report":    143,
}

var (
	ndpTypeCodes = []uint8{133, 134, 135, 136}
	mldTypeCodes = []uint8{130, 131, 132, 143}
)

func icmpCode(proto Protocol, name string) uint8 {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return icmpTypeUnspecified
	}
	if proto == ProtoICMP {
		if c, ok := icmpV4Types[norm]; ok {
			return c
		}
		return icmpTypeUnknown
	}
	if c, ok := icmpV6Types[norm]; ok {
		return c
	}
	return icmpTypeUnknown
}

func protoNumber(p Protocol) uint8 {
	switch p {
	case ProtoTCP:
		return ipProtoTCP
	case ProtoUDP:
		return ipProtoUDP
	case ProtoICMP:
		return ipProtoICMP
	case ProtoICMPv6:
		return ipProtoICMPv6
	default:
		return 0
	}
}

func parsePlainAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "/%") {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a, true
}

func parsePrefix(raw string) (netip.Prefix, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n%") {
		return netip.Prefix{}, false
	}
	if !strings.Contains(s, "/") {
		a, ok := parsePlainAddr(s)
		if !ok {
			return netip.Prefix{}, false
		}
		bits := 32
		if a.Is6() {
			bits = 128
		}
		return netip.PrefixFrom(a, bits), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return netip.Prefix{}, false
	}
	return p, true
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func addrFamily(a netip.Addr) uint8 {
	if a.Is4() {
		return 4
	}
	return 6
}

func isLinkLocalIPv6(a netip.Addr) bool {
	return a.Is6() && a.IsLinkLocalUnicast()
}

func isLinkLocalMulticast(a netip.Addr) bool {
	if a.Is4() {
		b := a.As4()
		return b[0] == 224 && b[1] == 0 && b[2] == 0 // 224.0.0.0/24
	}
	b := a.As16()
	return b[0] == 0xff && b[1] == 0x02 // ff02::/16
}

func subnetBroadcast(p netip.Prefix) (netip.Addr, bool) {
	if !p.Addr().Is4() || p.Bits() > 30 {
		return netip.Addr{}, false
	}
	return lastAddr(p), true
}

func isBroadcastOrMulticast(a netip.Addr, prefixes []netip.Prefix) bool {
	if a.Is4() {
		if a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return true
		}
		if a.As4()[0]&0xf0 == 0xe0 { // 224.0.0.0/4
			return true
		}
		for _, p := range prefixes {
			if bcast, ok := subnetBroadcast(p); ok && a == bcast {
				return true
			}
		}
		return false
	}
	return a.As16()[0] == 0xff // ff00::/8
}

// parseDestination classifies Destination into an IP address or a domain/URL string.
func parseDestination(raw string) (kind TargetKind, addr netip.Addr, target string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", netip.Addr{}, "", false
	}
	if a, isAddr := parsePlainAddr(s); isAddr {
		return TargetAddress, a, a.String(), true
	}
	// Reject CIDR prefixes (e.g. 1.1.1.0/24) unless part of a URL with scheme.
	if host, rest, hasSlash := strings.Cut(s, "/"); hasSlash && !strings.Contains(host, "://") {
		if _, isAddr := parsePlainAddr(host); isAddr {
			if _, err := strconv.Atoi(rest); err == nil {
				return "", netip.Addr{}, "", false
			}
		}
	}
	// Extract host from URL or bare host[:port] to verify it looks like a valid domain or bracketed IP URL.
	host := s
	isURL := false
	if scheme, rest, found := strings.Cut(s, "://"); found && scheme != "" && !strings.ContainsAny(scheme, `/?#\`) {
		host, isURL = rest, true
	}
	if i := strings.IndexAny(host, `/?#\`); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if strings.HasPrefix(host, "[") {
		inside, after, found := strings.Cut(host[1:], "]")
		if !found || (after != "" && after[0] != ':') {
			return "", netip.Addr{}, "", false
		}
		if after != "" && strings.Trim(after[1:], "0123456789") != "" {
			return "", netip.Addr{}, "", false
		}
		if a, isAddr := parsePlainAddr(inside); isAddr {
			return TargetAddress, a, a.String(), true
		}
		return "", netip.Addr{}, "", false
	}
	if h, port, hasColon := strings.Cut(host, ":"); hasColon {
		if port == "" && !isURL {
			return "", netip.Addr{}, "", false
		}
		if port != "" && strings.Trim(port, "0123456789") != "" {
			return "", netip.Addr{}, "", false
		}
		host = h
	}
	bare := strings.TrimSuffix(host, ".")
	if a, isAddr := parsePlainAddr(bare); isAddr {
		return TargetAddress, a, a.String(), true
	}
	// Domain validation: non-empty labels, no trailing numeric TLD (catches mistyped IPv4 like 1.2.3.999).
	if bare == "" || len(bare) > 253 || strings.ContainsAny(bare, `<>[]%\/?#@:`) {
		return "", netip.Addr{}, "", false
	}
	labels := strings.Split(bare, ".")
	for _, lbl := range labels {
		if lbl == "" || len(lbl) > 63 {
			return "", netip.Addr{}, "", false
		}
	}
	last := strings.ToLower(labels[len(labels)-1])
	if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		return "", netip.Addr{}, "", false
	}
	return TargetDomain, netip.Addr{}, s, true
}

func validateRequest(req Request, d *declaration) (src netip.Addr, targetKind TargetKind, dst netip.Addr, target string, issues []ValidationIssue) {
	if req.Mode != "" && req.Mode != ModeSaved && req.Mode != ModeLive {
		issues = append(issues, ValidationIssue{Field: "mode", Code: "mode"})
	}
	hasSeg := false
	for _, seg := range d.Segments {
		if seg.ID == req.IngressSegmentID && req.IngressSegmentID != "" {
			hasSeg = true
			break
		}
	}
	if !hasSeg {
		issues = append(issues, ValidationIssue{Field: "ingressSegmentId", Code: "ingress"})
	}
	var srcOK bool
	src, srcOK = parsePlainAddr(req.SrcIP)
	if !srcOK {
		issues = append(issues, ValidationIssue{Field: "srcIp", Code: "srcIp"})
	}
	var dstOK bool
	targetKind, dst, target, dstOK = parseDestination(req.Destination)
	if !dstOK {
		issues = append(issues, ValidationIssue{Field: "destination", Code: "destination"})
	}
	if srcOK && dstOK && targetKind == TargetAddress && src.Is4() != dst.Is4() {
		issues = append(issues, ValidationIssue{Field: "destination", Code: "family", Params: map[string]any{"family": int(addrFamily(src))}})
	}
	switch req.Protocol {
	case ProtoTCP, ProtoUDP:
		if req.SrcPort != nil && (*req.SrcPort < 1 || *req.SrcPort > 65535) {
			issues = append(issues, ValidationIssue{Field: "srcPort", Code: "srcPort"})
		}
		if req.DstPort == nil || *req.DstPort < 1 || *req.DstPort > 65535 {
			issues = append(issues, ValidationIssue{Field: "dstPort", Code: "dstPort"})
		}
	case ProtoICMP:
		if (srcOK && !src.Is4()) || (dstOK && targetKind == TargetAddress && !dst.Is4()) {
			issues = append(issues, ValidationIssue{Field: "protocol", Code: "icmp"})
		}
	case ProtoICMPv6:
		if (srcOK && !src.Is6()) || (dstOK && targetKind == TargetAddress && !dst.Is6()) {
			issues = append(issues, ValidationIssue{Field: "protocol", Code: "icmpv6"})
		}
	default:
		issues = append(issues, ValidationIssue{Field: "protocol", Code: "protocol"})
	}
	return src, targetKind, dst, target, issues
}

func parsePortSpan(s string) (fwsim.Ports, bool) {
	loStr, hiStr, isRange := strings.Cut(strings.TrimSpace(s), "-")
	if !isRange {
		hiStr = loStr
	}
	lo, err1 := strconv.Atoi(loStr)
	hi, err2 := strconv.Atoi(hiStr)
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return fwsim.Ports{}, false
	}
	return fwsim.Ports{First: uint16(lo), Last: uint16(hi)}, true
}

func parseAddressLiteral(raw string) (fwsim.Addr, uint8, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fwsim.Addr{}, 0, false
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return fwsim.Addr{}, 0, false
		}
		m := p.Masked()
		return fwsim.Addr{First: m.Addr(), Last: lastAddr(m)}, addrFamily(m.Addr()), true
	}
	if lo, hi, isRange := strings.Cut(s, "-"); isRange {
		a, ok1 := parsePlainAddr(lo)
		b, ok2 := parsePlainAddr(hi)
		if !ok1 || !ok2 || a.Is4() != b.Is4() || b.Less(a) {
			return fwsim.Addr{}, 0, false
		}
		return fwsim.Addr{First: a, Last: b}, addrFamily(a), true
	}
	if a, ok := parsePlainAddr(s); ok {
		return fwsim.Addr{First: a, Last: a}, addrFamily(a), true
	}
	return fwsim.Addr{}, 0, false
}

func parsePortLiteral(raw string) (portAlias, bool) {
	s := strings.TrimSpace(raw)
	if s == "icmp" || s == "icmpv6" {
		return portAlias{Protocol: s}, true
	}
	proto, rest, ok := strings.Cut(s, "/")
	if !ok || rest == "" {
		return portAlias{}, false
	}
	switch proto {
	case "tcp", "udp":
		parts := strings.Split(rest, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if _, ok := parsePortSpan(p); !ok {
				return portAlias{}, false
			}
			out = append(out, strings.TrimSpace(p))
		}
		return portAlias{Protocol: proto, Ports: out}, true
	case "icmp", "icmpv6":
		parts := strings.Split(rest, ",")
		out := make([]string, 0, len(parts))
		for _, t := range parts {
			name := strings.ToLower(strings.TrimSpace(t))
			if name == "" {
				return portAlias{}, false
			}
			out = append(out, name)
		}
		return portAlias{Protocol: proto, Types: out}, true
	default:
		return portAlias{}, false
	}
}

func isLinkUsable(linkID string, linksByID map[string]savedLink, visited map[string]bool) bool {
	if visited[linkID] {
		return false
	}
	visited[linkID] = true
	l, ok := linksByID[linkID]
	if !ok || !l.Enabled {
		return false
	}
	if (l.Kind == "vlan" || l.Kind == "pppoe") && l.Parent != "" {
		return isLinkUsable(l.Parent, linksByID, visited)
	}
	return true
}

func isUplink(seg savedSegment, linksByID map[string]savedLink) bool {
	l := linksByID[seg.Link]
	return seg.Addressing.IPv4.Gateway != "" || seg.Addressing.IPv4.Mode == "dhcp" || l.Kind == "pppoe"
}

func isIPv4DefaultRoute(seg savedSegment, linksByID map[string]savedLink) bool {
	l := linksByID[seg.Link]
	if l.Kind == "pppoe" {
		return seg.Addressing.IPv4.Mode == "ppp"
	}
	return seg.Addressing.IPv4.Gateway != "" || seg.Addressing.IPv4.Mode == "dhcp"
}

func isIPv6Uplink(seg savedSegment) bool {
	return seg.Addressing.IPv6.Gateway != "" || seg.Addressing.IPv6.Mode == "slaac" || seg.Addressing.IPv6.Mode == "dhcp6"
}

func kernelNamesForLinks(links []savedLink) map[string]string {
	named := make([]render.NamedLink, len(links))
	for i, l := range links {
		named[i] = render.NamedLink{
			ID:           l.ID,
			Kind:         render.LinkKind(l.Kind),
			PermanentMAC: l.PermanentMac,
			Parent:       l.Parent,
			VLANID:       l.VLANID,
		}
	}
	return render.KernelNames(named)
}

var virtualKernelKind = map[string]string{
	"vlan":   "vlan",
	"bridge": "bridge",
	"bond":   "bond",
	"pppoe":  "ppp",
}

func findLiveLink(l *savedLink, derivedNames map[string]string, liveLinks []host.LinkStatus) *host.LinkStatus {
	if l == nil {
		return nil
	}
	if l.Kind == "ethernet" {
		if l.PermanentMac != "" {
			want := strings.ToLower(l.PermanentMac)
			var matches []*host.LinkStatus
			for i := range liveLinks {
				ll := &liveLinks[i]
				if ll.LinkType != "ether" || ll.Kind != "" {
					continue
				}
				mac := ll.PermanentAddress
				if mac == "" {
					mac = ll.LinkAddress
				}
				if strings.ToLower(mac) == want {
					matches = append(matches, ll)
				}
			}
			if len(matches) == 1 {
				return matches[0]
			}
			return nil
		}
		for i := range liveLinks {
			if liveLinks[i].Name == l.Name {
				return &liveLinks[i]
			}
		}
		return nil
	}
	derived := derivedNames[l.ID]
	if derived == "" {
		return nil
	}
	wantKind := virtualKernelKind[l.Kind]
	for i := range liveLinks {
		if liveLinks[i].Name == derived && (wantKind == "" || liveLinks[i].Kind == wantKind) {
			return &liveLinks[i]
		}
	}
	return nil
}

func formatEndpoint(a netip.Addr, port uint16) string {
	if port == 0 {
		return a.String()
	}
	if a.Is6() {
		return fmt.Sprintf("[%s]:%d", a.String(), port)
	}
	return fmt.Sprintf("%s:%d", a.String(), port)
}

func formatTuple(proto Protocol, src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16, icmpType string) string {
	base := fmt.Sprintf("%s %s → %s", strings.ToUpper(string(proto)), formatEndpoint(src, srcPort), formatEndpoint(dst, dstPort))
	if (proto == ProtoICMP || proto == ProtoICMPv6) && icmpType != "" {
		return fmt.Sprintf("%s (%s)", base, icmpType)
	}
	return base
}

// pfbSetSpec describes one firewall set produced by pfBlockerNG for the simulated configuration.
type pfbSetSpec struct {
	Table    string // e.g. pfB_Block_v4 or pfB_Deny_Aggregated_v4
	ID       string // list ID (ipl_...) or "combined:<class>"
	Name     string // list display name (or class for combined)
	Family   uint8  // 4 or 6
	Action   string // "deny", "permit", "match", "alias"
	Inbound  *pfblockerng.ListRule
	Outbound *pfblockerng.ListRule
}

// pfbSetsOf extracts the firewall sets that pfblockerng.Settings declares, in declaration order.
func pfbSetsOf(s *pfblockerng.Settings) []pfbSetSpec {
	if s == nil {
		return nil
	}
	var out []pfbSetSpec
	for i := range s.IPLists {
		l := &s.IPLists[i]
		if !l.HasSet() {
			continue
		}
		fam := uint8(4)
		if l.Family == "ipv6" {
			fam = 6
		}
		out = append(out, pfbSetSpec{
			Table:    l.Table(),
			ID:       l.ID,
			Name:     l.Name,
			Family:   fam,
			Action:   l.Action,
			Inbound:  l.Inbound,
			Outbound: l.Outbound,
		})
	}
	for _, class := range s.IPSettings.Combined {
		for _, fam := range []uint8{4, 6} {
			if table := pfblockerng.CombinedTable(class, int(fam)); table != "" {
				out = append(out, pfbSetSpec{
					Table:  table,
					ID:     "combined:" + class,
					Name:   class,
					Family: fam,
					Action: "alias",
				})
			}
		}
	}
	return out
}

// unchangedPfbTables returns the set of table names whose set-defining contents are identical
// between target and live settings (for ModeSaved; for ModeLive all tables in target are live).
func unchangedPfbTables(mode Mode, target, live *pfblockerng.Settings) map[string]bool {
	out := map[string]bool{}
	if target == nil {
		return out
	}
	if mode == ModeLive {
		for _, s := range pfbSetsOf(target) {
			out[s.Table] = true
		}
		return out
	}
	if live == nil {
		return out
	}
	// If global IP set-building settings, scripts, or exempt lists changed, we cannot assume
	// individual sets stayed unchanged between saved and live.
	if !sameGlobalPfbSettings(target.IPSettings, live.IPSettings) ||
		!sameScripts(target.Scripts, live.Scripts) ||
		!sameExemptLists(target, live) {
		return out
	}
	targetFeeds := indexFeeds(target.IPFeeds)
	liveFeeds := indexFeeds(live.IPFeeds)
	liveByTable := map[string]pfblockerng.IPList{}
	for _, l := range live.IPLists {
		if l.HasSet() {
			liveByTable[l.Table()] = l
		}
	}
	// Non-narrowed Deny lists deduplicate in order within each family, so a change to an earlier
	// non-narrowed Deny list invalidates later non-narrowed Deny lists of that family.
	denyDirty := map[string]bool{}
	for i := range target.IPLists {
		tl := &target.IPLists[i]
		if !tl.HasSet() {
			continue
		}
		table := tl.Table()
		ll, ok := liveByTable[table]
		same := ok && sameListContents(tl, &ll, targetFeeds, liveFeeds)
		isDedupDeny := tl.Action == "deny" && !listNarrowed(tl)
		if isDedupDeny {
			// Also verify live's preceding non-narrowed Deny list order matches.
			if !same || denyDirty[tl.Family] || !sameDenyPrefix(target.IPLists, live.IPLists, tl.Family, table) {
				denyDirty[tl.Family] = true
				continue
			}
		}
		if same {
			out[table] = true
		}
	}
	// Combined sets are unchanged only if the class is in both Combined lists and every enabled
	// list of that class+family is unchanged and present in both.
	for _, class := range target.IPSettings.Combined {
		if !slices.Contains(live.IPSettings.Combined, class) {
			continue
		}
		for _, famStr := range []string{"ipv4", "ipv6"} {
			fam := 4
			if famStr == "ipv6" {
				fam = 6
			}
			tTables := classTables(target.IPLists, class, famStr)
			lTables := classTables(live.IPLists, class, famStr)
			if !slices.Equal(tTables, lTables) {
				continue
			}
			allSame := true
			for _, tbl := range tTables {
				if !out[tbl] {
					allSame = false
					break
				}
			}
			if allSame {
				if tbl := pfblockerng.CombinedTable(class, fam); tbl != "" {
					out[tbl] = true
				}
			}
		}
	}
	return out
}

func sameGlobalPfbSettings(a, b *pfblockerng.IPSettings) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ReservedFilter == b.ReservedFilter &&
		a.CIDRLimitV4 == b.CIDRLimitV4 &&
		a.CIDRLimitV6 == b.CIDRLimitV6 &&
		a.Reputation.Max == b.Reputation.Max &&
		a.Reputation.MaxLimit == b.Reputation.MaxLimit &&
		a.Reputation.DMax == b.Reputation.DMax &&
		a.Reputation.DMaxLimit == b.Reputation.DMaxLimit &&
		a.Reputation.PMax == b.Reputation.PMax &&
		a.Reputation.PMaxLimit == b.Reputation.PMaxLimit &&
		slices.Equal(a.Reputation.ExcludedCountries, b.Reputation.ExcludedCountries)
}

func sameScripts(a, b []pfblockerng.Script) bool {
	if len(a) != len(b) {
		return false
	}
	byName := map[string]string{}
	for _, s := range a {
		byName[s.Name] = s.Content
	}
	for _, s := range b {
		if c, ok := byName[s.Name]; !ok || c != s.Content {
			return false
		}
	}
	return true
}

func sameExemptLists(a, b *pfblockerng.Settings) bool {
	aFeeds, bFeeds := indexFeeds(a.IPFeeds), indexFeeds(b.IPFeeds)
	var ae, be []pfblockerng.IPList
	for _, l := range a.IPLists {
		if l.Enabled && l.Action == "exempt" {
			ae = append(ae, l)
		}
	}
	for _, l := range b.IPLists {
		if l.Enabled && l.Action == "exempt" {
			be = append(be, l)
		}
	}
	if len(ae) != len(be) {
		return false
	}
	for i := range ae {
		if ae[i].Name != be[i].Name || ae[i].Family != be[i].Family || !sameListContents(&ae[i], &be[i], aFeeds, bFeeds) {
			return false
		}
	}
	return true
}

func indexFeeds(feeds []pfblockerng.Feed) map[string]pfblockerng.Feed {
	out := make(map[string]pfblockerng.Feed, len(feeds))
	for _, f := range feeds {
		out[f.ID] = f
	}
	return out
}

func listClass(l *pfblockerng.IPList) string {
	switch {
	case l.Action == "exempt":
		return "none"
	case l.Action != "alias":
		return l.Action
	case l.Contents == "":
		return "native"
	default:
		return l.Contents
	}
}

func listNarrowed(l *pfblockerng.IPList) bool {
	for _, r := range []*pfblockerng.ListRule{l.Inbound, l.Outbound} {
		if r != nil && (len(r.Zones)+len(r.Addresses)+len(r.Ports) > 0 || r.Not) {
			return true
		}
	}
	return false
}

func listCoreAction(l *pfblockerng.IPList) string {
	switch {
	case !l.Enabled:
		return "Disabled"
	case l.Action == "exempt":
		return "Exempt"
	case l.Action == "alias" || l.Action == "deny" && listNarrowed(l):
		return "Alias_" + listClass(l)
	case l.Inbound != nil && l.Outbound != nil:
		return l.Action + "_Both"
	case l.Inbound != nil:
		return l.Action + "_Inbound"
	default:
		return l.Action + "_Outbound"
	}
}

func enabledEntries(entries []pfblockerng.Entry) []pfblockerng.Entry {
	var out []pfblockerng.Entry
	for _, e := range entries {
		if e.Enabled {
			out = append(out, e)
		}
	}
	return out
}

func sameListContents(a, b *pfblockerng.IPList, aFeeds, bFeeds map[string]pfblockerng.Feed) bool {
	if a.Family != b.Family || listClass(a) != listClass(b) || listCoreAction(a) != listCoreAction(b) || a.CIDRLimit != b.CIDRLimit {
		return false
	}
	ae, be := enabledEntries(a.Entries), enabledEntries(b.Entries)
	if len(ae) != len(be) {
		return false
	}
	for i := range ae {
		if ae[i].Kind != be[i].Kind || ae[i].Ref != be[i].Ref {
			return false
		}
		if ae[i].Kind == "feed" {
			af, aok := aFeeds[ae[i].Ref]
			bf, bok := bFeeds[be[i].Ref]
			if !aok || !bok || !sameFeedContent(af, bf) {
				return false
			}
		}
	}
	return true
}

func sameFeedContent(a, b pfblockerng.Feed) bool {
	return a.Family == b.Family &&
		a.Kind == b.Kind &&
		a.CatalogFeed == b.CatalogFeed &&
		a.State == b.State &&
		a.Source == b.Source &&
		a.Format == b.Format &&
		a.Script == b.Script &&
		a.Text == b.Text &&
		a.Credential == b.Credential &&
		a.UserField == b.UserField &&
		a.PasswordField == b.PasswordField &&
		slices.Equal(a.Headers, b.Headers)
}

func sameDenyPrefix(target, live []pfblockerng.IPList, family, table string) bool {
	var tPre, lPre []string
	for i := range target {
		l := &target[i]
		if l.HasSet() && l.Family == family && l.Action == "deny" && !listNarrowed(l) {
			tPre = append(tPre, l.Table())
			if l.Table() == table {
				break
			}
		}
	}
	for i := range live {
		l := &live[i]
		if l.HasSet() && l.Family == family && l.Action == "deny" && !listNarrowed(l) {
			lPre = append(lPre, l.Table())
			if l.Table() == table {
				break
			}
		}
	}
	return slices.Equal(tPre, lPre)
}

func classTables(lists []pfblockerng.IPList, class, family string) []string {
	var out []string
	for i := range lists {
		l := &lists[i]
		if l.HasSet() && l.Family == family && listClass(l) == class {
			out = append(out, l.Table())
		}
	}
	slices.Sort(out)
	return out
}
