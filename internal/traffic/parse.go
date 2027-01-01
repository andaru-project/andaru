package traffic

import (
	"fmt"
	"net/netip"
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

func isValidICMPType(proto Protocol, name string) bool {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return true
	}
	if proto == ProtoICMP {
		_, ok := icmpV4Types[norm]
		return ok
	}
	_, ok := icmpV6Types[norm]
	return ok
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
		return netip.PrefixFrom(a, a.BitLen()), true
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

func parsePortNumber(s string) bool {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

// parseDestination classifies Destination into an IP address or a canonical domain name.
// Any URL scheme, userinfo, port, path, or query is stripped so credentials are never echoed or sent to Core.
func parseDestination(raw string) (kind TargetKind, addr netip.Addr, target string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return "", netip.Addr{}, "", false
	}
	if a, isAddr := parsePlainAddr(s); isAddr {
		return TargetAddress, a, a.String(), true
	}
	// Reject CIDR prefixes (e.g. 1.1.1.0/24) unless part of a URL with scheme.
	if hostPart, rest, hasSlash := strings.Cut(s, "/"); hasSlash && !strings.Contains(hostPart, "://") {
		if _, isAddr := parsePlainAddr(hostPart); isAddr {
			if _, err := strconv.Atoi(rest); err == nil {
				return "", netip.Addr{}, "", false
			}
		}
	}
	// Extract host from URL or bare host[:port] to verify it looks like a valid domain or bracketed IP URL.
	hostPart := s
	isURL := false
	if scheme, rest, found := strings.Cut(s, "://"); found && scheme != "" && !strings.ContainsAny(scheme, `/?#\`) {
		hostPart, isURL = rest, true
	}
	if i := strings.IndexAny(hostPart, `/?#\`); i >= 0 {
		hostPart = hostPart[:i]
	}
	if i := strings.LastIndex(hostPart, "@"); i >= 0 {
		hostPart = hostPart[i+1:]
	}
	if strings.HasPrefix(hostPart, "[") {
		inside, after, found := strings.Cut(hostPart[1:], "]")
		if !found || (after != "" && after[0] != ':') {
			return "", netip.Addr{}, "", false
		}
		if after != "" && !parsePortNumber(after[1:]) {
			return "", netip.Addr{}, "", false
		}
		if a, isAddr := parsePlainAddr(inside); isAddr {
			return TargetAddress, a, a.String(), true
		}
		return "", netip.Addr{}, "", false
	}
	if h, port, hasColon := strings.Cut(hostPart, ":"); hasColon {
		if port == "" && !isURL {
			return "", netip.Addr{}, "", false
		}
		if port != "" && !parsePortNumber(port) {
			return "", netip.Addr{}, "", false
		}
		hostPart = h
	}
	bare := strings.TrimSuffix(hostPart, ".")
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
	return TargetDomain, netip.Addr{}, bare, true
}

func validateRequest(req Request, d *declaration) (src netip.Addr, targetKind TargetKind, dst netip.Addr, target string, issues []ValidationIssue) {
	if req.Mode != "" && req.Mode != ModeSaved && req.Mode != ModeLive {
		issues = append(issues, ValidationIssue{Field: "mode", Code: ValidationMode})
	}
	hasSeg := false
	for _, seg := range d.Segments {
		if seg.ID == req.IngressSegmentID && req.IngressSegmentID != "" {
			hasSeg = true
			break
		}
	}
	if !hasSeg {
		issues = append(issues, ValidationIssue{Field: "ingressSegmentId", Code: ValidationIngress})
	}
	var srcOK bool
	src, srcOK = parsePlainAddr(req.SrcIP)
	if !srcOK {
		issues = append(issues, ValidationIssue{Field: "srcIp", Code: ValidationSrcIP})
	}
	var dstOK bool
	targetKind, dst, target, dstOK = parseDestination(req.Destination)
	if !dstOK {
		issues = append(issues, ValidationIssue{Field: "destination", Code: ValidationDestination})
	}
	if srcOK && dstOK && targetKind == TargetAddress && src.Is4() != dst.Is4() {
		issues = append(issues, ValidationIssue{Field: "destination", Code: ValidationFamily, Params: map[string]any{"family": int(addrFamily(src))}})
	}
	switch req.Protocol {
	case ProtoTCP, ProtoUDP:
		if req.SrcPort != nil && (*req.SrcPort < 1 || *req.SrcPort > 65535) {
			issues = append(issues, ValidationIssue{Field: "srcPort", Code: ValidationSrcPort})
		}
		if req.DstPort == nil || *req.DstPort < 1 || *req.DstPort > 65535 {
			issues = append(issues, ValidationIssue{Field: "dstPort", Code: ValidationDstPort})
		}
	case ProtoICMP:
		if (srcOK && !src.Is4()) || (dstOK && targetKind == TargetAddress && !dst.Is4()) {
			issues = append(issues, ValidationIssue{Field: "protocol", Code: ValidationICMP})
		}
		if !isValidICMPType(ProtoICMP, req.ICMPType) {
			issues = append(issues, ValidationIssue{Field: "icmpType", Code: ValidationICMPType})
		}
	case ProtoICMPv6:
		if (srcOK && !src.Is6()) || (dstOK && targetKind == TargetAddress && !dst.Is6()) {
			issues = append(issues, ValidationIssue{Field: "protocol", Code: ValidationICMPv6})
		}
		if !isValidICMPType(ProtoICMPv6, req.ICMPType) {
			issues = append(issues, ValidationIssue{Field: "icmpType", Code: ValidationICMPType})
		}
	default:
		issues = append(issues, ValidationIssue{Field: "protocol", Code: ValidationProtocol})
	}
	return src, targetKind, dst, target, issues
}

func parsePortSpan(s string) (fwsim.Ports, bool) {
	loStr, hiStr, isRange := strings.Cut(strings.TrimSpace(s), "-")
	if !isRange {
		hiStr = loStr
	}
	lo, err1 := strconv.ParseUint(loStr, 10, 16)
	hi, err2 := strconv.ParseUint(hiStr, 10, 16)
	if err1 != nil || err2 != nil || lo < 1 || hi < 1 || lo > hi {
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
	if (l.Kind == render.LinkVLAN || l.Kind == render.LinkPPPoE) && l.Parent != "" {
		return isLinkUsable(l.Parent, linksByID, visited)
	}
	return true
}

func isUplink(seg savedSegment, linksByID map[string]savedLink) bool {
	l := linksByID[seg.Link]
	return seg.Addressing.IPv4.Gateway != "" || seg.Addressing.IPv4.Mode == render.IPv4DHCP || l.Kind == render.LinkPPPoE
}

func isIPv4DefaultRoute(seg savedSegment, linksByID map[string]savedLink) bool {
	l := linksByID[seg.Link]
	if l.Kind == render.LinkPPPoE {
		return seg.Addressing.IPv4.Mode == render.IPv4PPP
	}
	return seg.Addressing.IPv4.Gateway != "" || seg.Addressing.IPv4.Mode == render.IPv4DHCP
}

func isIPv6Uplink(seg savedSegment) bool {
	return seg.Addressing.IPv6.Gateway != "" || seg.Addressing.IPv6.Mode == render.IPv6SLAAC || seg.Addressing.IPv6.Mode == render.IPv6DHCP6
}

func kernelNamesForLinks(links []savedLink) map[string]string {
	named := make([]render.NamedLink, len(links))
	for i, l := range links {
		named[i] = render.NamedLink{
			ID:           l.ID,
			Kind:         l.Kind,
			PermanentMAC: l.PermanentMac,
			Parent:       l.Parent,
			VLANID:       l.VLANID,
		}
	}
	return render.KernelNames(named)
}

var virtualKernelKind = map[render.LinkKind]string{
	render.LinkVLAN:   "vlan",
	render.LinkBridge: "bridge",
	render.LinkBond:   "bond",
	render.LinkPPPoE:  "ppp",
}

func findLiveLink(l *savedLink, derivedNames map[string]string, liveLinks []host.LinkStatus) *host.LinkStatus {
	if l == nil {
		return nil
	}
	if l.Kind == render.LinkEthernet {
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
	ID       string // list ID (ipl_...), pfblockerng.CrowdSecID or "combined:<class>"
	Name     string // list display name (or class for combined)
	Family   uint8  // 4 or 6
	Action   render.ListAction
	Inbound  *pfblockerng.ListRule
	Outbound *pfblockerng.ListRule
}

// pfbSetsOf extracts the firewall sets that pfblockerng.Settings declares, CrowdSec's first, then in declaration order.
func pfbSetsOf(s *pfblockerng.Settings) []pfbSetSpec {
	if s == nil {
		return nil
	}
	var out []pfbSetSpec
	// CrowdSec's two sets are blocked in both directions ahead of the Deny groups, as render.ListsOf has them.
	if s.CrowdSec() {
		for _, fam := range []uint8{4, 6} {
			out = append(out, pfbSetSpec{
				Table:    pfblockerng.CrowdSecTable(int(fam)),
				ID:       pfblockerng.CrowdSecID,
				Name:     "CrowdSec",
				Family:   fam,
				Action:   render.ListDeny,
				Inbound:  &pfblockerng.ListRule{},
				Outbound: &pfblockerng.ListRule{},
			})
		}
	}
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
			Action:   render.ListAction(l.Action),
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
					Action: render.ListAlias,
				})
			}
		}
	}
	return out
}
