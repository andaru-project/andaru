package render

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of UPnP findings.
const (
	upnpMiniupnpdMissing    msg.Key = "render.upnp.miniupnpdMissing"
	upnpNoPorts             msg.Key = "render.upnp.noPorts"
	upnpSegmentsUnavailable msg.Key = "render.upnp.segmentsUnavailable"
)

// UPnPConf is miniupnpd's configuration; andaru-upnp.service runs miniupnpd on it while it exists.
const UPnPConf = "/run/andaru-upnp/miniupnpd.conf"

// upnpMark is the conntrack bit on a new connection from the uplink that Andaru's NAT chain did not translate, so
// the forward chain knows a translation of it was miniupnpd's: every translation of Andaru's own is terminal. On the
// connection, not the packet: the NAT chain sees only a connection's first packet. acmeMark's bits are clear of it.
const upnpMark = "0x08000000"

// upnpHTTPPort is where the UPnP IGD answers SOAP: fixed, so the input rule can name it.
const upnpHTTPPort = 2869

// upnpSTUNHost is asked for the public address with externalStun. miniupnpd takes one server, which must support RFC 5780.
const upnpSTUNHost = "stun.nextcloud.com"

type upnpService struct {
	Enabled         bool     `json:"enabled"`
	ExternalSegment string   `json:"externalSegment"`
	ListenSegments  []string `json:"listenSegments"`
	UPnP            bool     `json:"upnp"`
	NATPMP          bool     `json:"natpmp"`
	SecureMode      *bool    `json:"secureMode"`
	ExternalAddress string   `json:"externalAddress"`
	ExternalSTUN    bool     `json:"externalStun"`
	DownloadKbps    int      `json:"downloadKbps"`
	UploadKbps      int      `json:"uploadKbps"`
	ACL             []struct {
		Action  string `json:"action"`
		Address string `json:"address"`
		Ports   string `json:"ports"`
	} `json:"acl"`
}

// upnpInterfaces are an enabled service's uplink and listen interfaces, or ok false when it renders nothing.
func (r *renderer) upnpInterfaces() (ext string, listen []string, ok bool) {
	u := r.d.UPnP
	if u == nil || !u.Enabled || !r.d.filtered() {
		return "", nil, false
	}
	s, found := r.segmentByID(u.ExternalSegment)
	if !found || !r.usable[s.Link] {
		return "", nil, false
	}
	ext = r.name[s.Link]
	for _, id := range u.ListenSegments {
		if s, found := r.segmentByID(id); found && r.usable[s.Link] {
			listen = append(listen, r.name[s.Link])
		}
	}
	slices.Sort(listen)
	listen = slices.Compact(listen)
	return ext, listen, len(listen) > 0
}

// upnpFilter is what the packet filter adds for the service: input from the listen interfaces, the forward accept
// of miniupnpd's translations, and the mark ending the NAT prerouting chain. miniupnpd's rules match no destination
// address, so only a connection to the firewall itself is marked: one to a host the firewall routes, on a mapped
// port, is never handed to a mapping. Nor is decrypted policy-based IPsec traffic, which keeps the uplink as iif:
// it is not marked, and miniupnpd's prerouting jump skips the ipsecPolicyInMark this chain tags it with first.
func (r *renderer) upnpFilter(policies bool) (input, forward, prerouting []string) {
	ext, listen, ok := r.upnpInterfaces()
	if !ok {
		return nil, nil, nil
	}
	set := "{ " + strings.Join(quoted(listen), ", ") + " }"
	if r.d.UPnP.UPnP {
		input = append(input, "iifname "+set+" udp dport 1900 accept", fmt.Sprintf("iifname %s tcp dport %d accept", set, upnpHTTPPort))
	}
	if r.d.UPnP.NATPMP {
		input = append(input, "iifname "+set+" udp dport 5351 accept")
	}
	forward = []string{fmt.Sprintf("iifname %q oifname %s ct mark & %s == %s ct status dnat accept comment \"upnp\"", ext, set, upnpMark, upnpMark)}
	guard := ""
	if policies {
		guard = "meta mark & " + ipsecPolicyInMark + " == 0 "
	}
	prerouting = []string{fmt.Sprintf("%siifname %q meta nfproto ipv4 fib daddr . iif type local ct mark set ct mark | %s comment \"upnp\"", guard, ext, upnpMark)}
	return input, forward, prerouting
}

// upnp renders miniupnpd.conf for an enabled service.
func (r *renderer) upnp() {
	u := r.d.UPnP
	if u == nil || !u.Enabled {
		return
	}
	ext, listen, ok := r.upnpInterfaces()
	if !ok {
		if r.d.filtered() {
			r.find("warning", "DEPENDENCY_UNAVAILABLE", "/upnp", msg.New(upnpSegmentsUnavailable))
		}
		return
	}
	if !r.In.Facts.MiniupnpdTool {
		r.find("error", "TOOL_MISSING", "/upnp", msg.New(upnpMiniupnpdMissing))
	}
	yes := map[bool]string{true: "yes", false: "no"}
	// A stable identity: clients remember the gateway's UUID.
	sum := sha256.Sum256([]byte("andaru-upnp:" + u.ExternalSegment))
	sum[6], sum[8] = sum[6]&0x0f|0x40, sum[8]&0x3f|0x80
	lines := []string{
		"# Rendered by Andaru from the upnp settings. andaru-upnp.service runs miniupnpd on this file.",
		"ext_ifname=" + ext,
	}
	for _, name := range listen {
		lines = append(lines, "listening_ip="+name)
	}
	// miniupnpd reads a listen interface's address once, as it starts: naming it here restarts it on a change, and
	// andaru realize upnp-ready, which reads these lines before enable_upnp=, holds the start until the interface has it.
	for _, id := range u.ListenSegments {
		if s, found := r.segmentByID(id); found && r.usable[s.Link] {
			lines = append(lines, fmt.Sprintf("# %s serves %s", r.name[s.Link], strings.Join(s.Addressing.IPv4.Addresses, " ")))
		}
	}
	lines = append(lines, "enable_upnp="+yes[u.UPnP])
	if u.UPnP {
		lines = append(lines, fmt.Sprintf("http_port=%d", upnpHTTPPort))
	}
	lines = append(lines,
		"enable_natpmp="+yes[u.NATPMP],
		"secure_mode="+yes[u.SecureMode == nil || *u.SecureMode],
		"ipv6_disable=yes",
		"system_uptime=yes",
		fmt.Sprintf("uuid=%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16]),
	)
	if u.DownloadKbps > 0 {
		lines = append(lines, fmt.Sprintf("bitrate_down=%d", u.DownloadKbps*1000))
	}
	if u.UploadKbps > 0 {
		lines = append(lines, fmt.Sprintf("bitrate_up=%d", u.UploadKbps*1000))
	}
	switch public := r.upnpPublicAddress(); {
	case u.ExternalAddress != "":
		lines = append(lines, "ext_ip="+u.ExternalAddress)
	case u.ExternalSTUN:
		// The server's replies from its other address and port never pass the input filter, or the router in front:
		// with "yes" miniupnpd would map nothing.
		lines = append(lines, "ext_perform_stun=allow-filtered", "ext_stun_host="+upnpSTUNHost, "ext_stun_port=3478")
	case public != "":
		// miniupnpd takes the interface's first address, which may be a private one beside it.
		lines = append(lines, "ext_ip="+public)
	}
	// The table andaru-upnp.service creates; Andaru's generations never touch it.
	lines = append(lines,
		"upnp_table_name=miniupnpd",
		"upnp_nat_table_name=miniupnpd",
		"upnp_forward_chain=forward",
		"upnp_nat_chain=prerouting_upnp",
		"upnp_nat_postrouting_chain=postrouting_upnp",
	)
	taken := r.upnpTaken()
	if slices.Contains(taken, "1-65535") {
		r.find("warning", "UPNP_NO_PORTS", "/upnp", msg.New(upnpNoPorts))
	}
	if len(taken) > 0 {
		// Andaru's NAT chain runs first and takes these anyway: miniupnpd refuses them rather than map a dead port.
		lines = append(lines, "# Ports a static port forward or the firewall itself takes on the uplink.")
		for _, span := range taken {
			lines = append(lines, "deny "+span+" 0.0.0.0/0 0-65535")
		}
	}
	for _, rule := range u.ACL {
		ext := "1024-65535"
		if rule.Action == "deny" {
			ext = "0-65535"
		}
		ports := rule.Ports
		if !strings.Contains(ports, "-") {
			ports += "-" + ports
		}
		lines = append(lines, rule.Action+" "+ext+" "+rule.Address+" "+ports)
	}
	lines = append(lines, "deny 0-65535 0.0.0.0/0 0-65535")
	r.file(UPnPConf, "0644", strings.Join(lines, "\n")+"\n", []string{"/upnp", "/nat", "/vpn", "/rules", "/aliases", "/segments"})
}

// upnpTaken are the external port spans on the uplink that something else takes: a static IPv4 port forward on its
// zone, a rule from its zone that opens a port on the firewall, a WireGuard listener or IPsec's NAT-T. miniupnpd's
// permissions name no protocol, so a TCP-only port is denied to UDP mappings too. Ordered by first port.
func (r *renderer) upnpTaken() []string {
	ext, _ := r.segmentByID(r.d.UPnP.ExternalSegment)
	type span struct{ first, last int }
	var spans []span
	for _, pf := range r.d.NAT.PortForwards {
		if pf.Enabled && pf.Family != "ipv6" && slices.Contains(pf.IngressZones, ext.Zone) {
			first, last := spanOf(pf.Ports)
			spans = append(spans, span{first, last})
		}
	}
	// A mapping's translation runs before the input chain, so it would take the port from the firewall's service.
	services := map[string]service{}
	for _, s := range r.d.Aliases.Ports {
		services[s.ID] = s
	}
	var portsOf func(ref string, depth int)
	portsOf = func(ref string, depth int) {
		s, ok := services[ref]
		if !ok {
			s, ok = parsePortLiteralService(ref)
		}
		if !ok || depth > 8 {
			return
		}
		for _, m := range s.Members {
			portsOf(m, depth+1)
		}
		if s.Protocol == "tcp" || s.Protocol == "udp" {
			for _, p := range s.Ports {
				for _, part := range strings.Split(p, ",") {
					first, last := spanOf(part)
					spans = append(spans, span{first, last})
				}
			}
		}
	}
	for _, rule := range r.d.Rules {
		// From any network means the uplink too, even with sources named: the rule matches on every interface.
		from := rule.From
		uplink := len(from.Zones) == 0 || slices.Contains(from.Zones, ext.Zone)
		if !rule.Enabled || rule.Action != "accept" || !slices.Contains(rule.To.Zones, firewallZone) || !uplink {
			continue
		}
		if len(rule.Ports) == 0 {
			spans = append(spans, span{1, 65535})
		}
		for _, ref := range rule.Ports {
			portsOf(ref, 0)
		}
	}
	for _, w := range r.wireguards() {
		spans = append(spans, span{w.ListenPort, w.ListenPort})
	}
	// An OpenVPN server listens on every address, whichever interfaces its input rule admits.
	for _, o := range r.openvpns() {
		if o.Role == "server" {
			spans = append(spans, span{o.Port, o.Port})
		}
	}
	if conns, _ := r.ipsecs(); slices.ContainsFunc(conns, func(c ipsecConnection) bool { return c.NATTraversal == nil || *c.NATTraversal }) {
		spans = append(spans, span{4500, 4500})
	}
	slices.SortFunc(spans, func(a, b span) int { return cmp.Or(a.first-b.first, a.last-b.last) })
	spans = slices.Compact(spans)
	out := make([]string, 0, len(spans))
	for _, s := range spans {
		text := fmt.Sprint(s.first)
		if s.last != s.first {
			text += fmt.Sprintf("-%d", s.last)
		}
		out = append(out, text)
	}
	return out
}

// upnpPublicAddress is the uplink's first static public IPv4 address that no 1:1 entry on its zone maps, if it holds
// one. A 1:1 entry's destination NAT runs ahead of miniupnpd's chain, so a mapping on its address never sees traffic.
func (r *renderer) upnpPublicAddress() string {
	ext, _ := r.segmentByID(r.d.UPnP.ExternalSegment)
	if ext.Addressing.IPv4.Mode != IPv4Static {
		return ""
	}
	mapped := func(a netip.Addr) bool {
		return slices.ContainsFunc(r.d.NAT.OneToOne, func(o oneToOne) bool {
			return o.Enabled && o.Zone == ext.Zone && prefixOf(o.External).Contains(a)
		})
	}
	for _, raw := range ext.Addressing.IPv4.Addresses {
		if p, err := netip.ParsePrefix(raw); err == nil && publicIPv4(p.Addr()) && !mapped(p.Addr()) {
			return p.Addr().String()
		}
	}
	return ""
}

// publicIPv4 is config's test: a global unicast IPv4 address, neither private nor reserved, that miniupnpd accepts.
func publicIPv4(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, reserved := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(reserved).Contains(a) {
			return false
		}
	}
	return true
}
