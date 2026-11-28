package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// upnpService is the UPnP IGD and NAT-PMP/PCP service: clients on the listen segments open their own IPv4 port
// forwards on the external uplink, within the ACL.
type upnpService struct {
	Enabled         bool      `json:"enabled"`
	ExternalSegment string    `json:"externalSegment"`
	ListenSegments  []string  `json:"listenSegments"`
	UPnP            bool      `json:"upnp"`
	NATPMP          bool      `json:"natpmp"`
	SecureMode      *bool     `json:"secureMode,omitempty"`
	ExternalAddress string    `json:"externalAddress,omitempty"`
	STUN            *upnpSTUN `json:"stun,omitempty"`
	DownloadKbps    int       `json:"downloadKbps,omitzero"`
	UploadKbps      int       `json:"uploadKbps,omitzero"`
	// ACL is miniupnpd's permission list: first match wins, and anything unmatched is denied.
	ACL []upnpRule `json:"acl,omitempty"`
}

// upnpSTUN is the STUN server that learns the uplink's public address when the uplink is behind another NAT.
type upnpSTUN struct {
	Host string `json:"host"`
	Port int    `json:"port,omitzero"`
}

// upnpRule allows or denies mappings to the internal addresses in Address and the internal ports in Ports.
type upnpRule struct {
	Action      string `json:"action"`
	Address     string `json:"address"`
	Ports       string `json:"ports"`
	Description string `json:"description,omitempty"`
}

// ipv4Uplink says whether a segment reaches out over IPv4: a static gateway, DHCPv4 or a PPPoE link that takes IPv4.
func ipv4Uplink(d *declaration, s segment) bool {
	i := slices.IndexFunc(d.Links, func(l link) bool { return l.ID == s.Link })
	return s.Addressing.IPv4.Gateway != "" || s.Addressing.IPv4.Mode == "dhcp" || i >= 0 && d.Links[i].Kind == "pppoe" && s.Addressing.IPv4.Mode != "none"
}

// anyUplink is renderer.uplink's IPv4 test plus an IPv6 uplink: a segment that reaches out in either family.
func anyUplink(d *declaration, s segment) bool {
	v6 := s.Addressing.IPv6
	return ipv4Uplink(d, s) || v6.Gateway != "" || v6.Mode == "dhcp6" || v6.Mode == "slaac"
}

// validateUPnP refuses a UPnP service that cannot work: miniupnpd would refuse it or never map a port. A disabled
// service renders nothing, so it keeps only its references and its own syntax, and never blocks other saves.
func validateUPnP(d *declaration) []FieldError {
	var out []FieldError
	bad := func(path, msg string) {
		if len(out) < 100 {
			out = append(out, FieldError{path, msg})
		}
	}
	u := d.UPnP
	if u == nil {
		return nil
	}
	segmentByID := func(id string) (segment, bool) {
		i := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == id })
		if i < 0 {
			return segment{}, false
		}
		return d.Segments[i], true
	}
	ext, extOK := segmentByID(u.ExternalSegment)
	switch {
	case !extOK:
		bad("/upnp/externalSegment", "Expected an existing segment.")
	case !u.Enabled:
	case !ipv4Uplink(d, ext):
		bad("/upnp/externalSegment", "Expected an IPv4 uplink: a segment with an IPv4 gateway, DHCPv4 or a PPPoE link.")
	case u.ExternalAddress == "" && u.STUN == nil:
		// miniupnpd turns port mapping off on a private external address; a dynamic one is only known at runtime.
		if own := ownAddresses(d, ext.ID); len(own) > 0 && !slices.ContainsFunc(own, func(p netip.Prefix) bool { return publicIPv4(p.Addr()) }) {
			bad("/upnp/externalSegment", "This uplink's address is private, on which miniupnpd maps no port. Set the public address it is reached on, or a STUN server.")
		}
	}
	var listen []netip.Prefix
	for j, id := range u.ListenSegments {
		p := fmt.Sprintf("/upnp/listenSegments/%d", j)
		s, ok := segmentByID(id)
		own := ownAddresses(d, id)
		switch {
		case slices.Contains(u.ListenSegments[:j], id):
			bad(p, "This segment is listed twice.")
		case !ok:
			bad(p, "Expected an existing segment.")
		case !u.Enabled:
		case id == u.ExternalSegment:
			bad(p, "The external segment cannot also listen: clients ask from the LAN side.")
		case anyUplink(d, s):
			bad(p, "An uplink cannot listen: UPnP and NAT-PMP answer the LAN side only.")
		case len(own) == 0:
			bad(p, "Expected a segment with a static IPv4 address, which miniupnpd listens on.")
		default:
			for _, a := range own {
				listen = append(listen, a.Masked())
			}
		}
	}
	if u.ExternalAddress != "" {
		if a, err := netip.ParseAddr(u.ExternalAddress); err != nil || !publicIPv4(a) {
			bad("/upnp/externalAddress", "Expected a public IPv4 address: miniupnpd maps no port on a private one.")
		}
		if u.STUN != nil {
			bad("/upnp/stun", "Set either the external address or a STUN server, not both.")
		}
	}
	if u.STUN != nil {
		host := strings.ToLower(u.STUN.Host)
		if a, err := netip.ParseAddr(host); err == nil && !a.Is4() || err != nil && !searchDomain.MatchString(host) {
			bad("/upnp/stun/host", "Expected a host name or an IPv4 address.")
		}
	}
	allows := false
	for j, r := range u.ACL {
		p := fmt.Sprintf("/upnp/acl/%d", j)
		prefix, err := netip.ParsePrefix(r.Address)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
			bad(p+"/address", "Expected an IPv4 network in CIDR notation, such as 192.168.1.0/24.")
		} else if r.Action == "allow" && slices.ContainsFunc(listen, prefix.Overlaps) {
			allows = true
		}
		if _, _, ok := portSpan(r.Ports); !ok {
			bad(p+"/ports", "Expected a port or a range, such as 1024-65535.")
		}
		if invalidText(r.Description, true) {
			bad(p+"/description", "Control or format characters are not allowed.")
		}
	}
	if !u.Enabled {
		return out
	}
	if len(u.ListenSegments) == 0 {
		bad("/upnp/listenSegments", "Name at least one LAN segment to listen on.")
	}
	if !u.UPnP && !u.NATPMP {
		bad("/upnp/upnp", "Turn on UPnP IGD, NAT-PMP/PCP or both.")
	}
	if !allows && len(listen) > 0 {
		bad("/upnp/acl", "Add an allow rule for a network on a listen segment: anything the ACL does not allow is denied.")
	}
	return out
}

// publicIPv4 says whether a is a global unicast IPv4 address that miniupnpd accepts as external.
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

// canonicalizeUPnP fills the defaults (secure mode on, STUN port 3478) and orders the listen segments by ID.
func canonicalizeUPnP(u *upnpService) {
	if u.SecureMode == nil {
		secure := true
		u.SecureMode = &secure
	}
	slices.Sort(u.ListenSegments)
	if u.STUN != nil {
		u.STUN.Host = strings.ToLower(u.STUN.Host)
		if u.STUN.Port == 0 {
			u.STUN.Port = 3478
		}
	}
}
