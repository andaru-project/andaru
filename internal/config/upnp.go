package config

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of UPnP.
const (
	upnpAclAddressInvalid       msg.Key = "config.upnp.aclAddressInvalid"
	upnpAclAllowRequired        msg.Key = "config.upnp.aclAllowRequired"
	upnpAclPortsInvalid         msg.Key = "config.upnp.aclPortsInvalid"
	upnpExternalAddressOneToOne msg.Key = "config.upnp.externalAddressOneToOne"
	upnpExternalAddressPrivate  msg.Key = "config.upnp.externalAddressPrivate"
	upnpExternalAddressTwice    msg.Key = "config.upnp.externalAddressTwice"
	upnpExternalOneToOne        msg.Key = "config.upnp.externalOneToOne"
	upnpExternalNotUplink       msg.Key = "config.upnp.externalNotUplink"
	upnpExternalPrivate         msg.Key = "config.upnp.externalPrivate"
	upnpListenExternal          msg.Key = "config.upnp.listenExternal"
	upnpListenNotStatic         msg.Key = "config.upnp.listenNotStatic"
	upnpListenOneNetwork        msg.Key = "config.upnp.listenOneNetwork"
	upnpListenPublic            msg.Key = "config.upnp.listenPublic"
	upnpListenRequired          msg.Key = "config.upnp.listenRequired"
	upnpListenUplink            msg.Key = "config.upnp.listenUplink"
	upnpProtocolRequired        msg.Key = "config.upnp.protocolRequired"
)

// upnpService is the UPnP IGD and NAT-PMP/PCP service: clients on the listen segments open their own IPv4 port
// forwards on the external uplink, within the ACL.
type upnpService struct {
	Enabled         bool     `json:"enabled"`
	ExternalSegment string   `json:"externalSegment"`
	ListenSegments  []string `json:"listenSegments"`
	UPnP            bool     `json:"upnp"`
	NATPMP          bool     `json:"natpmp"`
	SecureMode      *bool    `json:"secureMode,omitempty"`
	ExternalAddress string   `json:"externalAddress,omitempty"`
	// ExternalSTUN has miniupnpd ask a STUN server for the public address.
	ExternalSTUN bool `json:"externalStun,omitempty"`
	DownloadKbps int  `json:"downloadKbps,omitzero"`
	UploadKbps   int  `json:"uploadKbps,omitzero"`
	// ACL is miniupnpd's permission list: first match wins, and anything unmatched is denied.
	ACL []upnpRule `json:"acl,omitempty"`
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
	return s.Addressing.IPv4.Gateway != "" || s.Addressing.IPv4.Mode == render.IPv4DHCP || i >= 0 && d.Links[i].Kind == render.LinkPPPoE && s.Addressing.IPv4.Mode != render.IPv4None
}

// anyUplink is ipv4Uplink plus an IPv6 uplink: a segment that reaches out in either family.
func anyUplink(d *declaration, s segment) bool {
	v6 := s.Addressing.IPv6
	return ipv4Uplink(d, s) || v6.Gateway != "" || v6.Mode == render.IPv6DHCP6 || v6.Mode == render.IPv6SLAAC
}

// validateUPnP refuses a UPnP service that cannot work: miniupnpd would refuse it or never map a port. A disabled
// service renders nothing, so it keeps only its references and its own syntax, and never blocks other saves.
func validateUPnP(d *declaration) []FieldError {
	var out []FieldError
	bad := func(path string, m *msg.Error) {
		if len(out) < 100 {
			out = append(out, fieldError(path, m))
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
	// A 1:1 entry's destination NAT runs ahead of miniupnpd's: a mapping on an address it maps never sees traffic.
	mapped := func(a netip.Addr) bool {
		return slices.ContainsFunc(d.NAT.OneToOne, func(o oneToOne) bool {
			x, ok := prefix4(o.External)
			return o.Enabled && o.Zone == ext.Zone && ok && x.Contains(a)
		})
	}
	switch {
	case !extOK:
		bad("/upnp/externalSegment", msg.New(objectSegmentMissing))
	case !u.Enabled, ext.Link == "":
	case !ipv4Uplink(d, ext):
		bad("/upnp/externalSegment", msg.New(upnpExternalNotUplink))
	case u.ExternalAddress == "":
		// miniupnpd turns port mapping off on a private external address; a dynamic one is only known at runtime.
		own := ownAddresses(d, ext.ID)
		switch {
		case len(own) == 0:
		case !slices.ContainsFunc(own, func(p netip.Prefix) bool { return publicIPv4(p.Addr()) }):
			if !u.ExternalSTUN {
				bad("/upnp/externalSegment", msg.New(upnpExternalPrivate))
			}
		case !slices.ContainsFunc(own, func(p netip.Prefix) bool { return publicIPv4(p.Addr()) && !mapped(p.Addr()) }):
			bad("/upnp/externalSegment", msg.New(upnpExternalOneToOne))
		}
	}
	var listen []netip.Prefix
	for j, id := range u.ListenSegments {
		p := fmt.Sprintf("/upnp/listenSegments/%d", j)
		s, ok := segmentByID(id)
		own := ownAddresses(d, id)
		switch {
		case slices.Contains(u.ListenSegments[:j], id):
			bad(p, msg.New(objectSegmentListedTwice))
		case !ok:
			bad(p, msg.New(objectSegmentMissing))
		case !u.Enabled:
		case id == u.ExternalSegment:
			bad(p, msg.New(upnpListenExternal))
		case s.Link == "":
		case anyUplink(d, s):
			bad(p, msg.New(upnpListenUplink))
		case len(own) == 0:
			bad(p, msg.New(upnpListenNotStatic))
		case slices.ContainsFunc(own, func(a netip.Prefix) bool { return publicIPv4(a.Addr()) }):
			// miniupnpd takes one of the interface's addresses, which Andaru does not choose, and refuses a public one.
			bad(p, msg.New(upnpListenPublic))
		case slices.ContainsFunc(own, func(a netip.Prefix) bool { return a.Masked() != own[0].Masked() }):
			// miniupnpd serves only the network of the one address it takes on the interface.
			bad(p, msg.New(upnpListenOneNetwork))
		default:
			for _, a := range own {
				listen = append(listen, a.Masked())
			}
		}
	}
	if u.ExternalAddress != "" && u.ExternalSTUN {
		bad("/upnp/externalStun", msg.New(upnpExternalAddressTwice))
	}
	if u.ExternalAddress != "" {
		a, err := netip.ParseAddr(u.ExternalAddress)
		switch {
		case err != nil || !publicIPv4(a):
			bad("/upnp/externalAddress", msg.New(upnpExternalAddressPrivate))
		case u.Enabled && extOK && mapped(a):
			bad("/upnp/externalAddress", msg.New(upnpExternalAddressOneToOne))
		}
	}
	allows := false
	for j, r := range u.ACL {
		p := fmt.Sprintf("/upnp/acl/%d", j)
		prefix, err := netip.ParsePrefix(r.Address)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
			bad(p+"/address", msg.New(upnpAclAddressInvalid))
		} else if r.Action == "allow" && slices.ContainsFunc(listen, prefix.Overlaps) {
			allows = true
		}
		if _, _, ok := portSpan(r.Ports); !ok {
			bad(p+"/ports", msg.New(upnpAclPortsInvalid))
		}
		if invalidText(r.Description, true) {
			bad(p+"/description", msg.New(objectControlOrFormat))
		}
	}
	if !u.Enabled {
		return out
	}
	if len(u.ListenSegments) == 0 {
		bad("/upnp/listenSegments", msg.New(upnpListenRequired))
	}
	if !u.UPnP && !u.NATPMP {
		bad("/upnp/upnp", msg.New(upnpProtocolRequired))
	}
	if !allows && len(listen) > 0 {
		bad("/upnp/acl", msg.New(upnpAclAllowRequired))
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

// canonicalizeUPnP fills the default (secure mode on) and orders the listen segments by ID.
func canonicalizeUPnP(u *upnpService) {
	if u.SecureMode == nil {
		secure := true
		u.SecureMode = &secure
	}
	slices.Sort(u.ListenSegments)
}
