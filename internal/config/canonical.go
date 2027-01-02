package config

import (
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/authz"
)

func canonical(v any) ([]byte, error) {
	raw, e := json.Marshal(v)
	if e != nil {
		return nil, e
	}
	value := jsontext.Value(raw)
	if e = value.Canonicalize(jsontext.CanonicalizeRawInts(false)); e != nil {
		return nil, e
	}
	if len(value) >= documentLimit {
		return nil, errTooLarge
	}
	return append(value, '\n'), nil
}
func normalizeDeclaration(d *declaration) {
	slices.SortFunc(d.Links, func(a, b link) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(d.Segments, func(a, b segment) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(d.Zones, func(a, b zone) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(d.Roles, func(a, b authz.Role) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.Roles {
		slices.Sort(d.Roles[i].Capabilities)
	}
	if len(d.Roles) == 0 {
		d.Roles = nil // absent, as before roles existed
	}
	for i := range d.Links {
		if d.Links[i].Members != nil {
			slices.Sort(*d.Links[i].Members)
		}
	}
	for i := range d.Segments {
		d.Segments[i].Addressing.IPv6.DUID = strings.ToLower(d.Segments[i].Addressing.IPv6.DUID)
	}
	// Aliases are sets; the rules are ordered and keep their order.
	slices.SortFunc(d.Aliases.Addresses, func(a, b address) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(d.Aliases.Ports, func(a, b portAlias) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.Aliases.Addresses {
		canonicalizeRefs(d.Aliases.Addresses[i].Members, canonicalAddressRef)
		slices.Sort(d.Aliases.Addresses[i].Members)
	}
	for i := range d.Aliases.Ports {
		canonicalizeRefs(d.Aliases.Ports[i].Members, canonicalPortRef)
		slices.Sort(d.Aliases.Ports[i].Members)
	}
	if len(d.Aliases.Addresses)+len(d.Aliases.Ports) == 0 {
		d.Aliases = aliasSet{}
	}
	// An empty list is no list, so a declaration that never had NAT entries keeps its bytes.
	if len(d.NAT.PortForwards) == 0 {
		d.NAT.PortForwards = nil
	}
	if len(d.NAT.OneToOne) == 0 {
		d.NAT.OneToOne = nil
	}
	for i := range d.NAT.PortForwards {
		if !d.NAT.PortForwards[i].NoRedirect && d.NAT.PortForwards[i].FilterRule == "" {
			d.NAT.PortForwards[i].FilterRule = "auto"
		}
		canonicalizeRefs(d.NAT.PortForwards[i].From, canonicalAddressRef)
		d.NAT.PortForwards[i].To.Address = canonicalAddressRef(d.NAT.PortForwards[i].To.Address)
	}
	for i := range d.NAT.OneToOne {
		canonicalizeRefs(d.NAT.OneToOne[i].Destination, canonicalAddressRef)
	}
	if len(d.Rules) == 0 {
		d.Rules = nil
	}
	// A side's zones and addresses are sets.
	for i := range d.Rules {
		for _, side := range []*ruleSide{&d.Rules[i].From, &d.Rules[i].To} {
			slices.Sort(side.Zones)
			canonicalizeRefs(side.Addresses, canonicalAddressRef)
			slices.Sort(side.Addresses)
		}
		canonicalizeRefs(d.Rules[i].Ports, canonicalPortRef)
	}
	if d.Management != nil {
		canonicalizeRefs(d.Management.AllowedSources, canonicalAddressRef)
		slices.Sort(d.Management.AllowedSources)
	}
	if len(d.DHCP) == 0 {
		d.DHCP = nil // absent, so a declaration without DHCP keeps its form
	}
	slices.SortFunc(d.DHCP, func(a, b dhcpEntry) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.DHCP {
		e := &d.DHCP[i]
		slices.SortFunc(e.Ranges, func(a, b dhcpRange) int { return compareAddr(a.First, b.First) })
		slices.SortFunc(e.StaticLeases, func(a, b staticLease) int { return strings.Compare(a.MAC, b.MAC) })
		if a, err := netip.ParseAddr(e.Gateway); err == nil {
			e.Gateway = a.String()
		}
		if a, err := netip.ParseAddr(e.NextServer); err == nil {
			e.NextServer = a.String()
		}
		normalizeDHCPOptions(&e.DomainSearch, &e.NTPServers, &e.Options)
		if e.LeaseTime == 0 {
			e.LeaseTime = 7200
		}
	}
	if len(d.DHCP6) == 0 {
		d.DHCP6 = nil
	}
	if len(d.VirtualAddresses) == 0 {
		d.VirtualAddresses = nil
	}
	slices.SortFunc(d.VirtualAddresses, func(a, b virtualAddress) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.VirtualAddresses {
		v := &d.VirtualAddresses[i]
		if v.Kind == "address" {
			v.Kind = "" // absent is address: one form, so older declarations keep theirs
		}
		// One spelling, so the renderer and forwards agree; a /32 or /128 is stored bare, so each address has one form.
		if x, ok := vipPrefix(*v); ok && x.IsSingleIP() {
			v.Address = x.Addr().String()
		} else if ok {
			v.Address = x.String()
		}
	}
	if len(d.Notifications.Channels) == 0 {
		d.Notifications.Channels = nil // absent, so a declaration without channels keeps its form
	}
	slices.SortFunc(d.Notifications.Channels, func(a, b channel) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.Notifications.Channels {
		c := &d.Notifications.Channels[i]
		if c.Enabled == nil {
			enabled := true
			c.Enabled = &enabled
		}
		if c.Filter.MinSeverity == "" {
			c.Filter.MinSeverity = "info"
		}
		slices.Sort(c.Filter.Sources)
	}
	slices.SortFunc(d.DHCP6, func(a, b dhcp6Entry) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.DHCP6 {
		e := &d.DHCP6[i]
		slices.SortFunc(e.Ranges, func(a, b dhcpRange) int { return compareAddr(a.First, b.First) })
		slices.SortFunc(e.StaticLeases, func(a, b staticLease6) int { return strings.Compare(a.DUID, b.DUID) })
		normalizeDHCPOptions(&e.DomainSearch, &e.NTPServers, &e.Options)
		if e.LeaseTime == 0 {
			e.LeaseTime = 7200
		}
	}
	if d.DNS != nil {
		slices.Sort(d.DNS.Segments)
		if d.DNS.LocalDomain == "" {
			d.DNS.LocalDomain = "home.arpa"
		}
		if d.DNS.RegisterLeases == nil {
			register := true
			d.DNS.RegisterLeases = &register
		}
		normalizeResolverVIP(d)
	}
	if d.UPnP != nil {
		canonicalizeUPnP(d.UPnP)
	}
	if o := d.OIDC; o != nil {
		if o.Scopes == nil {
			o.Scopes = []string{"openid", "profile", "groups"}
		}
		if o.GroupsClaim == "" {
			o.GroupsClaim = "groups"
		}
	}
	if len(d.Routes) == 0 {
		d.Routes = nil // absent, so a declaration without routes keeps its form
	}
	slices.SortFunc(d.Routes, func(a, b route) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.Routes {
		canonicalizeRoute(&d.Routes[i])
	}
	if len(d.Schedules) == 0 {
		d.Schedules = nil // absent, so a declaration without Schedules keeps its form
	}
	slices.SortFunc(d.Schedules, func(a, b schedule) int { return strings.Compare(a.ID, b.ID) })
	for _, s := range d.Schedules {
		for _, r := range s.Ranges {
			slices.Sort(r.Weekdays)
		}
	}
	if len(d.VPN.WireGuard) == 0 {
		d.VPN.WireGuard = nil // absent, so a declaration without VPNs keeps its form
	}
	slices.SortFunc(d.VPN.WireGuard, func(a, b wireguardInterface) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.VPN.WireGuard {
		canonicalizeWireGuard(&d.VPN.WireGuard[i])
	}
	if len(d.VPN.IPsec) == 0 {
		d.VPN.IPsec = nil
	}
	slices.SortFunc(d.VPN.IPsec, func(a, b ipsecConnection) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.VPN.IPsec {
		canonicalizeIPsec(&d.VPN.IPsec[i])
	}
	if len(d.VPN.OpenVPN) == 0 {
		d.VPN.OpenVPN = nil
	}
	slices.SortFunc(d.VPN.OpenVPN, func(a, b openvpnInstance) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.VPN.OpenVPN {
		canonicalizeOpenVPN(&d.VPN.OpenVPN[i])
	}
	if len(d.DDNS) == 0 {
		d.DDNS = nil
	}
	slices.SortFunc(d.DDNS, func(a, b ddnsEntry) int { return strings.Compare(a.ID, b.ID) })
	normalizePfBlockerNG(&d.PfBlockerNG)
	if len(d.Netplane.Devices) == 0 {
		d.Netplane.Devices = nil
	}
	slices.SortFunc(d.Netplane.Devices, func(a, b netplaneDevice) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(d.PKI.CAs, func(a, b pkiCA) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(d.PKI.Certificates, func(a, b pkiCertificate) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(d.PKI.TLSCryptKeys, func(a, b tlsCryptKey) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(d.ACME.Accounts, func(a, b acmeAccount) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(d.ACME.Orders, func(a, b acmeOrder) int { return strings.Compare(a.ID, b.ID) })
	if len(d.ACME.Accounts) == 0 {
		d.ACME.Accounts = nil // absent, so a declaration without ACME accounts keeps its canonical form
	}
	if len(d.ACME.Orders) == 0 {
		d.ACME.Orders = nil
	}
	for i := range d.ACME.Orders {
		o := &d.ACME.Orders[i]
		if o.RenewBeforeDays == 0 {
			o.RenewBeforeDays = defaultRenewBeforeDays
		}
		if o.Challenge.HTTP01 != nil {
			slices.Sort(o.Challenge.HTTP01.ListenSegments)
		}
		if o.Challenge.DNS01 != nil && o.Challenge.DNS01.PropagationTimeoutSeconds == 0 {
			o.Challenge.DNS01.PropagationTimeoutSeconds = defaultPropagation
		}
	}
	if len(d.Addons) == 0 {
		d.Addons = nil
	}
	slices.SortFunc(d.Addons, func(a, b addonConfig) int { return strings.Compare(a.ID, b.ID) })
	for i := range d.Addons {
		a := &d.Addons[i]
		if a.installed() {
			a.Installed = nil
		}
		if len(a.Settings) == 0 {
			a.Settings = nil
		}
		if len(a.Interfaces) == 0 {
			a.Interfaces = nil
		} else {
			slices.SortFunc(a.Interfaces, func(x, y addonInterface) int { return strings.Compare(x.Name, y.Name) })
		}
		if len(a.BusGrants.Publish) == 0 {
			a.BusGrants.Publish = nil
		}
		if len(a.BusGrants.Subscribe) == 0 {
			a.BusGrants.Subscribe = nil
		}
	}
}

func canonicalizeRefs(refs []string, fn func(string) string) {
	for i, ref := range refs {
		refs[i] = fn(ref)
	}
}

// compareAddr orders addresses numerically; validation has already parsed them.
func compareAddr(a, b string) int {
	x, _ := netip.ParseAddr(a)
	y, _ := netip.ParseAddr(b)
	return x.Compare(y)
}

func normalizeDHCPOptions(domainSearch, ntpServers *[]string, options *[]dhcpOption) {
	if len(*domainSearch) == 0 {
		*domainSearch = nil
	}
	if len(*ntpServers) == 0 {
		*ntpServers = nil
	} else {
		for i, raw := range *ntpServers {
			if a, err := netip.ParseAddr(raw); err == nil {
				(*ntpServers)[i] = a.String()
			}
		}
	}
	if len(*options) == 0 {
		*options = nil
		return
	}
	for i := range *options {
		opt := &(*options)[i]
		switch opt.Type {
		case "ip":
			parts := strings.Split(opt.Data, ",")
			var addrs []string
			ok := true
			for _, part := range parts {
				a, err := netip.ParseAddr(strings.TrimSpace(part))
				if err != nil {
					ok = false
					break
				}
				addrs = append(addrs, a.String())
			}
			if ok && len(addrs) > 0 {
				opt.Data = strings.Join(addrs, ", ")
			}
		case "uint8", "uint16", "uint32":
			if v, err := strconv.ParseUint(opt.Data, 10, 32); err == nil {
				opt.Data = strconv.FormatUint(v, 10)
			}
		case "hex":
			opt.Data = strings.ToLower(strings.ReplaceAll(opt.Data, ":", ""))
		}
	}
	slices.SortFunc(*options, func(a, b dhcpOption) int { return cmp.Compare(a.Code, b.Code) })
}
