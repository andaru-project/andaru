package config

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// openvpnInstance is one OpenVPN TLS server or client. Its interface is OpenVPN's own: openvpn creates it, holds its
// addresses and installs its routes.
type openvpnInstance struct {
	identity
	Enabled       bool     `json:"enabled"`
	Role          string   `json:"role"`
	Ifname        string   `json:"ifname"`
	Zone          string   `json:"zone,omitempty"`
	Protocol      string   `json:"protocol"`
	Port          int      `json:"port"`
	DCO           *bool    `json:"dco,omitempty"`
	CAID          string   `json:"caId"`
	CertID        string   `json:"certId,omitempty"`
	TLSCryptKeyID string   `json:"tlsCryptKeyId,omitempty"`
	DataCiphers   []string `json:"dataCiphers,omitempty"`
	// A server's.
	AllowListenPort     *bool                   `json:"allowListenPort,omitempty"`
	AllowListenSegments []string                `json:"allowListenSegments,omitempty"`
	TunnelNetwork4      string                  `json:"tunnelNetwork4,omitempty"`
	TunnelNetwork6      string                  `json:"tunnelNetwork6,omitempty"`
	PushRoutes          []string                `json:"pushRoutes,omitempty"`
	PushDNS             []string                `json:"pushDns,omitempty"`
	RedirectGateway     bool                    `json:"redirectGateway,omitempty"`
	ClientOverrides     []openvpnClientOverride `json:"clientOverrides,omitempty"`
	// A client's.
	RemoteHost  string           `json:"remoteHost,omitempty"`
	UplinkNAT   bool             `json:"uplinkNat,omitempty"`
	PullRoutes  bool             `json:"pullRoutes,omitempty"`
	Username    string           `json:"username,omitempty"`
	PasswordRef *secretReference `json:"passwordRef,omitempty"`
}

// openvpnClientOverride is a server's per-client setting, written to the client's ccd file by common name.
type openvpnClientOverride struct {
	CommonName    string   `json:"commonName"`
	StaticIP4     string   `json:"staticIp4,omitempty"`
	RemoteSubnets []string `json:"remoteSubnets,omitempty"`
}

// defaultOpenVPNCiphers are AEAD ciphers kernel DCO offloads.
var defaultOpenVPNCiphers = []string{"AES-256-GCM", "CHACHA20-POLY1305"}

// openvpnCommonName is a client certificate's common name that names its ccd file: no path separators, no dot names.
var openvpnCommonName = regexp.MustCompile(`^[A-Za-z0-9_@-][A-Za-z0-9_.@-]{0,63}$`)

func (o *openvpnInstance) secrets() []channelSecret {
	if o.PasswordRef == nil {
		return nil
	}
	return []channelSecret{{"/passwordRef", o.PasswordRef}}
}

func openvpnSecretFields(value map[string]any) []secretField {
	if value["passwordRef"] == nil {
		return nil
	}
	return []secretField{{"/passwordRef", value, "passwordRef"}}
}

// prepareOpenVPN keeps the stored password when a client writes passwordRef as {}.
func prepareOpenVPN(value map[string]any, old any) (string, error) {
	if m, ok := value["passwordRef"].(map[string]any); !ok || len(m) > 0 {
		return "", nil
	}
	before, _ := old.(*openvpnInstance)
	if before == nil || before.PasswordRef == nil {
		return "/passwordRef", errors.New("No password is stored to keep; set one.")
	}
	value["passwordRef"] = secretRefMap(before.PasswordRef)
	return "", nil
}

func validateOpenVPN(d *declaration) []FieldError {
	var out []FieldError
	bad := func(path, key, msg string, params map[string]any) {
		if len(out) < 100 {
			out = append(out, FieldError{Path: path, Message: msg, Key: key, Params: params})
		}
	}
	zones := map[string]bool{}
	for _, z := range d.Zones {
		zones[z.ID] = true
	}
	segments := map[string]bool{}
	for _, s := range d.Segments {
		segments[s.ID] = true
	}
	cas := map[string]bool{}
	for _, c := range d.PKI.CAs {
		cas[c.ID] = true
	}
	keys := map[string]bool{}
	for _, k := range d.PKI.TLSCryptKeys {
		keys[k.ID] = true
	}
	certs := certificateIndex(d)
	seen := map[string]bool{}
	for _, w := range d.VPN.WireGuard {
		if w.Enabled {
			seen[fmt.Sprintf("listen:udp:%d", w.ListenPort)] = true
		}
	}
	// The host's own services listen on every address: SSH, DNS, and DHCP for IPv4 and IPv6.
	for _, port := range []string{"tcp:22", "tcp:53", "udp:53", "udp:67", "udp:547"} {
		seen["listen:"+port] = true
	}
	// strongSwan binds IKE and NAT-T while any connection is enabled.
	if slices.ContainsFunc(d.VPN.IPsec, func(c ipsecConnection) bool { return c.Enabled }) {
		seen["listen:udp:500"], seen["listen:udp:4500"] = true, true
	}
	var subnets []netip.Prefix
	for _, seg := range d.Segments {
		for _, x := range staticPrefixes(seg) {
			subnets = append(subnets, x.Masked())
		}
	}
	var pools []netip.Prefix
	// routed are the prefixes behind enabled servers' clients so far, which one client alone may own.
	var routed []netip.Prefix
	for i := range d.VPN.OpenVPN {
		o := &d.VPN.OpenVPN[i]
		p := fmt.Sprintf("/vpn/openvpn/%d", i)
		server := o.Role == "server"
		if seen[o.ID] {
			bad(p+"/id", "config.field.idDuplicate", "Duplicate object identity.", nil)
		}
		if invalidText(o.Name, true) {
			bad(p+"/name", "config.field.controlCharacters", "Control or format characters are not allowed.", nil)
		}
		if seen["name:"+o.Name] {
			bad(p+"/name", "config.field.nameTaken", "Name already exists in this collection.", nil)
		}
		if seen["if:"+o.Ifname] {
			bad(p+"/ifname", "config.field.ifnameTaken", "Another interface has this name.", nil)
		}
		seen[o.ID], seen["name:"+o.Name], seen["if:"+o.Ifname] = true, true, true
		if server && o.Enabled {
			key := fmt.Sprintf("listen:%s:%d", o.Protocol, o.Port)
			if seen[key] {
				bad(p+"/port", "config.openvpn.portTaken", "Another enabled server, a WireGuard interface, IPsec or a service of the firewall listens on this port.", nil)
			}
			seen[key] = true
		}
		if o.Zone != "" && !zones[o.Zone] {
			bad(p+"/zone", "config.field.zoneUnknown", "Unknown zone.", nil)
		} else if o.Zone == "" && o.Enabled {
			bad(p+"/zone", "config.openvpn.zoneRequired", "An enabled instance needs a zone.", nil)
		}
		if !cas[o.CAID] {
			bad(p+"/caId", "config.field.caUnknown", "Expected a certificate authority of this configuration.", nil)
		}
		if o.CertID != "" {
			if c := certs[o.CertID]; c == nil {
				bad(p+"/certId", "config.field.certificateUnknown", "Expected a certificate of this configuration.", nil)
			} else if c.CAID != "" && c.CAID != o.CAID {
				bad(p+"/certId", "config.openvpn.certificateOtherCa", "The certificate is not signed by the instance's CA, which its peers verify it against.", nil)
			} else if want := map[bool]x509.ExtKeyUsage{true: x509.ExtKeyUsageServerAuth, false: x509.ExtKeyUsageClientAuth}[server]; !CertificateAllows(c.CertPEM, want) {
				bad(p+"/certId", "config.openvpn.certificateWrongRole", "The certificate is not for this role: peers check for server authentication on a server's and client authentication on a client's.", nil)
			}
		} else if server {
			bad(p+"/certId", "config.openvpn.serverCertificateRequired", "A server needs its certificate.", nil)
		}
		if o.TLSCryptKeyID != "" && !keys[o.TLSCryptKeyID] {
			bad(p+"/tlsCryptKeyId", "config.openvpn.tlsCryptKeyUnknown", "Expected a tls-crypt key of this configuration.", nil)
		}
		type setting struct {
			field string
			set   bool
		}
		misplaced := []setting{{"/allowListenPort", o.AllowListenPort != nil}, {"/allowListenSegments", len(o.AllowListenSegments) > 0},
			{"/tunnelNetwork4", o.TunnelNetwork4 != ""}, {"/tunnelNetwork6", o.TunnelNetwork6 != ""}, {"/pushRoutes", len(o.PushRoutes) > 0},
			{"/pushDns", len(o.PushDNS) > 0}, {"/redirectGateway", o.RedirectGateway}, {"/clientOverrides", len(o.ClientOverrides) > 0}}
		if server {
			misplaced = []setting{{"/remoteHost", o.RemoteHost != ""}, {"/uplinkNat", o.UplinkNAT}, {"/pullRoutes", o.PullRoutes},
				{"/username", o.Username != ""}, {"/passwordRef", o.PasswordRef != nil}}
		}
		for _, m := range misplaced {
			if m.set && server {
				bad(p+m.field, "config.openvpn.clientOnly", "Only a client uses this setting.", nil)
			} else if m.set {
				bad(p+m.field, "config.openvpn.serverOnly", "Only a server uses this setting.", nil)
			}
		}
		for j, s := range o.AllowListenSegments {
			if !segments[s] {
				bad(fmt.Sprintf("%s/allowListenSegments/%d", p, j), "config.field.segmentUnknown", "Expected a segment of this configuration.", nil)
			} else if slices.Index(o.AllowListenSegments, s) != j {
				bad(fmt.Sprintf("%s/allowListenSegments/%d", p, j), "config.openvpn.segmentDuplicate", "Duplicate segment.", nil)
			}
		}
		pool4, pool6 := netip.Prefix{}, netip.Prefix{}
		if server {
			// OpenVPN's server directive needs a pool of at least a /29; server-ipv6 a /64 to /112.
			if x, err := netip.ParsePrefix(o.TunnelNetwork4); err != nil || !x.Addr().Is4() || x.Bits() < 8 || x.Bits() > 29 || overlapsReservedPool(x.Masked()) {
				bad(p+"/tunnelNetwork4", "config.openvpn.tunnel4Expected", "A server needs an IPv4 tunnel network of /8 to /29 outside reserved ranges.", nil)
			} else {
				pool4 = x.Masked()
			}
			if o.TunnelNetwork6 != "" {
				if x, err := netip.ParsePrefix(o.TunnelNetwork6); err != nil || !x.Addr().Is6() || x.Addr().Is4In6() || x.Addr().Zone() != "" || x.Bits() < 64 || x.Bits() > 112 || overlapsReservedPool(x.Masked()) {
					bad(p+"/tunnelNetwork6", "config.openvpn.tunnel6Expected", "Expected an IPv6 tunnel network of /64 to /112 outside reserved ranges.", nil)
				} else {
					pool6 = x.Masked()
				}
			}
			for _, x := range []netip.Prefix{pool4, pool6} {
				if !x.IsValid() || !o.Enabled {
					continue
				}
				field := "/tunnelNetwork6"
				if x.Addr().Is4() {
					field = "/tunnelNetwork4"
				}
				if slices.ContainsFunc(subnets, x.Overlaps) {
					bad(p+field, "config.openvpn.tunnelOverlapsSegment", "A segment's network overlaps this tunnel network.", nil)
				}
				if slices.ContainsFunc(pools, x.Overlaps) {
					bad(p+field, "config.openvpn.tunnelOverlapsServer", "Another enabled server's tunnel network overlaps this one.", nil)
				}
				if slices.ContainsFunc(routed, x.Overlaps) {
					bad(p+field, "config.openvpn.tunnelOverlapsClientNetwork", "A network behind another server's client overlaps this tunnel network.", nil)
				}
				pools = append(pools, x)
			}
		} else if o.RemoteHost == "" {
			bad(p+"/remoteHost", "config.openvpn.remoteHostRequired", "A client needs the server's address or name.", nil)
		} else if a, err := netip.ParseAddr(o.RemoteHost); err == nil {
			if a.Zone() != "" || a.Is4In6() || !validUnicast(a) {
				bad(p+"/remoteHost", "config.field.unicastAddressExpected", "Expected a unicast IPv4 or IPv6 address.", nil)
			}
		} else if !validEndpointHost(o.RemoteHost) {
			bad(p+"/remoteHost", "config.field.addressOrDnsNameExpected", "Expected an IPv4 or IPv6 address or a DNS name.", nil)
		}
		if !server {
			if (o.Username == "") != (o.PasswordRef == nil) {
				bad(p+"/username", "config.openvpn.usernamePasswordPair", "A user name and a password go together.", nil)
			}
			if o.CertID == "" && o.Username == "" {
				bad(p+"/certId", "config.openvpn.clientAuthRequired", "A client authenticates with a certificate, a user name and password, or both.", nil)
			}
			if invalidText(o.Username, true) || strings.ContainsAny(o.Username, "\n\r") {
				bad(p+"/username", "config.field.controlCharacters", "Control or format characters are not allowed.", nil)
			}
		}
		prefixes := func(field string, list []string, behind bool) {
			seen := map[netip.Prefix]bool{}
			for j, s := range list {
				x, err := netip.ParsePrefix(s)
				fp := fmt.Sprintf("%s/%s/%d", p, field, j)
				x = x.Masked()
				switch {
				case err != nil || x.Addr().Is4In6() || x.Addr().Zone() != "":
					bad(fp, "config.field.prefixExpected", "Expected an IPv4 or IPv6 prefix in CIDR notation.", nil)
				case seen[x]:
					bad(fp, "config.field.prefixDuplicate", "Duplicate prefix.", nil)
				case x.Bits() == 0 || x.Addr().IsLoopback() || x.Addr().IsMulticast() || x.Addr().IsLinkLocalUnicast():
					bad(fp, "config.openvpn.prefixNotRoutable", "Default, loopback, link-local and multicast prefixes cannot be routed through a tunnel.", nil)
				case x.Addr().Is6() && !pool6.IsValid():
					// Without server-ipv6 clients have no IPv6 tunnel address to route through.
					bad(fp, "config.openvpn.prefixNeedsTunnel6", "An IPv6 prefix needs the server's IPv6 tunnel network.", nil)
				case behind && o.Enabled && (slices.ContainsFunc(routed, x.Overlaps) || slices.ContainsFunc(subnets, x.Overlaps) || slices.ContainsFunc(pools, x.Overlaps)):
					// pools holds every enabled server's so far, this one's included: a more specific route would take their clients' traffic.
					bad(fp, "config.openvpn.prefixOverlap", "Another client's networks, a segment's network or an enabled server's tunnel network overlap this prefix.", nil)
				}
				seen[x] = true
				if behind && o.Enabled {
					routed = append(routed, x)
				}
			}
		}
		prefixes("pushRoutes", o.PushRoutes, false)
		dns := map[netip.Addr]bool{}
		for j, s := range o.PushDNS {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" || a.Is4In6() || !validUnicast(a) {
				bad(fmt.Sprintf("%s/pushDns/%d", p, j), "config.field.unicastAddressExpected", "Expected a unicast IPv4 or IPv6 address.", nil)
			} else if dns[a] {
				// By address: canonical spelling would otherwise store it twice.
				bad(fmt.Sprintf("%s/pushDns/%d", p, j), "config.openvpn.addressDuplicate", "Duplicate address.", nil)
			}
			dns[a] = true
		}
		for j, c := range o.DataCiphers {
			if slices.Index(o.DataCiphers, c) != j {
				bad(fmt.Sprintf("%s/dataCiphers/%d", p, j), "config.openvpn.cipherDuplicate", "Duplicate cipher.", nil)
			}
		}
		names, addrs := map[string]bool{}, map[netip.Addr]bool{}
		for j, c := range o.ClientOverrides {
			cp := fmt.Sprintf("%s/clientOverrides/%d", p, j)
			if !openvpnCommonName.MatchString(c.CommonName) {
				bad(cp+"/commonName", "config.openvpn.commonNameInvalid", "Expected a common name of letters, digits and _ . @ - that does not start with a dot.", nil)
			} else if c.CommonName == "DEFAULT" {
				// OpenVPN reads ccd/DEFAULT for every client without a file of its own.
				bad(cp+"/commonName", "config.openvpn.commonNameDefault", "DEFAULT is OpenVPN's file for clients without an override.", nil)
			} else if names[c.CommonName] {
				bad(cp+"/commonName", "config.openvpn.commonNameTaken", "Another override has this common name.", nil)
			}
			names[c.CommonName] = true
			if c.StaticIP4 != "" {
				a, err := netip.ParseAddr(c.StaticIP4)
				switch {
				case err != nil || !a.Is4():
					bad(cp+"/staticIp4", "config.openvpn.staticIp4Expected", "Expected an IPv4 address.", nil)
				case pool4.IsValid() && (!pool4.Contains(a) || a == pool4.Addr() || a == pool4.Addr().Next() || a == lastOf(pool4)):
					// OpenVPN's server holds the network's first host address.
					bad(cp+"/staticIp4", "config.openvpn.staticIp4OutsideTunnel", "Expected a client address in the tunnel network, other than its network, server and broadcast addresses.", nil)
				case addrs[a]:
					bad(cp+"/staticIp4", "config.openvpn.staticIp4Taken", "Another override has this address.", nil)
				}
				addrs[a] = true
			}
			prefixes(fmt.Sprintf("clientOverrides/%d/remoteSubnets", j), c.RemoteSubnets, true)
		}
		// The dynamic pool starts after the highest fixed address, so they never collide; it must keep one address.
		if highest := highestStatic(o); highest.IsValid() && pool4.IsValid() && pool4.Contains(highest) && highest.Next() == lastOf(pool4) {
			bad(p+"/clientOverrides", "config.openvpn.poolExhausted", "Leave an address above the highest fixed client address for clients without one.", nil)
		}
	}
	return out
}

// CertificateAllows says a PEM certificate passes OpenVPN's remote-cert-tls for usage: it has a key usage and names
// usage among its extended key usages.
func CertificateAllows(certPEM string, usage x509.ExtKeyUsage) bool {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return false
	}
	c, err := x509.ParseCertificate(block.Bytes)
	return err == nil && c.KeyUsage != 0 && slices.Contains(c.ExtKeyUsage, usage)
}

// highestStatic is the highest fixed client address of a server, invalid when it has none.
func highestStatic(o *openvpnInstance) netip.Addr {
	var highest netip.Addr
	for _, c := range o.ClientOverrides {
		if a, err := netip.ParseAddr(c.StaticIP4); err == nil && a.Is4() && (!highest.IsValid() || a.Compare(highest) > 0) {
			highest = a
		}
	}
	return highest
}

// canonicalizeOpenVPN stores one spelling of a validated instance: defaults set and prefixes masked.
func canonicalizeOpenVPN(o *openvpnInstance) {
	yes := true
	if o.DCO == nil {
		o.DCO = &yes
	}
	if len(o.DataCiphers) == 0 {
		o.DataCiphers = slices.Clone(defaultOpenVPNCiphers)
	}
	if o.Role == "server" && o.AllowListenPort == nil {
		o.AllowListenPort = &yes
	}
	slices.Sort(o.AllowListenSegments)
	if a, err := netip.ParseAddr(o.RemoteHost); err == nil {
		o.RemoteHost = a.String()
	}
	for _, s := range []*string{&o.TunnelNetwork4, &o.TunnelNetwork6} {
		if x, err := netip.ParsePrefix(*s); err == nil {
			*s = x.Masked().String()
		}
	}
	mask := func(list []string) {
		for i, s := range list {
			if x, err := netip.ParsePrefix(s); err == nil {
				list[i] = x.Masked().String()
			}
		}
	}
	mask(o.PushRoutes)
	for i, s := range o.PushDNS {
		if a, err := netip.ParseAddr(s); err == nil {
			o.PushDNS[i] = a.String()
		}
	}
	slices.SortFunc(o.ClientOverrides, func(a, b openvpnClientOverride) int { return strings.Compare(a.CommonName, b.CommonName) })
	for i := range o.ClientOverrides {
		c := &o.ClientOverrides[i]
		mask(c.RemoteSubnets)
		if len(c.RemoteSubnets) == 0 {
			c.RemoteSubnets = nil
		}
		if a, err := netip.ParseAddr(c.StaticIP4); err == nil {
			c.StaticIP4 = a.String()
		}
	}
	for _, list := range []*[]string{&o.AllowListenSegments, &o.PushRoutes, &o.PushDNS} {
		if len(*list) == 0 {
			*list = nil
		}
	}
	if len(o.ClientOverrides) == 0 {
		o.ClientOverrides = nil
	}
}

// checkOpenVPNSecrets refuses an empty password on an instance written in this batch (every instance when written is
// nil, as during a restore), and one OpenVPN cannot read from its auth-user-pass file.
func checkOpenVPNSecrets(d *declaration, secrets secretDocument, written map[objectKey][]byte) []FieldError {
	var out []FieldError
	for i := range d.VPN.OpenVPN {
		o := &d.VPN.OpenVPN[i]
		if written != nil {
			if _, ok := written[objectKey{"vpn.openvpn", o.ID}]; !ok {
				continue
			}
		}
		for _, s := range o.secrets() {
			v := secrets.Scopes["core"][s.ref.Secret].Value
			// OpenVPN reads the password as the file's second line.
			if !s.ref.Unresolved && (v == "" || strings.ContainsAny(v, "\r\n")) {
				out = append(out, FieldError{Path: fmt.Sprintf("/vpn/openvpn/%d%s", i, s.path), Message: "Expected a non-empty secret on one line.", Key: "config.openvpn.secretInvalid"})
			}
		}
	}
	return out
}

// unresolvedOpenVPN is where an enabled instance would run without a secret: its password, its certificate's
// private key, or its tls-crypt key.
func unresolvedOpenVPN(d *declaration) []FieldError {
	var out []FieldError
	certs := certificateIndex(d)
	for i := range d.VPN.OpenVPN {
		o := &d.VPN.OpenVPN[i]
		if !o.Enabled {
			continue
		}
		p := fmt.Sprintf("/vpn/openvpn/%d", i)
		for _, s := range o.secrets() {
			if s.ref.Unresolved {
				out = append(out, FieldError{Path: p + s.path, Message: "Secret " + s.ref.Secret + " is unresolved; explicitly bind or set it before applying.", Key: "config.field.secretUnresolved", Params: map[string]any{"secret": s.ref.Secret}})
			}
		}
		if x := certs[o.CertID]; x != nil && x.KeyRef.Unresolved {
			out = append(out, FieldError{Path: p + "/certId", Message: "The private key of certificate " + x.Name + " is unresolved; set it before applying.", Key: "config.field.certificateKeyUnresolved", Params: map[string]any{"certificate": x.Name}})
		}
		if j := slices.IndexFunc(d.PKI.TLSCryptKeys, func(k tlsCryptKey) bool { return k.ID == o.TLSCryptKeyID }); j >= 0 && d.PKI.TLSCryptKeys[j].KeyRef.Unresolved {
			out = append(out, FieldError{Path: p + "/tlsCryptKeyId", Message: "The tls-crypt key " + d.PKI.TLSCryptKeys[j].Name + " is unresolved; set it before applying.", Key: "config.openvpn.tlsCryptKeyUnresolved", Params: map[string]any{"key": d.PKI.TLSCryptKeys[j].Name}})
		}
	}
	return out
}

// realizedOpenVPNSecrets are the passwords, tls-crypt keys and certificate keys enabled instances render.
func realizedOpenVPNSecrets(d *declaration, secrets secretDocument, certs map[string]*pkiCertificate, into map[string]string, addCertKey func(id, key string)) {
	for i := range d.VPN.OpenVPN {
		o := &d.VPN.OpenVPN[i]
		if !o.Enabled {
			continue
		}
		for _, s := range o.secrets() {
			if !s.ref.Unresolved {
				into[s.ref.Secret] = secrets.Scopes["core"][s.ref.Secret].Value
			}
		}
		if j := slices.IndexFunc(d.PKI.TLSCryptKeys, func(k tlsCryptKey) bool { return k.ID == o.TLSCryptKeyID }); j >= 0 && !d.PKI.TLSCryptKeys[j].KeyRef.Unresolved {
			ref := d.PKI.TLSCryptKeys[j].KeyRef.Secret
			into[ref] = secrets.Scopes["core"][ref].Value
		}
		if x := certs[o.CertID]; x != nil && !x.KeyRef.Unresolved {
			addCertKey(x.ID, secrets.Scopes["core"][x.KeyRef.Secret].Value)
		}
	}
}

// OpenVPNInstance is a saved instance's public part, for its status, disconnect and profile export.
type OpenVPNInstance struct {
	ID, Name, Role, Ifname, Protocol string
	Enabled                          bool
	Port                             int
	CAID, CertID, TLSCryptKeyID      string
	DataCiphers                      []string
}

// OpenVPNInstances returns the saved head's OpenVPN instances, secrets left out.
func (s *Store) OpenVPNInstances(ctx context.Context) (result []OpenVPNInstance, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		for _, o := range state.Config.VPN.OpenVPN {
			result = append(result, OpenVPNInstance{ID: o.ID, Name: o.Name, Role: o.Role, Ifname: o.Ifname, Protocol: o.Protocol,
				Enabled: o.Enabled, Port: o.Port, CAID: o.CAID, CertID: o.CertID, TLSCryptKeyID: o.TLSCryptKeyID, DataCiphers: o.DataCiphers})
		}
		return nil
	})
	return
}
