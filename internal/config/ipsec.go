package config

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of IPsec connections.
const (
	fieldAddressOrDnsNameExpected  msg.Key = "config.field.addressOrDnsNameExpected"
	fieldCaUnknown                 msg.Key = "config.field.caUnknown"
	fieldCertificateUnknown        msg.Key = "config.field.certificateUnknown"
	fieldIfnameTaken               msg.Key = "config.field.ifnameTaken"
	fieldPrefixDuplicate           msg.Key = "config.field.prefixDuplicate"
	fieldPrefixExpected            msg.Key = "config.field.prefixExpected"
	fieldUnicastAddressExpected    msg.Key = "config.field.unicastAddressExpected"
	ipsecAddressWithPrefixExpected msg.Key = "config.ipsec.addressWithPrefixExpected"
	ipsecAnyRemoteOnlyRoadWarrior  msg.Key = "config.ipsec.anyRemoteOnlyRoadWarrior"
	ipsecEAPPasswordNotStored      msg.Key = "config.ipsec.eapPasswordNotStored"
	ipsecEapOneConnection          msg.Key = "config.ipsec.eapOneConnection"
	ipsecEapUsernameInvalid        msg.Key = "config.ipsec.eapUsernameInvalid"
	ipsecEapUsernameTaken          msg.Key = "config.ipsec.eapUsernameTaken"
	ipsecEapUsernameWildcard       msg.Key = "config.ipsec.eapUsernameWildcard"
	ipsecEapUsersOnlyForEap        msg.Key = "config.ipsec.eapUsersOnlyForEap"
	ipsecEapUsersRequired          msg.Key = "config.ipsec.eapUsersRequired"
	ipsecEspProposalWeak           msg.Key = "config.ipsec.espProposalWeak"
	ipsecIdentityInvalid           msg.Key = "config.ipsec.identityInvalid"
	ipsecIfnameRequired            msg.Key = "config.ipsec.ifnameRequired"
	ipsecIkeProposalWeak           msg.Key = "config.ipsec.ikeProposalWeak"
	ipsecLocalCertOnlyForCert      msg.Key = "config.ipsec.localCertOnlyForCert"
	ipsecLocalCertRequired         msg.Key = "config.ipsec.localCertRequired"
	ipsecLocalSubnetsRequired      msg.Key = "config.ipsec.localSubnetsRequired"
	ipsecPSKNotStored              msg.Key = "config.ipsec.pskNotStored"
	ipsecPolicyNoAddresses         msg.Key = "config.ipsec.policyNoAddresses"
	ipsecPolicyNoIfname            msg.Key = "config.ipsec.policyNoIfname"
	ipsecPolicyNoXfrm              msg.Key = "config.ipsec.policyNoXfrm"
	ipsecPoolInvalid               msg.Key = "config.ipsec.poolInvalid"
	ipsecPoolOnlyRoadWarrior       msg.Key = "config.ipsec.poolOnlyRoadWarrior"
	ipsecPoolRequired              msg.Key = "config.ipsec.poolRequired"
	ipsecPskIdentityConflict       msg.Key = "config.ipsec.pskIdentityConflict"
	ipsecPskOnlyForPsk             msg.Key = "config.ipsec.pskOnlyForPsk"
	ipsecPskRequired               msg.Key = "config.ipsec.pskRequired"
	ipsecRemoteCaOnlyForCert       msg.Key = "config.ipsec.remoteCaOnlyForCert"
	ipsecRemoteCaRequired          msg.Key = "config.ipsec.remoteCaRequired"
	ipsecRemoteRequired            msg.Key = "config.ipsec.remoteRequired"
	ipsecRemoteSubnetsRequired     msg.Key = "config.ipsec.remoteSubnetsRequired"
	ipsecRoadWarriorRemoteSubnets  msg.Key = "config.ipsec.roadWarriorRemoteSubnets"
	ipsecRoadWarriorStartAction    msg.Key = "config.ipsec.roadWarriorStartAction"
	ipsecXfrmIdRequired            msg.Key = "config.ipsec.xfrmIdRequired"
	ipsecXfrmIdTaken               msg.Key = "config.ipsec.xfrmIdTaken"
	ipsecZoneRequired              msg.Key = "config.ipsec.zoneRequired"
	natPolicyOneToOne              msg.Key = "config.nat.policyOneToOne"
)

// ipsecConnection is one strongSwan IKEv2 connection. A route-based or road-warrior connection runs over its own
// XFRM interface; a policy-based one is matched by its kernel policies' reqid.
type ipsecConnection struct {
	identity
	Enabled         bool      `json:"enabled"`
	Mode            string    `json:"mode"`
	Ifname          string    `json:"ifname,omitempty"`
	XFRMIfID        int       `json:"xfrmIfId,omitempty"`
	Zone            string    `json:"zone,omitempty"`
	TunnelAddresses []string  `json:"tunnelAddresses,omitempty"`
	LocalSegment    string    `json:"localSegment,omitempty"`
	LocalAddress    string    `json:"localAddress,omitempty"`
	RemoteAddress   string    `json:"remoteAddress,omitempty"`
	IKEVersion      int       `json:"ikeVersion"`
	Proposals       []string  `json:"proposals,omitempty"`
	ESPProposals    []string  `json:"espProposals,omitempty"`
	Auth            ipsecAuth `json:"auth"`
	LocalSubnets    []string  `json:"localSubnets,omitempty"`
	RemoteSubnets   []string  `json:"remoteSubnets,omitempty"`
	VirtualPool     []string  `json:"virtualPool,omitempty"`
	DPDDelaySeconds *int      `json:"dpdDelaySeconds,omitempty"`
	StartAction     string    `json:"startAction,omitempty"`
	NATTraversal    *bool     `json:"natTraversal,omitempty"`
}

type ipsecAuth struct {
	LocalType   string           `json:"localType"`
	RemoteType  string           `json:"remoteType"`
	LocalID     string           `json:"localId"`
	RemoteID    string           `json:"remoteId,omitempty"`
	PSKRef      *secretReference `json:"pskRef,omitempty"`
	LocalCertID string           `json:"localCertId,omitempty"`
	CAID        string           `json:"caId,omitempty"`
	EAPUsers    []ipsecEAPUser   `json:"eapUsers,omitempty"`
}

type ipsecEAPUser struct {
	Username    string          `json:"username"`
	PasswordRef secretReference `json:"passwordRef"`
}

const defaultIPsecDPD = 30

// xfrm says the connection runs over its own XFRM interface, which routes and zones name.
func (c *ipsecConnection) xfrm() bool { return c.Mode == "route-based" || c.Mode == "road-warrior" }

func (c *ipsecConnection) secrets() []channelSecret {
	var out []channelSecret
	if c.Auth.PSKRef != nil {
		out = append(out, channelSecret{"/auth/pskRef", c.Auth.PSKRef})
	}
	for i := range c.Auth.EAPUsers {
		out = append(out, channelSecret{fmt.Sprintf("/auth/eapUsers/%d/passwordRef", i), &c.Auth.EAPUsers[i].PasswordRef})
	}
	return out
}

// ipsecSecretFields are the secret references a written connection holds, once prepareIPsec settled the kept ones.
func ipsecSecretFields(value map[string]any) []secretField {
	auth, _ := value["auth"].(map[string]any)
	if auth == nil {
		return nil
	}
	var out []secretField
	if auth["pskRef"] != nil {
		out = append(out, secretField{"/auth/pskRef", auth, "pskRef"})
	}
	users, _ := auth["eapUsers"].([]any)
	for i, u := range users {
		if user, ok := u.(map[string]any); ok && user["passwordRef"] != nil {
			out = append(out, secretField{fmt.Sprintf("/auth/eapUsers/%d/passwordRef", i), user, "passwordRef"})
		}
	}
	return out
}

// prepareIPsec settles a written connection before its secrets are read: a pskRef written as {} keeps the stored
// one, and an EAP user's passwordRef written as {} keeps that user's (by username). Left out, pskRef is cleared.
func prepareIPsec(value map[string]any, old any) (string, error) {
	before, _ := old.(*ipsecConnection)
	auth, _ := value["auth"].(map[string]any)
	if auth == nil {
		return "", nil
	}
	empty := func(v any) bool { m, ok := v.(map[string]any); return ok && len(m) == 0 }
	if empty(auth["pskRef"]) {
		delete(auth, "pskRef")
		if before != nil && before.Auth.PSKRef != nil {
			auth["pskRef"] = secretRefMap(before.Auth.PSKRef)
		} else {
			return "/auth/pskRef", msg.New(ipsecPSKNotStored, "No pre-shared key is stored to keep; set one.")
		}
	}
	users, _ := auth["eapUsers"].([]any)
	for i, u := range users {
		user, ok := u.(map[string]any)
		if !ok || !empty(user["passwordRef"]) {
			continue
		}
		delete(user, "passwordRef")
		j := -1
		if before != nil {
			j = slices.IndexFunc(before.Auth.EAPUsers, func(e ipsecEAPUser) bool { return e.Username == user["username"] })
		}
		if j < 0 {
			return fmt.Sprintf("/auth/eapUsers/%d/passwordRef", i), msg.New(ipsecEAPPasswordNotStored, "No password is stored for this user to keep; set one.")
		}
		user["passwordRef"] = secretRefMap(&before.Auth.EAPUsers[j].PasswordRef)
	}
	return "", nil
}

// swanText is a value safe inside a quoted swanctl.conf string: printable, without spaces, quotes, braces, comments
// or escapes, so no value can end its string or open a section.
func swanText(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || strings.ContainsRune(`{}"'#\`, r)
	})
}

// validIPsecProposal rejects malformed hyphenated proposals, the strongSwan "default" keyword (which enables
// legacy 3DES/SHA1 algorithms), and weak or deprecated algorithms (DES, 3DES, Blowfish, CAST, NULL, MD5, SHA1,
// MODP768/1024/1536, ECP192, NONE).
func validIPsecProposal(proposal string) bool {
	if proposal == "" || proposal == "default" {
		return false
	}
	tokens := strings.Split(proposal, "-")
	for _, tok := range tokens {
		if tok == "" {
			return false
		}
		switch tok {
		case "default", "des", "3des", "null", "none", "modpnone",
			"md5", "prfmd5", "sha1", "prfsha1",
			"modp768", "modp1024", "modp1536", "modp1024s160", "modp2048s224", "modp2048s256", "ecp192":
			return false
		}
		for _, prefix := range []string{"des", "3des", "blowfish", "cast", "null", "md5", "prfmd5", "sha1", "prfsha1"} {
			if strings.HasPrefix(tok, prefix) {
				return false
			}
		}
	}
	return true
}

// reservedPoolRanges are special-use IPv4/IPv6 ranges that a road-warrior virtual IP pool must never overlap.
var reservedPoolRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func overlapsReservedPool(p netip.Prefix) bool {
	if p.Bits() == 0 {
		return true
	}
	for _, r := range reservedPoolRanges {
		if p.Overlaps(r) {
			return true
		}
	}
	return false
}

// normalizeSwanIdentity maps equivalent strongSwan identity spellings (such as "gw.example.com", "@gw.example.com",
// "fqdn:gw.example.com", "ipv4:...", "@@user", "email:...", "rfc822:...", "userfqdn:...", DNs; typed asn1dn:/keyid: values stay literal)
// onto one canonical key so PSK identity-pair collision detection matches strongSwan's parser.
func normalizeSwanIdentity(s string) string {
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "ipv4:"), strings.HasPrefix(lower, "ipv6:"):
		// A type prefix takes the value as literal text, never a binary address: "ipv4:192.0.2.1" is not "192.0.2.1".
		return lower[:5] + s[5:]
	case strings.HasPrefix(lower, "fqdn:"), strings.HasPrefix(lower, "dns:"):
		_, v, _ := strings.Cut(s, ":")
		return "fqdn:" + strings.ToLower(v)
	case strings.HasPrefix(lower, "email:"):
		return "rfc822:" + strings.ToLower(s[6:])
	case strings.HasPrefix(lower, "rfc822:"):
		return "rfc822:" + strings.ToLower(s[7:])
	case strings.HasPrefix(lower, "userfqdn:"):
		return "rfc822:" + strings.ToLower(s[9:])
	case strings.HasPrefix(lower, "asn1dn:"):
		return lower[:7] + s[7:] // literal bytes, like every typed non-string identity
	case strings.HasPrefix(lower, "keyid:"):
		return lower[:6] + s[6:]
	case strings.HasPrefix(s, "@@"):
		return "rfc822:" + strings.ToLower(s[2:])
	case strings.HasPrefix(s, "@"):
		return "fqdn:" + strings.ToLower(s[1:])
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return "ip:" + a.String()
	}
	if strings.ContainsRune(s, '=') {
		return normalizeDN(s)
	}
	if strings.ContainsRune(s, '@') {
		return "rfc822:" + lower
	}
	return "fqdn:" + lower
}

// pskPairKey is a PSK's owner set: strongSwan records no direction, so (a, b) and (b, a) are one pair.
func pskPairKey(local, remote string) string {
	ids := []string{normalizeSwanIdentity(local), normalizeSwanIdentity(remote)}
	slices.Sort(ids)
	return ids[0] + "\x00" + ids[1]
}

// policyOneToOneMessage refuses 1:1 NAT on a policy-based IPsec zone: that traffic leaves exempt from NAT, and
// translating it would need phase-2 selectors covering the external addresses.
const policyOneToOneMessage = "1:1 NAT cannot translate policy-based IPsec traffic. Use a route-based connection for this zone, or put the 1:1 entry on another zone."

// policyIPsecZone reports whether an enabled policy-based IPsec connection belongs to zone.
func policyIPsecZone(d *declaration, zone string) bool {
	return slices.ContainsFunc(d.VPN.IPsec, func(c ipsecConnection) bool { return c.Enabled && !c.xfrm() && c.Zone == zone })
}

// wildcardSwanIdentity reports identities strongSwan matches against others (ID_ANY, "*" wildcards, ^...$ regexes,
// subnets and ranges):
// as an EAP secret's owner one would hand its password to every user name.
func wildcardSwanIdentity(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil && a.IsUnspecified() || strings.HasPrefix(s, "%") || strings.ContainsAny(s, "*^") {
		return true
	}
	// Subnets and address ranges match every address inside them.
	lower := strings.ToLower(s)
	for _, typ := range []string{"ipv4net:", "ipv6net:", "ipv4range:", "ipv6range:"} {
		if strings.HasPrefix(lower, typ) {
			return true
		}
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	from, to, isRange := strings.Cut(s, "-")
	_, errFrom := netip.ParseAddr(from)
	_, errTo := netip.ParseAddr(to)
	return isRange && errFrom == nil && errTo == nil
}

// normalizeDN drops spaces around separators and folds case, as strongSwan's ASN.1 DN parse and comparison do;
// folding value case too errs toward reporting a collision.
// shortcut: escaped commas or equals signs inside values are not parsed; use pkix if such IDs appear.
func normalizeDN(s string) string {
	parts := strings.Split(s, ",")
	for i, part := range parts {
		k, v, _ := strings.Cut(part, "=")
		parts[i] = strings.TrimSpace(k) + "=" + strings.TrimSpace(v)
	}
	return "dn:" + strings.ToLower(strings.Join(parts, ","))
}

func validateIPsec(d *declaration) []FieldError {
	var out []FieldError
	bad := func(path string, m *msg.Error) {
		if len(out) < 100 {
			out = append(out, fieldError(path, m))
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
	certs := certificateIndex(d)
	seen := map[string]bool{}
	seenEAP := map[string]bool{}
	eapConn := false
	pskPairs := map[string]string{}
	for i := range d.VPN.IPsec {
		c := &d.VPN.IPsec[i]
		p := fmt.Sprintf("/vpn/ipsec/%d", i)
		if seen[c.ID] {
			bad(p+"/id", msg.New(fieldIDDuplicate, "Duplicate object identity."))
		}
		if invalidText(c.Name, true) {
			bad(p+"/name", msg.New(fieldControlCharacters, "Control or format characters are not allowed."))
		}
		if seen["name:"+c.Name] {
			bad(p+"/name", msg.New(fieldNameTaken, "Name already exists in this collection."))
		}
		seen[c.ID], seen["name:"+c.Name] = true, true
		if c.xfrm() {
			if c.Ifname == "" {
				bad(p+"/ifname", msg.New(ipsecIfnameRequired, "A route-based or road-warrior connection needs an interface name."))
			} else if seen["if:"+c.Ifname] {
				bad(p+"/ifname", msg.New(fieldIfnameTaken, "Another interface has this name."))
			}
			if c.XFRMIfID == 0 {
				bad(p+"/xfrmIfId", msg.New(ipsecXfrmIdRequired, "A route-based or road-warrior connection needs an XFRM interface ID."))
			} else if seen[fmt.Sprintf("xfrm:%d", c.XFRMIfID)] {
				bad(p+"/xfrmIfId", msg.New(ipsecXfrmIdTaken, "Another connection has this XFRM interface ID."))
			}
			seen["if:"+c.Ifname], seen[fmt.Sprintf("xfrm:%d", c.XFRMIfID)] = true, true
		} else {
			if c.Ifname != "" {
				bad(p+"/ifname", msg.New(ipsecPolicyNoIfname, "A policy-based connection has no interface."))
			}
			if c.XFRMIfID != 0 {
				bad(p+"/xfrmIfId", msg.New(ipsecPolicyNoXfrm, "A policy-based connection has no XFRM interface."))
			}
			if len(c.TunnelAddresses) > 0 {
				bad(p+"/tunnelAddresses", msg.New(ipsecPolicyNoAddresses, "A policy-based connection has no interface to hold addresses."))
			}
		}
		if c.Zone != "" && !zones[c.Zone] {
			bad(p+"/zone", msg.New(fieldZoneUnknown, "Unknown zone."))
		} else if c.Zone == "" && c.Enabled {
			bad(p+"/zone", msg.New(ipsecZoneRequired, "An enabled connection needs a zone."))
		} else if c.Enabled && !c.xfrm() && slices.ContainsFunc(d.NAT.OneToOne, func(o oneToOne) bool { return o.Enabled && !o.NoBinat && o.Zone == c.Zone }) {
			bad(p+"/zone", msg.New(natPolicyOneToOne, policyOneToOneMessage))
		}
		if c.LocalSegment != "" && !segments[c.LocalSegment] {
			bad(p+"/localSegment", msg.New(fieldSegmentUnknown, "Expected a segment of this configuration."))
		}
		if c.LocalAddress != "" {
			if a, err := netip.ParseAddr(c.LocalAddress); err != nil || a.Zone() != "" || a.Is4In6() || !validUnicast(a) {
				bad(p+"/localAddress", msg.New(fieldUnicastAddressExpected, "Expected a unicast IPv4 or IPv6 address."))
			}
		}
		switch {
		case c.Mode == "road-warrior" && (c.RemoteAddress == "" || c.RemoteAddress == "%any"):
		case c.RemoteAddress == "":
			bad(p+"/remoteAddress", msg.New(ipsecRemoteRequired, "A site-to-site connection needs the remote gateway's address or name."))
		case c.RemoteAddress == "%any":
			bad(p+"/remoteAddress", msg.New(ipsecAnyRemoteOnlyRoadWarrior, "Only a road-warrior connection accepts any remote address."))
		default:
			if a, err := netip.ParseAddr(c.RemoteAddress); err == nil {
				if a.Zone() != "" || a.Is4In6() || !validUnicast(a) {
					bad(p+"/remoteAddress", msg.New(fieldUnicastAddressExpected, "Expected a unicast IPv4 or IPv6 address."))
				}
			} else if !validEndpointHost(c.RemoteAddress) {
				bad(p+"/remoteAddress", msg.New(fieldAddressOrDnsNameExpected, "Expected an IPv4 or IPv6 address or a DNS name."))
			}
		}
		for j, prop := range c.Proposals {
			if !validIPsecProposal(prop) {
				bad(fmt.Sprintf("%s/proposals/%d", p, j), msg.New(ipsecIkeProposalWeak, "Weak, deprecated, or malformed IKE proposal."))
			}
		}
		for j, prop := range c.ESPProposals {
			if !validIPsecProposal(prop) {
				bad(fmt.Sprintf("%s/espProposals/%d", p, j), msg.New(ipsecEspProposalWeak, "Weak, deprecated, or malformed ESP proposal."))
			}
		}
		if c.Mode == "road-warrior" && c.StartAction != "" && c.StartAction != "none" {
			bad(p+"/startAction", msg.New(ipsecRoadWarriorStartAction, "A road-warrior connection waits for its clients: its start action is none."))
		}
		prefixes := func(field string, list []string, host, pool bool) {
			masked := map[netip.Prefix]bool{}
			for j, s := range list {
				x, err := netip.ParsePrefix(s)
				fp := fmt.Sprintf("%s/%s/%d", p, field, j)
				m := x.Masked()
				switch {
				case err != nil || x.Addr().Is4In6() || x.Addr().Zone() != "":
					bad(fp, msg.New(fieldPrefixExpected, "Expected an IPv4 or IPv6 prefix in CIDR notation."))
					continue
				case host && !validUnicast(x.Addr()):
					bad(fp, msg.New(ipsecAddressWithPrefixExpected, "Expected a unicast IPv4 or IPv6 address with its prefix length."))
					continue
				case pool && overlapsReservedPool(m):
					bad(fp, msg.New(ipsecPoolInvalid, "Virtual pool must be a routable non-default unicast prefix."))
					continue
				}
				key := m
				if host {
					key = x
				}
				// Duplicates are refused after masking, so the stored list stays unique.
				if masked[key] {
					bad(fp, msg.New(fieldPrefixDuplicate, "Duplicate prefix."))
				}
				masked[key] = true
			}
		}
		prefixes("tunnelAddresses", c.TunnelAddresses, true, false)
		prefixes("localSubnets", c.LocalSubnets, false, false)
		prefixes("remoteSubnets", c.RemoteSubnets, false, false)
		prefixes("virtualPool", c.VirtualPool, false, true)
		switch c.Mode {
		case "policy-based":
			if len(c.LocalSubnets) == 0 {
				bad(p+"/localSubnets", msg.New(ipsecLocalSubnetsRequired, "A policy-based connection needs its local subnets."))
			}
			if len(c.RemoteSubnets) == 0 {
				bad(p+"/remoteSubnets", msg.New(ipsecRemoteSubnetsRequired, "A policy-based connection needs its remote subnets."))
			}
		case "road-warrior":
			if len(c.VirtualPool) == 0 {
				bad(p+"/virtualPool", msg.New(ipsecPoolRequired, "A road-warrior connection needs a pool of client addresses."))
			}
			if len(c.RemoteSubnets) > 0 {
				bad(p+"/remoteSubnets", msg.New(ipsecRoadWarriorRemoteSubnets, "A road-warrior client's traffic selector is the address it is given."))
			}
		}
		if c.Mode != "road-warrior" && len(c.VirtualPool) > 0 {
			bad(p+"/virtualPool", msg.New(ipsecPoolOnlyRoadWarrior, "Only a road-warrior connection hands out addresses."))
		}
		a := &c.Auth
		ap := p + "/auth"
		if !swanText(a.LocalID, 255) {
			bad(ap+"/localId", msg.New(ipsecIdentityInvalid, "Expected an identity without spaces, quotes, braces, # or backslashes."))
		}
		if a.RemoteID != "" && !swanText(a.RemoteID, 255) {
			bad(ap+"/remoteId", msg.New(ipsecIdentityInvalid, "Expected an identity without spaces, quotes, braces, # or backslashes."))
		}
		psk := a.LocalType == "psk" || a.RemoteType == "psk"
		if psk && a.PSKRef == nil {
			bad(ap+"/pskRef", msg.New(ipsecPskRequired, "Pre-shared key authentication needs a pre-shared key."))
		} else if !psk && a.PSKRef != nil {
			bad(ap+"/pskRef", msg.New(ipsecPskOnlyForPsk, "A pre-shared key is used only with psk authentication."))
		} else if psk && a.LocalID != "" && a.PSKRef != nil {
			pairKey := pskPairKey(a.LocalID, a.RemoteID)
			if prev, exists := pskPairs[pairKey]; exists && prev != a.PSKRef.Secret {
				field := "/remoteId"
				if a.RemoteID == "" {
					field = "/localId"
				}
				bad(ap+field, msg.New(ipsecPskIdentityConflict, "Another PSK connection already uses this identity pair with a different secret."))
			}
			pskPairs[pairKey] = a.PSKRef.Secret
		}
		if a.LocalType == "cert" {
			if a.LocalCertID == "" {
				bad(ap+"/localCertId", msg.New(ipsecLocalCertRequired, "Certificate authentication needs the local certificate."))
			} else if certs[a.LocalCertID] == nil {
				bad(ap+"/localCertId", msg.New(fieldCertificateUnknown, "Expected a certificate of this configuration."))
			}
		} else if a.LocalCertID != "" {
			bad(ap+"/localCertId", msg.New(ipsecLocalCertOnlyForCert, "A local certificate is used only with cert authentication."))
		}
		if a.RemoteType == "cert" {
			if a.CAID == "" {
				bad(ap+"/caId", msg.New(ipsecRemoteCaRequired, "Certificate authentication needs the CA that signs the remote's certificate."))
			} else if !cas[a.CAID] {
				bad(ap+"/caId", msg.New(fieldCaUnknown, "Expected a certificate authority of this configuration."))
			}
		} else if a.CAID != "" {
			bad(ap+"/caId", msg.New(ipsecRemoteCaOnlyForCert, "A CA is used only when the remote authenticates with a certificate."))
		}
		if a.RemoteType == "eap-mschapv2" {
			if len(a.EAPUsers) == 0 {
				bad(ap+"/eapUsers", msg.New(ipsecEapUsersRequired, "EAP-MSCHAPv2 authentication needs at least one user."))
			}
			// strongSwan's local EAP secrets cannot be scoped to one connection: a second one would admit the first's users.
			if c.Enabled && eapConn {
				bad(ap+"/remoteType", msg.New(ipsecEapOneConnection, "Only one enabled connection may use EAP-MSCHAPv2 authentication."))
			}
			eapConn = eapConn || c.Enabled
		} else if len(a.EAPUsers) > 0 {
			bad(ap+"/eapUsers", msg.New(ipsecEapUsersOnlyForEap, "EAP users are used only with eap-mschapv2 authentication."))
		}
		for j, u := range a.EAPUsers {
			up := fmt.Sprintf("%s/eapUsers/%d/username", ap, j)
			if !swanText(u.Username, 64) {
				bad(up, msg.New(ipsecEapUsernameInvalid, "Expected a user name without spaces, quotes, braces, # or backslashes."))
			} else if wildcardSwanIdentity(u.Username) {
				bad(up, msg.New(ipsecEapUsernameWildcard, "A user name cannot be a wildcard or pattern identity."))
			} else if seenEAP[u.Username] {
				bad(up, msg.New(ipsecEapUsernameTaken, "Another EAP user already has this username."))
			}
			seenEAP[u.Username] = true
		}
	}
	return out
}

// canonicalizeIPsec stores one spelling of a validated connection: defaults set and prefixes masked.
func canonicalizeIPsec(c *ipsecConnection) {
	if c.DPDDelaySeconds == nil {
		dpd := defaultIPsecDPD
		c.DPDDelaySeconds = &dpd
	}
	if c.StartAction == "" {
		c.StartAction = map[bool]string{true: "none", false: "trap"}[c.Mode == "road-warrior"]
	}
	if c.NATTraversal == nil {
		yes := true
		c.NATTraversal = &yes
	}
	if c.RemoteAddress == "%any" {
		c.RemoteAddress = ""
	}
	if a, err := netip.ParseAddr(c.RemoteAddress); err == nil {
		c.RemoteAddress = a.String()
	}
	if a, err := netip.ParseAddr(c.LocalAddress); err == nil {
		c.LocalAddress = a.String()
	}
	for i, s := range c.TunnelAddresses {
		if x, err := netip.ParsePrefix(s); err == nil {
			c.TunnelAddresses[i] = x.String()
		}
	}
	for _, list := range [][]string{c.LocalSubnets, c.RemoteSubnets, c.VirtualPool} {
		for i, s := range list {
			if x, err := netip.ParsePrefix(s); err == nil {
				list[i] = x.Masked().String()
			}
		}
	}
	for _, list := range []*[]string{&c.TunnelAddresses, &c.LocalSubnets, &c.RemoteSubnets, &c.VirtualPool, &c.Proposals, &c.ESPProposals} {
		if len(*list) == 0 {
			*list = nil
		}
	}
	if len(c.Auth.EAPUsers) == 0 {
		c.Auth.EAPUsers = nil
	}
}

// checkIPsecSecrets refuses an empty pre-shared key or EAP password on a connection written in this batch
// (or on every connection when written is nil, as during a backup restore).
func checkIPsecSecrets(d *declaration, secrets secretDocument, written map[objectKey][]byte) []FieldError {
	var out []FieldError
	for i := range d.VPN.IPsec {
		c := &d.VPN.IPsec[i]
		if written != nil {
			if _, ok := written[objectKey{"vpn.ipsec", c.ID}]; !ok {
				continue
			}
		}
		for _, s := range c.secrets() {
			if !s.ref.Unresolved && secrets.Scopes["core"][s.ref.Secret].Value == "" {
				out = append(out, fieldError(fmt.Sprintf("/vpn/ipsec/%d%s", i, s.path), msg.New(fieldSecretEmpty, "Expected a non-empty secret.")))
			}
		}
	}
	return out
}

// unresolvedIPsec is where an enabled connection would run without a secret: its pre-shared key, an EAP user's
// password, or its certificate's private key.
func unresolvedIPsec(d *declaration) []FieldError {
	var out []FieldError
	certs := certificateIndex(d)
	for i := range d.VPN.IPsec {
		c := &d.VPN.IPsec[i]
		if !c.Enabled {
			continue
		}
		for _, s := range c.secrets() {
			if s.ref.Unresolved {
				out = append(out, fieldError(fmt.Sprintf("/vpn/ipsec/%d%s", i, s.path), msg.New(fieldSecretUnresolved, "Secret "+s.ref.Secret+" is unresolved; explicitly bind or set it before applying.").With(map[string]any{"secret": s.ref.Secret})))
			}
		}
		if x := certs[c.Auth.LocalCertID]; x != nil && x.KeyRef.Unresolved {
			out = append(out, fieldError(fmt.Sprintf("/vpn/ipsec/%d/auth/localCertId", i), msg.New(fieldCertificateKeyUnresolved, "The private key of certificate "+x.Name+" is unresolved; set it before applying.").With(map[string]any{"certificate": x.Name})))
		}
	}
	return out
}

// realizedIPsecSecrets are the pre-shared keys and EAP passwords, and the certificate keys, enabled connections render.
func realizedIPsecSecrets(d *declaration, secrets secretDocument, certs map[string]*pkiCertificate, into map[string]string, addCertKey func(id, key string)) {
	for i := range d.VPN.IPsec {
		c := &d.VPN.IPsec[i]
		if !c.Enabled {
			continue
		}
		for _, s := range c.secrets() {
			if !s.ref.Unresolved {
				into[s.ref.Secret] = secrets.Scopes["core"][s.ref.Secret].Value
			}
		}
		if x := certs[c.Auth.LocalCertID]; x != nil && !x.KeyRef.Unresolved {
			addCertKey(x.ID, secrets.Scopes["core"][x.KeyRef.Secret].Value)
		}
	}
}

// IPsecConnection is a saved connection's public part, for its status and its initiate and terminate actions.
type IPsecConnection struct {
	ID, Name, Mode string
	Enabled        bool
}

// IPsecConnections returns the saved head's IPsec connections, secrets left out.
func (s *Store) IPsecConnections(ctx context.Context) (result []IPsecConnection, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		for _, c := range state.Config.VPN.IPsec {
			result = append(result, IPsecConnection{ID: c.ID, Name: c.Name, Mode: c.Mode, Enabled: c.Enabled})
		}
		return nil
	})
	return
}
