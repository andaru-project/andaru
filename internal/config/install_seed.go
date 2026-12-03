package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/crypto/ssh"
)

// Message keys of the install seed's reader.
const (
	installSeedAddressing         msg.Key = "config.installSeed.addressing"
	installSeedDelegatedNeedsWAN  msg.Key = "config.installSeed.delegatedNeedsWan"
	installSeedForm               msg.Key = "config.installSeed.form"
	installSeedGatewayOutside     msg.Key = "config.installSeed.gatewayOutsideSubnet"
	installSeedGatewayRequired    msg.Key = "config.installSeed.gatewayRequired"
	installSeedMACInvalid         msg.Key = "config.installSeed.macInvalid"
	installSeedMACShared          msg.Key = "config.installSeed.macShared"
	installSeedModeNotOffered     msg.Key = "config.installSeed.modeNotOffered"
	installSeedPoolOutside        msg.Key = "config.installSeed.poolOutsideSubnet"
	installSeedPoolHoldsAddress   msg.Key = "config.installSeed.poolHoldsAddress"
	installSeedPPPoECredentials   msg.Key = "config.installSeed.pppoeCredentials"
	installSeedPPPoEMismatch      msg.Key = "config.installSeed.pppoeMismatch"
	installSeedServeNeedsStatic   msg.Key = "config.installSeed.serveNeedsStatic"
	installSeedSSHKey             msg.Key = "config.installSeed.sshKey"
	installSeedSubnetIDTooLarge   msg.Key = "config.installSeed.subnetIdTooLarge"
	installSeedUnaddressed        msg.Key = "config.installSeed.unaddressed"
	installSeedVersionUnsupported msg.Key = "config.installSeed.versionUnsupported"
)

// InstallSeed is the first configuration the ISO's installer wrote (docs/dev/install-seed.md, version 1), read and
// checked by ReadInstallSeed.
type InstallSeed struct {
	Version    int              `json:"version"`
	Management seedManagement   `json:"management"`
	WAN        *seedWAN         `json:"wan"`
	SSHKeys    []InstallSeedKey `json:"sshKeys"`
	// The ports' addressing as written, copied into the first configuration as it is.
	management, wan map[string]any
}

type seedManagement struct {
	MAC        string          `json:"mac"`
	Addressing json.RawMessage `json:"addressing"`
	Serve      *struct {
		DHCP *struct {
			Start string `json:"start"`
			End   string `json:"end"`
		} `json:"dhcp"`
		DNS bool `json:"dns"`
	} `json:"serve"`
}

type seedWAN struct {
	MAC        string          `json:"mac"`
	Addressing json.RawMessage `json:"addressing"`
	PPPoE      *struct {
		Username string `json:"username"`
		// The password stays the JSON text it was written as: it goes into the first configuration as the link's
		// secret, never through a Go string.
		Password json.RawMessage `json:"password"`
	} `json:"pppoe"`
}

// InstallSeedKey is the SSH public key the installer was given.
type InstallSeedKey struct {
	Type    string `json:"type"`
	Blob    string `json:"blob"`
	Comment string `json:"comment"`
}

var (
	seedMAC     = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
	seedKeyType = regexp.MustCompile(`^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(256|384|521)|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-rsa)$`)
)

// ReadInstallSeed reads an install seed strictly: every field known, each port's addressing valid against Andaru's
// schema, and the answers consistent with each other. The validator checks the configuration it becomes when it is
// saved.
func ReadInstallSeed(raw []byte) (InstallSeed, *msg.Error) {
	var s InstallSeed
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, msg.Wrap(installSeedForm, err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return s, msg.Wrap(installSeedForm, errors.New("trailing data"))
	}
	if s.Version != 1 {
		return s, msg.New(installSeedVersionUnsupported).With(map[string]any{"version": s.Version})
	}
	schema, err := seedAddressingSchema()
	if err != nil {
		return s, msg.Wrap(installSeedForm, err)
	}
	ports := []struct {
		name string
		mac  string
		raw  json.RawMessage
		into *map[string]any
	}{{"management", s.Management.MAC, s.Management.Addressing, &s.management}}
	if s.WAN != nil {
		ports = append(ports, struct {
			name string
			mac  string
			raw  json.RawMessage
			into *map[string]any
		}{"wan", s.WAN.MAC, s.WAN.Addressing, &s.wan})
	}
	parsed := map[string]addressing{}
	for _, p := range ports {
		if !seedMAC.MatchString(p.mac) {
			return s, msg.New(installSeedMACInvalid).With(map[string]any{"port": p.name})
		}
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(p.raw))
		if err == nil {
			err = schema.Validate(v)
		}
		var a addressing
		if err == nil {
			err = json.Unmarshal(p.raw, &a)
		}
		if err == nil {
			err = json.Unmarshal(p.raw, p.into)
		}
		if err != nil {
			return s, msg.New(installSeedAddressing).With(map[string]any{"port": p.name, "detail": err.Error()})
		}
		if a.IPv4.Mode == "none" && a.IPv6.Mode == "none" {
			return s, msg.New(installSeedUnaddressed).With(map[string]any{"port": p.name})
		}
		parsed[p.name] = a
	}
	m := parsed["management"]
	if s.WAN != nil && s.WAN.MAC == s.Management.MAC {
		return s, msg.New(installSeedMACShared)
	}
	if m.IPv4.Mode == "ppp" || m.IPv6.Mode == "delegated" && m.IPv6.From != "@wan" {
		return s, msg.New(installSeedModeNotOffered).With(map[string]any{"port": "management"})
	}
	if s.Management.Serve != nil {
		if m.IPv4.Mode != "static" {
			return s, msg.New(installSeedServeNeedsStatic)
		}
		if p := s.Management.Serve.DHCP; p != nil {
			subnet, _ := netip.ParsePrefix(m.IPv4.Addresses[0])
			start, e1 := netip.ParseAddr(p.Start)
			end, e2 := netip.ParseAddr(p.End)
			if e1 != nil || e2 != nil || !subnet.Masked().Contains(start) || !subnet.Masked().Contains(end) || end.Less(start) {
				return s, msg.New(installSeedPoolOutside).With(map[string]any{"start": p.Start, "end": p.End, "subnet": subnet.Masked().String()})
			}
			if own := subnet.Addr(); !own.Less(start) && !end.Less(own) {
				return s, msg.New(installSeedPoolHoldsAddress).With(map[string]any{"start": p.Start, "end": p.End, "address": own.String()})
			}
			if subnet.Bits() <= 30 && (start == subnet.Masked().Addr() || end == broadcast(subnet)) {
				return s, msg.New(installSeedPoolOutside).With(map[string]any{"start": p.Start, "end": p.End, "subnet": subnet.Masked().String()})
			}
		}
	}
	if s.WAN == nil {
		if m.IPv6.Mode == "delegated" {
			return s, msg.New(installSeedDelegatedNeedsWAN)
		}
		return s, checkSeedKeys(s.SSHKeys)
	}
	w := parsed["wan"]
	if w.IPv6.Mode == "delegated" {
		return s, msg.New(installSeedModeNotOffered).With(map[string]any{"port": "wan"})
	}
	if m.IPv6.Mode == "delegated" {
		if w.IPv6.Mode != "dhcp6" || w.IPv6.RequestPrefixLength == nil {
			return s, msg.New(installSeedDelegatedNeedsWAN)
		}
		id, err := strconv.ParseUint(m.IPv6.SubnetID, 16, 16)
		if length := *w.IPv6.RequestPrefixLength; err != nil || id >= 1<<(64-length) {
			return s, msg.New(installSeedSubnetIDTooLarge).With(map[string]any{"subnetId": m.IPv6.SubnetID, "length": length})
		}
	}
	for _, f := range []struct {
		family, mode, gateway string
		addresses             []string
	}{{"IPv4", w.IPv4.Mode, w.IPv4.Gateway, w.IPv4.Addresses}, {"IPv6", w.IPv6.Mode, w.IPv6.Gateway, w.IPv6.Addresses}} {
		if f.mode != "static" {
			continue
		}
		if f.gateway == "" {
			return s, msg.New(installSeedGatewayRequired).With(map[string]any{"family": f.family})
		}
		subnet, _ := netip.ParsePrefix(f.addresses[0])
		gateway, err := netip.ParseAddr(f.gateway)
		if err != nil || !gateway.IsLinkLocalUnicast() && !subnet.Masked().Contains(gateway) {
			return s, msg.New(installSeedGatewayOutside).With(map[string]any{"gateway": f.gateway, "subnet": subnet.Masked().String()})
		}
	}
	if (w.IPv4.Mode == "ppp") != (s.WAN.PPPoE != nil) {
		return s, msg.New(installSeedPPPoEMismatch)
	}
	// The password's form is checked where it is used: the PPPoE renderer refuses one pppd would not take.
	if p := s.WAN.PPPoE; p != nil && (!seedCredential(p.Username) || len(p.Password) < 3 || p.Password[0] != '"') {
		return s, msg.New(installSeedPPPoECredentials)
	}
	return s, checkSeedKeys(s.SSHKeys)
}

// seedCredential is a PPPoE user name pppd takes: 1 to 255 bytes of UTF-8 with no control character.
func seedCredential(v string) bool {
	return v != "" && len(v) <= 255 && utf8.ValidString(v) && !strings.ContainsFunc(v, unicode.IsControl)
}

// checkSeedKeys holds the SSH key to the installer's rules: at most one, of a type it offers, whose blob names that
// type, parses as a key, and has a printable comment.
func checkSeedKeys(keys []InstallSeedKey) *msg.Error {
	if keys == nil || len(keys) > 1 {
		return msg.New(installSeedSSHKey)
	}
	for _, k := range keys {
		blob, err := base64.StdEncoding.DecodeString(k.Blob)
		var key ssh.PublicKey
		if err == nil {
			key, err = ssh.ParsePublicKey(blob)
		}
		if err != nil || !seedKeyType.MatchString(k.Type) || key.Type() != k.Type || len(k.Comment) > 256 ||
			strings.ContainsFunc(k.Comment, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return msg.New(installSeedSSHKey)
		}
	}
	return nil
}

func seedAddressingSchema() (*jsonschema.Schema, error) {
	c, err := newSchemaCompiler(map[string][]byte{schemaURI: SchemaBundle})
	if err != nil {
		return nil, err
	}
	return c.Compile(schemaURI + "#/$defs/addressing")
}

// Batch is the seed as one /api/v1/config/changes batch on an empty configuration: the management port and its segment in a LAN zone, the
// WAN's in a WAN zone (on a PPPoE link, MTU 1492, its password the link's secret), management's DHCP pool and DNS
// service, automatic outbound NAT, and the rules that let the LAN use them and reach the WAN. The WAN segment's
// local ID is "wan", which a delegated management prefix's "@wan" names.
func (s InstallSeed) Batch() ([]byte, error) {
	op := func(o, collection, localID string, value any) map[string]any {
		m := map[string]any{"op": o, "collection": collection, "value": value}
		if localID != "" {
			m["localId"] = localID
		}
		if o == "replace" {
			m["expectedVersion"] = "0"
		}
		return m
	}
	ethernet := func(name, mac string) map[string]any {
		return map[string]any{"name": name, "kind": "ethernet", "permanentMac": mac, "mtu": 1500, "enabled": true}
	}
	rule := func(name string, from, to string, ports ...string) map[string]any {
		return op("create", "rules", "", map[string]any{"name": name, "enabled": true, "action": "accept",
			"from": map[string]any{"zones": []string{from}, "addresses": []string{}},
			"to":   map[string]any{"zones": []string{to}, "addresses": []string{}}, "ports": append([]string{}, ports...), "log": false})
	}
	ops := []map[string]any{
		op("create", "zones", "lan_zone", map[string]any{"name": "LAN"}),
		op("create", "links", "mgmt_link", ethernet("lan0", s.Management.MAC)),
	}
	serve := s.Management.Serve
	servesDNS := serve != nil && serve.DNS
	var upstreams []map[string]any
	if s.WAN != nil {
		wan := s.wan
		// The DNS service, when management has one, asks the static WAN's servers; the host then asks the service.
		if d, ok := wan["dns"].(map[string]any); ok && servesDNS {
			for _, a := range d["servers"].([]any) {
				upstreams = append(upstreams, map[string]any{"address": a, "protocol": "do53"})
			}
			delete(wan, "dns")
		}
		ops = append(ops, op("create", "zones", "wan_zone", map[string]any{"name": "WAN"}))
		link := "wan_link"
		if s.WAN.PPPoE != nil {
			link = "wan_pppoe"
			ops = append(ops, op("create", "links", "wan_link", ethernet("wan0", s.WAN.MAC)),
				op("create", "links", link, map[string]any{"name": "WAN PPPoE", "kind": "pppoe", "parent": "@wan_link", "mtu": 1492,
					"enabled": true, "username": s.WAN.PPPoE.Username,
					"password": map[string]any{"secret": "PPPOE_WAN_PASSWORD", "set": s.WAN.PPPoE.Password, "expectedVersion": "0"}}))
		} else {
			ops = append(ops, op("create", "links", link, ethernet("wan0", s.WAN.MAC)))
		}
		ops = append(ops, op("create", "segments", "wan", map[string]any{"name": "WAN", "link": "@" + link, "zone": "@wan_zone", "addressing": wan}))
	}
	ops = append(ops,
		op("create", "segments", "mgmt_seg", map[string]any{"name": "Management LAN", "link": "@mgmt_link", "zone": "@lan_zone", "addressing": s.management}),
		op("replace", "management", "", map[string]any{"segment": "@mgmt_seg"}))
	if serve != nil && serve.DHCP != nil {
		ops = append(ops, op("create", "dhcp", "", map[string]any{"name": "Management DHCP", "segment": "@mgmt_seg",
			"ranges": []any{map[string]any{"first": serve.DHCP.Start, "last": serve.DHCP.End}}}))
	}
	if servesDNS {
		dns := map[string]any{"mode": "recursive", "segments": []string{"@mgmt_seg"}}
		if len(upstreams) > 0 {
			dns = map[string]any{"mode": "forward", "upstreams": upstreams, "segments": []string{"@mgmt_seg"}}
		}
		ops = append(ops, op("replace", "dns", "", dns),
			op("create", "aliases.ports", "port_dns_udp", map[string]any{"name": "DNS (UDP)", "protocol": "udp", "ports": []string{"53"}}),
			op("create", "aliases.ports", "port_dns_tcp", map[string]any{"name": "DNS (TCP)", "protocol": "tcp", "ports": []string{"53"}}),
			rule("Allow DNS on LAN", "@lan_zone", firewallZone, "@port_dns_udp", "@port_dns_tcp"))
	}
	if s.WAN != nil {
		ops = append(ops, op("replace", "nat.outbound", "", map[string]any{"mode": "automatic"}), rule("Allow LAN to WAN", "@lan_zone", "@wan_zone"))
	}
	return json.Marshal(map[string]any{"operations": ops, "expectedSavedVersion": "0"})
}

// broadcast is an IPv4 subnet's last address.
func broadcast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for bit := p.Bits(); bit < 32; bit++ {
		b[bit/8] |= 1 << uint(7-bit%8)
	}
	return netip.AddrFrom4(b)
}
