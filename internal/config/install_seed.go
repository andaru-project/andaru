package config

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"

	identities "github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the install seed's reader.
const (
	installSeedAddress            msg.Key = "config.installSeed.address"
	installSeedAdminPassword      msg.Key = "config.installSeed.adminPassword"
	installSeedDHCP               msg.Key = "config.installSeed.dhcp"
	installSeedForm               msg.Key = "config.installSeed.form"
	installSeedMACInvalid         msg.Key = "config.installSeed.macInvalid"
	installSeedVersionUnsupported msg.Key = "config.installSeed.versionUnsupported"
)

// InstallSeed is the first configuration the ISO's installer wrote (docs/dev/install-seed.md, version 1), read and
// checked by ReadInstallSeed: the management port and its static IPv4 address, the DHCP server on it, and the hashes
// of the password the operator chose for admin (identity.HashAdminPassword), never the password: the web interface's,
// and the console's, which andaru realize boot gives the OS account admin (#535).
type InstallSeed struct {
	Version    int `json:"version"`
	Management struct {
		MAC     string `json:"mac"`
		Address string `json:"address"`
	} `json:"management"`
	DHCP              ManagementDHCP `json:"dhcp"`
	AdminPasswordHash string         `json:"adminPasswordHash"`
	AdminConsoleHash  string         `json:"adminConsoleHash"`
}

// ManagementDHCP is the DHCP server an install or a factory reset gives the management LAN (#541): off, or on with
// one range of IPv4 addresses. The validator holds the range to the segment's subnet.
type ManagementDHCP struct {
	Enabled bool   `json:"enabled"`
	First   string `json:"first,omitempty"`
	Last    string `json:"last,omitempty"`
}

// wellFormed reports a choice the validator can read: on with two IPv4 addresses in Go's form, or off with none.
func (c ManagementDHCP) wellFormed() bool {
	if !c.Enabled {
		return c.First == "" && c.Last == ""
	}
	first, e1 := netip.ParseAddr(c.First)
	last, e2 := netip.ParseAddr(c.Last)
	return e1 == nil && e2 == nil && first.Is4() && last.Is4() && first.String() == c.First && last.String() == c.Last
}

// entry is the choice as the management segment's DHCP entry, named after the segment as the web interface names it.
func (c ManagementDHCP) entry(segment, name string) dhcpEntry {
	return dhcpEntry{identity: identity{Name: name}, Segment: segment, Ranges: []dhcpRange{{First: c.First, Last: c.Last}}}
}

// DefaultDHCP is the range offered for a management LAN on address: in a block of the subnet's size, at most 256
// addresses, around the address, the offsets from 100/256 to 200/256 of it, so 192.168.1.1/24 gets 192.168.1.100 to
// 192.168.1.199 and a /16 the same 100 addresses of its own /24. An address inside it keeps the larger side. A /30 or
// smaller subnet has no room for one: the server is offered off. The installer derives the same (andaru-install).
func DefaultDHCP(address netip.Prefix) ManagementDHCP {
	if !address.Addr().Is4() || address.Bits() > 29 {
		return ManagementDHCP{}
	}
	size := uint32(1) << min(32-address.Bits(), 8)
	b := address.Addr().As4()
	own := binary.BigEndian.Uint32(b[:])
	base := own &^ (size - 1)
	first, last := base+size*100/256, base+size*200/256-1
	if own >= first && own <= last {
		if own-first >= last-own {
			last = own - 1
		} else {
			first = own + 1
		}
	}
	if first > last {
		return ManagementDHCP{}
	}
	addr := func(n uint32) string {
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], n)
		return netip.AddrFrom4(a).String()
	}
	return ManagementDHCP{Enabled: true, First: addr(first), Last: addr(last)}
}

var seedMAC = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

// ReadInstallSeed reads an install seed strictly: every field known, the MAC address lowercased, and the address an
// IPv4 address with its prefix, in Go's own form, that the validator takes for a segment. The validator checks the
// configuration it becomes when it is saved.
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
	if !seedMAC.MatchString(s.Management.MAC) {
		return s, msg.New(installSeedMACInvalid)
	}
	p, err := netip.ParsePrefix(s.Management.Address)
	if err != nil || !p.Addr().Is4() || p.Bits() < 1 || p.String() != s.Management.Address || !validLocal(p) {
		return s, msg.New(installSeedAddress).With(map[string]any{"address": s.Management.Address})
	}
	if !s.DHCP.wellFormed() {
		return s, msg.New(installSeedDHCP)
	}
	// Its form only: the identity store checks the hash itself when it creates admin.
	if len(s.AdminPasswordHash) > 256 || !strings.HasPrefix(s.AdminPasswordHash, "$argon2id$") ||
		!identities.ValidConsoleHash([]byte(s.AdminConsoleHash)) {
		return s, msg.New(installSeedAdminPassword)
	}
	return s, nil
}

// defaultRules are the box's default rules from the zone lan, called name, pfSense's "Default allow LAN to any rule" as
// two, since "any" never takes the firewall in: one to this firewall and one to any network, any port, both families.
// Both are ordinary rules, edited or deleted as any.
func defaultRules(lan, name string) []rule {
	// A rule's name is held to 128 characters, as a zone's is: a long zone name leaves it out.
	called := func(format, fallback string) string {
		if s := fmt.Sprintf(format, name); utf8.RuneCountInString(s) <= 128 {
			return s
		}
		return fallback
	}
	allow := func(name string, to ...string) rule {
		return rule{identity: identity{Name: name}, Enabled: true, Action: "accept", Ports: []string{},
			From: ruleSide{Zones: []string{lan}, Addresses: []string{}}, To: ruleSide{Zones: append([]string{}, to...), Addresses: []string{}}}
	}
	return []rule{
		allow(called("Allow %s to this firewall", "Default allow to this firewall"), firewallZone),
		allow(called("Allow %s to any network", "Default allow to any network")),
	}
}

// defaultDNS is the box's DNS service, pfSense's resolver: recursive, for the management segment, naming its DHCP
// clients under home.arpa once the administrator turns DHCP on.
func defaultDNS(segment string) *dnsService {
	register := true
	return &dnsService{Mode: "recursive", Segments: []string{segment}, LocalDomain: "home.arpa", RegisterLeases: &register}
}

// Batch is the seed as one /api/v1/config/changes batch on an empty configuration: the management port and its
// segment, with the static address, in a LAN zone, with the box's defaults (KeptDeclaration sets the same): an empty
// WAN zone for the uplink the administrator adds, the default rules, automatic outbound NAT and the DNS resolver; and
// the DHCP server the seed asks for.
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
	addressing := map[string]any{"ipv4": map[string]any{"mode": "static", "addresses": []string{s.Management.Address}}, "ipv6": map[string]any{"mode": "none"}}
	ops := []map[string]any{
		op("create", "zones", "lan_zone", map[string]any{"name": "LAN"}),
		op("create", "zones", "", map[string]any{"name": "WAN"}),
		op("create", "links", "mgmt_link", map[string]any{"name": "lan0", "kind": "ethernet", "permanentMac": s.Management.MAC, "mtu": 1500, "enabled": true}),
		op("create", "segments", "mgmt_seg", map[string]any{"name": "Management LAN", "link": "@mgmt_link", "zone": "@lan_zone", "addressing": addressing}),
		op("replace", "management", "", map[string]any{"segment": "@mgmt_seg"}),
		op("replace", "nat.outbound", "", outbound{Mode: "automatic"}),
		op("replace", "dns", "", defaultDNS("@mgmt_seg")),
	}
	if s.DHCP.Enabled {
		ops = append(ops, op("create", "dhcp", "", map[string]any{"name": "Management LAN", "segment": "@mgmt_seg",
			"ranges": []dhcpRange{{First: s.DHCP.First, Last: s.DHCP.Last}}}))
	}
	for _, r := range defaultRules("@lan_zone", "LAN") {
		// A create names no ID: the store assigns it.
		raw, err := json.Marshal(r)
		var value map[string]any
		if err == nil {
			err = json.Unmarshal(raw, &value)
		}
		if err != nil {
			return nil, err
		}
		delete(value, "id")
		ops = append(ops, op("create", "rules", "", value))
	}
	return json.Marshal(map[string]any{"operations": ops, "expectedSavedVersion": "0"})
}
