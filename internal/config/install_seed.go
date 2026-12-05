package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the install seed's reader.
const (
	installSeedAddress            msg.Key = "config.installSeed.address"
	installSeedForm               msg.Key = "config.installSeed.form"
	installSeedMACInvalid         msg.Key = "config.installSeed.macInvalid"
	installSeedVersionUnsupported msg.Key = "config.installSeed.versionUnsupported"
)

// InstallSeed is the first configuration the ISO's installer wrote (docs/dev/install-seed.md, version 1), read and
// checked by ReadInstallSeed: the management port and its static IPv4 address, nothing else.
type InstallSeed struct {
	Version    int `json:"version"`
	Management struct {
		MAC     string `json:"mac"`
		Address string `json:"address"`
	} `json:"management"`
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
	return s, nil
}

// lanToFirewallName names the default rule that lets the management segment's zone reach the firewall on any port,
// as pfSense's LAN may: an ordinary rule, edited or deleted as any.
const lanToFirewallName = "Allow LAN to this firewall"

// Batch is the seed as one /api/v1/config/changes batch on an empty configuration: the management port and its
// segment, with the static address, in a LAN zone, with the box's defaults (KeptDeclaration sets the same): a rule
// letting the LAN reach the firewall, and automatic outbound NAT.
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
	return json.Marshal(map[string]any{"operations": []map[string]any{
		op("create", "zones", "lan_zone", map[string]any{"name": "LAN"}),
		op("create", "links", "mgmt_link", map[string]any{"name": "lan0", "kind": "ethernet", "permanentMac": s.Management.MAC, "mtu": 1500, "enabled": true}),
		op("create", "segments", "mgmt_seg", map[string]any{"name": "Management LAN", "link": "@mgmt_link", "zone": "@lan_zone", "addressing": addressing}),
		op("replace", "management", "", map[string]any{"segment": "@mgmt_seg"}),
		op("create", "rules", "", map[string]any{"name": lanToFirewallName, "enabled": true, "action": "accept", "log": false,
			"from": map[string]any{"zones": []string{"@lan_zone"}, "addresses": []string{}},
			"to":   map[string]any{"zones": []string{firewallZone}, "addresses": []string{}}, "ports": []string{}}),
		op("replace", "nat.outbound", "", outbound{Mode: "automatic"}),
	}, "expectedSavedVersion": "0"})
}
