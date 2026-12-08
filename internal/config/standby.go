package config

import (
	"encoding/json"
	"errors"
	"slices"
)

// ErrNoStandby is StandbyDeclaration's refusal of a declaration without management.standby.
var ErrNoStandby = errors.New("the management settings name no standby address")

// StandbyDeclaration is the standby configuration of a saved declaration (value), which a settings sync standby runs:
// the management segment as the kept LAN takes it (managementLAN), at the standby address only, a default route through
// the standby gateway, the box's defaults (boxDefaults) and the web interface's certificate. Nothing else comes along:
// no DHCP server, virtual address, other segment, VPN, add-on or port forward. It is validated and canonical.
func StandbyDeclaration(value []byte) ([]byte, error) {
	var saved declaration
	if err := json.Unmarshal(value, &saved); err != nil {
		return nil, err
	}
	if saved.Management == nil || saved.Management.Standby == nil {
		return nil, ErrNoStandby
	}
	closure, err := managementLAN(saved)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Management *management `json:"management"`
		Links      []link      `json:"links"`
		Segments   []segment   `json:"segments"`
		Zones      []zone      `json:"zones"`
		Addresses  []address   `json:"addresses"`
	}
	if err = json.Unmarshal(closure, &doc); err != nil {
		return nil, err
	}
	standby := *doc.Management.Standby
	d := declaration{
		SchemaVersion: schemaVersion, Management: doc.Management,
		Links: nonNil(doc.Links), Segments: nonNil(doc.Segments), Zones: nonNil(doc.Zones),
		Aliases: aliasSet{Addresses: nonNil(doc.Addresses), Ports: []portAlias{}},
	}
	// The other static addresses are the ones the node takes over with; the management segment carries no gateway.
	seg := &d.Segments[slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == d.Management.Segment })]
	seg.Addressing.IPv4 = ipv4{Mode: "static", Addresses: []string{standby.Address}}
	if err = boxDefaults(&d); err != nil {
		return nil, err
	}
	id, err := newID("routes")
	if err != nil {
		return nil, err
	}
	d.Routes = []route{{identity: identity{ID: id, Name: "standby"}, Destination: "0.0.0.0/0",
		Target: routeTarget{Kind: "segment", ID: seg.ID}, Gateway: standby.Gateway, Enabled: true}}
	// The web interface's certificate, with the CAs that may have signed it.
	if c := d.Management.Certificate; c != "" {
		if i := slices.IndexFunc(saved.PKI.Certificates, func(x pkiCertificate) bool { return x.ID == c }); i >= 0 {
			d.PKI = pkiSettings{CAs: saved.PKI.CAs, Certificates: []pkiCertificate{saved.PKI.Certificates[i]}}
		} else {
			d.Management.Certificate = ""
		}
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	if d, err = decodeDeclaration(raw); err != nil {
		return nil, err
	}
	return canonical(d)
}
