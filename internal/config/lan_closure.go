package config

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// managementLAN copies the management segment, its zone, and its link ancestry.
// The validator gives management a static IPv4 address and no uplink; the copy keeps that address and drops IPv6.
func managementLAN(d declaration) ([]byte, error) {
	if d.Management == nil || d.Management.Segment == "" {
		return nil, errors.New("NO_MANAGEMENT")
	}
	var seg *segment
	for i := range d.Segments {
		if d.Segments[i].ID == d.Management.Segment {
			seg = &d.Segments[i]
			break
		}
	}
	if seg == nil {
		return nil, errors.New("NO_MANAGEMENT")
	}
	links := map[string]link{}
	for _, l := range d.Links {
		links[l.ID] = l
	}
	var ancestry []link
	seen := map[string]bool{}
	queue := []string{seg.Link}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		item := links[id]
		ancestry = append(ancestry, item)
		if item.Parent != "" {
			queue = append(queue, item.Parent)
		}
		if item.Members != nil {
			queue = append(queue, (*item.Members)...)
		}
	}
	// A group's members come along, so the copy validates on its own.
	byID := map[string]address{}
	for _, item := range d.Aliases.Addresses {
		byID[item.ID] = item
	}
	wanted := map[string]bool{}
	pending := slices.Clone(d.Management.AllowedSources)
	for len(pending) > 0 {
		id := pending[0]
		pending = pending[1:]
		if wanted[id] {
			continue
		}
		wanted[id] = true
		pending = append(pending, byID[id].Members...)
	}
	var addresses []address
	for _, item := range d.Aliases.Addresses {
		if wanted[item.ID] {
			addresses = append(addresses, item)
		}
	}
	var zones []zone
	for _, z := range d.Zones {
		if z.ID == seg.Zone {
			zones = append(zones, z)
		}
	}
	// A reset keeps the static IPv4 address only: IPv6, and the advertisements and delegated prefix it needs, stay behind.
	keptSegment := *seg
	keptSegment.Addressing.IPv6 = ipv6{Mode: "none"}
	kept := *d.Management
	kept.RecoverySegments = nil // the closure holds the management segment only
	return json.Marshal(struct {
		Kind          string     `json:"kind"`
		SchemaVersion int        `json:"schemaVersion"`
		Management    management `json:"management"`
		Links         []link     `json:"links"`
		Segments      []segment  `json:"segments"`
		Zones         []zone     `json:"zones"`
		Addresses     []address  `json:"addresses"`
	}{"lan-closure", 1, kept, ancestry, []segment{keptSegment}, zones, addresses})
}

// LANClosure is the management closure for one saved declaration. The engine
// writes it beside a generation; disaster boot reads that file, not the store.
func LANClosure(value []byte) ([]byte, error) {
	var d declaration
	if err := json.Unmarshal(value, &d); err != nil {
		return nil, err
	}
	return managementLAN(d)
}

// Directory is the state directory this store opened.
func (s *Store) Directory() string { return s.root }

// ManagementLAN returns the management closure for one saved version. An empty
// version is the saved head.
func (s *Store) ManagementLAN(ctx context.Context, version string) ([]byte, error) {
	id := Version(version)
	if version != "" {
		if _, err := ParseVersion(version); err != nil {
			return nil, err
		}
	}
	var raw []byte
	err := s.read(ctx, id, nil, func(state savedState, _ VersionInfo) error {
		var e error
		raw, e = managementLAN(state.Config)
		return e
	})
	return raw, err
}

// KeptDeclaration turns a kept copy into the documents a fresh store restores as its first saved version.
// It accepts a lan-closure, which becomes a declaration holding only the management segment, its link ancestry,
// its zone and its allowed sources, with the box's defaults (boxDefaults).
func KeptDeclaration(body []byte) (RestoreDocuments, error) {
	var doc struct {
		Kind       string      `json:"kind"`
		Management *management `json:"management"`
		Links      []link      `json:"links"`
		Segments   []segment   `json:"segments"`
		Zones      []zone      `json:"zones"`
		Addresses  []address   `json:"addresses"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return RestoreDocuments{}, err
	}
	var declarationBody []byte
	switch doc.Kind {
	case "lan-closure":
		if doc.Management != nil {
			doc.Management.Certificate = "" // the copy holds no certificate: the web interface serves its bootstrap one
		}
		// A copy edited to hold IPv6 keeps the static IPv4 address only, as managementLAN writes it.
		for i := range doc.Segments {
			doc.Segments[i].Addressing.IPv6 = ipv6{Mode: "none"}
		}
		d := declaration{
			SchemaVersion: schemaVersion, Management: doc.Management,
			Links: nonNil(doc.Links), Segments: nonNil(doc.Segments), Zones: nonNil(doc.Zones),
			Aliases: aliasSet{Addresses: nonNil(doc.Addresses), Ports: []portAlias{}},
		}
		// A copy without its management segment is refused; validation below refuses one without a static IPv4 address
		// or one that reaches out.
		if _, err := managementLAN(d); err != nil {
			return RestoreDocuments{}, err
		}
		if err := boxDefaults(&d); err != nil {
			return RestoreDocuments{}, err
		}
		var err error
		if declarationBody, err = json.Marshal(d); err != nil {
			return RestoreDocuments{}, err
		}
	default:
		return RestoreDocuments{}, errors.New("unknown kept copy kind " + doc.Kind)
	}
	// The copy holds no secret: management is static IPv4, so no PPPoE link in its ancestry holds a password.
	secrets, err := canonical(backupSecretDocument{SchemaVersion: 1, Scopes: map[string]map[string]backupSecretEntry{"core": {}}})
	if err != nil {
		return RestoreDocuments{}, err
	}
	docs := RestoreDocuments{Configuration: declarationBody, ConfigurationSecrets: secrets}
	// A copy that does not read as a valid declaration is refused before a reset stops anything.
	_, err = decodeBackupDocuments(docs)
	return docs, err
}

// boxDefaults gives a reset box the install seed's defaults: an empty WAN zone unless a zone has that name, the default
// rules from the management segment's zone (validation gives every segment one), automatic outbound NAT and the DNS
// resolver.
func boxDefaults(d *declaration) error {
	seg := &d.Segments[slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == d.Management.Segment })]
	if !slices.ContainsFunc(d.Zones, func(z zone) bool { return strings.EqualFold(z.Name, "WAN") }) {
		id, err := newID("zones")
		if err != nil {
			return err
		}
		d.Zones = append(d.Zones, zone{identity: identity{ID: id, Name: "WAN"}})
	}
	// A copy edited to name a zone it does not hold gets no defaults: validation then refuses it (topologyZoneMissing).
	z := slices.IndexFunc(d.Zones, func(z zone) bool { return z.ID == seg.Zone })
	if z < 0 {
		return nil
	}
	var err error
	d.Rules = defaultRules(seg.Zone, d.Zones[z].Name)
	for i := range d.Rules {
		if d.Rules[i].ID, err = newID("rules"); err != nil {
			return err
		}
	}
	d.NAT.Outbound = outbound{Mode: "automatic"}
	d.DNS = defaultDNS(seg.ID)
	// The resolver answers for the firewall itself: a segment's own servers would contradict it (dnsSegmentServersMove).
	seg.Addressing.DNS = nil
	return nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
