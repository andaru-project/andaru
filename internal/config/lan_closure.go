package config

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
)

// managementLAN copies the management segment, its zone, and its link ancestry.
// An uplink, a static IPv4 with a gateway, is refused: the validator already
// gives management a static IPv4, so no DHCPv4 or PPPoE management exists.
func managementLAN(d declaration, secrets map[string]string) ([]byte, error) {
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
	if seg.Addressing.IPv4.Gateway != "" {
		return nil, errors.New("UPLINK_MANAGEMENT")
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
	bound := map[string]string{}
	for _, l := range ancestry {
		if l.Password == nil {
			continue
		}
		if value, ok := secrets[l.Password.Secret]; ok {
			bound[l.Password.Secret] = value
		}
	}
	kept := *d.Management
	kept.RecoverySegments = nil // the closure holds the management segment only
	return json.Marshal(struct {
		Kind          string            `json:"kind"`
		SchemaVersion int               `json:"schemaVersion"`
		Management    management        `json:"management"`
		Links         []link            `json:"links"`
		Segments      []segment         `json:"segments"`
		Zones         []zone            `json:"zones"`
		Addresses     []address         `json:"addresses"`
		Secrets       map[string]string `json:"secrets"`
	}{"lan-closure", 1, kept, ancestry, []segment{keptSegment(*seg)}, zones, addresses, bound})
}

// LANClosure is the management closure for one saved declaration. The engine
// writes it beside a generation; disaster boot reads that file, not the store.
func LANClosure(value []byte, secrets map[string]string) ([]byte, error) {
	var d declaration
	if err := json.Unmarshal(value, &d); err != nil {
		return nil, err
	}
	return managementLAN(d, secrets)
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
		secrets := map[string]string{}
		for name, secret := range state.Secrets.Scopes["core"] {
			secrets[name] = secret.Value
		}
		var e error
		raw, e = managementLAN(state.Config, secrets)
		return e
	})
	return raw, err
}

// KeptDeclaration turns a kept copy into the documents a fresh store restores as its first saved version.
// It accepts a lan-closure, which becomes a declaration holding only the management segment, its link ancestry,
// its zone and its allowed sources.
func KeptDeclaration(body []byte) (RestoreDocuments, error) {
	var doc struct {
		Kind       string            `json:"kind"`
		Secrets    map[string]string `json:"secrets"`
		Management *management       `json:"management"`
		Links      []link            `json:"links"`
		Segments   []segment         `json:"segments"`
		Zones      []zone            `json:"zones"`
		Addresses  []address         `json:"addresses"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return RestoreDocuments{}, err
	}
	var declarationBody []byte
	switch doc.Kind {
	case "lan-closure":
		for i := range doc.Segments {
			// A delegated prefix comes from an uplink, which a LAN copy never holds.
			if doc.Segments[i].Addressing.IPv6.Mode == "delegated" {
				doc.Segments[i].Addressing.IPv6 = ipv6{Mode: "none"}
			}
		}
		if doc.Management != nil {
			doc.Management.Certificate = "" // the copy holds no certificate: the web interface serves its bootstrap one
		}
		d := declaration{
			SchemaVersion: schemaVersion, Management: doc.Management,
			Links: nonNil(doc.Links), Segments: nonNil(doc.Segments), Zones: nonNil(doc.Zones),
			Aliases: aliasSet{Addresses: nonNil(doc.Addresses), Ports: []portAlias{}},
		}
		// The recorder refused an uplink; a copy edited afterwards is refused here the same way.
		if _, err := managementLAN(d, nil); err != nil {
			return RestoreDocuments{}, err
		}
		for _, seg := range d.Segments {
			// Without an address of its own, nobody could reach the management segment it restores.
			if a := seg.Addressing; len(a.IPv4.Addresses) == 0 && len(a.IPv6.Addresses) == 0 {
				return RestoreDocuments{}, errors.New("NO_ADDRESS: the kept management segment has no address of its own")
			}
		}
		var err error
		if declarationBody, err = json.Marshal(d); err != nil {
			return RestoreDocuments{}, err
		}
	default:
		return RestoreDocuments{}, errors.New("unknown kept copy kind " + doc.Kind)
	}
	core := make(map[string]backupSecretEntry, len(doc.Secrets))
	for name, value := range doc.Secrets {
		core[name] = backupSecretEntry{Kind: "password", Value: value}
	}
	secrets, err := canonical(backupSecretDocument{SchemaVersion: 1, Scopes: map[string]map[string]backupSecretEntry{"core": core}})
	if err != nil {
		return RestoreDocuments{}, err
	}
	docs := RestoreDocuments{Configuration: declarationBody, ConfigurationSecrets: secrets}
	// Refused before a reset stops anything.
	_, err = decodeBackupDocuments(docs)
	return docs, err
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// keptSegment is the management segment as a kept copy carries it. The copy keeps no DHCPv6 server, so an
// advertisement that sends clients to one becomes plain SLAAC: a reset apply refuses the original.
func keptSegment(seg segment) segment {
	// An incomplete legacy form is left for validation to refuse: mode() reads all three of its fields.
	if ra := seg.Addressing.IPv6.RA; ra != nil && (ra.Mode != "" || ra.Enabled != nil && ra.Managed != nil && ra.OtherInfo != nil) && slices.Contains([]string{"managed", "assisted", "stateless"}, ra.mode()) {
		kept := *ra
		kept.Mode, kept.Enabled, kept.Managed, kept.OtherInfo = "unmanaged", nil, nil, nil
		seg.Addressing.IPv6.RA = &kept
	}
	return seg
}
