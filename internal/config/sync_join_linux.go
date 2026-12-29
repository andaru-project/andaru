package config

import (
	"encoding/json"
	"errors"
	"maps"
	"path"
	"slices"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of a node joining the settings repository (JoinNode).
const (
	syncJoinMappingRequired    msg.Key = "config.sync.joinMappingRequired"
	syncJoinMappingInvalid     msg.Key = "config.sync.joinMappingInvalid"
	syncJoinSourceMissing      msg.Key = "config.sync.joinSourceMissing"
	syncJoinCertificateMissing msg.Key = "config.sync.joinCertificateMissing"
	syncJoinZoneMissing        msg.Key = "config.sync.joinZoneMissing"
	syncJoinSchemaSkew         msg.Key = "config.sync.joinSchemaSkew"
)

// JoinSegment is a segment of the repository's shared folder.
type JoinSegment struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// JoinBinding is this node's management segment, or one of its recovery segments, that the repository lacks, and
// Target, the repository segment the administrator maps it to ("" until mapped), which takes its link and addressing.
type JoinBinding struct {
	Segment  string `json:"segment"`
	Name     string `json:"name"`
	Recovery bool   `json:"recovery"`
	Target   string `json:"target"`
}

// SyncJoin is what a node joining the repository maps: the repository's segments, this node's management and
// recovery segments the repository lacks, and the repository's segments whose ID this node's declaration has, which
// keep this node's binding (a node that joins again after a move to a new repository).
type SyncJoin struct {
	Segments []JoinSegment `json:"segments"`
	Mapping  []JoinBinding `json:"mapping"`
	Kept     []string      `json:"kept"`
}

// JoinMappingRequired says err is JoinNode's refusal of a binding not yet mapped: what a preview answers with the plan.
func JoinMappingRequired(err error) bool {
	var f *Fault
	return errors.As(err, &f) && len(f.Details) == 1 && f.Details[0].Key == string(syncJoinMappingRequired)
}

// Mapped says every binding to map has its target.
func (j SyncJoin) Mapped() bool {
	return !slices.ContainsFunc(j.Mapping, func(b JoinBinding) bool { return b.Target == "" })
}

// planJoin is what a node of declaration d joining the repository, whose shared configuration is shared, maps, with
// the targets mapping (this node's segment ID to the repository's) gives.
func planJoin(shared map[string]any, d declaration, mapping map[string]string) SyncJoin {
	j := SyncJoin{Segments: []JoinSegment{}, Mapping: []JoinBinding{}, Kept: []string{}}
	names := map[string]string{}
	for _, s := range d.Segments {
		names[s.ID] = s.Name
	}
	repository := map[string]bool{}
	for _, obj := range listItems(shared["segments"]) {
		id, _ := obj["id"].(string)
		name, _ := obj["name"].(string)
		repository[id] = true
		j.Segments = append(j.Segments, JoinSegment{ID: id, Name: name})
		if _, known := names[id]; known {
			j.Kept = append(j.Kept, id)
		}
	}
	if d.Management != nil {
		bound := append([]string{d.Management.Segment}, d.Management.RecoverySegments...)
		for i, id := range bound {
			if id != "" && !repository[id] {
				j.Mapping = append(j.Mapping, JoinBinding{Segment: id, Name: names[id], Recovery: i > 0, Target: mapping[id]})
			}
		}
	}
	return j
}

// JoinNode joins node, a new node of the repository, with the repository's shared folder tree, decrypted: the
// declaration is the shared folder's, with this node's own part of current, its saved version, as SplitForSync
// writes it, on top. Its links and own secrets are kept; its management and recovery bindings move onto the
// repository segments mapping names, and the repository's segments it already has keep its bindings; its other
// segments, SSH's choice of them, IPsec local addresses, add-on entries and UPnP external address go with the objects
// the repository lacks. It returns what the join maps, and refuses a binding not mapped, or mapped onto a segment this
// node has or onto one twice, a management source alias, zone or certificate the repository lacks (naming it), a schema
// other than the shared folder's, and a secret named on both sides. The users are the caller's to take from the
// repository.
func JoinNode(tree SyncTree, current BackupDocuments, catalog *addon.Catalog, node string, mapping map[string]string) (RestoreDocuments, SyncJoin, error) {
	own := "nodes/" + node
	if !validSyncNode(node) {
		return RestoreDocuments{}, SyncJoin{}, syncInvalid(own)
	}
	for p := range tree {
		if dir, file := path.Split(p); dir != syncShared+"/" || !slices.Contains(syncSharedFiles, file) {
			return RestoreDocuments{}, SyncJoin{}, syncInvalid(p)
		}
	}
	// The repository's manifest is checked as a restore checks it, before the join writes anything.
	if err := checkManifests(tree); err != nil {
		return RestoreDocuments{}, SyncJoin{}, err
	}
	paths := syncPaths(own)
	shared := syncDoc(tree, paths[docSharedConfig])
	if shared == nil {
		return RestoreDocuments{}, SyncJoin{}, syncInvalid(paths[docSharedConfig])
	}
	var d declaration
	if err := json.Unmarshal(current.Configuration, &d); err != nil {
		return RestoreDocuments{}, SyncJoin{}, err
	}
	j := planJoin(shared, d, mapping)
	refuse := func(m *msg.Error) (RestoreDocuments, SyncJoin, error) {
		return RestoreDocuments{}, j, fault("VALIDATION_FAILED", "", m)
	}
	// Every mapped binding is checked before one not mapped yet is asked for.
	renamed, targets := map[string]string{}, map[string]bool{}
	for _, b := range j.Mapping {
		if b.Target == "" {
			continue
		}
		if !slices.ContainsFunc(j.Segments, func(s JoinSegment) bool { return s.ID == b.Target }) || slices.Contains(j.Kept, b.Target) || targets[b.Target] {
			return refuse(msg.New(syncJoinMappingInvalid).With(map[string]any{"segment": b.Name}))
		}
		renamed[b.Segment], targets[b.Target] = b.Target, true
	}
	for _, b := range j.Mapping {
		if b.Target == "" {
			return refuse(msg.New(syncJoinMappingRequired).With(map[string]any{"segment": b.Name}))
		}
	}
	// Based on the repository: its copy of a property it shares replaces this node's, whether catalog knows the add-on
	// or not.
	mine, err := SplitForSync(current, catalog, node, tree)
	if err != nil {
		return RestoreDocuments{}, j, err
	}
	// A document either side lacks has no schema to differ: a repository without shared secrets takes a node's own.
	for _, pair := range []struct{ shared, own string }{
		{paths[docSharedConfig], paths[docOwnConfig]},
		{paths[docSharedSecrets], paths[docOwnSecrets]},
	} {
		if tree[pair.shared] == nil || mine[pair.own] == nil {
			continue
		}
		if s, o := syncSchema(tree, pair.shared), syncSchema(mine, pair.own); s != o {
			return refuse(msg.New(syncJoinSchemaSkew).With(map[string]any{"shared": s, "own": o}))
		}
	}
	ownConfig := syncDoc(mine, paths[docOwnConfig])
	// The bindings move onto the mapped segments.
	for _, fragment := range listItems(ownConfig["segments"]) {
		if id, _ := fragment["id"].(string); renamed[id] != "" {
			fragment["id"] = renamed[id]
		}
	}
	if management, ok := ownConfig["management"].(map[string]any); ok {
		if id, _ := management["segment"].(string); renamed[id] != "" {
			management["segment"] = renamed[id]
		}
		recovery, _ := management["recoverySegments"].([]any)
		for i, s := range recovery {
			if id, _ := s.(string); renamed[id] != "" {
				recovery[i] = renamed[id]
			}
		}
		if ssh, ok := management["ssh"].(map[string]any); ok {
			for i, s := range listItemsAny(ssh["segments"]) {
				if id, _ := s.(string); renamed[id] != "" {
					ssh["segments"].([]any)[i] = renamed[id]
				}
			}
		}
		pruneSSHSegments(management, listIDs(shared["segments"]))
		// Its sources, zones and certificate must be the repository's: each is another object there.
		sharedAliases, _ := shared["aliases"].(map[string]any)
		aliases := listIDs(sharedAliases["addresses"])
		for _, ref := range d.Management.AllowedSources {
			if i := slices.IndexFunc(d.Aliases.Addresses, func(a address) bool { return a.ID == ref }); i >= 0 && !aliases[ref] {
				return refuse(msg.New(syncJoinSourceMissing).With(map[string]any{"alias": d.Aliases.Addresses[i].Name}))
			}
		}
		zones := listIDs(shared["zones"])
		for _, ref := range d.Management.Zones {
			if i := slices.IndexFunc(d.Zones, func(z zone) bool { return z.ID == ref }); i >= 0 && !zones[ref] {
				return refuse(msg.New(syncJoinZoneMissing).With(map[string]any{"zone": d.Zones[i].Name}))
			}
		}
		if id := d.Management.Certificate; id != "" {
			pki, _ := shared["pki"].(map[string]any)
			if !listIDs(pki["certificates"])[id] && !listIDs(pki["cas"])[id] {
				name := id
				if i := slices.IndexFunc(d.PKI.Certificates, func(c pkiCertificate) bool { return c.ID == id }); i >= 0 {
					name = d.PKI.Certificates[i].Name
				}
				return refuse(msg.New(syncJoinCertificateMissing).With(map[string]any{"certificate": name}))
			}
		}
	}
	// This node's fragments of objects the repository lacks go with them; the others follow the shared order, as a
	// split writes them.
	alignOwn(ownConfig, "segments", shared["segments"])
	if ownVPN, ok := ownConfig["vpn"].(map[string]any); ok {
		sharedVPN, _ := shared["vpn"].(map[string]any)
		alignOwn(ownVPN, "ipsec", sharedVPN["ipsec"])
		if len(ownVPN) == 0 {
			delete(ownConfig, "vpn")
		}
	}
	alignOwn(ownConfig, "addons", shared["addons"])
	if shared["upnp"] == nil {
		delete(ownConfig, "upnp")
	}
	joined := maps.Clone(tree)
	if joined[paths[docOwnConfig]], err = syncFormat(ownConfig); err != nil {
		return RestoreDocuments{}, j, syncInvalid(paths[docOwnConfig])
	}
	if ownSecrets := syncDoc(mine, paths[docOwnSecrets]); ownSecrets != nil {
		sharedStores, _ := syncDoc(tree, paths[docSharedSecrets])["secrets"].(map[string]any)
		ownStores, _ := ownSecrets["secrets"].(map[string]any)
		for _, store := range slices.Sorted(maps.Keys(ownStores)) {
			named, _ := ownStores[store].(map[string]any)
			sharedNamed, _ := sharedStores[store].(map[string]any)
			for _, name := range slices.Sorted(maps.Keys(named)) {
				if _, both := sharedNamed[name]; both {
					return refuse(msg.New(syncSecretOnBothSides).With(map[string]any{"secret": name, "shared": paths[docSharedSecrets], "own": paths[docOwnSecrets]}))
				}
			}
		}
		joined[paths[docOwnSecrets]] = mine[paths[docOwnSecrets]]
	}
	// The node's manifest is the join's to write; the repository's stays as it was written.
	written, err := joined.manifests()
	if err != nil {
		return RestoreDocuments{}, j, err
	}
	joined[own+"/"+syncManifest] = written[own+"/"+syncManifest]
	docs, err := JoinFromSync(joined, catalog, node)
	return docs, j, err
}

// alignOwn keeps, of parent[key], the fragments of the shared list's objects, in its order, deleting the key when
// none is left.
func alignOwn(parent map[string]any, key string, sharedList any) {
	byID := map[string]any{}
	for _, fragment := range listItems(parent[key]) {
		if id, ok := fragment["id"].(string); ok {
			byID[id] = fragment
		}
	}
	var out []any
	for _, obj := range listItems(sharedList) {
		if id, _ := obj["id"].(string); byID[id] != nil {
			out = append(out, byID[id])
		}
	}
	if len(out) == 0 {
		delete(parent, key)
	} else {
		parent[key] = out
	}
}
