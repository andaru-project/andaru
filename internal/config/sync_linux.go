package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"filippo.io/age"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the settings repository's form.
const (
	syncDocumentInvalid  msg.Key = "config.sync.documentInvalid"
	syncSecretMismatch   msg.Key = "config.sync.secretMismatch"
	syncSecretUnreadable msg.Key = "config.sync.secretUnreadable"
	// What keeps an import from joining two writers' folders (JoinImport).
	syncManagementSegmentGone msg.Key = "config.sync.managementSegmentGone"
	syncSchemaSkew            msg.Key = "config.sync.schemaSkew"
	syncSecretOnBothSides     msg.Key = "config.sync.secretOnBothSides"
	syncAddonPropertyNodeSide msg.Key = "config.sync.addonPropertyNodeSide"
	syncSchemaNewer           msg.Key = "config.sync.schemaNewer"
)

// SyncTree is a node's settings in the settings repository's form: each document by its path in the repository,
// shared/{manifest,config,secrets,users,user-credentials,netplane}.json and nodes/<node>/{manifest,config,secrets}.json.
type SyncTree map[string][]byte

const (
	syncFormatVersion = 1
	syncShared        = "shared"
	syncManifest      = "manifest.json"
	syncConfig        = "config.json"
	syncSecrets       = "secrets.json"
	syncUsers         = "users.json"
	syncCredentials   = "user-credentials.json"
	syncNetplane      = "netplane.json"
	// syncMaxCiphertext bounds one encrypted secret value as written: a value's JSON with room for escaping, as
	// 96 KiB held it for an X25519 recipient, and 2 KiB for the hybrid recipient's stanza, which takes 1,944 bytes
	// more once written (its 1,120-byte encapsulation, base64-encoded in the header and again in the value).
	syncMaxCiphertext = 98 << 10
	// syncReadLimit bounds a document as the repository holds it: indented, and with its secret values encrypted,
	// a declaration that fits documentLimit grows. The joined declaration is held to documentLimit again. A sealed
	// value takes at least 2,221 bytes for the hybrid recipient, so user-credentials.json holding a password hash
	// for each of the identity store's 10,000 accounts takes about 27 MB (2.7 KB a row): twice the 16 MiB that
	// four times documentLimit gives.
	syncReadLimit = 8 * documentLimit
	// syncIdentityStore is the store a password hash is bound to, in user-credentials.json.
	syncIdentityStore = "identity"
	// syncNetplaneStore is the store a device's credential is bound to, in netplane.json, under "<device>/<field>": no
	// device ID holds a slash.
	syncNetplaneStore = "netplane"
)

// The documents of the shared folder and of a node's.
var (
	syncSharedFiles = []string{syncManifest, syncConfig, syncSecrets, syncUsers, syncCredentials, syncNetplane}
	syncNodeFiles   = []string{syncManifest, syncConfig, syncSecrets}
)

var errSyncCiphertext = errors.New("not an ENC[age:...] value")

// The documents a configuration and its secrets are split into, as positions in an array of docCount.
const (
	docSharedConfig = iota
	docOwnConfig
	docSharedSecrets
	docOwnSecrets
	docCount
)

// syncPaths are the paths of the split documents, for the node folder own.
func syncPaths(own string) [docCount]string {
	return [docCount]string{
		docSharedConfig:  syncShared + "/" + syncConfig,
		docOwnConfig:     own + "/" + syncConfig,
		docSharedSecrets: syncShared + "/" + syncSecrets,
		docOwnSecrets:    own + "/" + syncSecrets,
	}
}

func syncInvalid(document string) *Fault {
	return fault("VALIDATION_FAILED", "", msg.New(syncDocumentInvalid).With(map[string]any{"document": document}))
}

func syncUnreadable(document string) *Fault {
	return fault("VALIDATION_FAILED", "", msg.New(syncSecretUnreadable).With(map[string]any{"document": document}))
}

// validSyncNode reports whether node is a hostname label, so it names one folder: the rule of
// engine.ValidateHostname, on a name already lowercase.
func validSyncNode(node string) bool {
	if len(node) < 1 || len(node) > 63 || node[0] == '-' || node[len(node)-1] == '-' {
		return false
	}
	for _, c := range node {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// addonPropertyShared reports whether an add-on's top-level property is written to the shared folder: declared
// "shared" by its manifest. A property declared "node" or undeclared is the node's.
func addonPropertyShared(manifest *addon.Manifest, name string) bool {
	i := slices.IndexFunc(manifest.Properties, func(p addon.Property) bool { return p.Name == name })
	return i >= 0 && manifest.Properties[i].Sync == "shared"
}

// addonSides reports whether an add-on's top-level property is written to the shared folder.
type addonSides func(addonID, property string) bool

// sidesFrom places each property by its manifest in catalog. One of an add-on the catalog does not know stays on the
// side it is on: shared when shared, a shared configuration document, holds it, else the node's.
func sidesFrom(catalog *addon.Catalog, shared map[string]any) addonSides {
	names := addonSettingNames(shared)
	return func(id, name string) bool {
		if manifest, known := catalog.ByID(id); known {
			return addonPropertyShared(manifest, name)
		}
		return names[id][name]
	}
}

// syncFormat writes v as the repository holds it: canonical, then one value per line, so one change is one line.
func syncFormat(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	value := jsontext.Value(raw)
	if err = value.Canonicalize(jsontext.CanonicalizeRawInts(false)); err != nil {
		return nil, err
	}
	if err = value.Indent(jsontext.WithIndent("  ")); err != nil {
		return nil, err
	}
	if len(value) >= syncReadLimit {
		return nil, errTooLarge
	}
	return append(value, '\n'), nil
}

// SplitForSync writes a backup's documents in the repository's form, split between the shared folder and node's.
// The users documents (identity.SyncDocuments), and docs' Netplane devices in a repository that includes them, are the
// caller's to add before EncryptSecrets. catalog is the one the declaration reads with, pinned manifests over the live
// catalog (catalogWith/catalogAt), not Store.Catalog(). base is the tree the split is based on, encrypted or not, nil
// without one: the properties of an add-on catalog does not know, as on a node restored before it has a catalog, are
// shared when base's shared folder holds them, else the node's.
func SplitForSync(docs BackupDocuments, catalog *addon.Catalog, node string, base SyncTree) (SyncTree, error) {
	if !validSyncNode(node) {
		return nil, syncInvalid("nodes/" + node)
	}
	paths := syncPaths("nodes/" + node)
	parts, err := splitSync(paths, docs.Configuration, docs.ConfigurationSecrets, sidesFrom(catalog, syncDoc(base, paths[docSharedConfig])))
	if err != nil {
		return nil, err
	}
	tree := SyncTree{}
	for i, p := range paths {
		if parts[i] == nil {
			continue
		}
		if tree[p], err = syncFormat(parts[i]); err != nil {
			return nil, err
		}
	}
	return tree, tree.writeManifests()
}

// splitSync splits a configuration and its secrets into the documents written to paths. The secrets are nil when
// secrets is.
func splitSync(paths [docCount]string, configuration, secrets []byte, sides addonSides) ([docCount]any, error) {
	var parts [docCount]any
	instance, err := decodeStrictLimit(configuration, documentLimit)
	whole, ok := instance.(map[string]any)
	if err != nil || !ok {
		return parts, syncInvalid(paths[docSharedConfig])
	}
	parts[docSharedConfig], parts[docOwnConfig] = splitDeclaration(whole, sides)
	if secrets == nil {
		return parts, nil
	}
	var d declaration
	var doc backupSecretDocument
	if json.Unmarshal(configuration, &d) != nil {
		return parts, syncInvalid(paths[docSharedConfig])
	}
	if json.Unmarshal(secrets, &doc) != nil {
		return parts, syncInvalid(paths[docSharedSecrets])
	}
	held := map[[2]string]bool{} // by store and name: whether a shared object holds it
	for _, h := range heldSecrets(&d) {
		key := [2]string{h.scope, h.ref.Secret}
		held[key] = held[key] || syncSecretShared(h, sides)
	}
	shared := backupSecretDocument{SchemaVersion: doc.SchemaVersion, Scopes: map[string]map[string]backupSecretEntry{"core": {}}}
	own := backupSecretDocument{SchemaVersion: doc.SchemaVersion, Scopes: map[string]map[string]backupSecretEntry{"core": {}}}
	for store, entries := range doc.Scopes {
		for name, entry := range entries {
			// One no object holds is the node's: a leftover stays private, and two nodes' leftovers never collide.
			side := own
			if held[[2]string{store, name}] {
				side = shared
			}
			if side.Scopes[store] == nil {
				side.Scopes[store] = map[string]backupSecretEntry{}
			}
			side.Scopes[store][name] = entry
		}
	}
	parts[docSharedSecrets], parts[docOwnSecrets] = shared, own
	return parts, nil
}

// syncSecretShared reports whether the object holding h is shared: a link's is the node's, an add-on property's
// follows the property.
func syncSecretShared(h heldSecret, sides addonSides) bool {
	switch h.key.Collection {
	case CollectionLinks:
		return false
	case CollectionAddons:
		return sides(h.key.ID, h.property)
	}
	return true
}

// splitDeclaration moves the node's objects and fields out of whole, which is left the shared part, into the node's
// part. Each node object keeps the id of the shared object it belongs to.
func splitDeclaration(whole map[string]any, sides addonSides) (shared, own map[string]any) {
	own = map[string]any{"schemaVersion": whole["schemaVersion"]}
	for _, key := range []string{"links", "management"} {
		if v, ok := whole[key]; ok {
			own[key] = v
			delete(whole, key)
		}
	}
	if list := splitList(whole["segments"], "link", "addressing"); list != nil {
		own["segments"] = list
	}
	if vpn, ok := whole["vpn"].(map[string]any); ok {
		if list := splitList(vpn["ipsec"], "localAddress"); list != nil {
			own["vpn"] = map[string]any{"ipsec": list}
		}
	}
	if upnp, ok := whole["upnp"].(map[string]any); ok {
		if moved := moveFields(upnp, "externalAddress", "externalStun"); moved != nil {
			own["upnp"] = moved
		}
	}
	addons, _ := whole["addons"].([]any)
	var ownAddons []any
	for _, item := range addons {
		a, ok := item.(map[string]any)
		if !ok {
			continue
		}
		id, _ := a["id"].(string)
		// Whether an add-on is installed is each node's own state.
		entry := map[string]any{}
		if v, ok := a["installed"]; ok {
			entry["installed"] = v
			delete(a, "installed")
		}
		if settings, ok := a["settings"].(map[string]any); ok {
			ownSettings := map[string]any{}
			for name, value := range settings {
				if !sides(id, name) {
					ownSettings[name] = value
					delete(settings, name)
				}
			}
			// Settings moved out whole leave no key; empty ones stay.
			if len(ownSettings) > 0 {
				entry["settings"] = ownSettings
				if len(settings) == 0 {
					delete(a, "settings")
				}
			}
		}
		if ports, ok := a["ports"].([]any); ok {
			var sharedPorts, ownPorts []any
			for _, port := range ports {
				if listensOnAddress(port) {
					ownPorts = append(ownPorts, port)
				} else {
					sharedPorts = append(sharedPorts, port)
				}
			}
			if len(ownPorts) > 0 {
				entry["ports"] = ownPorts
				if a["ports"] = sharedPorts; len(sharedPorts) == 0 {
					delete(a, "ports")
				}
			}
		}
		if len(entry) > 0 {
			entry["id"] = id
			ownAddons = append(ownAddons, entry)
		}
	}
	if ownAddons != nil {
		own["addons"] = ownAddons
	}
	return whole, own
}

// listensOnAddress reports whether an add-on port listens on an address as written, rather than on an object by ID.
func listensOnAddress(port any) bool {
	p, _ := port.(map[string]any)
	listen, _ := p["listen"].([]any)
	return slices.ContainsFunc(listen, func(place any) bool {
		s, _ := place.(string)
		_, err := netip.ParseAddr(s)
		return err == nil
	})
}

// splitList moves fields out of each object of list, returning the moved parts of the objects that had any.
func splitList(list any, fields ...string) []any {
	items, _ := list.([]any)
	var out []any
	for _, item := range items {
		if obj, ok := item.(map[string]any); ok {
			if moved := moveFields(obj, fields...); moved != nil {
				out = append(out, moved)
			}
		}
	}
	return out
}

// moveFields moves fields out of obj, with obj's id when it has one; nil when obj has none of them.
func moveFields(obj map[string]any, fields ...string) map[string]any {
	moved := map[string]any{}
	for _, f := range fields {
		if v, ok := obj[f]; ok {
			moved[f] = v
			delete(obj, f)
		}
	}
	if len(moved) == 0 {
		return nil
	}
	if id, ok := obj["id"]; ok {
		moved["id"] = id
	}
	return moved
}

// JoinFromSync reads node's documents back from the repository's form, decrypted (DecryptSecrets): the shared
// folder and node's folder, the only one the tree may hold, joined into one declaration and one secrets document.
// Each side must hold exactly what writing it would, so the shared folder cannot set a node's own fields, nor the
// node's folder shared ones. Add-on properties are placed by catalog, pinned manifests over the live catalog
// (catalogWith/catalogAt), not Store.Catalog(); those of an add-on it does not know, as on a node being restored,
// stay on the side they were read from, and one read on both sides is refused. An add-on's ports come back with its
// shared ports first.
func JoinFromSync(tree SyncTree, catalog *addon.Catalog, node string) (RestoreDocuments, error) {
	joined, _, err := joinSync(tree, catalog, node, nil)
	return joined, err
}

// SyncImport is what JoinImport did to join two writers' folders, which the import's preview shows.
type SyncImport struct {
	// Dropped are this node's fragments whose shared object another node deleted: "segments/<id>",
	// "vpn.ipsec/<id>", "addons/<id>" or "upnp".
	Dropped []string `json:"dropped"`
	// Moved are add-on properties, "<add-on>/<property>", that the shared folder holds now: this node's copy was
	// dropped, with its add-on secret.
	Moved []string `json:"moved"`
	// Kept are add-on properties another node moved out of the shared folder, kept from this node's saved version.
	Kept []string `json:"kept"`
	// Upgraded says this node's folder, older than the shared folder and unchanged since it was accepted, was taken
	// from the node's saved version.
	Upgraded bool `json:"upgraded"`
}

// importSides is what an import's join reads besides the pulled tree.
type importSides struct {
	current  SyncTree // the node's saved version, as SplitForSync writes it
	accepted SyncTree // the accepted commit's shared folder and the node's, decrypted; nil without one
}

// JoinImport joins a pulled head's shared folder with node's folder, decrypted, as JoinFromSync does, when two
// writers wrote them: another node the shared folder, this node its own, at other moments. It resolves what that
// leaves and one writer never does, and reports it:
//   - an own fragment whose shared object is gone (an orphan) is dropped, unless it binds the management or a
//     recovery segment, which is refused (config.sync.managementSegmentGone);
//   - an own folder of an older schema than the shared folder, unchanged since accepted, is taken from current, the
//     node's saved version as SplitForSync writes it; any other mismatch is refused (config.sync.schemaSkew);
//   - an add-on property on both sides, which catalog places in the shared folder, loses its own copy and that
//     copy's add-on secret; one catalog places on the node is refused (config.sync.addonPropertyNodeSide);
//   - a core secret named on both sides is refused (config.sync.secretOnBothSides);
//   - an add-on property the shared folder held at accepted, now on neither side and placed on the node by
//     catalog, is kept from current;
//   - a node folder neither the tree nor accepted holds, as after a join before its first push lands, is current's.
//
// accepted is the accepted commit's tree, decrypted, nil without one. A restore keeps JoinFromSync's strict join.
func JoinImport(tree SyncTree, catalog *addon.Catalog, node string, current, accepted SyncTree) (RestoreDocuments, SyncImport, error) {
	return joinSync(tree, catalog, node, &importSides{current: current, accepted: accepted})
}

func joinSync(tree SyncTree, catalog *addon.Catalog, node string, imp *importSides) (RestoreDocuments, SyncImport, error) {
	var report SyncImport
	own := "nodes/" + node
	if !validSyncNode(node) {
		return RestoreDocuments{}, report, syncInvalid(own)
	}
	for p := range tree {
		dir, file := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")
		if !(dir == syncShared && slices.Contains(syncSharedFiles, file) || dir == own && slices.Contains(syncNodeFiles, file)) {
			return RestoreDocuments{}, report, syncInvalid(p)
		}
	}
	// The users documents come as a pair.
	_, users := tree[syncShared+"/"+syncUsers]
	if _, credentials := tree[syncShared+"/"+syncCredentials]; users != credentials {
		return RestoreDocuments{}, report, syncInvalid(syncShared + "/" + syncUsers)
	}
	if imp != nil && tree[own+"/"+syncManifest] == nil && imp.accepted != nil && imp.accepted[own+"/"+syncManifest] == nil {
		// This node joined and its folder has not reached the repository yet: its own part is its saved version's.
		tree = maps.Clone(tree)
		for _, file := range syncNodeFiles {
			if raw, ok := imp.current[own+"/"+file]; ok {
				tree[own+"/"+file] = raw
			}
		}
	}
	if err := checkManifests(tree); err != nil {
		return RestoreDocuments{}, report, err
	}
	paths := syncPaths(own)
	if imp != nil {
		var err error
		if tree, report.Upgraded, err = imp.resolveSkew(tree, paths); err != nil {
			return RestoreDocuments{}, report, err
		}
	}
	var read [docCount]map[string]any
	for i, p := range paths {
		raw, ok := tree[p]
		if !ok && (i == docSharedSecrets || i == docOwnSecrets) {
			continue
		}
		instance, err := decodeStrictLimit(raw, syncReadLimit)
		if read[i], _ = instance.(map[string]any); err != nil || read[i] == nil {
			return RestoreDocuments{}, report, syncInvalid(p)
		}
	}
	// Secrets pair with an empty half where a side holds none: a node without secrets wrote it, or a joined node's
	// folder holds its own before the shared folder holds any.
	sharedSecrets, ownSecrets := read[docSharedSecrets] != nil, read[docOwnSecrets] != nil
	if sharedSecrets != ownSecrets {
		present := read[docSharedSecrets]
		if present == nil {
			present = read[docOwnSecrets]
		}
		empty := map[string]any{"schemaVersion": present["schemaVersion"], "secrets": map[string]any{"core": map[string]any{}}}
		if sharedSecrets {
			read[docOwnSecrets] = empty
		} else {
			read[docSharedSecrets] = empty
		}
	}
	if imp != nil {
		if err := imp.resolve(&read, paths, catalog, &report); err != nil {
			return RestoreDocuments{}, report, err
		}
	}
	orderOwn(read[docSharedConfig], read[docOwnConfig])
	var written [docCount][]byte // as read, or as resolved, before merging changes it
	for i, p := range paths {
		if read[i] == nil || i == docSharedSecrets && !sharedSecrets || i == docOwnSecrets && !ownSecrets {
			continue
		}
		var err error
		if written[i], err = syncFormat(read[i]); err != nil {
			return RestoreDocuments{}, report, syncInvalid(p)
		}
	}
	readShared, readOwn := addonSettingNames(read[docSharedConfig]), addonSettingNames(read[docOwnConfig])
	for id, names := range readOwn {
		for name := range names {
			if readShared[id][name] {
				return RestoreDocuments{}, report, syncInvalid(paths[docOwnConfig])
			}
		}
	}
	sides := sidesFrom(catalog, read[docSharedConfig]) // before merging changes read[docSharedConfig]
	configuration, err := canonical(mergeSync(read[docSharedConfig], read[docOwnConfig]))
	if err != nil {
		return RestoreDocuments{}, report, syncInvalid(paths[docSharedConfig])
	}
	var secrets []byte
	if read[docSharedSecrets] != nil {
		if secrets, err = canonical(mergeSync(read[docSharedSecrets], read[docOwnSecrets])); err != nil {
			return RestoreDocuments{}, report, syncInvalid(paths[docSharedSecrets])
		}
	}
	// What was read must be what writing the joined documents writes.
	again, err := splitSync(paths, configuration, secrets, sides)
	if err != nil {
		return RestoreDocuments{}, report, err
	}
	for i, p := range paths {
		if written[i] == nil {
			continue
		}
		if want, err := syncFormat(again[i]); err != nil || !bytes.Equal(want, written[i]) {
			return RestoreDocuments{}, report, syncInvalid(p)
		}
	}
	// The devices are written whole by whichever node saved them last, so there is nothing to join.
	return RestoreDocuments{Configuration: configuration, ConfigurationSecrets: secrets, Netplane: tree[syncShared+"/"+syncNetplane]}, report, nil
}

// KeepRefusal says why this node may not write its own settings over a pulled head's shared folder (Keep this
// node's settings): a document of the head of a newer schema than current's, or an add-on property in the head's
// shared folder that catalog does not know or places on the node: writing would drop it, or, for an add-on not known,
// drop one this node does not hold, which it cannot tell from one it removed. current is
// every document Keep writes or removes, as this node has them (the node's saved version as SplitForSync writes it, and the users'
// documents); tree is the head's, encrypted or not.
func KeepRefusal(tree SyncTree, catalog *addon.Catalog, current SyncTree) error {
	for _, p := range slices.Sorted(maps.Keys(current)) {
		head, err := strconv.Atoi(syncSchema(tree, p))
		if err != nil {
			continue
		}
		if node, err := strconv.Atoi(syncSchema(current, p)); err == nil && head > node {
			return fault("VALIDATION_FAILED", "", msg.New(syncSchemaNewer).With(map[string]any{"document": p, "version": head}))
		}
	}
	names := addonSettingNames(syncDoc(tree, syncShared+"/"+syncConfig))
	for _, id := range slices.Sorted(maps.Keys(names)) {
		manifest, known := catalog.ByID(id)
		for _, name := range slices.Sorted(maps.Keys(names[id])) {
			if !known || !addonPropertyShared(manifest, name) {
				return fault("VALIDATION_FAILED", "", msg.New(syncAddonPropertyNodeSide).With(map[string]any{"addon": id, "property": name}))
			}
		}
	}
	return nil
}

// syncSchema is the schema version of the document at p of tree, "" when it has none or tree lacks it.
func syncSchema(tree SyncTree, p string) string {
	n, _ := syncDoc(tree, p)["schemaVersion"].(json.Number)
	return n.String()
}

// syncDoc is the document at p of tree, decoded; nil when it does not read.
func syncDoc(tree SyncTree, p string) map[string]any {
	instance, _ := decodeStrictLimit(tree[p], syncReadLimit)
	doc, _ := instance.(map[string]any)
	return doc
}

// resolveSkew takes the node's folder from its saved version when the tree's is of an older schema than the shared
// folder and did not change since accepted; any other mismatch of the two folders' schemas is refused.
func (imp *importSides) resolveSkew(tree SyncTree, paths [docCount]string) (SyncTree, bool, error) {
	skewed := func(t SyncTree) (string, string, bool) {
		shared, own := syncSchema(t, paths[docSharedConfig]), syncSchema(t, paths[docOwnConfig])
		if shared != own {
			return shared, own, true
		}
		// A secrets document either side lacks has no schema to differ.
		if t[paths[docSharedSecrets]] != nil && t[paths[docOwnSecrets]] != nil {
			shared, own = syncSchema(t, paths[docSharedSecrets]), syncSchema(t, paths[docOwnSecrets])
			if shared != own {
				return shared, own, true
			}
		}
		return "", "", false
	}
	shared, own, skew := skewed(tree)
	if !skew {
		return tree, false, nil
	}
	ownDir := path.Dir(paths[docOwnConfig])
	older := false
	if s, err := strconv.Atoi(shared); err == nil {
		if o, err := strconv.Atoi(own); err == nil {
			older = o < s
		}
	}
	unchanged := imp.accepted != nil
	for _, file := range syncNodeFiles {
		p := ownDir + "/" + file
		unchanged = unchanged && bytes.Equal(tree[p], imp.accepted[p])
	}
	if older && unchanged && imp.current[paths[docOwnConfig]] != nil {
		taken := maps.Clone(tree)
		for _, file := range syncNodeFiles {
			p := ownDir + "/" + file
			if raw, ok := imp.current[p]; ok {
				taken[p] = raw
			} else {
				delete(taken, p)
			}
		}
		if _, _, skew = skewed(taken); !skew {
			return taken, true, nil
		}
	}
	return nil, false, fault("VALIDATION_FAILED", "", msg.New(syncSchemaSkew).With(map[string]any{"shared": shared, "own": own}))
}

// resolve resolves, in read, what two writers leave behind (JoinImport), recording it in report.
func (imp *importSides) resolve(read *[docCount]map[string]any, paths [docCount]string, catalog *addon.Catalog, report *SyncImport) error {
	shared, own := read[docSharedConfig], read[docOwnConfig]
	// Orphans: own fragments of shared objects another node deleted.
	sharedVPN, _ := shared["vpn"].(map[string]any)
	ownVPN, _ := own["vpn"].(map[string]any)
	report.Dropped = append(report.Dropped, pruneOrphans(own, "segments", shared["segments"])...)
	if ownVPN != nil {
		for _, d := range pruneOrphans(ownVPN, "ipsec", sharedVPN["ipsec"]) {
			report.Dropped = append(report.Dropped, "vpn."+d)
		}
		if len(ownVPN) == 0 {
			delete(own, "vpn")
		}
	}
	report.Dropped = append(report.Dropped, pruneOrphans(own, "addons", shared["addons"])...)
	if _, ok := own["upnp"]; ok && shared["upnp"] == nil {
		delete(own, "upnp")
		report.Dropped = append(report.Dropped, "upnp")
	}
	segments := listIDs(shared["segments"])
	if management, ok := own["management"].(map[string]any); ok {
		bound := []any{management["segment"]}
		if recovery, ok := management["recoverySegments"].([]any); ok {
			bound = append(bound, recovery...)
		}
		for _, s := range bound {
			if id, _ := s.(string); id != "" && !segments[id] {
				return fault("VALIDATION_FAILED", "", msg.New(syncManagementSegmentGone).With(map[string]any{"segment": id}))
			}
		}
		report.Dropped = append(report.Dropped, pruneSSHSegments(management, segments)...)
	}
	// Add-on properties on both sides: moved to the shared folder by an add-on upgrade.
	sharedNames := addonSettingNames(shared)
	movedSecrets := map[string]map[string]bool{} // by store, the secrets the moved properties reference
	for _, entry := range listItems(own["addons"]) {
		id, _ := entry["id"].(string)
		settings, _ := entry["settings"].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(settings)) {
			if !sharedNames[id][name] {
				continue
			}
			manifest, known := catalog.ByID(id)
			if !known || !addonPropertyShared(manifest, name) {
				return fault("VALIDATION_FAILED", "", msg.New(syncAddonPropertyNodeSide).With(map[string]any{"addon": id, "property": name}))
			}
			for _, o := range addonSettingSecrets(map[string]any{name: settings[name]}) {
				if movedSecrets["addon:"+id] == nil {
					movedSecrets["addon:"+id] = map[string]bool{}
				}
				movedSecrets["addon:"+id][o.ref.Secret] = true
			}
			delete(settings, name)
			report.Moved = append(report.Moved, id+"/"+name)
		}
		if settings != nil && len(settings) == 0 {
			delete(entry, "settings")
		}
	}
	own["addons"] = slices.DeleteFunc(listItemsAny(own["addons"]), func(item any) bool {
		entry, ok := item.(map[string]any)
		return ok && len(entry) == 1
	})
	if len(own["addons"].([]any)) == 0 {
		delete(own, "addons")
	}
	// Add-on properties another node moved out of the shared folder, which this node places on its own.
	kept := imp.keepMoved(shared, own, catalog, sharedNames)
	report.Kept = append(report.Kept, kept...)
	// Secrets on both sides.
	if read[docSharedSecrets] != nil {
		sharedStores, _ := read[docSharedSecrets]["secrets"].(map[string]any)
		ownStores, _ := read[docOwnSecrets]["secrets"].(map[string]any)
		for _, store := range slices.Sorted(maps.Keys(ownStores)) {
			ownNamed, _ := ownStores[store].(map[string]any)
			sharedNamed, _ := sharedStores[store].(map[string]any)
			for _, name := range slices.Sorted(maps.Keys(ownNamed)) {
				if _, both := sharedNamed[name]; !both {
					continue
				}
				if !movedSecrets[store][name] {
					return fault("VALIDATION_FAILED", "", msg.New(syncSecretOnBothSides).With(map[string]any{"secret": name, "shared": paths[docSharedSecrets], "own": paths[docOwnSecrets]}))
				}
				// A secret on both sides that a moved property references went with it.
				delete(ownNamed, name)
			}
			if len(ownNamed) == 0 && store != "core" {
				delete(ownStores, store)
			}
		}
		imp.keepSecrets(read[docOwnSecrets], own, kept)
	}
	return nil
}

// keepMoved adds to own the add-on properties the shared folder held at accepted, that the tree holds on neither
// side and catalog places on the node, with their values in current; it returns them as "<add-on>/<property>".
func (imp *importSides) keepMoved(shared, own map[string]any, catalog *addon.Catalog, sharedNames map[string]map[string]bool) []string {
	if imp.accepted == nil {
		return nil
	}
	acceptedShared := syncDoc(imp.accepted, syncShared+"/"+syncConfig)
	var currentOwn map[string]any
	for p := range imp.current {
		if strings.HasPrefix(p, "nodes/") && path.Base(p) == syncConfig {
			currentOwn = syncDoc(imp.current, p)
		}
	}
	was, ownNames := addonSettingNames(acceptedShared), addonSettingNames(own)
	present := listIDs(shared["addons"])
	var kept []string
	for _, entry := range listItems(currentOwn["addons"]) {
		id, _ := entry["id"].(string)
		manifest, known := catalog.ByID(id)
		settings, _ := entry["settings"].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(settings)) {
			if !present[id] || !was[id][name] || sharedNames[id][name] || ownNames[id][name] || !known || addonPropertyShared(manifest, name) {
				continue
			}
			target := ownAddon(own, id)
			values, _ := target["settings"].(map[string]any)
			if values == nil {
				values = map[string]any{}
				target["settings"] = values
			}
			values[name] = settings[name]
			kept = append(kept, id+"/"+name)
		}
	}
	return kept
}

// keepSecrets copies into the own secrets document the add-on secrets of current that kept properties, as own holds
// them, refer to.
func (imp *importSides) keepSecrets(ownSecrets, own map[string]any, kept []string) {
	if len(kept) == 0 {
		return
	}
	var current map[string]any
	for p := range imp.current {
		if strings.HasPrefix(p, "nodes/") && path.Base(p) == syncSecrets {
			current = syncDoc(imp.current, p)
		}
	}
	currentStores, _ := current["secrets"].(map[string]any)
	ownStores, _ := ownSecrets["secrets"].(map[string]any)
	for _, k := range kept {
		id, property, _ := strings.Cut(k, "/")
		store := "addon:" + id
		from, _ := currentStores[store].(map[string]any)
		if len(from) == 0 || ownStores == nil {
			continue
		}
		settings, _ := ownAddon(own, id)["settings"].(map[string]any)
		for _, o := range addonSettingSecrets(map[string]any{property: settings[property]}) {
			entry, ok := from[o.ref.Secret]
			if !ok {
				continue
			}
			to, _ := ownStores[store].(map[string]any)
			if to == nil {
				to = map[string]any{}
				ownStores[store] = to
			}
			if _, ok := to[o.ref.Secret]; !ok {
				to[o.ref.Secret] = entry
			}
		}
	}
}

// ownAddon is the entry of the add-on id in the own configuration, added when it has none.
func ownAddon(own map[string]any, id string) map[string]any {
	for _, entry := range listItems(own["addons"]) {
		if entry["id"] == id {
			return entry
		}
	}
	entry := map[string]any{"id": id}
	own["addons"] = append(listItemsAny(own["addons"]), entry)
	return entry
}

// pruneOrphans drops from parent[key] the items whose id the shared list does not hold, deleting the key when none
// is left; it returns them as "<key>/<id>".
func pruneOrphans(parent map[string]any, key string, sharedList any) []string {
	items, ok := parent[key].([]any)
	if !ok {
		return nil
	}
	ids := listIDs(sharedList)
	var dropped []string
	items = slices.DeleteFunc(items, func(item any) bool {
		obj, _ := item.(map[string]any)
		id, _ := obj["id"].(string)
		if ids[id] {
			return false
		}
		dropped = append(dropped, key+"/"+id)
		return true
	})
	if len(items) == 0 {
		delete(parent, key)
	} else {
		parent[key] = items
	}
	return dropped
}

// pruneSSHSegments drops from management the segments chosen for SSH that are not in segments, and names them.
func pruneSSHSegments(management map[string]any, segments map[string]bool) (dropped []string) {
	ssh, _ := management["ssh"].(map[string]any)
	if ssh == nil {
		return nil
	}
	kept := slices.DeleteFunc(listItemsAny(ssh["segments"]), func(s any) bool {
		id, _ := s.(string)
		if !segments[id] {
			dropped = append(dropped, "management.ssh.segments/"+id)
		}
		return !segments[id]
	})
	if len(kept) == 0 {
		delete(ssh, "segments")
	} else {
		ssh["segments"] = kept
	}
	return dropped
}

// orderOwn puts own's fragments in the order of shared's lists, which another node may have changed since this node
// wrote them; a fragment of an object shared lacks goes last.
func orderOwn(shared, own map[string]any) {
	order := func(parent map[string]any, key string, sharedList any) {
		items, ok := parent[key].([]any)
		if !ok {
			return
		}
		at := map[string]int{}
		for i, obj := range listItems(sharedList) {
			if id, ok := obj["id"].(string); ok {
				at[id] = i
			}
		}
		index := func(item any) int {
			obj, _ := item.(map[string]any)
			id, _ := obj["id"].(string)
			if i, ok := at[id]; ok {
				return i
			}
			return len(at)
		}
		slices.SortStableFunc(items, func(a, b any) int { return index(a) - index(b) })
	}
	order(own, "segments", shared["segments"])
	if ownVPN, ok := own["vpn"].(map[string]any); ok {
		sharedVPN, _ := shared["vpn"].(map[string]any)
		order(ownVPN, "ipsec", sharedVPN["ipsec"])
	}
	order(own, "addons", shared["addons"])
}

// listIDs are the ids of a list's objects.
func listIDs(list any) map[string]bool {
	ids := map[string]bool{}
	for _, obj := range listItems(list) {
		if id, ok := obj["id"].(string); ok {
			ids[id] = true
		}
	}
	return ids
}

// listItems are a list's objects.
func listItems(list any) []map[string]any {
	var out []map[string]any
	for _, item := range listItemsAny(list) {
		if obj, ok := item.(map[string]any); ok {
			out = append(out, obj)
		}
	}
	return out
}

func listItemsAny(list any) []any {
	items, _ := list.([]any)
	return items
}

// addonSettingNames are the names of each add-on's settings in a configuration document, by add-on ID.
func addonSettingNames(doc map[string]any) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	addons, _ := doc["addons"].([]any)
	for _, item := range addons {
		a, _ := item.(map[string]any)
		id, _ := a["id"].(string)
		settings, _ := a["settings"].(map[string]any)
		for name := range settings {
			if out[id] == nil {
				out[id] = map[string]bool{}
			}
			out[id][name] = true
		}
	}
	return out
}

// mergeSync merges b into a: objects by name, lists of objects by id (unmatched items appended); b wins otherwise.
func mergeSync(a, b any) any {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			return b
		}
		for k, v := range y {
			if old, ok := x[k]; ok {
				x[k] = mergeSync(old, v)
			} else {
				x[k] = v
			}
		}
		return x
	case []any:
		y, ok := b.([]any)
		if !ok {
			return b
		}
	items:
		for _, item := range y {
			if obj, ok := item.(map[string]any); ok {
				id, hasID := obj["id"].(string)
				for i, old := range x {
					if o, isObj := old.(map[string]any); hasID && isObj && o["id"] == id {
						x[i] = mergeSync(o, obj)
						continue items
					}
				}
			}
			x = append(x, item)
		}
		return x
	}
	return b
}

// manifests are each folder's manifest, by path, as the folder's documents call for: the form's version and each
// document's schema version.
func (t SyncTree) manifests() (map[string][]byte, error) {
	versions := map[string]map[string]any{}
	for p, raw := range t {
		dir, file := path.Split(p)
		if file == syncManifest {
			continue
		}
		instance, err := decodeStrictLimit(raw, syncReadLimit)
		doc, ok := instance.(map[string]any)
		if err != nil || !ok {
			return nil, syncInvalid(p)
		}
		if versions[dir] == nil {
			versions[dir] = map[string]any{}
		}
		versions[dir][file] = doc["schemaVersion"]
	}
	out := map[string][]byte{}
	for dir, documents := range versions {
		raw, err := syncFormat(map[string]any{"formatVersion": syncFormatVersion, "schemaVersions": documents})
		if err != nil {
			return nil, err
		}
		out[dir+syncManifest] = raw
	}
	return out, nil
}

// writeManifests writes each folder's manifest.
func (t SyncTree) writeManifests() error {
	m, err := t.manifests()
	maps.Copy(t, m)
	return err
}

// checkManifests refuses a tree whose manifests are not what its documents call for: another form's version, a
// schema version that is not its document's, a document missing or extra.
func checkManifests(t SyncTree) error {
	want, err := t.manifests()
	if err != nil {
		return err
	}
	for p := range t {
		if path.Base(p) != syncManifest {
			continue
		}
		if _, ok := want[p]; !ok {
			return syncInvalid(p)
		}
	}
	for p, w := range want {
		instance, err := decodeStrictLimit(t[p], syncReadLimit)
		if err != nil {
			return syncInvalid(p)
		}
		if got, err := syncFormat(instance); err != nil || !bytes.Equal(got, w) {
			return syncInvalid(p)
		}
	}
	return nil
}

// syncSecret is the plaintext of one encrypted value: the value and the place it was written for. store is core,
// addon:<id>, identity or netplane.
type syncSecret struct {
	Scope string `json:"scope"`
	Store string `json:"store"`
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// eachSyncSecret calls fn with the place and value of each secret value of the document at p, replacing the value
// with fn's result: the secrets documents' values, the password and console hashes of user-credentials.json and the
// devices' credentials of netplane.json.
func eachSyncSecret(p string, doc any, fn func(place syncSecret) (string, error)) error {
	dir, file := path.Split(p)
	scope := strings.TrimSuffix(dir, "/")
	obj, _ := doc.(map[string]any)
	replace := func(entry map[string]any, field string, place syncSecret) error {
		value, ok := entry[field].(string)
		if !ok {
			return syncInvalid(p)
		}
		place.Scope, place.Value = scope, value
		out, err := fn(place)
		entry[field] = out
		return err
	}
	switch file {
	case syncSecrets:
		stores, ok := obj["secrets"].(map[string]any)
		if !ok {
			return syncInvalid(p)
		}
		for store, entries := range stores {
			named, ok := entries.(map[string]any)
			// The values of these two live in user-credentials.json and netplane.json only.
			if !ok || store == syncIdentityStore || store == syncNetplaneStore {
				return syncInvalid(p)
			}
			for name, item := range named {
				entry, _ := item.(map[string]any)
				kind, ok := entry["kind"].(string)
				if !ok {
					return syncInvalid(p)
				}
				if err := replace(entry, "value", syncSecret{Store: store, Name: name, Kind: kind}); err != nil {
					return err
				}
			}
		}
	case syncCredentials:
		passwords, ok := obj["passwords"].([]any)
		if !ok {
			return syncInvalid(p)
		}
		for _, item := range passwords {
			entry, _ := item.(map[string]any)
			account, ok := entry["accountId"].(string)
			if !ok {
				return syncInvalid(p)
			}
			if err := replace(entry, "hash", syncSecret{Store: syncIdentityStore, Name: account, Kind: "passwordHash"}); err != nil {
				return err
			}
			// The console's hash of the same password, which only the account admin's has (#538).
			if _, ok := entry["consoleHash"]; ok {
				if err := replace(entry, "consoleHash", syncSecret{Store: syncIdentityStore, Name: account, Kind: "consoleHash"}); err != nil {
					return err
				}
			}
		}
	case syncNetplane:
		list, ok := obj["devices"].([]any)
		if !ok || misnamed(obj, "devices") {
			return syncInvalid(p)
		}
		for _, item := range list {
			device, _ := item.(map[string]any)
			id, ok := device["id"].(string)
			if !ok || misnamed(device, "id") || misnamed(device, "secrets") {
				return syncInvalid(p)
			}
			credentials, ok := device["secrets"].(map[string]any)
			if _, present := device["secrets"]; present && !ok {
				return syncInvalid(p)
			}
			for key := range credentials {
				if err := replace(credentials, key, syncSecret{Store: syncNetplaneStore, Name: id + "/" + key, Kind: netplaneSecretKind}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// misnamed says obj has a name that differs from name in case only, which encoding/json reads as name: a value under it
// would pass this walk unseen.
func misnamed(obj map[string]any, name string) bool {
	for key := range obj {
		if key != name && strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

// mapSyncSecrets rewrites every document of tree with fn applied to its secret values, and its manifests.
func mapSyncSecrets(tree SyncTree, fn func(p string, place syncSecret) (string, error)) (SyncTree, error) {
	out := SyncTree{}
	for p, raw := range tree {
		if path.Base(p) == syncManifest {
			continue
		}
		doc, err := decodeStrictLimit(raw, syncReadLimit)
		if err != nil {
			return nil, syncInvalid(p)
		}
		if err = eachSyncSecret(p, doc, func(place syncSecret) (string, error) { return fn(p, place) }); err != nil {
			return nil, err
		}
		if out[p], err = syncFormat(doc); err != nil {
			return nil, err
		}
	}
	return out, out.writeManifests()
}

// EncryptSecrets encrypts each secret value of tree to identity's recipient, keeping the value previous holds for
// the same place when it decrypts to the same plaintext, so a commit shows only the secrets that changed.
func EncryptSecrets(tree SyncTree, identity *age.HybridIdentity, previous SyncTree) (SyncTree, error) {
	kept := map[syncSecret]string{} // by place, its Value empty
	for p, raw := range previous {
		doc, err := decodeStrictLimit(raw, syncReadLimit)
		if err != nil {
			continue
		}
		_ = eachSyncSecret(p, doc, func(place syncSecret) (string, error) {
			value := place.Value
			place.Value = ""
			kept[place] = value
			return value, nil
		})
	}
	return mapSyncSecrets(tree, func(_ string, place syncSecret) (string, error) {
		plaintext, err := json.Marshal(place)
		if err != nil {
			return "", err
		}
		key := place
		key.Value = ""
		if old, ok := kept[key]; ok {
			if was, err := openSyncSecret(old, identity); err == nil && bytes.Equal(was, plaintext) {
				return old, nil
			}
		}
		var sealed bytes.Buffer
		w, err := age.Encrypt(&sealed, identity.Recipient())
		if err != nil {
			return "", err
		}
		if _, err = w.Write(plaintext); err != nil {
			return "", err
		}
		if err = w.Close(); err != nil {
			return "", err
		}
		value := "ENC[age:" + base64.StdEncoding.EncodeToString(sealed.Bytes()) + "]"
		if len(value) > syncMaxCiphertext {
			return "", errSyncCiphertext
		}
		return value, nil
	})
}

// DecryptSecrets decrypts each secret value of tree, refusing a value written for another place. It checks the
// manifests it reads, since the tree it returns has its own.
func DecryptSecrets(tree SyncTree, identity *age.HybridIdentity) (SyncTree, error) {
	if err := checkManifests(tree); err != nil {
		return nil, err
	}
	return mapSyncSecrets(tree, func(p string, place syncSecret) (string, error) {
		plaintext, err := openSyncSecret(place.Value, identity)
		if err != nil {
			return "", syncUnreadable(p)
		}
		var found syncSecret
		decoder := json.NewDecoder(bytes.NewReader(plaintext))
		decoder.DisallowUnknownFields()
		var present struct{ Value *string }
		if decoder.Decode(&found) != nil || json.Unmarshal(plaintext, &present) != nil || present.Value == nil {
			return "", syncUnreadable(p)
		}
		value := found.Value
		if found.Value = place.Value; found != place {
			return "", fault("VALIDATION_FAILED", "", msg.New(syncSecretMismatch).With(map[string]any{"document": p}))
		}
		return value, nil
	})
}

// openSyncSecret decrypts one ENC[age:...] value to its plaintext.
func openSyncSecret(value string, identity *age.HybridIdentity) ([]byte, error) {
	inner, ok := strings.CutPrefix(value, "ENC[age:")
	encoded, closed := strings.CutSuffix(inner, "]")
	if !ok || !closed || len(value) > syncMaxCiphertext {
		return nil, errSyncCiphertext
	}
	sealed, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	// age opens a file with any stanza that unwraps its key: one beside the hybrid stanza would keep the value, and
	// the copies that reuse its ciphertext, open to that stanza's key. A header's stanzas are lines that start "-> ",
	// before the "---" line; base64 bodies never start with "-".
	header, _, _ := bytes.Cut(sealed, []byte("\n--- "))
	if !bytes.HasPrefix(header, []byte("age-encryption.org/v1\n-> mlkem768x25519 ")) || bytes.Count(header, []byte("\n-> ")) != 1 {
		return nil, errSyncCiphertext
	}
	r, err := age.Decrypt(bytes.NewReader(sealed), identity)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r) // the ciphertext's bound bounds it
}
