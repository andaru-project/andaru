package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"net/netip"
	"path"
	"slices"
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
)

// SyncTree is a node's settings in the settings repository's form: each document by its path in the repository,
// shared/{manifest,config,secrets,users,user-credentials}.json and nodes/<node>/{manifest,config,secrets}.json.
type SyncTree map[string][]byte

const (
	syncFormatVersion = 1
	syncShared        = "shared"
	syncManifest      = "manifest.json"
	syncConfig        = "config.json"
	syncSecrets       = "secrets.json"
	syncUsers         = "users.json"
	syncCredentials   = "user-credentials.json"
	// syncMaxCiphertext bounds one encrypted secret value as written: a value's JSON with room for escaping.
	syncMaxCiphertext = 96 << 10
)

func syncInvalid(document string) *Fault {
	return fault("VALIDATION_FAILED", "", msg.New(syncDocumentInvalid).With(map[string]any{"document": document}))
}

// validSyncNode reports whether node is a hostname label, so it names one folder.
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
// "shared" by its manifest. A property declared "node", undeclared, or unknown to the catalog is the node's.
func addonPropertyShared(manifest *addon.Manifest, name string) bool {
	if manifest == nil {
		return false
	}
	i := slices.IndexFunc(manifest.Properties, func(p addon.Property) bool { return p.Name == name })
	return i >= 0 && manifest.Properties[i].Sync == "shared"
}

// syncFormat writes v as the repository holds it: canonical, then one value per line, so one change is one line.
func syncFormat(v any) ([]byte, error) {
	raw, err := canonical(v)
	if err != nil {
		return nil, err
	}
	value := jsontext.Value(raw[:len(raw)-1])
	if err = value.Indent(jsontext.WithIndent("  ")); err != nil {
		return nil, err
	}
	return append(value, '\n'), nil
}

// SplitForSync writes a backup's documents in the repository's form, split between the shared folder and node's.
// The users documents are the caller's to add (identity.SyncDocuments) before EncryptSecrets.
func SplitForSync(docs BackupDocuments, catalog *addon.Catalog, node string) (SyncTree, error) {
	if !validSyncNode(node) {
		return nil, syncInvalid("nodes/" + node)
	}
	parts, err := splitSync(docs.Configuration, docs.ConfigurationSecrets, catalog)
	if err != nil {
		return nil, err
	}
	tree := SyncTree{}
	own := "nodes/" + node
	for i, p := range []string{syncShared + "/" + syncConfig, own + "/" + syncConfig, syncShared + "/" + syncSecrets, own + "/" + syncSecrets} {
		if parts[i] == nil {
			continue
		}
		if tree[p], err = syncFormat(parts[i]); err != nil {
			return nil, err
		}
	}
	return tree, tree.writeManifests()
}

// splitSync splits a configuration and its secrets: shared configuration, node configuration, shared secrets and
// node secrets. The secrets are nil when secrets is.
func splitSync(configuration, secrets []byte, catalog *addon.Catalog) ([4]any, error) {
	var parts [4]any
	instance, err := decodeStrictLimit(configuration, documentLimit)
	whole, ok := instance.(map[string]any)
	if err != nil || !ok {
		return parts, syncInvalid(syncConfig)
	}
	parts[0], parts[1] = splitDeclaration(whole, catalog)
	if secrets == nil {
		return parts, nil
	}
	var d declaration
	var doc backupSecretDocument
	if json.Unmarshal(configuration, &d) != nil {
		return parts, syncInvalid(syncConfig)
	}
	if json.Unmarshal(secrets, &doc) != nil {
		return parts, syncInvalid(syncSecrets)
	}
	held := map[[2]string]bool{} // by store and name: whether a shared object holds it
	for _, h := range heldSecrets(&d) {
		key := [2]string{h.scope, h.ref.Secret}
		held[key] = held[key] || syncSecretShared(h, catalog)
	}
	shared := backupSecretDocument{SchemaVersion: doc.SchemaVersion, Scopes: map[string]map[string]backupSecretEntry{"core": {}}}
	own := backupSecretDocument{SchemaVersion: doc.SchemaVersion, Scopes: map[string]map[string]backupSecretEntry{"core": {}}}
	for store, entries := range doc.Scopes {
		for name, entry := range entries {
			side := shared
			if isShared, isHeld := held[[2]string{store, name}]; isHeld && !isShared {
				side = own
			}
			if side.Scopes[store] == nil {
				side.Scopes[store] = map[string]backupSecretEntry{}
			}
			side.Scopes[store][name] = entry
		}
	}
	parts[2], parts[3] = shared, own
	return parts, nil
}

// syncSecretShared reports whether the object holding h is shared: a link's is the node's, an add-on property's
// follows the property.
func syncSecretShared(h heldSecret, catalog *addon.Catalog) bool {
	switch h.key.Collection {
	case "links":
		return false
	case "addons":
		manifest, _ := catalog.ByID(h.key.ID)
		return addonPropertyShared(manifest, h.property)
	}
	return true
}

// splitDeclaration moves the node's objects and fields out of whole, which is left the shared part, into the node's
// part. Each node object keeps the id of the shared object it belongs to.
func splitDeclaration(whole map[string]any, catalog *addon.Catalog) (shared, own map[string]any) {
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
		if moved := moveFields(upnp, "externalAddress"); moved != nil {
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
			manifest, _ := catalog.ByID(id)
			ownSettings := map[string]any{}
			for name, value := range settings {
				if !addonPropertyShared(manifest, name) {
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

// JoinFromSync reads a node's documents back from the repository's form, decrypted (DecryptSecrets): the shared
// folder and the one node folder joined into one declaration and one secrets document. Each side must hold exactly
// what writing it would, judged with this node's add-on catalog, so the shared folder cannot set a node's own
// fields, nor the node's folder shared ones. An add-on's ports come back with its shared ports first.
func JoinFromSync(tree SyncTree, catalog *addon.Catalog) (RestoreDocuments, error) {
	own := ""
	for p := range tree {
		dir, file := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")
		known := dir == syncShared && slices.Contains([]string{syncManifest, syncConfig, syncSecrets, syncUsers, syncCredentials}, file) ||
			strings.HasPrefix(dir, "nodes/") && validSyncNode(strings.TrimPrefix(dir, "nodes/")) && slices.Contains([]string{syncManifest, syncConfig, syncSecrets}, file)
		if !known || dir != syncShared && own != "" && dir != own {
			return RestoreDocuments{}, syncInvalid(p)
		}
		if dir != syncShared {
			own = dir
		}
	}
	if own == "" {
		return RestoreDocuments{}, syncInvalid("nodes")
	}
	for _, dir := range []string{syncShared, own} {
		var manifest struct {
			FormatVersion int `json:"formatVersion"`
		}
		if json.Unmarshal(tree[dir+"/"+syncManifest], &manifest) != nil || manifest.FormatVersion != syncFormatVersion {
			return RestoreDocuments{}, syncInvalid(dir + "/" + syncManifest)
		}
	}
	paths := []string{syncShared + "/" + syncConfig, own + "/" + syncConfig, syncShared + "/" + syncSecrets, own + "/" + syncSecrets}
	var read [4]map[string]any
	var written [4][]byte // as read, before merging changes it
	for i, p := range paths {
		raw, ok := tree[p]
		if !ok && i >= 2 {
			continue
		}
		instance, err := decodeStrictLimit(raw, documentLimit)
		if read[i], _ = instance.(map[string]any); err != nil || read[i] == nil {
			return RestoreDocuments{}, syncInvalid(p)
		}
		if written[i], err = syncFormat(read[i]); err != nil {
			return RestoreDocuments{}, syncInvalid(p)
		}
	}
	if (read[2] == nil) != (read[3] == nil) {
		return RestoreDocuments{}, syncInvalid(paths[2])
	}
	configuration, err := canonical(mergeSync(read[0], read[1]))
	if err != nil {
		return RestoreDocuments{}, syncInvalid(paths[0])
	}
	var secrets []byte
	if read[2] != nil {
		if secrets, err = canonical(mergeSync(read[2], read[3])); err != nil {
			return RestoreDocuments{}, syncInvalid(paths[2])
		}
	}
	// What was read must be what writing the joined documents writes.
	again, err := splitSync(configuration, secrets, catalog)
	if err != nil {
		return RestoreDocuments{}, err
	}
	for i, p := range paths {
		if read[i] == nil {
			continue
		}
		if want, err := syncFormat(again[i]); err != nil || !bytes.Equal(want, written[i]) {
			return RestoreDocuments{}, syncInvalid(p)
		}
	}
	return RestoreDocuments{Configuration: configuration, ConfigurationSecrets: secrets}, nil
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
				id, ok := obj["id"].(string)
				for i, old := range x {
					if o, isObj := old.(map[string]any); ok && isObj && o["id"] == id {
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

// writeManifests writes each folder's manifest: the form's version and each document's schema version.
func (t SyncTree) writeManifests() error {
	versions := map[string]map[string]any{}
	for p, raw := range t {
		dir, file := path.Split(p)
		if file == syncManifest {
			continue
		}
		var doc struct {
			SchemaVersion json.Number `json:"schemaVersion"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			return syncInvalid(p)
		}
		if versions[dir] == nil {
			versions[dir] = map[string]any{}
		}
		versions[dir][file] = doc.SchemaVersion
	}
	for dir, documents := range versions {
		raw, err := syncFormat(map[string]any{"formatVersion": syncFormatVersion, "schemaVersions": documents})
		if err != nil {
			return err
		}
		t[dir+syncManifest] = raw
	}
	return nil
}

// syncSecret is the plaintext of one encrypted value: the value and the place it was written for. store is core,
// addon:<id> or identity.
type syncSecret struct {
	Scope string `json:"scope"`
	Store string `json:"store"`
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// eachSyncSecret calls fn with the place and value of each secret value of the document at p, replacing the value
// with fn's result: the secrets documents' values and the password hashes of user-credentials.json.
func eachSyncSecret(p string, doc any, fn func(place syncSecret, key string) (string, error)) error {
	dir, file := path.Split(p)
	scope := strings.TrimSuffix(dir, "/")
	obj, _ := doc.(map[string]any)
	replace := func(entry map[string]any, field string, place syncSecret) error {
		value, ok := entry[field].(string)
		if !ok {
			return syncInvalid(p)
		}
		place.Scope, place.Value = scope, value
		out, err := fn(place, place.Store+"\x00"+place.Name)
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
			if !ok {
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
			if err := replace(entry, "hash", syncSecret{Store: "identity", Name: account, Kind: "passwordHash"}); err != nil {
				return err
			}
		}
	}
	return nil
}

// mapSyncSecrets rewrites every document of tree with fn applied to its secret values, and its manifests.
func mapSyncSecrets(tree SyncTree, fn func(p string, place syncSecret, key string) (string, error)) (SyncTree, error) {
	out := SyncTree{}
	for p, raw := range tree {
		if path.Base(p) == syncManifest {
			continue
		}
		doc, err := decodeStrictLimit(raw, documentLimit)
		if err != nil {
			return nil, syncInvalid(p)
		}
		if err = eachSyncSecret(p, doc, func(place syncSecret, key string) (string, error) { return fn(p, place, key) }); err != nil {
			return nil, err
		}
		if out[p], err = syncFormat(doc); err != nil {
			return nil, syncInvalid(p)
		}
	}
	return out, out.writeManifests()
}

// EncryptSecrets encrypts each secret value of tree to identity's recipient, keeping the value previous holds for
// the same place when it decrypts to the same plaintext, so a commit shows only the secrets that changed.
func EncryptSecrets(tree SyncTree, identity *age.X25519Identity, previous SyncTree) (SyncTree, error) {
	kept := map[string]map[string]string{} // by path, then store and name
	for p, raw := range previous {
		doc, err := decodeStrictLimit(raw, documentLimit)
		if err != nil {
			continue
		}
		kept[p] = map[string]string{}
		_ = eachSyncSecret(p, doc, func(place syncSecret, key string) (string, error) {
			kept[p][key] = place.Value
			return place.Value, nil
		})
	}
	return mapSyncSecrets(tree, func(p string, place syncSecret, key string) (string, error) {
		plaintext, err := json.Marshal(place)
		if err != nil {
			return "", err
		}
		if old, ok := kept[p][key]; ok {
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
		return "ENC[age:" + base64.StdEncoding.EncodeToString(sealed.Bytes()) + "]", nil
	})
}

// DecryptSecrets decrypts each secret value of tree, refusing a value written for another place.
func DecryptSecrets(tree SyncTree, identity *age.X25519Identity) (SyncTree, error) {
	return mapSyncSecrets(tree, func(p string, place syncSecret, _ string) (string, error) {
		unreadable := fault("VALIDATION_FAILED", "", msg.New(syncSecretUnreadable).With(map[string]any{"document": p}))
		plaintext, err := openSyncSecret(place.Value, identity)
		if err != nil {
			return "", unreadable
		}
		var found syncSecret
		decoder := json.NewDecoder(bytes.NewReader(plaintext))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&found) != nil {
			return "", unreadable
		}
		value := found.Value
		if found.Value = place.Value; found != place {
			return "", fault("VALIDATION_FAILED", "", msg.New(syncSecretMismatch).With(map[string]any{"document": p}))
		}
		return value, nil
	})
}

// openSyncSecret decrypts one ENC[age:...] value to its plaintext.
func openSyncSecret(value string, identity *age.X25519Identity) ([]byte, error) {
	inner, ok := strings.CutPrefix(value, "ENC[age:")
	encoded, closed := strings.CutSuffix(inner, "]")
	if !ok || !closed || len(value) > syncMaxCiphertext {
		return nil, errInvalidJSON
	}
	sealed, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(sealed), identity)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(r, syncMaxCiphertext))
}
