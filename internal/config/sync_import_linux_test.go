package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
)

const syncWAN = "seg_00000000-0000-4000-8000-000000000001"

// importTree is a pulled head: the shared folder of other, the node's folder of own, both as SplitForSync writes
// them for fw1.
func importTree(other, own SyncTree) SyncTree {
	tree := SyncTree{}
	for p, raw := range other {
		if len(p) > 7 && p[:7] == "shared/" {
			tree[p] = raw
		}
	}
	for p, raw := range own {
		if len(p) > 6 && p[:6] == "nodes/" {
			tree[p] = raw
		}
	}
	return tree
}

// splitTree splits backup for fw1 with catalog.
func splitTree(t *testing.T, backup BackupDocuments, catalog *addon.Catalog) SyncTree {
	t.Helper()
	tree, err := SplitForSync(backup, catalog, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// rejoined is the join split again: it must hold the shared folder byte for byte, and the node's folder as want.
func checkRejoined(t *testing.T, joined RestoreDocuments, catalog *addon.Catalog, tree SyncTree, wantOwn SyncTree) {
	t.Helper()
	again := splitTree(t, BackupDocuments{Configuration: joined.Configuration, ConfigurationSecrets: joined.ConfigurationSecrets}, catalog)
	for _, file := range []string{"config.json", "secrets.json", "manifest.json"} {
		if p := "shared/" + file; !bytes.Equal(again[p], tree[p]) {
			t.Errorf("%s changed:\n%s\nwant\n%s", p, again[p], tree[p])
		}
		if p := "nodes/fw1/" + file; wantOwn != nil && !bytes.Equal(again[p], wantOwn[p]) {
			t.Errorf("%s:\n%s\nwant\n%s", p, again[p], wantOwn[p])
		}
	}
}

// faultKey is the message key of a join's refusal.
func faultKey(err error) string {
	var f *Fault
	if errors.As(err, &f) && len(f.Details) > 0 {
		return f.Details[0].Key
	}
	return ""
}

func deleteByID(list []any, id string) []any {
	return slices.DeleteFunc(list, func(item any) bool { return item.(map[string]any)["id"] == id })
}

func TestSyncImportDropsOrphans(t *testing.T) {
	mine := syncBackup(t, func(d map[string]any) {
		d["management"].(map[string]any)["ssh"] = map[string]any{"enabled": true, "port": 22, "passwords": false, "segments": []any{syncWAN}}
	})
	accepted := splitTree(t, mine, nil)
	// Another node deleted the IPsec connection with a local address, the WAN segment and UPnP.
	other := splitTree(t, syncBackup(t, func(d map[string]any) {
		vpn := d["vpn"].(map[string]any)
		vpn["ipsec"] = deleteByID(vpn["ipsec"].([]any), "ips_1")
		d["segments"] = deleteByID(d["segments"].([]any), syncWAN)
		delete(d, "upnp")
	}), nil)
	tree := importTree(other, accepted)
	if _, err := JoinFromSync(tree, nil, "fw1"); err == nil {
		t.Fatal("a restore joined orphans")
	}
	joined, report, err := JoinImport(tree, nil, "fw1", accepted, accepted)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"segments/" + syncWAN, "vpn.ipsec/ips_1", "upnp", "management.ssh.segments/" + syncWAN}; !slices.Equal(report.Dropped, want) {
		t.Errorf("dropped %v, want %v", report.Dropped, want)
	}
	pruned := editDoc(t, accepted, "nodes/fw1/config.json", func(d map[string]any) {
		d["segments"] = deleteByID(d["segments"].([]any), syncWAN)
		delete(d, "vpn")
		delete(d, "upnp")
		delete(d["management"].(map[string]any)["ssh"].(map[string]any), "segments")
	})
	checkRejoined(t, joined, nil, tree, pruned)
}

func TestSyncImportRefusesAGoneManagementSegment(t *testing.T) {
	mine := syncBackup(t, nil)
	accepted := splitTree(t, mine, nil)
	for name, edit := range map[string]func(d map[string]any){
		"management": func(d map[string]any) { d["segments"] = deleteByID(d["segments"].([]any), syncLAN) },
		"recovery": func(d map[string]any) {
			d["segments"] = deleteByID(d["segments"].([]any), syncWAN)
		},
	} {
		own := accepted
		if name == "recovery" {
			own = splitTree(t, syncBackup(t, func(d map[string]any) {
				d["management"].(map[string]any)["recoverySegments"] = []any{syncWAN}
			}), nil)
		}
		tree := importTree(splitTree(t, syncBackup(t, edit), nil), own)
		_, _, err := JoinImport(tree, nil, "fw1", own, own)
		if faultKey(err) != string(syncManagementSegmentGone) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// setSchema sets a document's schema version in tree, with its folder's manifest.
func setSchema(t *testing.T, tree SyncTree, p string, version int) SyncTree {
	t.Helper()
	edited := editDoc(t, tree, p, func(d map[string]any) { d["schemaVersion"] = version })
	if err := edited.writeManifests(); err != nil {
		t.Fatal(err)
	}
	return edited
}

func TestSyncImportSchemaSkew(t *testing.T) {
	current := splitTree(t, syncBackup(t, nil), nil)
	older := setSchema(t, current, "nodes/fw1/config.json", schemaVersion-1)
	// The node's folder is older, as this node wrote it before its upgrade, and unchanged since accepted: it is taken
	// from the saved version.
	joined, report, err := JoinImport(older, nil, "fw1", current, older)
	if err != nil || !report.Upgraded {
		t.Fatalf("upgraded %v: %v", report.Upgraded, err)
	}
	checkRejoined(t, joined, nil, older, current)
	if _, err = JoinFromSync(older, nil, "fw1"); err == nil {
		t.Error("a restore joined two schemas")
	}
	// The node's folder changed since accepted, or the shared folder is the older side: it waits.
	for name, tree := range map[string]SyncTree{
		"own changed":  older,
		"shared older": setSchema(t, current, "shared/config.json", schemaVersion-1),
		"secrets only": setSchema(t, current, "nodes/fw1/secrets.json", 2),
	} {
		accepted := tree
		if name == "own changed" {
			accepted = editDoc(t, older, "nodes/fw1/config.json", func(d map[string]any) { delete(d, "upnp") })
		}
		if _, _, err = JoinImport(tree, nil, "fw1", current, accepted); faultKey(err) != string(syncSchemaSkew) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without an accepted commit, nothing says the folder is unchanged.
	if _, _, err = JoinImport(older, nil, "fw1", current, nil); faultKey(err) != string(syncSchemaSkew) {
		t.Errorf("no accepted: %v", err)
	}
}

func TestSyncImportRefusesASecretOnBothSides(t *testing.T) {
	accepted := splitTree(t, syncBackup(t, nil), nil)
	tree := editDoc(t, accepted, "shared/secrets.json", func(d map[string]any) {
		d["secrets"].(map[string]any)["core"].(map[string]any)["WAN_PASSWORD"] = map[string]any{"kind": "password", "value": "other"}
	})
	_, _, err := JoinImport(tree, nil, "fw1", accepted, accepted)
	var f *Fault
	if faultKey(err) != string(syncSecretOnBothSides) || !errors.As(err, &f) || f.Details[0].Params["secret"] != "WAN_PASSWORD" {
		t.Fatalf("joined: %v", err)
	}
	if _, err = JoinFromSync(tree, nil, "fw1"); err == nil {
		t.Error("a restore joined a secret on both sides")
	}
}

// proxyBackup is the backup with the catalog's add-on and its secret.
func proxyBackup(t *testing.T) BackupDocuments {
	t.Helper()
	backup := syncBackup(t, syncProxy)
	var secrets map[string]any
	if err := json.Unmarshal(backup.ConfigurationSecrets, &secrets); err != nil {
		t.Fatal(err)
	}
	secrets["secrets"].(map[string]any)["addon:org.example.proxy"] = map[string]any{"PROXY_TOKEN": map[string]any{"kind": "addon", "value": "t"}}
	var err error
	if backup.ConfigurationSecrets, err = canonical(secrets); err != nil {
		t.Fatal(err)
	}
	return backup
}

func TestSyncImportMovedAddonProperties(t *testing.T) {
	cat := syncCatalog(t)
	backup := proxyBackup(t)
	// This node wrote mode and token on its own side, as an add-on version that declared them so did; the other node,
	// upgraded, wrote them shared.
	accepted := splitTree(t, backup, addon.EmptyCatalog())
	other := splitTree(t, backup, cat)
	accepted = editDoc(t, accepted, "nodes/fw1/config.json", func(d map[string]any) {
		proxyOf(d)["extra"], proxyOf(d)["region"], proxyOf(d)["unknown"] = "x", "eu", "y"
	})
	tree := importTree(other, accepted)
	if _, err := JoinFromSync(tree, cat, "fw1"); err == nil {
		t.Fatal("a restore joined a property on both sides")
	}
	joined, report, err := JoinImport(tree, cat, "fw1", accepted, accepted)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"org.example.proxy/mode", "org.example.proxy/token"}; !slices.Equal(report.Moved, want) {
		t.Errorf("moved %v, want %v", report.Moved, want)
	}
	checkRejoined(t, joined, cat, tree, other)
	// A secret on both sides that no moved property references is two writers' value, though a property moved.
	addSecret := func(d map[string]any) {
		stores, _ := d["secrets"].(map[string]any)
		if stores == nil {
			stores = map[string]any{}
			d["secrets"] = stores
		}
		named, _ := stores["addon:org.example.proxy"].(map[string]any)
		if named == nil {
			named = map[string]any{}
			stores["addon:org.example.proxy"] = named
		}
		named["UNRELATED"] = map[string]any{"kind": "addon", "value": "u"}
	}
	unrelated := editDoc(t, editDoc(t, tree, "shared/secrets.json", addSecret), "nodes/fw1/secrets.json", addSecret)
	if _, _, err = JoinImport(unrelated, cat, "fw1", accepted, accepted); faultKey(err) != string(syncSecretOnBothSides) {
		t.Errorf("unrelated secret on both sides beside a moved property: %v", err)
	}
	// A property on both sides that this node's catalog places on the node waits for the add-on's upgrade.
	both := editDoc(t, tree, "shared/config.json", func(d map[string]any) { proxyOf(d)["region"] = "us" })
	if _, _, err = JoinImport(both, cat, "fw1", accepted, accepted); faultKey(err) != string(syncAddonPropertyNodeSide) {
		t.Errorf("node property on both sides: %v", err)
	}
	// An add-on's secret on both sides, none of whose properties moved, is two writers' value: refused.
	var shared map[string]any
	if err = json.Unmarshal(other["shared/secrets.json"], &shared); err != nil {
		t.Fatal(err)
	}
	store := shared["secrets"].(map[string]any)["addon:org.example.proxy"]
	if store == nil {
		t.Fatal("the fixture's shared folder holds no proxy secret")
	}
	twice := editDoc(t, other, "nodes/fw1/secrets.json", func(d map[string]any) {
		stores, _ := d["secrets"].(map[string]any)
		if stores == nil {
			stores = map[string]any{}
			d["secrets"] = stores
		}
		stores["addon:org.example.proxy"] = store
	})
	if _, _, err = JoinImport(twice, cat, "fw1", other, other); faultKey(err) != string(syncSecretOnBothSides) {
		t.Errorf("add-on secret on both sides without a moved property: %v", err)
	}
}

func TestSyncImportKeepsAPropertyMovedToTheNode(t *testing.T) {
	cat := syncCatalog(t)
	backup := proxyBackup(t)
	current := splitTree(t, backup, cat) // region is the node's
	// At accepted, an add-on version that declared region shared wrote it to the shared folder.
	accepted := editDoc(t, current, "shared/config.json", func(d map[string]any) { proxyOf(d)["region"] = "eu" })
	accepted = editDoc(t, accepted, "nodes/fw1/config.json", func(d map[string]any) { delete(proxyOf(d), "region") })
	// The other node, upgraded, moved it to its own folder: the head holds it on neither of this node's sides.
	tree := editDoc(t, accepted, "shared/config.json", func(d map[string]any) { delete(proxyOf(d), "region") })
	joined, report, err := JoinImport(tree, cat, "fw1", current, accepted)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"org.example.proxy/region"}; !slices.Equal(report.Kept, want) {
		t.Errorf("kept %v, want %v", report.Kept, want)
	}
	checkRejoined(t, joined, cat, tree, current)
	// Without an accepted commit, a property absent from both sides was deleted, not moved.
	if _, report, err = JoinImport(tree, cat, "fw1", current, nil); err != nil || len(report.Kept) != 0 {
		t.Errorf("kept %v without an accepted commit: %v", report.Kept, err)
	}
}

// An import of a head this node wrote alone joins as a restore does, and reports nothing.
func TestSyncImportOfOneWriter(t *testing.T) {
	tree := splitTree(t, syncBackup(t, nil), nil)
	strict, err := JoinFromSync(tree, nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	joined, report, err := JoinImport(tree, nil, "fw1", tree, tree)
	if err != nil || report.Upgraded || len(report.Dropped)+len(report.Moved)+len(report.Kept) > 0 || !bytes.Equal(joined.Configuration, strict.Configuration) || !bytes.Equal(joined.ConfigurationSecrets, strict.ConfigurationSecrets) {
		t.Errorf("report %+v: %v", report, err)
	}
}

// Keep is refused for a head of a newer schema, and for a shared add-on property this node does not place there.
func TestSyncKeepRefusal(t *testing.T) {
	cat := syncCatalog(t)
	current := splitTree(t, proxyBackup(t), cat)
	if err := KeepRefusal(current, cat, current); err != nil {
		t.Fatal(err)
	}
	// Every document Keep writes is checked: the node's folder and the users' documents too.
	users := []byte(`{"schemaVersion":1,"accounts":[]}`)
	current["shared/users.json"] = users
	head := maps.Clone(current)
	head["shared/users.json"] = []byte(`{"schemaVersion":2,"accounts":[]}`)
	for name, head := range map[string]SyncTree{
		"shared config": setSchema(t, current, "shared/config.json", schemaVersion+1),
		"node config":   setSchema(t, current, "nodes/fw1/config.json", schemaVersion+1),
		"users":         head,
	} {
		if err := KeepRefusal(head, cat, current); faultKey(err) != string(syncSchemaNewer) {
			t.Errorf("newer schema of %s: %v", name, err)
		}
	}
	for name, catalog := range map[string]*addon.Catalog{"node property": cat, "unknown add-on": addon.EmptyCatalog()} {
		head := editDoc(t, current, "shared/config.json", func(d map[string]any) { proxyOf(d)["region"] = "us" })
		if err := KeepRefusal(head, catalog, current); faultKey(err) != string(syncAddonPropertyNodeSide) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A malformed add-on list in this node's folder is refused, not a panic.
func TestSyncImportRefusesAMalformedAddonList(t *testing.T) {
	cat := syncCatalog(t)
	tree := splitTree(t, proxyBackup(t), cat)
	for _, list := range [][]any{{"x"}, {"x", map[string]any{"id": ""}}} {
		bad := editDoc(t, tree, "nodes/fw1/config.json", func(d map[string]any) { d["addons"] = list })
		bad = editDoc(t, bad, "shared/config.json", func(d map[string]any) {
			d["addons"] = append(listItemsAny(d["addons"]), map[string]any{"id": ""})
		})
		if _, _, err := JoinImport(bad, cat, "fw1", tree, tree); err == nil {
			t.Errorf("joined a malformed add-on list %v", list)
		}
	}
}

// A pulled sign-in section without its client secret is refused by the validation of the joined settings, not a panic.
func TestSyncImportRefusesOIDCWithoutItsSecret(t *testing.T) {
	configuration, err := canonical(oidcFixture(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	tree := splitTree(t, BackupDocuments{Configuration: configuration, ConfigurationSecrets: []byte(`{"schemaVersion": 1, "secrets": {"core": {}}}`)}, nil)
	bad := editDoc(t, tree, "shared/config.json", func(d map[string]any) { delete(d["oidc"].(map[string]any), "clientSecret") })
	joined, _, err := JoinImport(bad, nil, "fw1", tree, tree)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err = json.Unmarshal(joined.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	refusedAt(t, d, "/oidc")
}

// A secret property another node moved out of the shared folder keeps this node's secret with it, and only that
// secret of its add-on.
func TestSyncImportKeepsASecretMovedToTheNode(t *testing.T) {
	cat := syncCatalog(t)
	nodeCat := syncCatalogWith(t, func(m string) string {
		return strings.Replace(m, `"type": "secret-reference", "title": "Token", "sync": "shared"`, `"type": "secret-reference", "title": "Token", "sync": "node"`, 1)
	})
	backup := proxyBackup(t)
	var secrets map[string]any
	if err := json.Unmarshal(backup.ConfigurationSecrets, &secrets); err != nil {
		t.Fatal(err)
	}
	secrets["secrets"].(map[string]any)["addon:org.example.proxy"].(map[string]any)["STALE_TOKEN"] = map[string]any{"kind": "addon", "value": "u"}
	var err error
	if backup.ConfigurationSecrets, err = canonical(secrets); err != nil {
		t.Fatal(err)
	}
	current := splitTree(t, backup, nodeCat) // token and its secret are the node's, as is the secret nothing holds
	accepted := splitTree(t, backup, cat)    // at accepted, token and its secret were shared
	tree := editDoc(t, accepted, "shared/config.json", func(d map[string]any) { delete(proxyOf(d), "token") })
	tree = editDoc(t, tree, "shared/secrets.json", func(d map[string]any) {
		delete(d["secrets"].(map[string]any), "addon:org.example.proxy")
	})
	// The node's folder at the head no longer holds the secret nothing holds: the kept property does not bring it back.
	tree = editDoc(t, tree, "nodes/fw1/secrets.json", func(d map[string]any) {
		delete(d["secrets"].(map[string]any), "addon:org.example.proxy")
	})
	joined, report, err := JoinImport(tree, nodeCat, "fw1", current, accepted)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(report.Kept, "org.example.proxy/token") || !bytes.Contains(joined.ConfigurationSecrets, []byte("PROXY_TOKEN")) {
		t.Fatalf("kept %v, secrets %s", report.Kept, joined.ConfigurationSecrets)
	}
	if bytes.Contains(joined.ConfigurationSecrets, []byte("STALE_TOKEN")) {
		t.Errorf("a kept property brought back a secret it does not refer to: %s", joined.ConfigurationSecrets)
	}
}

// A joined node pulls before its folder lands from a repository without shared secrets: its own secrets pair with
// the empty shared half, as they do once its folder is there and the node is restored from it.
func TestSyncImportOfAJoinedNodeWithoutSharedSecrets(t *testing.T) {
	current := splitTree(t, syncBackup(t, nil), nil)
	tree := SyncTree{}
	for p, raw := range current {
		if strings.HasPrefix(p, "shared/") && p != "shared/secrets.json" {
			tree[p] = raw
		}
	}
	if err := tree.writeManifests(); err != nil {
		t.Fatal(err)
	}
	joined, _, err := JoinImport(tree, nil, "fw1", current, tree)
	if err != nil || len(joined.ConfigurationSecrets) == 0 {
		t.Fatalf("pull = %v, secrets %s", err, joined.ConfigurationSecrets)
	}
	whole := maps.Clone(tree)
	for p, raw := range current {
		if strings.HasPrefix(p, "nodes/") {
			whole[p] = raw
		}
	}
	if _, err = JoinFromSync(whole, nil, "fw1"); err != nil {
		t.Fatalf("restore = %v", err)
	}
}

// Another node reorders the shared segments: this node's fragments follow the new order, whether its folder comes
// from the repository or, before a joined node's folder lands, from its saved version.
func TestSyncImportFollowsAReorderedSharedList(t *testing.T) {
	current := splitTree(t, syncBackup(t, nil), nil)
	if len(listItems(treeDoc(t, current, "nodes/fw1/config.json")["segments"])) < 2 {
		t.Fatal("the fixture binds fewer than two segments")
	}
	reorder := func(tree SyncTree) SyncTree {
		return editDoc(t, tree, "shared/config.json", func(d map[string]any) { slices.Reverse(d["segments"].([]any)) })
	}
	if _, _, err := JoinImport(reorder(current), nil, "fw1", current, current); err != nil {
		t.Fatalf("with the node's folder: %v", err)
	}
	if _, err := JoinFromSync(reorder(current), nil, "fw1"); err != nil {
		t.Fatalf("a restore: %v", err)
	}
	sharedOnly := SyncTree{}
	for p, raw := range current {
		if strings.HasPrefix(p, "shared/") {
			sharedOnly[p] = raw
		}
	}
	if err := sharedOnly.writeManifests(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := JoinImport(reorder(sharedOnly), nil, "fw1", current, sharedOnly); err != nil {
		t.Fatalf("before the joined node's folder lands: %v", err)
	}
}

// A property moved to the node whose add-on has no fragment on this node yet takes the add-on's place in the shared
// order, not the end of the node's list.
func TestSyncImportKeepsAMovedPropertyInSharedOrder(t *testing.T) {
	cat := syncCatalog(t)
	backup := syncBackup(t, func(d map[string]any) {
		syncProxy(d)
		addons := d["addons"].([]any)
		d["addons"] = append([]any{addons[len(addons)-1]}, addons[:len(addons)-1]...) // the proxy first
		delete(proxyOf(d), "extra")
		delete(proxyOf(d), "unknown")
	})
	current := splitTree(t, backup, cat)
	// At accepted, region was shared and the proxy had no fragment on this node; the other node moved region since.
	accepted := editDoc(t, current, "shared/config.json", func(d map[string]any) { proxyOf(d)["region"] = "eu" })
	accepted = editDoc(t, accepted, "nodes/fw1/config.json", func(d map[string]any) {
		d["addons"] = slices.DeleteFunc(d["addons"].([]any), func(a any) bool { return a.(map[string]any)["id"] == "org.example.proxy" })
	})
	if len(listItems(treeDoc(t, accepted, "nodes/fw1/config.json")["addons"])) == 0 {
		t.Fatal("no other add-on has a fragment on the node")
	}
	tree := editDoc(t, accepted, "shared/config.json", func(d map[string]any) { delete(proxyOf(d), "region") })
	if _, report, err := JoinImport(tree, cat, "fw1", current, accepted); err != nil || len(report.Kept) != 1 {
		t.Fatalf("import = %v, kept %v", err, report.Kept)
	}
}

// A node without secrets pulls, and is restored from, a head whose shared folder holds secrets another node wrote.
func TestSyncImportOfANodeWithoutSecrets(t *testing.T) {
	backup := syncBackup(t, nil)
	backup.ConfigurationSecrets = nil
	current := splitTree(t, backup, nil)
	empty, err := syncFormat(map[string]any{"schemaVersion": json.Number("1"), "secrets": map[string]any{"core": map[string]any{}}})
	if err != nil {
		t.Fatal(err)
	}
	tree := maps.Clone(current)
	tree["shared/secrets.json"] = empty
	if err = tree.writeManifests(); err != nil {
		t.Fatal(err)
	}
	if _, _, err = JoinImport(tree, nil, "fw1", current, current); err != nil {
		t.Fatalf("pull = %v", err)
	}
	if _, err = JoinFromSync(tree, nil, "fw1"); err != nil {
		t.Fatalf("restore = %v", err)
	}
}
