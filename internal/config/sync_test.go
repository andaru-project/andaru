package config

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
)

const (
	syncLAN = "seg_00000000-0000-4000-8000-000000000002"
	// syncSections adds every section the network fixture lacks, each with the fields the split moves and the
	// secrets of each kind.
	syncSections = `{
	"roles": [{"id": "rol_ops", "name": "ops"}],
	"aliases": {"addresses": [{"id": "ali_host", "name": "host", "kind": "host", "address": "192.0.2.9"}]},
	"rules": [{"id": "rul_1", "name": "allow"}],
	"nat": {"portForwards": [{"id": "nat_1", "name": "web"}]},
	"management": {"segment": "` + syncLAN + `", "allowedSources": ["192.0.2.0/24"]},
	"dhcp": [{"id": "` + syncLAN + `"}],
	"dhcp6": [{"id": "` + syncLAN + `"}],
	"dns": {"segments": ["` + syncLAN + `"]},
	"virtualAddresses": [{"id": "vip_1", "address": "192.0.2.50"}],
	"notifications": {"channels": [{"id": "chn_1", "name": "ops", "kind": "webhook", "webhook": {"url": {"secret": "OPS_URL"}, "authorization": {"secret": "OPS_AUTH"}}}]},
	"addons": [{"id": "add_demo", "enabled": true, "settings": {"apiKey": {"secret": "API_KEY"}, "mode": "fast"},
		"interfaces": [{"name": "` + syncLAN + `"}],
		"ports": [{"name": "web", "protocol": "tcp", "port": 8080, "listen": ["` + syncLAN + `"]},
			{"name": "admin", "protocol": "tcp", "port": 8443, "listen": ["192.0.2.7"]}]}],
	"pki": {"cas": [{"id": "ca_1", "name": "ca", "keyRef": {"secret": "CA_KEY"}}]},
	"acme": {"accounts": [{"id": "acc_1", "name": "le", "accountKeyRef": {"secret": "ACME_KEY"}}]},
	"routes": [{"id": "rte_1", "name": "office"}],
	"vpn": {"wireguard": [{"id": "wg_1", "name": "wg", "privateKeyRef": {"secret": "WG_KEY"}}],
		"ipsec": [{"id": "ips_1", "name": "s2s", "localAddress": "198.51.100.1", "auth": {"pskRef": {"secret": "IPSEC_PSK"}}},
			{"id": "ips_2", "name": "roam"}],
		"openvpn": [{"id": "ovp_1", "name": "office"}]},
	"upnp": {"enabled": true, "externalSegment": "seg_00000000-0000-4000-8000-000000000001", "listenSegments": ["` + syncLAN + `"], "upnp": true, "natpmp": false, "externalAddress": "198.51.100.2"},
	"ddns": [{"id": "ddn_1", "name": "home", "secrets": {"token": {"secret": "DDNS_TOKEN"}}}]
}`
	syncSecretsDoc = `{"schemaVersion": 1, "secrets": {
	"core": {
		"WAN_PASSWORD": {"kind": "password", "value": "wan"},
		"OPS_URL": {"kind": "notification", "value": "https://hooks.example/x"},
		"OPS_AUTH": {"kind": "notification", "value": "Bearer y"},
		"CA_KEY": {"kind": "pki", "value": "ca"},
		"ACME_KEY": {"kind": "acme", "value": "acme"},
		"WG_KEY": {"kind": "wireguard", "value": "wg"},
		"IPSEC_PSK": {"kind": "ipsec", "value": "psk"},
		"DDNS_TOKEN": {"kind": "ddns", "value": "ddns"},
		"UNUSED": {"kind": "password", "value": "unused"}
	},
	"addon:add_demo": {"API_KEY": {"kind": "addon", "value": "key"}}
}}`
)

// syncBackup is a backup's documents with every section: the network fixture with syncSections, edited by edit.
func syncBackup(t *testing.T, edit func(d map[string]any)) BackupDocuments {
	t.Helper()
	d := fixtureMap(t)
	var sections map[string]any
	if err := json.Unmarshal([]byte(syncSections), &sections); err != nil {
		t.Fatal(err)
	}
	maps.Copy(d, sections)
	if edit != nil {
		edit(d)
	}
	configuration, err := canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	var secrets any
	if err = json.Unmarshal([]byte(syncSecretsDoc), &secrets); err != nil {
		t.Fatal(err)
	}
	secretBytes, err := canonical(secrets)
	if err != nil {
		t.Fatal(err)
	}
	return BackupDocuments{Configuration: configuration, ConfigurationSecrets: secretBytes}
}

func syncDoc(t *testing.T, tree SyncTree, p string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(tree[p], &doc); err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return doc
}

func secretNames(t *testing.T, tree SyncTree, p string) []string {
	t.Helper()
	var names []string
	for store, entries := range syncDoc(t, tree, p)["secrets"].(map[string]any) {
		for name := range entries.(map[string]any) {
			names = append(names, store+"/"+name)
		}
	}
	slices.Sort(names)
	return names
}

func TestSyncSplitPlacesEachField(t *testing.T) {
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"nodes/fw1/config.json", "nodes/fw1/manifest.json", "nodes/fw1/secrets.json", "shared/config.json", "shared/manifest.json", "shared/secrets.json"}
	if got := slices.Sorted(maps.Keys(tree)); !slices.Equal(got, want) {
		t.Fatalf("paths %v", got)
	}
	shared, own := string(tree["shared/config.json"]), string(tree["nodes/fw1/config.json"])
	for _, s := range []string{`"links"`, `"management"`, `"addressing"`, `"link"`, `"localAddress"`, `"externalAddress"`, `"apiKey"`, `"mode"`, `"admin"`} {
		if strings.Contains(shared, s) || !strings.Contains(own, s) {
			t.Errorf("%s is not the node's", s)
		}
	}
	for _, s := range []string{`"zones"`, `"roles"`, `"rules"`, `"nat"`, `"dhcp"`, `"dns"`, `"notifications"`, `"pki"`, `"acme"`, `"wireguard"`, `"openvpn"`, `"ddns"`, `"externalSegment"`, `"interfaces"`, `"web"`, `"zone"`, `"roam"`} {
		if !strings.Contains(shared, s) || strings.Contains(own, s) {
			t.Errorf("%s is not shared", s)
		}
	}
	// A secret held only by a link, or only by an undeclared add-on property, is the node's; one nothing holds is shared.
	if got := secretNames(t, tree, "nodes/fw1/secrets.json"); !slices.Equal(got, []string{"addon:add_demo/API_KEY", "core/WAN_PASSWORD"}) {
		t.Errorf("node secrets %v", got)
	}
	if got := secretNames(t, tree, "shared/secrets.json"); len(got) != 8 || !slices.Contains(got, "core/UNUSED") {
		t.Errorf("shared secrets %v", got)
	}
	manifest := syncDoc(t, tree, "nodes/fw1/manifest.json")
	if len(manifest) != 2 || manifest["formatVersion"] != 1.0 || len(manifest["schemaVersions"].(map[string]any)) != 2 {
		t.Errorf("manifest %v", manifest)
	}
	if !strings.HasPrefix(shared, "{\n  \"") {
		t.Errorf("not indented: %.40s", shared)
	}
}

func TestSyncSecretHeldByBothSidesIsShared(t *testing.T) {
	tree, err := SplitForSync(syncBackup(t, func(d map[string]any) {
		c := d["notifications"].(map[string]any)["channels"].([]any)[0].(map[string]any)
		c["webhook"].(map[string]any)["authorization"] = map[string]any{"secret": "WAN_PASSWORD"}
	}), nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	if got := secretNames(t, tree, "nodes/fw1/secrets.json"); slices.Contains(got, "core/WAN_PASSWORD") {
		t.Errorf("node secrets %v", got)
	}
}

func TestSyncRoundTrip(t *testing.T) {
	backup := syncBackup(t, nil)
	tree, err := SplitForSync(backup, nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	again, err := SplitForSync(backup, nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	for p := range tree {
		if !bytes.Equal(tree[p], again[p]) {
			t.Errorf("%s differs between two writes", p)
		}
	}
	joined, err := JoinFromSync(tree, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(joined.Configuration, backup.Configuration) || !bytes.Equal(joined.ConfigurationSecrets, backup.ConfigurationSecrets) {
		t.Fatalf("round trip changed the documents:\n%s\n%s", joined.Configuration, backup.Configuration)
	}
	// Without secrets, no secrets documents.
	plain, err := SplitForSync(BackupDocuments{Configuration: backup.Configuration}, nil, "fw1")
	if err != nil || plain["shared/secrets.json"] != nil {
		t.Fatalf("%v %v", slices.Sorted(maps.Keys(plain)), err)
	}
	if joined, err = JoinFromSync(plain, nil); err != nil || joined.ConfigurationSecrets != nil || !bytes.Equal(joined.Configuration, backup.Configuration) {
		t.Fatal(err)
	}
}

func TestSyncJoinRefusesMisplacedContent(t *testing.T) {
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	edit := func(p, from, to string) SyncTree {
		edited := maps.Clone(tree)
		if !bytes.Contains(edited[p], []byte(from)) {
			t.Fatalf("%s lacks %s", p, from)
		}
		edited[p] = bytes.Replace(edited[p], []byte(from), []byte(to), 1)
		return edited
	}
	for name, edited := range map[string]SyncTree{
		// The shared folder sets an undeclared add-on property.
		"shared property": edit("shared/config.json", `"enabled": true,`, `"enabled": true, "settings": {"other": 1},`),
		// The node's folder sets a shared field.
		"node zone": edit("nodes/fw1/config.json", `"link":`, `"zone": "zon_x", "link":`),
		// A shared secret written in the node's folder.
		"node secret":  edit("nodes/fw1/secrets.json", `"WAN_PASSWORD"`, `"UNUSED2": {"kind": "password", "value": "u"}, "WAN_PASSWORD"`),
		"unknown file": func() SyncTree { e := maps.Clone(tree); e["shared/other.json"] = []byte("{}"); return e }(),
		"two nodes": func() SyncTree {
			e := maps.Clone(tree)
			e["nodes/fw2/config.json"] = tree["nodes/fw1/config.json"]
			return e
		}(),
	} {
		if _, err := JoinFromSync(edited, nil); err == nil {
			t.Errorf("%s: joined", name)
		}
	}
	if _, err := SplitForSync(syncBackup(t, nil), nil, "../x"); err == nil {
		t.Error("split to a folder that is no node name")
	}
}

func lines(b []byte) []string { return strings.Split(string(b), "\n") }

func TestSyncSecretsEncryptOneByOne(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	credentials := []byte(`{"schemaVersion":1,"passwords":[{"accountId":"a1","salt":"c2FsdA==","hash":"aGFzaA==","updatedAt":1}]}`)
	write := func(edit func(d map[string]any), previous SyncTree) SyncTree {
		t.Helper()
		tree, err := SplitForSync(syncBackup(t, edit), nil, "fw1")
		if err != nil {
			t.Fatal(err)
		}
		tree["shared/user-credentials.json"] = credentials
		tree["shared/users.json"] = []byte(`{"schemaVersion":1,"accounts":[],"tombstones":[]}`)
		sealed, err := EncryptSecrets(tree, identity, previous)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	first := write(nil, nil)
	for _, p := range []string{"shared/secrets.json", "nodes/fw1/secrets.json", "shared/user-credentials.json"} {
		if bytes.Contains(first[p], []byte("wan")) || bytes.Contains(first[p], []byte("aGFzaA==")) || !bytes.Contains(first[p], []byte(`"ENC[age:`)) {
			t.Errorf("%s not encrypted:\n%s", p, first[p])
		}
	}
	if !strings.Contains(string(first["shared/manifest.json"]), `"user-credentials.json"`) {
		t.Errorf("manifest %s", first["shared/manifest.json"])
	}
	// Unchanged secrets keep their ciphertext, so the tree is byte-identical.
	second := write(nil, first)
	for p := range first {
		if !bytes.Equal(first[p], second[p]) {
			t.Errorf("%s rewritten", p)
		}
	}
	// One changed secret changes one line.
	var changed SyncTree
	{
		tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1")
		if err != nil {
			t.Fatal(err)
		}
		tree["shared/secrets.json"] = bytes.Replace(tree["shared/secrets.json"], []byte(`"value": "ddns"`), []byte(`"value": "ddns2"`), 1)
		if changed, err = EncryptSecrets(tree, identity, first); err != nil {
			t.Fatal(err)
		}
	}
	a, b := lines(first["shared/secrets.json"]), lines(changed["shared/secrets.json"])
	differ := 0
	for i := range a {
		if a[i] != b[i] {
			differ++
		}
	}
	if len(a) != len(b) || differ != 1 || !bytes.Equal(first["nodes/fw1/secrets.json"], changed["nodes/fw1/secrets.json"]) {
		t.Errorf("%d lines changed", differ)
	}
	// Decrypting gives the plain tree back, which joins to the backup.
	plain, err := DecryptSecrets(first, identity)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plain["shared/user-credentials.json"], []byte(`"hash": "aGFzaA=="`)) {
		t.Errorf("credentials %s", plain["shared/user-credentials.json"])
	}
	joined, err := JoinFromSync(plain, nil)
	if err != nil || !bytes.Equal(joined.ConfigurationSecrets, syncBackup(t, nil).ConfigurationSecrets) {
		t.Fatalf("join %v", err)
	}
	// A ciphertext moved to another name, folder or store is refused, as is one for another identity.
	ciphertext := func(p, name string) string {
		for _, entries := range syncDoc(t, first, p)["secrets"].(map[string]any) {
			if e, ok := entries.(map[string]any)[name]; ok {
				return e.(map[string]any)["value"].(string)
			}
		}
		t.Fatalf("no %s", name)
		return ""
	}
	ddns, wan, api := ciphertext("shared/secrets.json", "DDNS_TOKEN"), ciphertext("nodes/fw1/secrets.json", "WAN_PASSWORD"), ciphertext("nodes/fw1/secrets.json", "API_KEY")
	moved := func(p, from, to string) SyncTree {
		e := maps.Clone(first)
		e[p] = bytes.Replace(e[p], []byte(from), []byte(to), 1)
		return e
	}
	other, _ := age.GenerateX25519Identity()
	for name, tree := range map[string]SyncTree{
		"name":   moved("shared/secrets.json", ciphertext("shared/secrets.json", "ACME_KEY"), ddns),
		"folder": moved("shared/secrets.json", ciphertext("shared/secrets.json", "UNUSED"), wan),
		"store":  moved("nodes/fw1/secrets.json", wan, api),
		"plain":  moved("shared/secrets.json", ddns, "ddns"),
	} {
		if _, err := DecryptSecrets(tree, identity); err == nil {
			t.Errorf("moved %s: decrypted", name)
		}
	}
	if _, err := DecryptSecrets(first, other); err == nil {
		t.Error("decrypted with another identity")
	}
}
