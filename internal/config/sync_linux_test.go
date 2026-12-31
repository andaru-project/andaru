package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/gitsync"
	accounts "github.com/andaru-project/andaru/internal/identity"
)

const (
	// The tests' sync identities, fixed since tests use no random values: syncOtherKey is another node's.
	syncTestKey  = "AGE-SECRET-KEY-PQ-16XDWVM7F4L3U9ZLLMFJ3LSV6GDE4E4MTYVWPEDFWTQUFRFZQW5USEL5TSJ"
	syncOtherKey = "AGE-SECRET-KEY-PQ-120GN69305ZX8Q6HSDJTAZPZ6CZ2X7YU3M3SKTSJ88VZLZVKD5S9SYPEY2S"
	// syncTestX25519Key is a classical identity, which sync no longer uses.
	syncTestX25519Key = "AGE-SECRET-KEY-1Y859NKMM0AWWX5Z3C0G0LDQUM8H90L6R6GUH9FUNWJSTCHL5V43SJPL2L8"
	syncLAN           = "seg_00000000-0000-4000-8000-000000000002"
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
	"upnp": {"enabled": true, "externalSegment": "seg_00000000-0000-4000-8000-000000000001", "listenSegments": ["` + syncLAN + `"], "upnp": true, "natpmp": false, "externalAddress": "198.51.100.2", "externalStun": false},
	"ddns": [{"id": "ddn_1", "name": "home", "secrets": {"token": {"secret": "DDNS_TOKEN"}}}],
	"metrics": {"enabled": true, "segments": ["` + syncLAN + `"], "auth": {"method": "bearer", "token": {"secret": "METRICS_TOKEN"}}},
	"oidc": {"issuer": "https://auth.example.net", "clientId": "andaru", "clientSecret": {"secret": "OIDC_CLIENT"}, "roles": [{"group": "admins", "role": "administrator"}]}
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
		"METRICS_TOKEN": {"kind": "metrics", "value": "metrics"},
		"OIDC_CLIENT": {"kind": "oidc", "value": "oidc"},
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

func treeDoc(t *testing.T, tree SyncTree, p string) map[string]any {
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
	for store, entries := range treeDoc(t, tree, p)["secrets"].(map[string]any) {
		for name := range entries.(map[string]any) {
			names = append(names, store+"/"+name)
		}
	}
	slices.Sort(names)
	return names
}

func TestSyncSplitPlacesEachField(t *testing.T) {
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"nodes/fw1/config.json", "nodes/fw1/manifest.json", "nodes/fw1/secrets.json", "shared/config.json", "shared/manifest.json", "shared/secrets.json"}
	if got := slices.Sorted(maps.Keys(tree)); !slices.Equal(got, want) {
		t.Fatalf("paths %v", got)
	}
	shared, own := string(tree["shared/config.json"]), string(tree["nodes/fw1/config.json"])
	for _, s := range []string{`"links"`, `"management"`, `"addressing"`, `"link"`, `"localAddress"`, `"externalAddress"`, `"externalStun"`, `"apiKey"`, `"mode"`, `"admin"`} {
		if strings.Contains(shared, s) || !strings.Contains(own, s) {
			t.Errorf("%s is not the node's", s)
		}
	}
	for _, s := range []string{`"zones"`, `"roles"`, `"rules"`, `"nat"`, `"dhcp"`, `"dns"`, `"notifications"`, `"pki"`, `"acme"`, `"wireguard"`, `"openvpn"`, `"ddns"`, `"metrics"`, `"oidc"`, `"externalSegment"`, `"interfaces"`, `"web"`, `"zone"`, `"roam"`} {
		if !strings.Contains(shared, s) || strings.Contains(own, s) {
			t.Errorf("%s is not shared", s)
		}
	}
	// A secret held only by a link, only by an undeclared add-on property, or by nothing is the node's.
	if got := secretNames(t, tree, "nodes/fw1/secrets.json"); !slices.Equal(got, []string{"addon:add_demo/API_KEY", "core/UNUSED", "core/WAN_PASSWORD"}) {
		t.Errorf("node secrets %v", got)
	}
	if got := secretNames(t, tree, "shared/secrets.json"); len(got) != 9 || slices.Contains(got, "core/UNUSED") {
		t.Errorf("shared secrets %v", got)
	}
	// An add-on whose settings all moved to the node has none in the shared folder.
	if a := treeDoc(t, tree, "shared/config.json")["addons"].([]any)[0].(map[string]any); a["id"] != "add_demo" || a["settings"] != nil {
		t.Errorf("shared add-on %v", a)
	}
	manifest := treeDoc(t, tree, "nodes/fw1/manifest.json")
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
	}), nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := secretNames(t, tree, "nodes/fw1/secrets.json"); slices.Contains(got, "core/WAN_PASSWORD") {
		t.Errorf("node secrets %v", got)
	}
	if got := secretNames(t, tree, "shared/secrets.json"); !slices.Contains(got, "core/WAN_PASSWORD") {
		t.Errorf("shared secrets %v", got)
	}
}

func TestSyncRoundTrip(t *testing.T) {
	backup := syncBackup(t, nil)
	tree, err := SplitForSync(backup, nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	again, err := SplitForSync(backup, nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for p := range tree {
		if !bytes.Equal(tree[p], again[p]) {
			t.Errorf("%s differs between two writes", p)
		}
	}
	joined, err := JoinFromSync(tree, nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(joined.Configuration, backup.Configuration) || !bytes.Equal(joined.ConfigurationSecrets, backup.ConfigurationSecrets) {
		t.Fatalf("round trip changed the documents:\n%s\n%s", joined.Configuration, backup.Configuration)
	}
	// Without secrets, no secrets documents.
	plain, err := SplitForSync(BackupDocuments{Configuration: backup.Configuration}, nil, "fw1", nil)
	if err != nil || plain["shared/secrets.json"] != nil {
		t.Fatalf("%v %v", slices.Sorted(maps.Keys(plain)), err)
	}
	if joined, err = JoinFromSync(plain, nil, "fw1"); err != nil || joined.ConfigurationSecrets != nil || !bytes.Equal(joined.Configuration, backup.Configuration) {
		t.Fatal(err)
	}
}

func TestSyncJoinRefusesMisplacedContent(t *testing.T) {
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1", nil)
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
		// The shared folder sets a property the node's folder sets too, of an add-on the catalog does not know.
		"both sides": edit("shared/config.json", `"enabled": true,`, `"enabled": true, "settings": {"mode": "slow"},`),
		// The node's folder sets a shared field.
		"node zone": edit("nodes/fw1/config.json", `"link":`, `"zone": "zon_x", "link":`),
		// A shared secret written in the node's folder.
		"node secret": edit("nodes/fw1/secrets.json", `"WAN_PASSWORD"`, `"OPS_URL": {"kind": "notification", "value": "u"}, "WAN_PASSWORD"`),
		// A secret nothing holds, written in the shared folder.
		"shared leftover": edit("shared/secrets.json", `"OPS_URL"`, `"LEFTOVER": {"kind": "password", "value": "u"}, "OPS_URL"`),
		"unknown file":    func() SyncTree { e := maps.Clone(tree); e["shared/other.json"] = []byte("{}"); return e }(),
		"two nodes": func() SyncTree {
			e := maps.Clone(tree)
			for _, file := range syncNodeFiles {
				e["nodes/fw2/"+file] = tree["nodes/fw1/"+file]
			}
			return e
		}(),
		// users.json without user-credentials.json, with manifests that agree.
		"users alone": func() SyncTree {
			e := maps.Clone(tree)
			e["shared/users.json"] = []byte(`{"schemaVersion":1,"accounts":[],"tombstones":[]}`)
			if err := e.writeManifests(); err != nil {
				t.Fatal(err)
			}
			return e
		}(),
		"schema versions": editDoc(t, tree, "nodes/fw1/manifest.json", func(d map[string]any) {
			d["schemaVersions"].(map[string]any)["config.json"] = 6
		}),
	} {
		if _, err := JoinFromSync(edited, nil, "fw1"); err == nil {
			t.Errorf("%s: joined", name)
		}
	}
	if _, err := JoinFromSync(tree, nil, "fw2"); err == nil {
		t.Error("joined another node's folder")
	}
	if _, err := SplitForSync(syncBackup(t, nil), nil, "../x", nil); err == nil {
		t.Error("split to a folder that is no node name")
	}
}

// syncIdentity is the hybrid identity key holds.
func syncIdentity(t *testing.T, key string) *age.HybridIdentity {
	t.Helper()
	id, err := age.ParseHybridIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func lines(b []byte) []string { return strings.Split(string(b), "\n") }

func TestSyncSecretsEncryptOneByOne(t *testing.T) {
	identity := syncIdentity(t, syncTestKey)
	credentials := []byte(`{"schemaVersion":1,"passwords":[{"accountId":"a1","salt":"c2FsdA==","hash":"aGFzaA==","updatedAt":1,"consoleHash":"Y29uc29sZQ=="}]}`)
	write := func(edit func(d map[string]any), previous SyncTree) SyncTree {
		t.Helper()
		tree, err := SplitForSync(syncBackup(t, edit), nil, "fw1", nil)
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
		if bytes.Contains(first[p], []byte(`"wan"`)) || bytes.Contains(first[p], []byte(`"aGFzaA=="`)) || bytes.Contains(first[p], []byte(`"Y29uc29sZQ=="`)) || !bytes.Contains(first[p], []byte(`"ENC[age:`)) {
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
		tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1", nil)
		if err != nil {
			t.Fatal(err)
		}
		tree["shared/user-credentials.json"] = credentials
		tree["shared/users.json"] = []byte(`{"schemaVersion":1,"accounts":[],"tombstones":[]}`)
		tree["shared/secrets.json"] = bytes.Replace(tree["shared/secrets.json"], []byte(`"value": "ddns"`), []byte(`"value": "ddns2"`), 1)
		if changed, err = EncryptSecrets(tree, identity, first); err != nil {
			t.Fatal(err)
		}
	}
	a, b := lines(first["shared/secrets.json"]), lines(changed["shared/secrets.json"])
	differ := 0
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			differ++
		}
	}
	if len(a) != len(b) || differ != 1 {
		t.Errorf("%d of %d lines changed, %d lines now", differ, len(a), len(b))
	}
	if len(first) != len(changed) {
		t.Errorf("%d paths, then %d", len(first), len(changed))
	}
	for p := range first {
		if p != "shared/secrets.json" && !bytes.Equal(first[p], changed[p]) {
			t.Errorf("%s changed", p)
		}
	}
	was := treeDoc(t, first, "shared/secrets.json")["secrets"].(map[string]any)["core"].(map[string]any)
	for name, entry := range treeDoc(t, changed, "shared/secrets.json")["secrets"].(map[string]any)["core"].(map[string]any) {
		if same := entry.(map[string]any)["value"] == was[name].(map[string]any)["value"]; same == (name == "DDNS_TOKEN") {
			t.Errorf("%s: unchanged %v", name, same)
		}
	}
	// Decrypting gives the plain tree back, which joins to the backup.
	plain, err := DecryptSecrets(first, identity)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plain["shared/user-credentials.json"], []byte(`"hash": "aGFzaA=="`)) || !bytes.Contains(plain["shared/user-credentials.json"], []byte(`"consoleHash": "Y29uc29sZQ=="`)) {
		t.Errorf("credentials %s", plain["shared/user-credentials.json"])
	}
	joined, err := JoinFromSync(plain, nil, "fw1")
	if err != nil || !bytes.Equal(joined.ConfigurationSecrets, syncBackup(t, nil).ConfigurationSecrets) {
		t.Fatalf("join %v", err)
	}
	// A value bound to another place, by one field at a time, is refused, as is one for another identity.
	renamed := SyncTree{}
	for p, raw := range first {
		renamed[strings.Replace(p, "nodes/fw1/", "nodes/fw2/", 1)] = raw
	}
	wan := treeDoc(t, first, "nodes/fw1/secrets.json")["secrets"].(map[string]any)["core"].(map[string]any)["WAN_PASSWORD"]
	other := syncIdentity(t, syncOtherKey)
	for name, tree := range map[string]SyncTree{
		"scope": renamed,
		"store": editDoc(t, first, "nodes/fw1/secrets.json", func(d map[string]any) {
			d["secrets"].(map[string]any)["addon:x"] = map[string]any{"WAN_PASSWORD": wan}
		}),
		"kind": editDoc(t, first, "shared/secrets.json", func(d map[string]any) {
			d["secrets"].(map[string]any)["core"].(map[string]any)["DDNS_TOKEN"].(map[string]any)["kind"] = "password"
		}),
		"no value": editDoc(t, first, "shared/secrets.json", func(d map[string]any) {
			var sealed bytes.Buffer
			w, _ := age.Encrypt(&sealed, identity.Recipient())
			_, _ = w.Write([]byte(`{"scope":"shared","store":"core","name":"DDNS_TOKEN","kind":"ddns"}`))
			_ = w.Close()
			d["secrets"].(map[string]any)["core"].(map[string]any)["DDNS_TOKEN"].(map[string]any)["value"] = "ENC[age:" + base64.StdEncoding.EncodeToString(sealed.Bytes()) + "]"
		}),
		"plain": editDoc(t, first, "shared/secrets.json", func(d map[string]any) {
			d["secrets"].(map[string]any)["core"].(map[string]any)["DDNS_TOKEN"].(map[string]any)["value"] = "ddns"
		}),
	} {
		if _, err := DecryptSecrets(tree, identity); err == nil {
			t.Errorf("%s: decrypted", name)
		}
	}
	if _, err := DecryptSecrets(first, other); err == nil {
		t.Error("decrypted with another identity")
	}
	// A value whose base64 sets the padding's bits is not the one written.
	loose := editDoc(t, first, "shared/secrets.json", func(d map[string]any) {
		for _, e := range d["secrets"].(map[string]any)["core"].(map[string]any) {
			e := e.(map[string]any)
			v := e["value"].(string)
			if i := strings.Index(v, "=]"); i > 0 {
				i = strings.LastIndexFunc(v[:i], func(r rune) bool { return r != '=' })
				const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
				e["value"] = v[:i] + string(alphabet[strings.IndexByte(alphabet, v[i])+1]) + v[i+1:]
				return
			}
		}
		t.Fatal("no padded ciphertext")
	})
	if _, err := DecryptSecrets(loose, identity); err == nil {
		t.Error("decrypted non-strict base64")
	}
	// A manifest of another form's version is refused before decrypting gives the tree new manifests.
	if _, err := DecryptSecrets(editDoc(t, first, "shared/manifest.json", func(d map[string]any) { d["formatVersion"] = 2 }), identity); err == nil {
		t.Error("decrypted another format version")
	}
}

// A ciphertext above the bound is refused, though it decrypts.
func TestSyncCiphertextBound(t *testing.T) {
	identity := syncIdentity(t, syncTestKey)
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	tree = editDoc(t, tree, "nodes/fw1/secrets.json", func(d map[string]any) {
		d["secrets"].(map[string]any)["core"].(map[string]any)["UNUSED"].(map[string]any)["value"] = strings.Repeat("a", 80<<10)
	})
	if _, err = EncryptSecrets(tree, identity, nil); !errors.Is(err, errSyncCiphertext) {
		t.Fatalf("wrote a ciphertext above the bound: %v", err)
	}
}

// A value whose X25519 ciphertext fitted the bound fits with the hybrid recipient's larger header too.
func TestSyncCiphertextBoundFitsTheHybridHeader(t *testing.T) {
	identity := syncIdentity(t, syncTestKey)
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Its plaintext seals to 97,429 bytes for an X25519 recipient, under the former 96 KiB.
	value := strings.Repeat("a", 72849-len(`{"scope":"nodes/fw1","store":"core","name":"UNUSED","kind":"password","value":""}`))
	tree = editDoc(t, tree, "nodes/fw1/secrets.json", func(d map[string]any) {
		d["secrets"].(map[string]any)["core"].(map[string]any)["UNUSED"].(map[string]any)["value"] = value
	})
	sealed, err := EncryptSecrets(tree, identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	written := treeDoc(t, sealed, "nodes/fw1/secrets.json")["secrets"].(map[string]any)["core"].(map[string]any)["UNUSED"].(map[string]any)["value"].(string)
	if len(written) <= 96<<10 {
		t.Fatalf("ciphertext %d bytes, want one above the former bound", len(written))
	}
	if _, err = DecryptSecrets(sealed, identity); err != nil {
		t.Fatal(err)
	}
}

// The most accounts the identity store holds, each with a password, fit user-credentials.json once sealed.
func TestSyncCredentialsOfEveryAccountFit(t *testing.T) {
	passwords := make([]map[string]any, accounts.MaxAccounts)
	for i := range passwords {
		passwords[i] = map[string]any{"accountId": fmt.Sprintf("%08x-0000-4000-8000-000000000000", i), "salt": make([]byte, 16), "hash": make([]byte, 32),
			"algorithmVersion": 19, "memoryKiB": 262144, "timeCost": 10, "parallelism": 8, "updatedAt": int64(1<<63 - 1)}
	}
	passwords[0]["consoleHash"] = []byte("$6$" + strings.Repeat("s", 16) + "$" + strings.Repeat("h", 86))
	credentials, err := json.Marshal(map[string]any{"schemaVersion": 1, "identityRevision": 1, "passwords": passwords, "tokens": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	users, err := accounts.SyncDocuments(accounts.BackupDocuments{Users: []byte(`{"schemaVersion":1,"accounts":[],"tombstones":[]}`), UserCredentials: credentials})
	if err != nil {
		t.Fatal(err)
	}
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	tree["shared/users.json"], tree["shared/user-credentials.json"] = users.Users, users.UserCredentials
	sealed, err := EncryptSecrets(tree, syncIdentity(t, syncTestKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(sealed["shared/user-credentials.json"]); n <= 4*documentLimit || n >= syncReadLimit {
		t.Fatalf("user-credentials.json %d bytes, want one between the former limit and %d", n, syncReadLimit)
	}
}

// A value whose header holds a stanza beside the hybrid one, which age would open with either, is refused: kept
// as it is, it would stay open to the other stanza's key.
func TestSyncSecretRefusesAnotherStanza(t *testing.T) {
	id := syncIdentity(t, syncTestKey)
	x25519, err := age.ParseX25519Identity(syncTestX25519Key)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(r age.Recipient) string {
		var sealed bytes.Buffer
		w, err := age.Encrypt(&sealed, r)
		if err == nil {
			_, err = w.Write([]byte("plaintext"))
		}
		if err == nil {
			err = w.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		return "ENC[age:" + base64.StdEncoding.EncodeToString(sealed.Bytes()) + "]"
	}
	if got, err := openSyncSecret(seal(id.Recipient()), id); err != nil || string(got) != "plaintext" {
		t.Fatalf("hybrid value: %q %v", got, err)
	}
	// age refuses to mix hybrid and classical recipients, so one recipient wraps the file key for both.
	both := seal(stanzas{id.Recipient(), x25519.Recipient()})
	if _, err := openSyncSecret(both, id); !errors.Is(err, errSyncCiphertext) {
		t.Fatalf("value with an X25519 stanza beside the hybrid one: %v", err)
	}
	if _, err := openSyncSecret(seal(stanzas{id.Recipient(), id.Recipient()}), id); !errors.Is(err, errSyncCiphertext) {
		t.Fatalf("value with two hybrid stanzas: %v", err)
	}
}

// stanzas is one recipient whose file key each of its recipients wraps.
type stanzas []age.Recipient

func (s stanzas) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	var all []*age.Stanza
	for _, r := range s {
		w, err := r.Wrap(fileKey)
		if err != nil {
			return nil, err
		}
		all = append(all, w...)
	}
	return all, nil
}

// A declaration that fits documentLimit is written and read back, though its written form is larger.
func TestSyncLargeDeclaration(t *testing.T) {
	backup := syncBackup(t, func(d map[string]any) {
		var aliases []any
		for a := range 15 {
			members := make([]any, 10000)
			for i := range members {
				members[i] = fmt.Sprintf("2001:db8:%x:%x::/64", a, i)
			}
			aliases = append(aliases, map[string]any{"id": fmt.Sprintf("ali_%02d", a), "name": "big", "kind": "group", "members": members})
		}
		d["aliases"] = map[string]any{"addresses": aliases}
	})
	identity := syncIdentity(t, syncTestKey)
	tree, err := SplitForSync(backup, nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(backup.Configuration) >= documentLimit || len(tree["shared/config.json"]) <= documentLimit {
		t.Fatalf("declaration %d bytes, written %d", len(backup.Configuration), len(tree["shared/config.json"]))
	}
	sealed, err := EncryptSecrets(tree, identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptSecrets(sealed, identity)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := JoinFromSync(plain, nil, "fw1")
	if err != nil || !bytes.Equal(joined.Configuration, backup.Configuration) {
		t.Fatalf("read back: %v", err)
	}
}

// editDoc is tree with the document at p edited by fn.
func editDoc(t *testing.T, tree SyncTree, p string, fn func(d map[string]any)) SyncTree {
	t.Helper()
	d := treeDoc(t, tree, p)
	fn(d)
	raw, err := syncFormat(d)
	if err != nil {
		t.Fatal(err)
	}
	e := maps.Clone(tree)
	e[p] = raw
	return e
}

// syncCatalog is a catalog of one add-on, org.example.proxy, with a shared property and a secret one, a node property
// and an undeclared one.
func syncCatalog(t *testing.T) *addon.Catalog {
	t.Helper()
	return syncCatalogWith(t, func(m string) string { return m })
}

// syncCatalogWith is syncCatalog with edit applied to its manifest.
func syncCatalogWith(t *testing.T, edit func(string) string) *addon.Catalog {
	t.Helper()
	manifest := strings.Replace(portsTestManifest, `"ports": PORTS`, `"pages": [{ "name": "main", "title": "Main", "properties": ["mode", "token", "region", "extra"] }],
  "properties": [
    { "name": "mode", "type": "string", "title": "Mode", "sync": "shared" },
    { "name": "token", "type": "secret-reference", "title": "Token", "sync": "shared" },
    { "name": "region", "type": "string", "title": "Region", "sync": "node" },
    { "name": "extra", "type": "string", "title": "Extra" }
  ]`, 1)
	manifest = edit(manifest)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy", "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := cat.ByID("org.example.proxy"); !ok || len(m.Properties) != 4 {
		t.Fatal("test manifest did not load")
	}
	return cat
}

// syncProxy adds the catalog's add-on with each of its properties set, and its secret.
func syncProxy(d map[string]any) {
	d["addons"] = append(d["addons"].([]any), map[string]any{"id": "org.example.proxy", "enabled": false, "settings": map[string]any{
		"mode": "fast", "token": map[string]any{"secret": "PROXY_TOKEN"}, "region": "eu", "extra": "x", "unknown": "y"}})
}

func TestSyncAddonPropertiesFollowTheirManifest(t *testing.T) {
	cat := syncCatalog(t)
	backup := syncBackup(t, syncProxy)
	var secrets map[string]any
	_ = json.Unmarshal(backup.ConfigurationSecrets, &secrets)
	secrets["secrets"].(map[string]any)["addon:org.example.proxy"] = map[string]any{"PROXY_TOKEN": map[string]any{"kind": "addon", "value": "t"}}
	backup.ConfigurationSecrets, _ = canonical(secrets)
	tree, err := SplitForSync(backup, cat, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxy := func(p string) map[string]any {
		for _, a := range treeDoc(t, tree, p)["addons"].([]any) {
			if a := a.(map[string]any); a["id"] == "org.example.proxy" {
				settings, _ := a["settings"].(map[string]any)
				return settings
			}
		}
		return nil
	}
	shared, own := proxy("shared/config.json"), proxy("nodes/fw1/config.json")
	if got := slices.Sorted(maps.Keys(shared)); !slices.Equal(got, []string{"mode", "token"}) {
		t.Errorf("shared properties %v", got)
	}
	if got := slices.Sorted(maps.Keys(own)); !slices.Equal(got, []string{"extra", "region", "unknown"}) {
		t.Errorf("node properties %v", got)
	}
	if got := secretNames(t, tree, "shared/secrets.json"); !slices.Contains(got, "addon:org.example.proxy/PROXY_TOKEN") {
		t.Errorf("shared secrets %v", got)
	}
	joined, err := JoinFromSync(tree, cat, "fw1")
	if err != nil || !bytes.Equal(joined.Configuration, backup.Configuration) {
		t.Fatalf("round trip %v", err)
	}
	// A node being restored may not know the add-on yet: its properties stay where they were read.
	if joined, err = JoinFromSync(tree, addon.EmptyCatalog(), "fw1"); err != nil || !bytes.Equal(joined.Configuration, backup.Configuration) {
		t.Fatalf("join without the add-on %v", err)
	}
	// A catalog that knows the add-on holds each property to its side: one declared node, or undeclared, read in the
	// shared folder is refused.
	for _, name := range []string{"region", "extra"} {
		moved := editDoc(t, tree, "nodes/fw1/config.json", func(d map[string]any) { delete(proxyOf(d), name) })
		moved = editDoc(t, moved, "shared/config.json", func(d map[string]any) { proxyOf(d)[name] = "x" })
		if _, err = JoinFromSync(moved, cat, "fw1"); err == nil {
			t.Errorf("joined %s from the shared folder", name)
		}
		if _, err = JoinFromSync(moved, addon.EmptyCatalog(), "fw1"); err != nil {
			t.Errorf("%s from the shared folder of an add-on not known: %v", name, err)
		}
	}
}

// A node whose catalog does not know an add-on writes each of its settings, and the secret one refers to, on the side
// the tree it builds on holds it; one that tree does not hold is the node's.
func TestSyncSplitKeepsAnUnknownAddonWhereItIs(t *testing.T) {
	cat, none := syncCatalog(t), addon.EmptyCatalog()
	backup := proxyBackup(t)
	split := func(backup BackupDocuments, catalog *addon.Catalog, base SyncTree) SyncTree {
		t.Helper()
		tree, err := SplitForSync(backup, catalog, "fw1", base)
		if err != nil {
			t.Fatal(err)
		}
		return tree
	}
	placed := split(backup, cat, nil)
	identity := syncIdentity(t, syncTestKey)
	sealed, err := EncryptSecrets(placed, identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, tree := range map[string]SyncTree{
		"unknown":                       split(backup, none, placed),
		"unknown, encrypted base":       split(backup, none, sealed),
		"unknown, on its own split":     split(backup, none, split(backup, none, placed)),
		"known again":                   split(backup, cat, split(backup, none, placed)),
		"known, base on the other side": split(backup, cat, split(backup, none, nil)),
	} {
		if !maps.EqualFunc(tree, placed, bytes.Equal) {
			t.Errorf("%s: moved:\n%s\n%s", name, tree["shared/config.json"], tree["nodes/fw1/config.json"])
		}
	}

	// A base that holds neither the add-on nor its secret, as after a backup archive's restore, places them on the node.
	for name, base := range map[string]SyncTree{"no base": nil, "a base without it": split(syncBackup(t, nil), cat, nil)} {
		tree := split(backup, none, base)
		if got := slices.Sorted(maps.Keys(proxyOf(treeDoc(t, tree, "nodes/fw1/config.json")))); !slices.Equal(got, []string{"extra", "mode", "region", "token", "unknown"}) {
			t.Errorf("%s: node properties %v", name, got)
		}
		if got := secretNames(t, tree, "nodes/fw1/secrets.json"); !slices.Contains(got, "addon:org.example.proxy/PROXY_TOKEN") {
			t.Errorf("%s: node secrets %v", name, got)
		}
	}
}

// proxyOf is the settings of org.example.proxy in a configuration document.
func proxyOf(d map[string]any) map[string]any {
	for _, a := range d["addons"].([]any) {
		if a := a.(map[string]any); a["id"] == "org.example.proxy" {
			return a["settings"].(map[string]any)
		}
	}
	return nil
}

// Whether an add-on is installed is the node's; empty settings and ports stay where they are.
func TestSyncAddonInstalledAndEmptyLists(t *testing.T) {
	backup := syncBackup(t, func(d map[string]any) {
		d["addons"] = append(d["addons"].([]any), map[string]any{"id": "add_kept", "enabled": false, "installed": false, "settings": map[string]any{}, "ports": []any{}})
	})
	tree, err := SplitForSync(backup, nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if shared, own := string(tree["shared/config.json"]), string(tree["nodes/fw1/config.json"]); strings.Contains(shared, `"installed"`) || !strings.Contains(own, `"installed": false`) ||
		!strings.Contains(shared, `"settings": {}`) || !strings.Contains(shared, `"ports": []`) {
		t.Fatalf("shared:\n%s\nnode:\n%s", shared, own)
	}
	joined, err := JoinFromSync(tree, nil, "fw1")
	if err != nil || !bytes.Equal(joined.Configuration, backup.Configuration) {
		t.Fatalf("round trip %v\n%s", err, joined.Configuration)
	}
}

// Encrypting a document past what the repository reads is refused.
func TestSyncWriteBound(t *testing.T) {
	identity := syncIdentity(t, syncTestKey)
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	tree = editDoc(t, tree, "nodes/fw1/secrets.json", func(d map[string]any) {
		core := d["secrets"].(map[string]any)["core"].(map[string]any)
		for i := range 400 {
			core[fmt.Sprintf("BIG_%03d", i)] = map[string]any{"kind": "password", "value": strings.Repeat("a", 64<<10)}
		}
	})
	if _, err = EncryptSecrets(tree, identity, nil); !errors.Is(err, errTooLarge) {
		t.Fatalf("encrypted past the bound: %v", err)
	}
}

// A password hash is bound to its account and its document; a manifest needs its folder's documents.
func TestSyncPasswordHashBinding(t *testing.T) {
	identity := syncIdentity(t, syncTestKey)
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	tree["shared/users.json"] = []byte(`{"schemaVersion":1,"accounts":[],"tombstones":[]}`)
	tree["shared/user-credentials.json"] = []byte(`{"schemaVersion":1,"passwords":[{"accountId":"a1","hash":"aGFzaDE="},{"accountId":"a2","hash":"aGFzaDI="}]}`)
	sealed, err := EncryptSecrets(tree, identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecryptSecrets(sealed, identity); err != nil {
		t.Fatal(err)
	}
	hash := treeDoc(t, sealed, "shared/user-credentials.json")["passwords"].([]any)[0].(map[string]any)["hash"]
	for name, tree := range map[string]SyncTree{
		"other account": editDoc(t, sealed, "shared/user-credentials.json", func(d map[string]any) {
			d["passwords"].([]any)[1].(map[string]any)["hash"] = hash
		}),
		"secrets.json": editDoc(t, sealed, "shared/secrets.json", func(d map[string]any) {
			d["secrets"].(map[string]any)["core"].(map[string]any)["DDNS_TOKEN"].(map[string]any)["value"] = hash
		}),
		"secrets.json identity store": editDoc(t, sealed, "shared/secrets.json", func(d map[string]any) {
			d["secrets"].(map[string]any)["identity"] = map[string]any{"a1": map[string]any{"kind": "passwordHash", "value": hash}}
		}),
		"manifest alone": func() SyncTree {
			e := maps.Clone(sealed)
			e["nodes/fw2/manifest.json"] = sealed["nodes/fw1/manifest.json"]
			return e
		}(),
	} {
		if _, err := DecryptSecrets(tree, identity); err == nil {
			t.Errorf("%s: decrypted", name)
		}
	}
}

// A secret a shared add-on property holds stays shared when a node property of the same add-on holds it too.
func TestSyncSecretHeldBySharedThenNodeProperty(t *testing.T) {
	backup := syncBackup(t, func(d map[string]any) {
		syncProxy(d)
		settings := proxyOf(d)
		// mode is shared and region the node's, held in that order.
		settings["mode"], settings["region"] = map[string]any{"secret": "PROXY_TOKEN"}, map[string]any{"secret": "PROXY_TOKEN"}
		delete(settings, "token")
	})
	var secrets map[string]any
	_ = json.Unmarshal(backup.ConfigurationSecrets, &secrets)
	secrets["secrets"].(map[string]any)["addon:org.example.proxy"] = map[string]any{"PROXY_TOKEN": map[string]any{"kind": "addon", "value": "t"}}
	backup.ConfigurationSecrets, _ = canonical(secrets)
	tree, err := SplitForSync(backup, syncCatalog(t), "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := secretNames(t, tree, "shared/secrets.json"); !slices.Contains(got, "addon:org.example.proxy/PROXY_TOKEN") {
		t.Errorf("shared secrets %v", got)
	}
}

func TestValidSyncNode(t *testing.T) {
	for node, want := range map[string]bool{
		strings.Repeat("a", 63): true, strings.Repeat("a", 64): false, "": false,
		"-fw": false, "fw-": false, "fw-1": true, "Fw1": false, "fw.1": false,
	} {
		if validSyncNode(node) != want {
			t.Errorf("validSyncNode(%q) = %v", node, !want)
		}
	}
}

// Join puts an add-on's shared ports before its node ports.
func TestSyncJoinPortOrder(t *testing.T) {
	backup := syncBackup(t, func(d map[string]any) {
		a := d["addons"].([]any)[0].(map[string]any)
		ports := a["ports"].([]any)
		a["ports"] = []any{ports[1], ports[0]} // admin, on an address, then web
	})
	tree, err := SplitForSync(backup, nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := JoinFromSync(tree, nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Addons []struct{ Ports []struct{ Name string } }
	}
	if err = json.Unmarshal(joined.Configuration, &d); err != nil || len(d.Addons[0].Ports) != 2 || d.Addons[0].Ports[0].Name != "web" || d.Addons[0].Ports[1].Name != "admin" {
		t.Fatalf("ports %+v %v", d, err)
	}
}

// A restore's fetch holds a document to the limit a join reads it with.
func TestSyncReadLimitIsTheFetchLimit(t *testing.T) {
	if syncReadLimit != gitsync.DocumentMax {
		t.Fatalf("syncReadLimit %d, gitsync.DocumentMax %d", syncReadLimit, gitsync.DocumentMax)
	}
}

func TestSyncKeepsUnboundSegmentUnbound(t *testing.T) {
	backup := syncBackup(t, func(d map[string]any) {
		d["segments"] = append(segmentsOf(d), map[string]any{"id": "seg_00000000-0000-4000-8000-000000000009", "name": "guest", "zone": item(d["zones"].([]any), 0)["id"]})
	})
	tree, err := SplitForSync(backup, nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if own := treeDoc(t, tree, "nodes/fw1/config.json")["segments"].([]any); len(own) != len(segmentsOf(treeDoc(t, tree, "shared/config.json")))-1 {
		t.Fatalf("node segments %v", own)
	}
	joined, err := JoinFromSync(tree, nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(joined.Configuration, backup.Configuration) {
		t.Fatalf("round trip changed the documents:\n%s\n%s", joined.Configuration, backup.Configuration)
	}
}

// Netplane's devices are a document of the shared folder that need not be there. Each credential is encrypted by
// itself and opens only for the device and field it was written for.
func TestSyncNetplaneDevices(t *testing.T) {
	const document = "shared/netplane.json"
	identity := syncIdentity(t, syncTestKey)
	tree, err := SplitForSync(syncBackup(t, nil), nil, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if joined, err := JoinFromSync(tree, nil, "fw1"); err != nil || joined.Netplane != nil {
		t.Fatalf("a repository without devices joined %s: %v", joined.Netplane, err)
	}
	devices := []byte(`{"schemaVersion":1,"devices":[
		{"id":"ap","name":"","driver":"omada","endpoint":"192.0.2.2","enabled":true,"pollInterval":30,"secrets":{"client_id":"plain-id","client_secret":"plain-secret"}},
		{"id":"sw","name":"Switch","driver":"snmp","endpoint":"192.0.2.1","enabled":true,"pollInterval":30,"settings":{"version":"2c"},"secrets":{"community":"plain-community"}},
		{"id":"open","name":"","driver":"snmp","endpoint":"192.0.2.3","enabled":false,"pollInterval":60}]}`)
	tree[document] = devices
	sealed, err := EncryptSecrets(tree, identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed[document], []byte("plain-")) || bytes.Count(sealed[document], []byte("ENC[age:")) != 3 {
		t.Fatalf("not encrypted one by one:\n%s", sealed[document])
	}
	if again, err := EncryptSecrets(tree, identity, sealed); err != nil || !bytes.Equal(again[document], sealed[document]) {
		t.Fatalf("unchanged credentials were written anew: %v", err)
	}
	opened, err := DecryptSecrets(sealed, identity)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := JoinFromSync(opened, nil, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeNetplane(joined.Netplane)
	if err != nil {
		t.Fatal(err)
	}
	want, err := decodeNetplane(devices)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("joined %+v, want %+v: %v", got, want, err)
	}

	device := func(d map[string]any, i int) map[string]any { return d["devices"].([]any)[i].(map[string]any) }
	secrets := func(d map[string]any, i int) map[string]any { return device(d, i)["secrets"].(map[string]any) }
	for name, edit := range map[string]func(d map[string]any){
		"another device": func(d map[string]any) { secrets(d, 0)["client_id"] = secrets(d, 1)["community"] },
		"another field":  func(d map[string]any) { secrets(d, 0)["client_id"] = secrets(d, 0)["client_secret"] },
		"renamed device": func(d map[string]any) { device(d, 1)["id"] = "other" },
		"in the clear":   func(d map[string]any) { secrets(d, 1)["community"] = "plain-community" },
		"not a text":     func(d map[string]any) { secrets(d, 1)["community"] = 1 },
		"not a list":     func(d map[string]any) { d["devices"] = "none" },
		"not a device":   func(d map[string]any) { d["devices"] = []any{"sw"} },
		"secrets a list": func(d map[string]any) { device(d, 1)["secrets"] = []any{"x"} },
	} {
		if _, err := DecryptSecrets(editDoc(t, sealed, document, edit), identity); err == nil {
			t.Errorf("%s: decrypted", name)
		}
	}
}

// A name the devices' decoder reads as another one is refused: under it, a credential could be in the clear, or go to
// another device than the one it was encrypted for.
func TestSyncNetplaneNames(t *testing.T) {
	identity := syncIdentity(t, syncTestKey)
	const device = `{"id":"sw","name":"Switch","driver":"snmp","endpoint":"192.0.2.1","enabled":true,"pollInterval":60,"secrets":{"community":"c"}%s}`
	for name, doc := range map[string]string{
		"as written": `{"schemaVersion":1,"devices":[` + fmt.Sprintf(device, "") + `]}`,
		"devices":    `{"schemaVersion":1,"devices":[],"Devices":[` + fmt.Sprintf(device, "") + `]}`,
		"device":     `{"schemaVersion":1,"devices":[],"device\u017f":[` + fmt.Sprintf(device, "") + `]}`,
		"secrets":    `{"schemaVersion":1,"devices":[` + fmt.Sprintf(device, `,"Secrets":{"community":"clear"}`) + `]}`,
		"id":         `{"schemaVersion":1,"devices":[` + fmt.Sprintf(device, `,"ID":"other"`) + `]}`,
	} {
		_, err := EncryptSecrets(SyncTree{"shared/netplane.json": []byte(doc)}, identity, nil)
		if (err == nil) != (name == "as written") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
