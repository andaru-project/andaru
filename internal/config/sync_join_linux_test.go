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

const (
	repoWAN = "seg_00000000-0000-4000-8000-0000000000a1"
	repoLAN = "seg_00000000-0000-4000-8000-0000000000a2"
)

// joinRepository is another node's shared folder, as SplitForSync writes it, of the sync fixture with edit applied
// and with segment IDs of its own, as every node draws its IDs.
func joinRepository(t *testing.T, edit func(d map[string]any)) SyncTree {
	t.Helper()
	b := syncBackup(t, edit)
	b.Configuration = []byte(strings.NewReplacer(syncWAN, repoWAN, syncLAN, repoLAN).Replace(string(b.Configuration)))
	tree := SyncTree{}
	for p, raw := range splitTree(t, b, nil) {
		if strings.HasPrefix(p, "shared/") {
			tree[p] = raw
		}
	}
	return tree
}

// segmentOf is the joined configuration's segment id.
func segmentOf(t *testing.T, joined RestoreDocuments, id string) map[string]any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(joined.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	for _, s := range listItems(d["segments"]) {
		if s["id"] == id {
			return s
		}
	}
	t.Fatalf("no segment %s in %s", id, joined.Configuration)
	return nil
}

// A node joins a two-segment repository: its management segment, which the repository lacks, is mapped onto one,
// which takes its link and addressing; the other starts unbound. Its links and its own secrets (the PPPoE
// password) are kept, and the join split again leaves the shared folder byte for byte.
func TestJoinNodeMapsTheManagementSegment(t *testing.T) {
	repo, current := joinRepository(t, nil), syncBackup(t, nil)
	_, plan, err := JoinNode(repo, current, nil, "fw2", nil)
	if faultKey(err) != string(syncJoinMappingRequired) {
		t.Fatalf("join without a mapping = %v", err)
	}
	want := []JoinBinding{{Segment: syncLAN, Name: "lan"}}
	if !slices.Equal(plan.Mapping, want) || len(plan.Segments) != 2 || len(plan.Kept) != 0 || plan.Mapped() {
		t.Fatalf("plan = %+v", plan)
	}
	joined, plan, err := JoinNode(repo, current, nil, "fw2", map[string]string{syncLAN: repoLAN})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Mapping[0].Target != repoLAN || !plan.Mapped() {
		t.Fatalf("plan = %+v", plan)
	}
	if lan := segmentOf(t, joined, repoLAN); lan["link"] != "lnk_00000000-0000-4000-8000-000000000005" || lan["addressing"] == nil {
		t.Errorf("the mapped segment = %v", lan)
	}
	if wan := segmentOf(t, joined, repoWAN); wan["link"] != nil || wan["addressing"] != nil {
		t.Errorf("the other segment is bound: %v", wan)
	}
	var d declaration
	if err = json.Unmarshal(joined.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	if d.Management == nil || d.Management.Segment != repoLAN || len(d.Links) != 5 {
		t.Errorf("management %+v, %d links", d.Management, len(d.Links))
	}
	if !strings.Contains(string(joined.ConfigurationSecrets), `"WAN_PASSWORD"`) {
		t.Errorf("the PPPoE password is not carried: %s", joined.ConfigurationSecrets)
	}
	again, err := SplitForSync(BackupDocuments{Configuration: joined.Configuration, ConfigurationSecrets: joined.ConfigurationSecrets}, nil, "fw2", nil)
	if err != nil {
		t.Fatal(err)
	}
	for p, raw := range repo {
		if p != "shared/users.json" && p != "shared/user-credentials.json" && !bytes.Equal(again[p], raw) {
			t.Errorf("%s changed:\n%s\nwant\n%s", p, again[p], raw)
		}
	}
}

// A node that joins again, after a move to a new repository, keeps the bindings of the segments whose IDs it knows:
// nothing is mapped.
func TestJoinNodeKeepsKnownBindings(t *testing.T) {
	repo := SyncTree{}
	for p, raw := range splitTree(t, syncBackup(t, nil), nil) {
		if strings.HasPrefix(p, "shared/") {
			repo[p] = raw
		}
	}
	joined, plan, err := JoinNode(repo, syncBackup(t, nil), nil, "fw2", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Mapping) != 0 || !slices.Equal(plan.Kept, []string{syncWAN, syncLAN}) {
		t.Fatalf("plan = %+v", plan)
	}
	if wan := segmentOf(t, joined, syncWAN); wan["link"] != "lnk_00000000-0000-4000-8000-000000000003" {
		t.Errorf("the known segment lost its binding: %v", wan)
	}
}

// The segments chosen for SSH move with the management binding; one the repository lacks goes, as it does nowhere else on
// the node, and one it has stays.
func TestJoinNodeMovesSSHSegments(t *testing.T) {
	current := syncBackup(t, func(d map[string]any) {
		d["management"].(map[string]any)["ssh"] = map[string]any{"enabled": true, "port": 22, "passwords": false, "segments": []any{syncWAN, syncLAN}}
	})
	for name, tc := range map[string]struct {
		repo    SyncTree
		mapping map[string]string
		want    []string
	}{
		"mapped": {joinRepository(t, nil), map[string]string{syncLAN: repoLAN}, []string{repoLAN}},
		"known":  {editDoc(t, joinRepository(t, nil), "shared/config.json", func(d map[string]any) { d["segments"].([]any)[0].(map[string]any)["id"] = syncWAN }), map[string]string{syncLAN: repoLAN}, []string{syncWAN, repoLAN}},
	} {
		joined, _, err := JoinNode(tc.repo, current, nil, "fw2", tc.mapping)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var d declaration
		if err = json.Unmarshal(joined.Configuration, &d); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(d.Management.SSH.Segments, tc.want) {
			t.Errorf("%s: SSH's segments = %v, want %v", name, d.Management.SSH.Segments, tc.want)
		}
	}
}

func TestJoinNodeRefusals(t *testing.T) {
	mapped := map[string]string{syncLAN: repoLAN}
	for name, tc := range map[string]struct {
		repo    func(d map[string]any)
		current func(d map[string]any)
		tree    func(t *testing.T, tree SyncTree) SyncTree
		mapping map[string]string
		want    string
	}{
		"mapped onto no repository segment": {mapping: map[string]string{syncLAN: syncLAN}, want: string(syncJoinMappingInvalid)},
		"mapped twice": {
			current: func(d map[string]any) {
				d["management"].(map[string]any)["recoverySegments"] = []any{syncWAN}
			},
			mapping: map[string]string{syncLAN: repoLAN, syncWAN: repoLAN}, want: string(syncJoinMappingInvalid),
		},
		"mapped onto a segment the node keeps": {
			tree: func(t *testing.T, tree SyncTree) SyncTree {
				return editDoc(t, tree, "shared/config.json", func(d map[string]any) {
					d["segments"].([]any)[0].(map[string]any)["id"] = syncWAN
				})
			},
			mapping: map[string]string{syncLAN: syncWAN}, want: string(syncJoinMappingInvalid),
		},
		"a management zone the repository lacks": {
			current: func(d map[string]any) {
				d["zones"] = append(d["zones"].([]any), map[string]any{"id": "zon_tunnel", "name": "tunnel"})
				d["management"].(map[string]any)["zones"] = []any{"zon_tunnel"}
			},
			want: string(syncJoinZoneMissing),
		},
		"a management source the repository lacks": {
			repo:    func(d map[string]any) { delete(d, "aliases") },
			current: func(d map[string]any) { d["management"].(map[string]any)["allowedSources"] = []any{"ali_host"} },
			want:    string(syncJoinSourceMissing),
		},
		"a management certificate the repository lacks": {
			current: func(d map[string]any) {
				d["pki"].(map[string]any)["certificates"] = []any{map[string]any{"id": "crt_1", "name": "web"}}
				d["management"].(map[string]any)["certificate"] = "crt_1"
			},
			want: string(syncJoinCertificateMissing),
		},
		"a secret on both sides": {
			tree: func(t *testing.T, tree SyncTree) SyncTree {
				return editDoc(t, tree, "shared/secrets.json", func(d map[string]any) {
					d["secrets"].(map[string]any)["core"].(map[string]any)["UNUSED"] = map[string]any{"kind": "password", "value": "x"}
				})
			},
			want: string(syncSecretOnBothSides),
		},
		"another schema": {
			tree: func(t *testing.T, tree SyncTree) SyncTree {
				tree = editDoc(t, tree, "shared/config.json", func(d map[string]any) { d["schemaVersion"] = 999 })
				if err := tree.writeManifests(); err != nil { // a repository of that schema, its manifest saying so
					t.Fatal(err)
				}
				return tree
			},
			want: string(syncJoinSchemaSkew),
		},
		"another schema of the secrets alone": {
			tree: func(t *testing.T, tree SyncTree) SyncTree {
				return setSchema(t, tree, "shared/secrets.json", 999)
			},
			want: string(syncJoinSchemaSkew),
		},
		"another manifest form": {
			tree: func(t *testing.T, tree SyncTree) SyncTree {
				return editDoc(t, tree, "shared/manifest.json", func(d map[string]any) { d["formatVersion"] = 99 })
			},
			want: string(syncDocumentInvalid),
		},
		"a node's folder": {
			tree: func(t *testing.T, tree SyncTree) SyncTree {
				tree = maps.Clone(tree)
				tree["nodes/fw2/manifest.json"] = []byte("{}")
				return tree
			},
			want: string(syncDocumentInvalid),
		},
	} {
		repo := joinRepository(t, tc.repo)
		if tc.tree != nil {
			repo = tc.tree(t, repo)
		}
		mapping := cmpMapping(tc.mapping, mapped)
		_, _, err := JoinNode(repo, syncBackup(t, tc.current), nil, "fw2", mapping)
		if faultKey(err) != tc.want {
			t.Errorf("%s: %v, want %s", name, err, tc.want)
		}
	}
	// The refusal names the alias and the certificate as this node knows them.
	_, _, err := JoinNode(joinRepository(t, func(d map[string]any) { delete(d, "aliases") }), syncBackup(t, func(d map[string]any) {
		d["management"].(map[string]any)["allowedSources"] = []any{"ali_host"}
	}), nil, "fw2", mapped)
	if f := err.(*Fault); f.Details[0].Params["alias"] != "host" {
		t.Errorf("alias refusal = %+v", f.Details[0])
	}
	_, _, err = JoinNode(joinRepository(t, nil), syncBackup(t, func(d map[string]any) {
		d["pki"].(map[string]any)["certificates"] = []any{map[string]any{"id": "crt_1", "name": "web"}}
		d["management"].(map[string]any)["certificate"] = "crt_1"
	}), nil, "fw2", mapped)
	if f := err.(*Fault); f.Details[0].Params["certificate"] != "web" {
		t.Errorf("certificate refusal = %+v", f.Details[0])
	}
}

// A shared manifest a restore refuses, another form's, is refused for a join too: the join checks the repository's
// manifest rather than write its own over it.
func TestJoinNodeChecksTheRepositoryManifest(t *testing.T) {
	edit := func(d map[string]any) { d["formatVersion"] = 99 }
	whole := editDoc(t, splitTree(t, syncBackup(t, nil), nil), "shared/manifest.json", edit)
	if _, err := JoinFromSync(whole, nil, "fw1"); faultKey(err) != string(syncDocumentInvalid) {
		t.Fatalf("restore = %v", err)
	}
	repo := editDoc(t, joinRepository(t, nil), "shared/manifest.json", edit)
	if _, _, err := JoinNode(repo, syncBackup(t, nil), nil, "fw2", map[string]string{syncLAN: repoLAN}); faultKey(err) != string(syncDocumentInvalid) {
		t.Fatalf("join = %v", err)
	}
	// So it is in a repository without shared secrets.
	repo = joinRepository(t, func(d map[string]any) {
		for _, section := range []string{"notifications", "addons", "pki", "acme", "vpn", "ddns", "metrics", "oidc"} {
			delete(d, section)
		}
	})
	delete(repo, "shared/secrets.json")
	if err := repo.writeManifests(); err != nil {
		t.Fatal(err)
	}
	repo = editDoc(t, repo, "shared/manifest.json", edit)
	if _, _, err := JoinNode(repo, syncBackup(t, nil), nil, "fw2", map[string]string{syncLAN: repoLAN}); faultKey(err) != string(syncDocumentInvalid) {
		t.Fatalf("join without shared secrets = %v", err)
	}
}

// A node's add-on entries and UPnP external address go when the repository lacks the add-on and UPnP.
func TestJoinNodeDropsWhatTheRepositoryLacks(t *testing.T) {
	repo := joinRepository(t, func(d map[string]any) {
		delete(d, "upnp")
		d["addons"] = []any{}
	})
	joined, _, err := JoinNode(repo, syncBackup(t, nil), nil, "fw2", map[string]string{syncLAN: repoLAN})
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err = json.Unmarshal(joined.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	if d["upnp"] != nil || len(listItems(d["addons"])) != 0 {
		t.Errorf("joined upnp %v, add-ons %v", d["upnp"], d["addons"])
	}
}

// A repository without a shared secrets document takes a node with secrets of its own: the missing document has no
// schema to differ from the node's.
func TestJoinNodeWithoutSharedSecrets(t *testing.T) {
	repo := joinRepository(t, func(d map[string]any) {
		for _, section := range []string{"notifications", "addons", "pki", "acme", "vpn", "ddns", "metrics", "oidc"} {
			delete(d, section)
		}
	})
	// As a node without a secrets document writes it.
	delete(repo, "shared/secrets.json")
	if err := repo.writeManifests(); err != nil {
		t.Fatal(err)
	}
	_, _, err := JoinNode(repo, syncBackup(t, nil), nil, "fw2", map[string]string{syncLAN: repoLAN})
	if err != nil {
		t.Fatalf("a repository without shared secrets = %v %+v", err, err.(*Fault).Details)
	}
}

// A node without a secrets document joins a repository that has shared secrets: its folder gets the empty half.
func TestJoinNodeWithoutOwnSecrets(t *testing.T) {
	b := syncBackup(t, nil)
	b.ConfigurationSecrets = nil
	joined, _, err := JoinNode(joinRepository(t, nil), b, nil, "fw2", map[string]string{syncLAN: repoLAN})
	if err != nil {
		t.Fatalf("a node without secrets = %v", err)
	}
	if len(joined.ConfigurationSecrets) == 0 {
		t.Fatal("the repository's shared secrets are lost")
	}
}

func cmpMapping(m, otherwise map[string]string) map[string]string {
	if m != nil {
		return m
	}
	return otherwise
}

// A node joins with settings of its own for an add-on its catalog does not know: the repository's shared ones and their
// secret replace them, as they do for an add-on it knows, and the others stay this node's.
func TestJoinNodeTakesTheSharedSettingsOfAnUnknownAddon(t *testing.T) {
	cat := syncCatalog(t)
	repo := SyncTree{}
	for p, raw := range splitTree(t, proxyBackup(t), cat) {
		if strings.HasPrefix(p, "shared/") {
			repo[p] = raw
		}
	}
	// Each of this node's values differs from the repository's.
	const store = "addon:org.example.proxy"
	current := proxyBackup(t)
	var configuration, secrets map[string]any
	if err := errors.Join(json.Unmarshal(current.Configuration, &configuration), json.Unmarshal(current.ConfigurationSecrets, &secrets)); err != nil {
		t.Fatal(err)
	}
	proxyOf(configuration)["mode"], proxyOf(configuration)["region"] = "slow", "us"
	secrets["secrets"].(map[string]any)[store].(map[string]any)["PROXY_TOKEN"].(map[string]any)["value"] = "node-token"
	var err, secretsErr error
	current.Configuration, err = canonical(configuration)
	current.ConfigurationSecrets, secretsErr = canonical(secrets)
	if err = errors.Join(err, secretsErr); err != nil {
		t.Fatal(err)
	}
	for name, catalog := range map[string]*addon.Catalog{"known": cat, "unknown": addon.EmptyCatalog()} {
		joined, _, err := JoinNode(repo, current, catalog, "fw2", nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var d map[string]any
		if err = json.Unmarshal(joined.Configuration, &d); err != nil {
			t.Fatal(err)
		}
		if got := proxyOf(d); got["mode"] != "fast" || got["region"] != "us" {
			t.Errorf("%s: settings %v", name, got)
		}
		var s struct {
			Secrets map[string]map[string]struct{ Value string }
		}
		if err = json.Unmarshal(joined.ConfigurationSecrets, &s); err != nil {
			t.Fatal(err)
		}
		if got := s.Secrets[store]["PROXY_TOKEN"].Value; got != "t" {
			t.Errorf("%s: secret %q", name, got)
		}
		again, err := SplitForSync(BackupDocuments{Configuration: joined.Configuration, ConfigurationSecrets: joined.ConfigurationSecrets}, catalog, "fw2", repo)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"shared/config.json", "shared/secrets.json"} {
			if !bytes.Equal(again[p], repo[p]) {
				t.Errorf("%s: %s changed:\n%s", name, p, again[p])
			}
		}
	}
}
