package engine

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/gitsync"
)

const (
	unlistedAddon = "org.example.proxy"
	// unlistedManifest declares a shared setting, a shared secret and a setting of the node's.
	unlistedManifest = `{
  "manifestVersion": 1, "description": "Test add-on.", "id": "org.example.proxy", "slug": "proxy", "name": "Proxy", "version": "1.0.0",
  "application": { "name": "Proxy", "version": "1.0.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [{ "name": "view", "title": "View" }],
  "runtime": {
    "image": "ghcr.io/example/proxy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1",
    "network": "host", "profile": "unprivileged", "settingsActivation": "recreate", "stopTimeoutSeconds": 3
  },
  "pages": [{ "name": "main", "title": "Main", "properties": ["mode", "token", "region"] }],
  "properties": [
    { "name": "mode", "type": "string", "title": "Mode", "sync": "shared" },
    { "name": "token", "type": "secret-reference", "title": "Token", "sync": "shared" },
    { "name": "region", "type": "string", "title": "Region", "sync": "node" }
  ]
}`
)

func unlistedCatalog(t *testing.T) *addon.Catalog {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy", "manifest.json"), []byte(unlistedManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	catalog, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := catalog.ByID(unlistedAddon); !ok {
		t.Fatal("test manifest did not load")
	}
	return catalog
}

// putAddon saves the add-on's entry as edit changes it, created when the store has none.
func (f *syncFixture) putAddon(t *testing.T, edit func(entry map[string]any)) {
	t.Helper()
	entry := map[string]any{"id": unlistedAddon}
	op := config.Operation{Op: "create", Collection: "addons"}
	if view, _, err := f.store.Get(t.Context(), "addons", unlistedAddon); err == nil {
		op.Op, op.ID, op.ExpectedVersion = "replace", unlistedAddon, &view.Version
		if err = json.Unmarshal(view.Value, &entry); err != nil {
			t.Fatal(err)
		}
		if settings, _ := entry["settings"].(map[string]any); settings["token"] != nil {
			settings["token"] = map[string]any{"secret": "PROXY_TOKEN"} // without its version, which a write does not take
		}
	}
	edit(entry)
	var err error
	if op.Value, err = json.Marshal(entry); err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.Save(t.Context(), authz.Actor{Kind: authz.ActorSystem, ID: "root"}, config.Changes{Operations: []config.Operation{op}}); err != nil {
		t.Fatalf("save the add-on: %v", err)
	}
}

// addonSaved is the saved head's entry of the add-on, and its secret's value.
func (f *syncFixture) addonSaved(t *testing.T) (enabled bool, settings map[string]any, token string) {
	t.Helper()
	docs, err := f.store.Export(t.Context(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Addons []struct {
			ID       string
			Enabled  bool
			Settings map[string]any
		}
	}
	var s struct {
		Secrets map[string]map[string]struct{ Value string }
	}
	if json.Unmarshal(docs.Configuration, &d) != nil || json.Unmarshal(docs.ConfigurationSecrets, &s) != nil {
		t.Fatal("the saved head does not read")
	}
	for _, a := range d.Addons {
		if a.ID == unlistedAddon {
			return a.Enabled, a.Settings, s.Secrets["addon:"+unlistedAddon]["PROXY_TOKEN"].Value
		}
	}
	t.Fatal("the add-on is not saved")
	return false, nil, ""
}

// addonAt is the names of the add-on's settings and of its secrets in folder of commit.
func (f *syncFixture) addonAt(t *testing.T, commit, folder string) (settings, secrets []string) {
	t.Helper()
	var d struct {
		Addons []struct {
			ID       string
			Settings map[string]any
		}
	}
	var s struct{ Secrets map[string]map[string]any }
	if err := json.Unmarshal([]byte(f.git(t, "show", commit+":"+folder+"/config.json")), &d); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(f.git(t, "show", commit+":"+folder+"/secrets.json")), &s); err != nil {
		t.Fatal(err)
	}
	for _, a := range d.Addons {
		if a.ID == unlistedAddon {
			settings = slices.Sorted(maps.Keys(a.Settings))
		}
	}
	return settings, slices.Sorted(maps.Keys(s.Secrets["addon:"+unlistedAddon]))
}

// checkAddonSides fails unless commit holds the add-on's shared settings and its secret in the shared folder, and own
// alone in node b's.
func (f *syncFixture) checkAddonSides(t *testing.T, commit string, own ...string) {
	t.Helper()
	if settings, secrets := f.addonAt(t, commit, "shared"); !slices.Equal(settings, []string{"mode", "token"}) || !slices.Equal(secrets, []string{"PROXY_TOKEN"}) {
		t.Errorf("shared folder at %s: settings %v, secrets %v", commit, settings, secrets)
	}
	if settings, secrets := f.addonAt(t, commit, "nodes/b"); !slices.Equal(settings, own) || len(secrets) != 0 {
		t.Errorf("node b's folder at %s: settings %v, secrets %v", commit, settings, secrets)
	}
}

// newUnlistedFixture is a join fixture whose node a has the add-on's manifest and pushed its settings.
func newUnlistedFixture(t *testing.T) *joinFixture {
	t.Helper()
	f := newJoinFixture(t)
	f.a.store.SetCatalog(addon.NewCatalogSource(unlistedCatalog(t)))
	f.a.putAddon(t, func(entry map[string]any) {
		entry["enabled"] = true
		entry["settings"] = map[string]any{"mode": "custom", "token": map[string]any{"secret": "PROXY_TOKEN", "set": "shared-token", "expectedVersion": "0"}}
	})
	f.a.pushOut(t)
	return f
}

// allowB allows node b's commits on node a, signed by key.
func (f *joinFixture) allowB(t *testing.T, key string) {
	t.Helper()
	if _, _, err := f.a.sync.setSigners(t.Context(), append(f.a.state(t).AllowedSigners, "node:b "+key)); err != nil {
		t.Fatal(err)
	}
}

// A node that joined the repository, or was restored from it, before it has an add-on catalog leaves the add-on's
// settings and secrets where they are, whatever it saves, turning the add-on off included; the node that has the
// manifest keeps them when it accepts that.
func TestSyncWithoutTheAddonCatalogMovesNothing(t *testing.T) {
	for _, restored := range []bool{false, true} {
		name, own := "joined", []string(nil)
		if restored {
			name, own = "restored", []string{"region"}
		}
		t.Run(name, func(t *testing.T) {
			f := newUnlistedFixture(t)
			source := addon.NewCatalogSource(addon.EmptyCatalog())
			if restored {
				source.Store(unlistedCatalog(t)) // the node to be lost knows the add-on
			}
			f.b.store.SetCatalog(source)
			f.fetch(t)
			if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code != http.StatusOK {
				t.Fatalf("join: %d %s", code, body)
			}
			if restored {
				// Node b sets its own setting, is lost, and a new node without a catalog is restored from its folder.
				f.b.putAddon(t, func(entry map[string]any) { entry["settings"].(map[string]any)["region"] = "eu" })
				(&pullFixture{syncFixture: f.b, remote: f.a.remote}).pushOut(t)
				f.allowB(t, f.b.sync.publicKey("signing"))
				f.b = newSyncFixture(t)
				f.api, _ = f.b.restoreAPI(t)
				source = addon.NewCatalogSource(addon.EmptyCatalog())
				f.b.store.SetCatalog(source)
				if err := f.b.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "b"); err != nil {
					t.Fatal(err)
				}
				f.fetchFor(t, "b", false)
				if code, body := f.join(t, "restore-1", nil); code != http.StatusOK {
					t.Fatalf("restore: %d %s", code, body)
				}
			}
			b := &pullFixture{syncFixture: f.b, remote: f.a.remote}
			first := b.head(t)
			b.checkAddonSides(t, first, own...)

			// The next cycle commits nothing.
			b.sync.cycle(t.Context())
			if head := b.head(t); head != first {
				t.Fatalf("a cycle without a save committed:\n%s", b.git(t, "diff", first, head))
			}

			// Several versions saved since the last cycle, each committed on the one before.
			b.saveZone(t, "Unrelated")
			b.putAddon(t, func(entry map[string]any) { entry["enabled"] = false })
			b.saveZone(t, "Later")
			last := b.pushOut(t)
			commits := strings.Fields(b.git(t, "rev-list", first+".."+last))
			if len(commits) != 3 {
				t.Fatalf("%d commits for 3 versions", len(commits))
			}
			for _, commit := range commits {
				b.checkAddonSides(t, commit, own...)
			}
			if diff := b.git(t, "diff", first, last, "--", "nodes/b", "shared/secrets.json"); diff != "" {
				t.Errorf("the saves changed:\n%s", diff)
			}
			b.sync.cycle(t.Context())
			if b.head(t) != last {
				t.Error("a second cycle committed again")
			}

			// Node a, which has the manifest, accepts: the add-on is off, with its setting and its secret.
			a := f.a
			f.allowB(t, b.sync.publicKey("signing"))
			if r := a.pull(t, a.remote, false); r.Error != nil {
				t.Fatal(r.Error)
			}
			p := a.preview(t)
			if len(p.Errors) != 0 {
				t.Fatalf("import preview: %+v", p.Errors)
			}
			if code, body := a.accept(t, p, "accept-1", nil); code != http.StatusOK {
				t.Fatalf("accept: %d %s", code, body)
			}
			if enabled, settings, token := a.addonSaved(t); enabled || settings["mode"] != "custom" || settings["token"] == nil || token != "shared-token" {
				t.Errorf("node a after the import: enabled %t, settings %v, secret kept %t", enabled, settings, token == "shared-token")
			}
			a.sync.cycle(t.Context())
			if a.head(t) != last {
				t.Error("node a committed after the import")
			}

			// Node b accepts, still without a catalog, a setting node a changed: it stays shared, and nothing is committed.
			a.putAddon(t, func(entry map[string]any) { entry["settings"].(map[string]any)["mode"] = "changed" })
			changed := a.pushOut(t)
			b.syncFixture.admin = a.syncFixture.admin
			if _, _, err := b.sync.setSigners(t.Context(), append(b.state(t).AllowedSigners, "node:a "+a.sync.publicKey("signing"))); err != nil {
				t.Fatal(err)
			}
			if r := b.pull(t, b.remote, false); r.Error != nil {
				t.Fatal(r.Error)
			}
			imp := &importFixture{pullFixture: b, api: f.api}
			if p = imp.preview(t); len(p.Errors) != 0 {
				t.Fatalf("import preview on node b: %+v", p.Errors)
			}
			if code, body := imp.accept(t, p, "accept-2", nil); code != http.StatusOK {
				t.Fatalf("accept on node b: %d %s", code, body)
			}
			b.sync.cycle(t.Context())
			if b.head(t) != changed {
				t.Errorf("node b committed after the import:\n%s", b.git(t, "diff", changed, b.head(t)))
			}
			if _, settings, token := b.addonSaved(t); settings["mode"] != "changed" || token != "shared-token" {
				t.Errorf("node b after the import: settings %v, secret kept %t", settings, token == "shared-token")
			}

			// Its catalog loaded, the next commit moves nothing either.
			source.Store(unlistedCatalog(t))
			b.saveZone(t, "Listed")
			b.sync.cycle(t.Context())
			b.checkAddonSides(t, "HEAD", own...)
			if files := strings.Fields(b.git(t, "diff", "--name-only", changed, "HEAD")); !slices.Equal(files, []string{"shared/config.json"}) {
				t.Errorf("the first commit with the catalog changed %v", files)
			}
		})
	}
}

// Node a takes the add-on's settings out of the shared folder before the push of a node that joined without a catalog:
// accepting that does not bring them back as the joined node's own.
func TestSyncJoinWithoutTheAddonCatalogTakesARemoval(t *testing.T) {
	f := newUnlistedFixture(t)
	f.fetch(t)
	if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code != http.StatusOK {
		t.Fatalf("join: %d %s", code, body)
	}
	f.a.putAddon(t, func(entry map[string]any) {
		entry["settings"] = map[string]any{"token": map[string]any{"secret": "PROXY_TOKEN"}}
	})
	f.a.pushOut(t)
	b := &pullFixture{syncFixture: f.b, remote: f.a.remote}
	b.sync.cycle(t.Context())
	var job gitsync.Push
	b.job(t, gitsync.PushTopic, &job)
	payload, err := bus.NewEvent(gitsync.ResultType, "andaru-outbound", gitsync.Result{ID: job.ID, Commit: job.Commit, State: gitsync.StateRejected, Behind: true})
	if err != nil {
		t.Fatal(err)
	}
	b.deliver(t, gitsync.ResultTopic, payload)
	if r := b.pull(t, b.remote, false); r.Error != nil {
		t.Fatal(r.Error)
	}
	f.b.admin = f.a.syncFixture.admin
	imp := &importFixture{pullFixture: b, api: f.api}
	p := imp.preview(t)
	if len(p.Errors) != 0 {
		t.Fatalf("import preview: %+v", p.Errors)
	}
	if code, body := imp.accept(t, p, "accept-1", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	if _, settings, token := b.addonSaved(t); !slices.Equal(slices.Sorted(maps.Keys(settings)), []string{"token"}) || token != "shared-token" {
		t.Errorf("after the import: settings %v, secret kept %t", settings, token == "shared-token")
	}
}
