//go:build integration

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
)

// grantCatalog is a catalog of one rootless add-on that declares grants, each a "name": {...}, line of its manifest.
func grantCatalog(t *testing.T, grants string) *addon.Catalog {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"manifestVersion": 1, "requires": [{"name": "andaru.extension-api", "version": ">=1.1.0 <2.0.0"}],
  "id": "org.andaru.logs", "slug": "logs", "name": "Logs", "description": "Logs.", "version": "1.0.0", ` + grants + `
  "application": {"name": "Logs", "version": "1"}, "permissions": [{"name": "view", "title": "View"}],
  "runtime": {"image": "ghcr.io/example/logs@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1", "network": "host"}}`
	if err := os.WriteFile(filepath.Join(dir, "logs", "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

// An add-on gets no grant that the administrator did not confirm for the catalog entry they saw (#1136): an install, an
// update and an install again are refused while the entry to pin declares a grant that the pinned one had not and the
// save does not confirm, and so is one that names another entry than the catalog's. A pin that does not load had none.
func TestAddonGrantsAreConfirmed(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	const id = "org.andaru.logs"
	const journal, pfb = `"journalAccess": {"reasons": ["Ships the box's logs."]},`, `"pfblockerngAccess": {"reasons": ["Refuses listed clients."]},`
	plain, withJournal, withBoth := grantCatalog(t, ""), grantCatalog(t, journal), grantCatalog(t, journal+pfb)
	digest := func(cat *addon.Catalog) string {
		m, _ := cat.ByID(id)
		return m.Digest()
	}
	source := addon.NewCatalogSource(plain)
	store.SetCatalog(source)
	actor := authz.Actor{Kind: "system", ID: "root"}
	save := func(op Op, seen string, grants ...string) error {
		t.Helper()
		target, version := "", (*Version)(nil)
		if op != OpCreate {
			_, v, err := store.Get(ctx, "addons", id)
			if err != nil {
				t.Fatal(err)
			}
			target, version = id, &v
		}
		changes, err := ObjectChange(op, "addons", target, version, json.RawMessage(`{"id":"`+id+`","enabled":false}`))
		if err == nil && seen != "" {
			changes, err = changes.ConfirmAddon(seen, grants)
		}
		if err == nil {
			_, err = store.Save(ctx, actor, changes)
		}
		return err
	}
	refused := func(what, code string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), code) {
			t.Errorf("%s: %v, not %s", what, err, code)
		}
	}
	pinned := func(what, want string) {
		t.Helper()
		input, err := store.RealizationInput(ctx, nil)
		if err != nil || input.AddonPins[id] != want {
			t.Fatalf("%s: pinned %q, not %q (%v)", what, input.AddonPins[id], want, err)
		}
	}
	uninstall := func(settings string) {
		t.Helper()
		_, version, err := store.Get(ctx, "addons", id)
		if err != nil {
			t.Fatal(err)
		}
		changes, err := ObjectChange(OpDelete, "addons", id, &version, nil)
		if err == nil {
			changes, err = changes.UninstallAddon(settings)
		}
		if err == nil {
			_, err = store.Save(ctx, actor, changes)
		}
		if err != nil {
			t.Fatal(err)
		}
	}

	// An entry without a grant needs no confirmation.
	if err := save(OpCreate, ""); err != nil {
		t.Fatal(err)
	}
	pinned("install", digest(plain))

	// An update that newly takes a grant is refused with the digest alone, and with another grant confirmed.
	source.Store(withJournal)
	refused("update with the digest alone", "PRECONDITION_REQUIRED", save(OpReplace, digest(withJournal)))
	refused("update with another grant", "PRECONDITION_REQUIRED", save(OpReplace, digest(withJournal), "pfblockerngAccess"))
	pinned("refused updates", digest(plain))
	if err := save(OpReplace, digest(withJournal), "journalAccess"); err != nil {
		t.Fatalf("confirmed update: %v", err)
	}
	pinned("confirmed update", digest(withJournal))

	// A grant the pinned entry has is not new, and one of a pin that does not load is.
	source.Store(withBoth)
	if err := os.RemoveAll(filepath.Join(addon.PinDir(store.StateDir()), digest(withJournal))); err != nil {
		t.Fatal(err)
	}
	refused("update of a broken pin with the new grant alone", "PRECONDITION_REQUIRED", save(OpReplace, digest(withBoth), "pfblockerngAccess"))
	if err := save(OpReplace, digest(withBoth), "pfblockerngAccess", "journalAccess"); err != nil {
		t.Fatalf("update of a broken pin with every grant: %v", err)
	}
	pinned("update of a broken pin", digest(withBoth))
	source.Store(withJournal)
	if err := save(OpReplace, digest(withJournal)); err != nil {
		t.Fatalf("update to an entry with fewer grants: %v", err)
	}

	// An install pins the entry that was seen, or nothing: the catalog changed after the dialog opened.
	uninstall("delete")
	refused("install of the entry seen before", "PRECONDITION_FAILED", save(OpCreate, digest(plain)))
	refused("install without an entry seen", "PRECONDITION_REQUIRED", save(OpCreate, ""))
	refused("install without the grant", "PRECONDITION_REQUIRED", save(OpCreate, digest(withJournal)))
	if _, _, err := store.Get(ctx, "addons", id); err == nil {
		t.Fatal("a refused install left an entry")
	}
	if err := save(OpCreate, digest(withJournal), "journalAccess"); err != nil {
		t.Fatalf("confirmed install: %v", err)
	}
	pinned("confirmed install", digest(withJournal))

	// An install again with the settings kept is an install.
	uninstall("keep")
	refused("install again without a confirmation", "PRECONDITION_REQUIRED", save(OpReplace, ""))
	if err := save(OpReplace, digest(withJournal), "journalAccess"); err != nil {
		t.Fatalf("confirmed install again: %v", err)
	}
	pinned("confirmed install again", digest(withJournal))

	// Only the three grants can be confirmed.
	if _, err := (Changes{Operations: []Operation{{Op: OpCreate, Collection: "addons"}}}).ConfirmAddon(digest(plain), []string{"root"}); err == nil {
		t.Error("an unknown grant is taken")
	}
}

// A batch carries no confirmation, so one that installs an add-on with a grant is refused, and it saves nothing: not the
// add-on, and not what it changes beside it.
func TestABatchThatInstallsAnAddonWithAGrantSavesNothing(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	store.SetCatalog(addon.NewCatalogSource(grantCatalog(t, `"journalAccess": {"reasons": ["Ships the box's logs."]},`)))
	before, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Save(ctx, authz.Actor{Kind: "system", ID: "root"}, Changes{Operations: []Operation{
		{Op: OpCreate, Collection: "zones", LocalID: "lan", Value: json.RawMessage(`{"name":"LAN"}`)},
		{Op: OpCreate, Collection: "addons", Value: json.RawMessage(`{"id":"org.andaru.logs","enabled":false}`)},
	}})
	if err == nil || !strings.Contains(err.Error(), "PRECONDITION_REQUIRED") {
		t.Fatalf("the batch: %v, not PRECONDITION_REQUIRED", err)
	}
	after, err := store.Snapshot(ctx)
	if err != nil || after.SavedVersion != before.SavedVersion {
		t.Fatalf("the refused batch saved version %s after %s (%v)", after.SavedVersion, before.SavedVersion, err)
	}
	if zones, err := store.List(ctx, "zones"); err != nil || len(zones.Items) != 0 {
		t.Fatalf("the refused batch left zones: %+v %v", zones, err)
	}
}
