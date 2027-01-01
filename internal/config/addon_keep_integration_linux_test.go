//go:build integration

package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/render"
)

// Uninstalling with keep leaves the entry not installed, with its settings and secrets, and nothing acts on it; an
// install saves it again through the normal path, validated against the manifest being installed. Delete drops both.
func TestAddonUninstallKeepsOrDeletesSettings(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	source := addon.NewCatalogSource(catalogWithVersion(t, "1.0.0"))
	store.SetCatalog(source)
	actor := authz.Actor{Kind: "system", ID: "root"}
	const id = "org.andaru.tailscale"

	zones, err := store.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "create", Collection: "zones", LocalID: "ts", Value: json.RawMessage(`{"name":"Tailscale"}`)},
		{Op: "create", Collection: "zones", LocalID: "fb", Value: json.RawMessage(`{"name":"Fallback"}`)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	tsZone, fbZone := zones.Created["ts"], zones.Created["fb"]
	install := func() {
		t.Helper()
		body := `{"id":"` + id + `","enabled":true,"settings":{"hostname":"gw","fallbackZone":"` + fbZone + `","authKey":{"secret":"auth_key","set":"tskey-1","expectedVersion":"0"}},"interfaces":[{"name":"tailscale0","zone":"` + tsZone + `"}],"busGrants":{"publish":{"notification/addon.tailscale":"granted"}}}`
		if _, err := store.Save(ctx, actor, confirmed(t, store, Changes{Operations: []Operation{{Op: "create", Collection: "addons", Value: json.RawMessage(body)}}})); err != nil {
			t.Fatalf("install: %v", err)
		}
	}
	uninstall := func(keep bool) error {
		view, _, err := store.Get(ctx, "addons", id)
		if err != nil {
			return err
		}
		changes, err := ObjectChange("delete", "addons", id, &view.Version, nil)
		if err == nil {
			changes, err = changes.UninstallAddon(map[bool]string{true: "keep", false: "delete"}[keep])
		}
		if err == nil {
			_, err = store.Save(ctx, actor, changes)
		}
		return err
	}
	replace := func(body string) error {
		view, _, err := store.Get(ctx, "addons", id)
		if err != nil {
			return err
		}
		changes, err := ObjectChange("replace", "addons", id, &view.Version, json.RawMessage(body))
		if err == nil && strings.Contains(body, `"installed":true`) {
			changes = confirmed(t, store, changes)
		}
		if err == nil {
			_, err = store.Save(ctx, actor, changes)
		}
		return err
	}

	install()
	// A pin that no longer loads, under a catalog whose manifest no longer has the secret its settings name, does not
	// stop keeping them: only an install checks them again.
	if err := os.RemoveAll(addon.PinDir(store.StateDir())); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	changed := strings.Replace(testTailscaleCatalogManifest, `"name": "authKey"`, `"name": "authToken"`, 1)
	if err := os.MkdirAll(filepath.Join(dir, "tailscale"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tailscale", "manifest.json"), []byte(changed), 0o644); err != nil {
		t.Fatal(err)
	}
	changedCatalog, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	source.Store(changedCatalog)
	if err := uninstall(true); err != nil {
		t.Fatalf("uninstall keeping settings: %v", err)
	}
	view, _, err := store.Get(ctx, "addons", id)
	if err != nil {
		t.Fatal(err)
	}
	var kept map[string]any
	if err := json.Unmarshal(view.Value, &kept); err != nil {
		t.Fatal(err)
	}
	settings, _ := kept["settings"].(map[string]any)
	authKey, _ := settings["authKey"].(map[string]any)
	if kept["installed"] != false || kept["enabled"] != false || settings["hostname"] != "gw" || authKey["isSet"] != true || kept["busGrants"] == nil {
		t.Fatalf("kept entry: %s", view.Value)
	}

	// Nothing acts on it: no pin, no secrets realized, no bus grant, no rendered files.
	input, err := store.RealizationInput(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, pinned := input.AddonPins[id]; pinned || len(input.AddonSecrets) != 0 {
		t.Fatalf("kept entry pinned or realized: %v %v", input.AddonPins, input.AddonSecrets)
	}
	if digests, err := store.AddonPinsAt(ctx, nil); err != nil || len(digests) != 0 {
		t.Fatalf("head pins of a kept entry: %v %v", digests, err)
	}
	grants, err := store.AddonBusGrantsAt(ctx, "")
	if err != nil || len(grants) != 1 || grants[0].Enabled {
		t.Fatalf("bus grants of a kept entry: %+v %v", grants, err)
	}
	rendered, err := render.Network(render.Input{Declaration: input.Value, Secrets: input.Secrets, AddonSecrets: input.AddonSecrets, Catalog: input.Catalog})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rendered.Files {
		if strings.Contains(f.Path, "addon") {
			t.Fatalf("kept entry rendered %s", f.Path)
		}
	}
	for _, f := range rendered.Findings {
		if strings.HasPrefix(f.Path, "/addons") {
			t.Fatalf("kept entry finding: %+v", f)
		}
	}

	source.Store(addon.EmptyCatalog())
	// A kept entry is saved again with no manifest to check it against, but cannot be enabled while not installed, and
	// holds no zone it refers to.
	if err := replace(`{"id":"` + id + `","installed":false,"enabled":false,"settings":{"hostname":"gw","fallbackZone":"` + fbZone + `","authKey":{"secret":"auth_key"}}}`); err != nil {
		t.Fatalf("save a kept entry the catalog does not list: %v", err)
	}
	if err := replace(`{"id":"` + id + `","installed":false,"enabled":true}`); err == nil || !strings.Contains(err.Error(), "VALIDATION_FAILED") {
		t.Fatalf("enabled while not installed: %v", err)
	}
	if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "delete", Collection: "zones", ID: fbZone, ExpectedVersion: &zones.SavedVersion}}}); err != nil {
		t.Fatalf("delete a zone only kept settings name: %v", err)
	}

	// Installing again under a newer manifest validates the kept settings against it: the deleted zone is refused.
	source.Store(catalogWithVersion(t, "2.0.0"))
	reinstall := func(settings string) error {
		return replace(`{"id":"` + id + `","installed":true,"enabled":true,"settings":` + settings + `,"interfaces":[{"name":"tailscale0","zone":"` + tsZone + `"}]}`)
	}
	err = reinstall(`{"hostname":"gw","fallbackZone":"` + fbZone + `","authKey":{"secret":"auth_key"}}`)
	var f *Fault
	if !errors.As(err, &f) || f.Code != "VALIDATION_FAILED" || !slices.ContainsFunc(f.Details, func(d FieldError) bool { return d.Path == "/settings/fallbackZone" }) {
		t.Fatalf("reinstall with a setting that no longer fits: %v %+v", err, f)
	}
	if err := reinstall(`{"hostname":"gw","authKey":{"secret":"auth_key"}}`); err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	view, _, err = store.Get(ctx, "addons", id)
	if err != nil || strings.Contains(string(view.Value), `"installed"`) || !strings.Contains(string(view.Value), `"isSet":true`) {
		t.Fatalf("reinstalled entry: %s %v", view.Value, err)
	}
	if got := headVersionOf(t, store, id); got != "2.0.0" {
		t.Fatalf("reinstall pinned %q, want the manifest being installed", got)
	}
	input, err = store.RealizationInput(ctx, nil)
	if err != nil || input.AddonSecrets[id]["auth_key"] != "tskey-1" {
		t.Fatalf("kept secret after reinstall: %v %v", input.AddonSecrets, err)
	}

	// Delete drops the entry and its secret scope in the same save.
	if err := uninstall(false); err != nil {
		t.Fatalf("uninstall deleting settings: %v", err)
	}
	if _, _, err := store.Get(ctx, "addons", id); err == nil {
		t.Fatal("deleted entry still saved")
	}
	if err := store.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		if _, ok := state.Secrets.Scopes[addonSecretScope(id)]; ok {
			t.Error("deleted entry kept its secret scope")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Keeping the settings of an add-on already deleted is the delete's conflict.
	stale := Version("1")
	gone, _ := ObjectChange("delete", "addons", id, &stale, nil)
	if gone, err = gone.UninstallAddon("keep"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(ctx, actor, gone); err == nil || !strings.Contains(err.Error(), "PRECONDITION_FAILED") {
		t.Fatalf("keep of a deleted add-on: %v", err)
	}

	// The choice applies to one add-on delete only, and has no default.
	if _, err := (Changes{Operations: []Operation{{Op: "delete", Collection: "zones", ID: tsZone}}}).UninstallAddon("keep"); err == nil {
		t.Fatal("keep on another collection")
	}
	if _, err := (Changes{Operations: []Operation{{Op: "delete", Collection: "addons", ID: id}}}).UninstallAddon(""); err == nil {
		t.Fatal("no choice accepted")
	}

	// An add-on is created installed: a kept entry comes only from an uninstall.
	created := `{"id":"` + id + `","enabled":false,"installed":false,"settings":{"authKey":{"secret":"auth_key","set":"x","expectedVersion":"0"}}}`
	if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "addons", Value: json.RawMessage(created)}}}); err == nil || !strings.Contains(err.Error(), "VALIDATION_FAILED") {
		t.Fatalf("create not installed: %v", err)
	}
}
