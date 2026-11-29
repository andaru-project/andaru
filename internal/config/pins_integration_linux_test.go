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

// catalogWithVersion is the test catalog with its manifest at version, a different entry for each version.
func catalogWithVersion(t *testing.T, version string) *addon.Catalog {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tailscale"), 0o755); err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(testTailscaleCatalogManifest, `"version": "1.0.0"`, `"version": "`+version+`"`, 1)
	if err := os.WriteFile(filepath.Join(dir, "tailscale", "manifest.json"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func headVersionOf(t *testing.T, s *Store, id string) string {
	t.Helper()
	cat, err := s.AddonCatalogAt(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	m, ok := cat.ByID(id)
	if !ok {
		return ""
	}
	return m.Version
}

// An installed add-on keeps the manifest it was installed with until an update moves it; a newer or empty catalog
// changes neither what it validates against nor what it renders.
func TestAddonPins(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	source := addon.NewCatalogSource(catalogWithVersion(t, "1.0.0"))
	store.SetCatalog(source)
	actor := authz.Actor{Kind: "system", ID: "root"}
	const id = "org.andaru.tailscale"

	zones, err := store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "zones", LocalID: "ts", Value: json.RawMessage(`{"name":"Tailscale"}`)}}})
	if err != nil {
		t.Fatal(err)
	}
	entry := func(hostname string) json.RawMessage {
		return json.RawMessage(`{"id":"` + id + `","enabled":true,"settings":{"hostname":"` + hostname + `"},"interfaces":[{"name":"tailscale0","zone":"` + zones.Created["ts"] + `"}]}`)
	}
	if _, err = store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "addons", Value: entry("gw")}}}); err != nil {
		t.Fatal(err)
	}
	if got := headVersionOf(t, store, id); got != "1.0.0" {
		t.Fatalf("installed version %q", got)
	}

	// A newer catalog: the installed add-on stays on 1.0.0, also across a save of its settings.
	newer := catalogWithVersion(t, "2.0.0")
	source.Store(newer)
	replace := func(hostname string, update string) error {
		_, version, err := store.Get(ctx, "addons", id)
		if err != nil {
			return err
		}
		changes, err := ObjectChange("replace", "addons", id, &version, entry(hostname))
		if err == nil && update != "" {
			changes, err = changes.UpdateAddon(update)
		}
		if err == nil {
			_, err = store.Save(ctx, actor, changes)
		}
		return err
	}
	if err := replace("gw2", ""); err != nil {
		t.Fatal(err)
	}
	if got := headVersionOf(t, store, id); got != "1.0.0" {
		t.Fatalf("version after a settings save under a newer catalog: %q", got)
	}
	input, err := store.RealizationInput(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := input.Catalog.ByID(id); m.Version != "1.0.0" || len(input.AddonPins) != 1 {
		t.Fatalf("render catalog: %s %v", m.Version, input.AddonPins)
	}

	// An empty catalog: the installed add-on still validates, renders and can be changed.
	source.Store(addon.EmptyCatalog())
	if err := replace("gw3", ""); err != nil {
		t.Fatalf("save with an empty catalog: %v", err)
	}
	if got := headVersionOf(t, store, id); got != "1.0.0" {
		t.Fatalf("version with an empty catalog: %q", got)
	}

	// An update moves the pin, settings unchanged; a digest the catalog does not offer is refused.
	source.Store(newer)
	m2, _ := newer.ByID(id)
	if err := replace("gw3", strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "PRECONDITION_FAILED") {
		t.Fatalf("stale update: %v", err)
	}
	before, _ := store.RealizationInput(ctx, nil)
	if err := replace("gw3", m2.Digest()); err != nil {
		t.Fatalf("update: %v", err)
	}
	after, _ := store.RealizationInput(ctx, nil)
	if got := headVersionOf(t, store, id); got != "2.0.0" || after.SavedVersion == before.SavedVersion || SameRealization(before, after) {
		t.Fatalf("after update: %q %s %s", got, before.SavedVersion, after.SavedVersion)
	}

	// Retention: the 1.0.0 entry stays while a retained version names it, and goes once none does.
	pinDir := func(c *addon.Catalog) string {
		m, _ := c.ByID(id)
		return filepath.Join(addon.PinDir(store.StateDir()), m.Digest())
	}
	old := pinDir(before.Catalog)
	if err := store.CollectPins(ctx, []Version{before.SavedVersion}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("retained pin removed: %v", err)
	}
	if err := store.CollectPins(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("unreferenced pin kept: %v", err)
	}
	if _, err := os.Stat(pinDir(after.Catalog)); err != nil {
		t.Fatalf("head pin removed: %v", err)
	}
}

// A head saved before pins renders with the live catalog until PinUnpinned records that entry.
func TestPinUnpinned(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	source := addon.NewCatalogSource(catalogWithVersion(t, "1.0.0"))
	store.SetCatalog(source)
	actor := authz.Actor{Kind: "system", ID: "root"}
	zones, err := store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "zones", LocalID: "ts", Value: json.RawMessage(`{"name":"Tailscale"}`)}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "addons",
		Value: json.RawMessage(`{"id":"org.andaru.tailscale","enabled":true,"interfaces":[{"name":"tailscale0","zone":"` + zones.Created["ts"] + `"}]}`)}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.configDB.ExecContext(ctx, "DELETE FROM addon_pins"); err != nil {
		t.Fatal(err)
	}
	source.Store(catalogWithVersion(t, "2.0.0"))
	if got := headVersionOf(t, store, "org.andaru.tailscale"); got != "2.0.0" {
		t.Fatalf("unpinned add-on follows the catalog: %q", got)
	}
	if err := store.PinUnpinned(ctx); err != nil {
		t.Fatal(err)
	}
	source.Store(catalogWithVersion(t, "3.0.0"))
	if got := headVersionOf(t, store, "org.andaru.tailscale"); got != "2.0.0" {
		t.Fatalf("pinned add-on after PinUnpinned: %q", got)
	}
	if err := store.PinUnpinned(ctx); err != nil {
		t.Fatalf("PinUnpinned with nothing to pin: %v", err)
	}
}
