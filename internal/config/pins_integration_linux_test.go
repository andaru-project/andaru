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
	enabled := "true"
	entry := func(hostname string) json.RawMessage {
		return json.RawMessage(`{"id":"` + id + `","enabled":` + enabled + `,"settings":{"hostname":"` + hostname + `"},"interfaces":[{"name":"tailscale0","zone":"` + zones.Created["ts"] + `"}]}`)
	}
	if _, err = store.Save(ctx, actor, confirmed(t, store, Changes{Operations: []Operation{{Op: "create", Collection: "addons", Value: entry("gw")}}})); err != nil {
		t.Fatal(err)
	}
	if got := headVersionOf(t, store, id); got != "1.0.0" {
		t.Fatalf("installed version %q", got)
	}

	// A newer catalog: the installed add-on stays on 1.0.0, also across a save of its settings.
	newer := catalogWithVersion(t, "2.0.0")
	source.Store(newer)
	replace := func(hostname string, update string, grants ...string) error {
		_, version, err := store.Get(ctx, "addons", id)
		if err != nil {
			return err
		}
		changes, err := ObjectChange("replace", "addons", id, &version, entry(hostname))
		if err == nil && update != "" {
			changes, err = changes.ConfirmAddon(update, grants)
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

	if _, err := store.AddonCatalogAt(ctx, "999"); err == nil || !strings.Contains(err.Error(), "NOT_FOUND") {
		t.Fatalf("unknown version: %v", err)
	}
	// A retained version the store does not hold, or cannot parse, names no pins.
	if digests, err := store.AddonPinsAt(ctx, []Version{"999", "x"}); err != nil || len(digests) != 1 {
		t.Fatalf("unknown retained versions: %v %v", digests, err)
	}

	// Every saved version keeps its pin, so it stays restorable with its exact manifest.
	if _, err := os.Stat(filepath.Join(addon.PinDir(store.StateDir()), func() string { m, _ := before.Catalog.ByID(id); return m.Digest() }())); err != nil {
		t.Fatalf("pin of an earlier version: %v", err)
	}

	// An update to the pin the add-on already holds is no change.
	if err := replace("gw3", m2.Digest()); err != nil {
		t.Fatal(err)
	}
	if again, _ := store.RealizationInput(ctx, nil); again.SavedVersion != after.SavedVersion {
		t.Fatalf("update to the same pin saved version %s", again.SavedVersion)
	}

	// A pin that does not load fails closed: the add-on lists the catalog's entry, flagged, a settings save of it is
	// refused, and an update to that entry pins it again.
	if err := os.RemoveAll(filepath.Join(addon.PinDir(store.StateDir()), m2.Digest())); err != nil {
		t.Fatal(err)
	}
	broken, err := store.AddonCatalogAt(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := broken.ByID(id); !ok || m.Digest() != m2.Digest() || !broken.PinUnavailable(id) {
		t.Fatal("broken pin not flagged")
	}
	if err := replace("gw4", ""); err == nil || !strings.Contains(err.Error(), "VALIDATION_FAILED") {
		t.Fatalf("settings save with a broken pin: %v", err)
	}
	// It can still be disabled, as the render finding advises, but only with nothing else changed, and not enabled
	// again without the update.
	enabled = "false"
	if err := replace("gw4", ""); err == nil || !strings.Contains(err.Error(), "VALIDATION_FAILED") {
		t.Fatalf("disable with changed settings and a broken pin: %v", err)
	}
	if err := replace("gw3", ""); err != nil {
		t.Fatalf("disable with a broken pin: %v", err)
	}
	if view, _, err := store.Get(ctx, "addons", id); err != nil || !strings.Contains(string(view.Value), `"acceptRoutes":false`) || !strings.Contains(string(view.Value), `"enabled":false`) {
		t.Fatalf("disabled entry keeps its saved settings: %s %v", view.Value, err)
	}
	enabled = "true"
	if err := replace("gw3", ""); err == nil || !strings.Contains(err.Error(), "VALIDATION_FAILED") {
		t.Fatalf("enable with a broken pin: %v", err)
	}
	if err := replace("gw4", m2.Digest(), "systemAccess"); err != nil { // no pin says that the add-on had the grant
		t.Fatalf("re-pin through an update: %v", err)
	}
	if repinned, _ := store.AddonCatalogAt(ctx, ""); repinned.PinUnavailable(id) {
		t.Fatal("update did not pin the entry again")
	}

	// With its pin gone again and the live catalog no longer listing it, the add-on can still be disabled, then deleted.
	if err := os.RemoveAll(filepath.Join(addon.PinDir(store.StateDir()), m2.Digest())); err != nil {
		t.Fatal(err)
	}
	source.Store(addon.EmptyCatalog())
	enabled = "false"
	if err := replace("gw4", ""); err != nil {
		t.Fatalf("disable a broken pin the live catalog dropped: %v", err)
	}
	_, version, err := store.Get(ctx, "addons", id)
	if err != nil {
		t.Fatal(err)
	}
	del, err := ObjectChange("delete", "addons", id, &version, nil)
	if err == nil {
		_, err = store.Save(ctx, actor, del)
	}
	if err != nil {
		t.Fatalf("delete with a broken pin: %v", err)
	}
}

// A pin on one side only differs; pins of disabled add-ons do not count.
func TestSamePins(t *testing.T) {
	value := json.RawMessage(`{"addons":[{"id":"a","enabled":true},{"id":"b","enabled":false}]}`)
	in := func(pins map[string]string) RealizationInput { return RealizationInput{Value: value, AddonPins: pins} }
	for _, tc := range []struct {
		a, b map[string]string
		same bool
	}{
		{map[string]string{"a": "1"}, map[string]string{"a": "1"}, true},
		{map[string]string{"a": "1"}, map[string]string{"a": "2"}, false},
		{map[string]string{"a": "1"}, nil, false},
		{nil, nil, true},
		{map[string]string{"b": "1"}, map[string]string{"b": "2"}, true},
	} {
		if got := samePins(in(tc.a), in(tc.b)); got != tc.same {
			t.Errorf("samePins(%v, %v) = %v", tc.a, tc.b, got)
		}
	}
}

// A pin row naming another add-on's manifest is unavailable, not that add-on's manifest.
func TestCatalogWithRefusesAnotherAddonsPin(t *testing.T) {
	store := openAddonTestStore(t)
	cat := catalogWithVersion(t, "1.0.0")
	m, _ := cat.ByID("org.andaru.tailscale")
	digest, err := addon.PinManifest(store.StateDir(), m)
	if err != nil {
		t.Fatal(err)
	}
	got := store.catalogWith(map[string]string{"org.example.other": digest}, addon.EmptyCatalog(), "", nil)
	if _, ok := got.ByID("org.example.other"); ok || !got.PinUnavailable("org.example.other") {
		t.Fatal("another add-on's pin used")
	}
}
