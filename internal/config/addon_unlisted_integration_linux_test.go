//go:build integration

package config

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/render"
)

// A restored add-on the catalog does not list, as on a box that has downloaded none, can be turned off with nothing
// else changed, which lets the rest apply, and turned on again as it was once the catalog lists it.
func TestAddonNotInCatalogTurnsOff(t *testing.T) {
	ctx := t.Context()
	actor := authz.Actor{Kind: "system", ID: "root"}
	const id = "org.andaru.tailscale"

	origin := openAddonTestStore(t)
	origin.SetCatalog(addon.NewCatalogSource(testCatalog(t)))
	zones, err := origin.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "create", Collection: "zones", LocalID: "ts", Value: json.RawMessage(`{"name":"Tailscale"}`)},
		{Op: "create", Collection: "zones", LocalID: "fb", Value: json.RawMessage(`{"name":"Fallback"}`)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	tsZone, fbZone := zones.Created["ts"], zones.Created["fb"]
	// entry is the add-on as saved, with fields replaced (or left out, when nil).
	entry := func(enabled bool, fields map[string]any) json.RawMessage {
		t.Helper()
		value := map[string]any{
			"id": id, "enabled": enabled,
			"settings":   map[string]any{"hostname": "gw", "fallbackZone": fbZone, "acceptRoutes": false, "authKey": map[string]any{"secret": "auth_key"}},
			"interfaces": []any{map[string]any{"name": "tailscale0", "zone": tsZone}},
			"busGrants":  map[string]any{"publish": map[string]any{"notification/addon.tailscale": "granted"}},
		}
		maps.Copy(value, fields)
		maps.DeleteFunc(value, func(_ string, v any) bool { return v == nil })
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	settings := func(authKey map[string]any, hostname string) map[string]any {
		return map[string]any{"settings": map[string]any{"hostname": hostname, "fallbackZone": fbZone, "acceptRoutes": false, "authKey": authKey}}
	}
	if _, err := origin.Save(ctx, actor, confirmed(t, origin, Changes{Operations: []Operation{{Op: "create", Collection: "addons",
		Value: entry(true, settings(map[string]any{"secret": "auth_key", "set": "tskey-1", "expectedVersion": "0"}, "gw"))}}})); err != nil {
		t.Fatal(err)
	}
	backup, err := origin.Export(ctx, "", true)
	if err != nil {
		t.Fatal(err)
	}

	store := openAddonTestStore(t)
	source := addon.NewCatalogSource(addon.EmptyCatalog())
	store.SetCatalog(source)
	if _, err := store.Restore(ctx, actor, "0", RestoreDocuments{Configuration: backup.Configuration, ConfigurationSecrets: backup.ConfigurationSecrets}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	blocked := func() bool {
		t.Helper()
		input, err := store.RealizationInput(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		result, err := render.Network(render.Input{Declaration: input.Value, Catalog: input.Catalog})
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(result.Findings, func(f render.Finding) bool { return f.Code == "ADDON_NOT_IN_CATALOG" })
	}
	replace := func(value json.RawMessage, more ...Operation) error {
		t.Helper()
		view, _, err := store.Get(ctx, "addons", id)
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Save(ctx, actor, Changes{Operations: append([]Operation{{Op: "replace", Collection: "addons", ID: id, ExpectedVersion: &view.Version, Value: value}}, more...)})
		return err
	}
	refused := func(what string, err error) {
		t.Helper()
		if f := (*Fault)(nil); !errors.As(err, &f) || len(f.Details) != 1 || f.Details[0].Key != string(addonsNotInCatalog) {
			t.Errorf("%s: %s", what, faultText(err))
		}
	}
	if !blocked() {
		t.Fatal("an enabled add-on the catalog does not list does not block the apply")
	}

	// An unrelated object still saves beside it.
	if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "zones", Value: json.RawMessage(`{"name":"Guests"}`)}}}); err != nil {
		t.Fatalf("unrelated save: %v", err)
	}

	restored, _, err := store.Get(ctx, "addons", id)
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Settings struct {
			AuthKey struct{ Version string }
		}
	}
	if err := json.Unmarshal(restored.Value, &saved); err != nil {
		t.Fatal(err)
	}
	authKey := map[string]any{"secret": "auth_key"}
	refused("save it as it is, on", replace(entry(true, nil)))
	refused("change a setting", replace(entry(false, settings(authKey, "gw2"))))
	refused("change a secret", replace(entry(false, settings(map[string]any{"secret": "auth_key", "set": "tskey-2", "expectedVersion": saved.Settings.AuthKey.Version}, "gw"))))
	// Accepted, it would tell the writer the stored value.
	refused("set a secret to its stored value", replace(entry(false, settings(map[string]any{"secret": "auth_key", "set": "tskey-1", "expectedVersion": saved.Settings.AuthKey.Version}, "gw"))))
	refused("change an interface", replace(entry(false, map[string]any{"interfaces": []any{map[string]any{"name": "tailscale0", "zone": fbZone}}})))
	refused("change a grant", replace(entry(false, map[string]any{"busGrants": nil})))
	refused("change the ports", replace(entry(false, map[string]any{"ports": []any{map[string]any{"name": "ui", "protocol": "tcp", "port": 8443}}})))
	_, err = store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "addons", Value: json.RawMessage(`{"id":"org.example.other","enabled":false}`)}}})
	refused("create another", err)

	// What the write leaves out is kept, so it is checked: the saved entry still names the zone.
	zone, _, err := store.Get(ctx, "zones", fbZone)
	if err != nil {
		t.Fatal(err)
	}
	if err := replace(entry(false, map[string]any{"settings": nil}), Operation{Op: "delete", Collection: "zones", ID: fbZone, ExpectedVersion: &zone.Version}); err == nil {
		t.Fatal("deleted a zone the turned off add-on names")
	}

	before, _, err := store.Get(ctx, "addons", id)
	if err != nil {
		t.Fatal(err)
	}
	if err := replace(entry(false, map[string]any{"settings": nil, "ports": []any{}})); err != nil {
		t.Fatalf("turn off: %s", faultText(err))
	}
	after, _, err := store.Get(ctx, "addons", id)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(string(before.Value), `"enabled":true`, `"enabled":false`, 1); string(after.Value) != want {
		t.Fatalf("turned off:\n%s\nwant\n%s", after.Value, want)
	}
	if blocked() {
		t.Fatal("the turned off add-on blocks the apply")
	}
	refused("turn it on again while unlisted", replace(entry(true, nil)))

	source.Store(testCatalog(t))
	if err := replace(entry(true, map[string]any{"interfaces": nil})); err == nil {
		t.Fatal("turned on without the zone its manifest requires")
	}
	if err := replace(entry(true, nil)); err != nil {
		t.Fatalf("turn on once listed: %s", faultText(err))
	}
	on, _, err := store.Get(ctx, "addons", id)
	if err != nil || string(on.Value) != string(before.Value) {
		t.Fatalf("turned on again:\n%s\nwant\n%s (%v)", on.Value, before.Value, err)
	}
	input, err := store.RealizationInput(ctx, nil)
	if err != nil || input.AddonSecrets[id]["auth_key"] != "tskey-1" || input.AddonPins[id] == "" {
		t.Fatalf("realization: secret kept %t, pins %v, %v", input.AddonSecrets[id]["auth_key"] == "tskey-1", input.AddonPins, err)
	}

	// Uninstalled with its settings kept, it is not installed again, even off, while the catalog does not list it.
	view, _, err := store.Get(ctx, "addons", id)
	if err != nil {
		t.Fatal(err)
	}
	uninstall, err := ObjectChange("delete", "addons", id, &view.Version, nil)
	if err == nil {
		uninstall, err = uninstall.UninstallAddon("keep")
	}
	if err == nil {
		_, err = store.Save(ctx, actor, uninstall)
	}
	if err != nil {
		t.Fatal(err)
	}
	source.Store(addon.EmptyCatalog())
	refused("install it again", replace(entry(false, nil)))
}
