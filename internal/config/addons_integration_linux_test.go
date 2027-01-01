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
	"github.com/andaru-project/andaru/internal/render"
)

const testTailscaleCatalogManifest = `{
  "manifestVersion": 1, "description": "Test add-on.",
  "id": "org.andaru.tailscale",
  "slug": "tailscale",
  "name": "Tailscale",
  "version": "1.0.0",
  "application": { "name": "Tailscale", "version": "1.82.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [
    { "name": "view", "title": "View status" },
    { "name": "configure", "title": "Edit settings" },
    { "name": "apply", "title": "Apply settings" },
    { "name": "manage", "title": "Start and stop" }
  ],
  "runtime": {
    "image": "ghcr.io/tailscale/tailscale@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1.82.0",
    "network": "host",
    "profile": "network-interface",
    "capabilities": ["NET_ADMIN"],
    "devices": ["/dev/net/tun"],
    "env": { "TS_USERSPACE": "false", "TS_EXTRA_ARGS": "--netfilter-mode=off" }
  },
  "systemAccess": { "reasons": ["Creates the tailscale0 interface."] },
  "interfaces": [
    { "name": "tailscale0", "title": "Tailscale tunnel", "zoneRequired": true }
  ],
  "bus": {
    "publish": [{ "topic": "notification/addon.tailscale", "title": "Alerts" }],
    "subscribe": [{ "topic": "certificate/renewed", "title": "Certificate renewals" }]
  },
  "properties": [
    {
      "name": "authKey",
      "type": "secret-reference",
      "title": "Auth key",
      "binding": { "type": "file", "name": "auth_key", "format": "raw", "env": "TS_AUTHKEY", "prefix": "file:" }
    },
    {
      "name": "hostname",
      "type": "string",
      "format": "hostname",
      "title": "Hostname",
      "binding": { "type": "environment", "name": "TS_HOSTNAME" }
    },
    {
      "name": "acceptRoutes",
      "type": "boolean",
      "default": false,
      "title": "Accept routes",
      "binding": { "type": "argument", "name": "--accept-routes", "style": "flag" }
    },
    {
      "name": "fallbackZone",
      "type": "zone-reference",
      "title": "Fallback zone"
    }
  ]
}`

func testCatalog(t *testing.T) *addon.Catalog {
	t.Helper()
	dir := t.TempDir()
	tsDir := filepath.Join(dir, "tailscale")
	if err := os.MkdirAll(tsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tsDir, "manifest.json"), []byte(testTailscaleCatalogManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

// confirmed is the one-operation batch that installs or updates an add-on, with the catalog's entry for it seen and
// every grant of the entry confirmed, as the administrator does in the dialog.
func confirmed(t *testing.T, s *Store, c Changes) Changes {
	t.Helper()
	var entry struct{ ID string }
	_ = json.Unmarshal(c.Operations[0].Value, &entry)
	m, ok := s.Catalog().ByID(entry.ID)
	if !ok {
		t.Fatalf("the catalog has no %q", entry.ID)
	}
	c, err := c.ConfirmAddon(m.Digest(), m.Grants())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func openAddonTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestAddonConfigSecretsZonesBackupAndUninstall(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	store.SetCatalog(addon.NewCatalogSource(testCatalog(t)))
	actor := authz.Actor{Kind: "system", ID: "root"}

	// Create a zone for tailscale0 and a second zone for fallbackZone.
	zRes, err := store.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "create", Collection: "zones", LocalID: "ts", Value: json.RawMessage(`{"name":"Tailscale"}`)},
		{Op: "create", Collection: "zones", LocalID: "fb", Value: json.RawMessage(`{"name":"Fallback"}`)},
	}})
	if err != nil {
		t.Fatalf("create zones: %v", err)
	}
	tsZone := zRes.Created["ts"]
	fbZone := zRes.Created["fb"]

	// Enable add-on without required zone for tailscale0 -> rejected by catalog validator.
	_, err = store.Save(ctx, actor, Changes{Operations: []Operation{{
		Op:         "create",
		Collection: "addons",
		Value:      json.RawMessage(`{"id":"org.andaru.tailscale","enabled":true,"settings":{"hostname":"gw"}}`),
	}}})
	if err == nil {
		t.Fatal("expected missing required zone error")
	}

	// Create add-on with scoped secret, zone binding, bus grant, and defaultable acceptRoutes.
	createBody := `{"id":"org.andaru.tailscale","enabled":true,"settings":{"hostname":"gw","fallbackZone":"` + fbZone + `","authKey":{"secret":"auth_key","set":"tskey-auth-SECRET-1","expectedVersion":"0"}},"interfaces":[{"name":"tailscale0","zone":"` + tsZone + `"}],"busGrants":{"publish":{"notification/addon.tailscale":"granted"},"subscribe":{"certificate/renewed":"denied"}}}`
	res, err := store.Save(ctx, actor, confirmed(t, store, Changes{Operations: []Operation{{
		Op:         "create",
		Collection: "addons",
		Value:      json.RawMessage(createBody),
	}}}))
	if err != nil {
		t.Fatalf("create addon: %v", err)
	}
	v1 := res.SavedVersion

	// The metrics listener's lookups read an add-on's settings at the version the live generation runs.
	if settings, err := store.AddonSettingsAt(ctx, Version(v1), "org.andaru.tailscale"); err != nil || settings["hostname"] != "gw" {
		t.Fatalf("settings at %s: %v %v", v1, settings, err)
	}
	if settings, err := store.AddonSettingsAt(ctx, Version(v1), "org.andaru.other"); err != nil || settings != nil {
		t.Fatalf("an add-on not configured: %v %v", settings, err)
	}

	// Public snapshot never exposes secret value, shows metadata, and materializes default acceptRoutes=false.
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(snap.Value), "tskey-auth-SECRET-1") {
		t.Fatal("secret value leaked in public snapshot")
	}
	if !strings.Contains(string(snap.Value), `"acceptRoutes":false`) {
		t.Fatalf("default acceptRoutes was not materialized: %s", snap.Value)
	}

	// RealizationInput carries AddonSecrets in its own namespace and keeps core Secrets clean.
	in1, err := store.RealizationInput(ctx, nil)
	if err != nil {
		t.Fatalf("RealizationInput: %v", err)
	}
	if got := in1.AddonSecrets["org.andaru.tailscale"]["auth_key"]; got != "tskey-auth-SECRET-1" {
		t.Fatalf("AddonSecrets = %+v", in1.AddonSecrets)
	}
	if _, leaked := in1.Secrets["auth_key"]; leaked {
		t.Fatal("addon secret leaked into core Secrets")
	}
	// The renderer accepts the add-on secrets in the shape the realization input carries them.
	if !strings.Contains(string(in1.Value), `"isSet":true`) {
		t.Fatalf("realization input no longer carries the secret view: %s", in1.Value)
	}
	rendered, err := render.Network(render.Input{Declaration: in1.Value, Secrets: in1.Secrets, AddonSecrets: in1.AddonSecrets, Catalog: in1.Catalog})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rendered.Findings {
		if f.Code == "ADDON_SETTING_INVALID" {
			t.Fatalf("render rejected the realization input: %+v", f)
		}
	}

	// Deleting either referenced zone must be rejected (both interface zone and zone-reference setting).
	for _, zID := range []string{tsZone, fbZone} {
		_, err = store.Save(ctx, actor, Changes{Operations: []Operation{{
			Op:              "delete",
			Collection:      "zones",
			ID:              zID,
			ExpectedVersion: &zRes.SavedVersion,
		}}})
		if err == nil {
			t.Fatalf("expected deleting referenced zone %s to fail", zID)
		}
	}

	// Updating add-on secret changes realization (SameRealization == false).
	replaceBody := `{"id":"org.andaru.tailscale","enabled":true,"settings":{"hostname":"gw","fallbackZone":"` + fbZone + `","authKey":{"secret":"auth_key","set":"tskey-auth-SECRET-2","expectedVersion":"` + string(v1) + `"}},"interfaces":[{"name":"tailscale0","zone":"` + tsZone + `"}],"busGrants":{"publish":{"notification/addon.tailscale":"granted"}}}`
	res2, err := store.Save(ctx, actor, Changes{Operations: []Operation{{
		Op:              "replace",
		Collection:      "addons",
		ID:              "org.andaru.tailscale",
		ExpectedVersion: &v1,
		Value:           json.RawMessage(replaceBody),
	}}})
	if err != nil {
		t.Fatalf("replace addon secret: %v", err)
	}
	in2, err := store.RealizationInput(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if SameRealization(in1, in2) {
		t.Fatal("SameRealization returned true after changing addon secret")
	}

	// AddonBusGrantsAt reads the exact bus grant state at a historical saved version.
	grantsV1, err := store.AddonBusGrantsAt(ctx, v1)
	if err != nil {
		t.Fatalf("AddonBusGrantsAt(v1): %v", err)
	}
	if len(grantsV1) != 1 || grantsV1[0].ID != "org.andaru.tailscale" || !grantsV1[0].Enabled ||
		grantsV1[0].Publish["notification/addon.tailscale"] != "granted" ||
		grantsV1[0].Subscribe["certificate/renewed"] != "denied" {
		t.Fatalf("grantsV1 = %+v", grantsV1)
	}
	grantsV2, err := store.AddonBusGrantsAt(ctx, res2.SavedVersion)
	if err != nil {
		t.Fatalf("AddonBusGrantsAt(v2): %v", err)
	}
	if len(grantsV2) != 1 || grantsV2[0].Subscribe["certificate/renewed"] != "" {
		t.Fatalf("grantsV2 = %+v", grantsV2)
	}

	// Backup & restore with secrets preserves scoped addon secret; without secrets marks it unresolved and blocks apply.
	withSecrets, err := store.Export(ctx, "", true)
	if err != nil {
		t.Fatalf("export with secrets: %v", err)
	}
	withoutSecrets, err := store.Export(ctx, "", false)
	if err != nil {
		t.Fatalf("export without secrets: %v", err)
	}

	destWith := openAddonTestStore(t)
	if _, err := destWith.Restore(ctx, actor, "0", RestoreDocuments{
		Configuration:        withSecrets.Configuration,
		ConfigurationSecrets: withSecrets.ConfigurationSecrets,
	}); err != nil {
		t.Fatalf("Restore with secrets: %v", err)
	}
	destIn, err := destWith.RealizationInput(ctx, nil)
	if err != nil {
		t.Fatalf("destWith RealizationInput: %v", err)
	}
	if got := destIn.AddonSecrets["org.andaru.tailscale"]["auth_key"]; got != "tskey-auth-SECRET-2" {
		t.Fatalf("restored addon secret = %q", got)
	}

	destNoSec := openAddonTestStore(t)
	if _, err := destNoSec.Restore(ctx, actor, "0", RestoreDocuments{
		Configuration: withoutSecrets.Configuration,
	}); err != nil {
		t.Fatalf("Restore without secrets: %v", err)
	}
	if _, err := destNoSec.RealizationInput(ctx, nil); err == nil {
		t.Fatal("expected RealizationInput to fail while enabled add-on has unresolved secret")
	}

	// Uninstall (delete) drops the add-on and its scoped secrets from the new saved head.
	v2 := res2.SavedVersion
	if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{{
		Op:              "delete",
		Collection:      "addons",
		ID:              "org.andaru.tailscale",
		ExpectedVersion: &v2,
	}}}); err != nil {
		t.Fatalf("delete addon: %v", err)
	}
	afterDel, err := store.Export(ctx, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterDel.ConfigurationSecrets), "addon:org.andaru.tailscale") {
		t.Fatalf("addon secret scope survived uninstall: %s", afterDel.ConfigurationSecrets)
	}
}

func TestAddonWebUIRejectsManagementHost(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	host, err := os.Hostname()
	if err != nil || host == "" {
		t.Skip("hostname unavailable")
	}
	dir := t.TempDir()
	tsDir := filepath.Join(dir, "tailscale")
	if err := os.MkdirAll(tsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	webuiManifest := strings.Replace(testTailscaleCatalogManifest,
		`"bus": {`,
		`"endpoints": [{ "name": "ui", "protocol": "https", "port": 8443, "exposure": "managed" }], "webui": { "title": "UI", "permission": "view", "endpoint": "ui", "hostnameSetting": "/hostname", "path": "/" }, "bus": {`, 1)
	if err := os.WriteFile(filepath.Join(tsDir, "manifest.json"), []byte(webuiManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatalf("load webui catalog: %v", err)
	}
	store.SetCatalog(addon.NewCatalogSource(cat))

	actor := authz.Actor{Kind: "system", ID: "root"}
	zRes, err := store.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "create", Collection: "zones", LocalID: "ts", Value: json.RawMessage(`{"name":"VPN"}`)},
	}})
	if err != nil {
		t.Fatalf("create zone: %v", err)
	}
	tsZone := zRes.Created["ts"]
	if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "create", Collection: "addons", Value: json.RawMessage(`{"id":"org.andaru.tailscale","enabled":false,"settings":{"hostname":"` + host + `"},"interfaces":[{"name":"tailscale0","zone":"` + tsZone + `"}]}`)},
	}}); err == nil {
		t.Fatalf("expected rejection when webui hostnameSetting matches host %q", host)
	}

	// Restoring a backup whose add-on WebUI hostname matches this appliance's hostname must also be rejected
	// by both PreviewRestore and Restore.
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conflictingBackup := json.RawMessage(`{"schemaVersion":5,"links":[],"segments":[],"zones":[{"id":"` + tsZone + `","name":"VPN"}],"addons":[{"id":"org.andaru.tailscale","enabled":false,"settings":{"hostname":"` + host + `"},"interfaces":[{"name":"tailscale0","zone":"` + tsZone + `"}]}]}`)
	if _, err := store.PreviewRestore(ctx, RestoreDocuments{Configuration: conflictingBackup}); err == nil {
		t.Fatalf("expected PreviewRestore rejection when restored webui hostnameSetting matches host %q", host)
	}
	if _, err := store.Restore(ctx, actor, snap.SavedVersion, RestoreDocuments{Configuration: conflictingBackup}); err == nil {
		t.Fatalf("expected Restore rejection when restored webui hostnameSetting matches host %q", host)
	}

	// Restoring a backup carrying a write-only secretWrite ("set") inside add-on settings must be rejected.
	smuggledSecret := json.RawMessage(`{"schemaVersion":5,"links":[],"segments":[],"zones":[{"id":"` + tsZone + `","name":"VPN"}],"addons":[{"id":"org.andaru.tailscale","enabled":false,"settings":{"authKey":{"secret":"auth_key","set":"plaintext"}},"interfaces":[{"name":"tailscale0","zone":"` + tsZone + `"}]}]}`)
	if _, err := store.PreviewRestore(ctx, RestoreDocuments{Configuration: smuggledSecret}); err == nil {
		t.Fatal("expected PreviewRestore rejection for smuggled plaintext secret write")
	}
	if _, err := store.Restore(ctx, actor, snap.SavedVersion, RestoreDocuments{Configuration: smuggledSecret}); err == nil {
		t.Fatal("expected Restore rejection for smuggled plaintext secret write")
	}
}

// A feed of pfBlockerNG's catalog keeps the catalog's ID, so it can be added again after it was deleted.
func TestPfBlockerNGFeedAddedAgain(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000004"
	for collection, family := range map[Collection]string{CollectionPfBlockerNGIPFeeds: `"family":"ipv4",`, CollectionPfBlockerNGDNSFeeds: ""} {
		store := openAddonTestStore(t)
		actor := authz.Actor{Kind: "system", ID: "root"}
		create := Operation{Op: "create", Collection: collection, Value: json.RawMessage(`{"id":"` + id + `","name":"Example",` + family + `
			"kind":"download","source":"https://lists.example.com/a.txt","format":"auto","state":"enabled","update":{"every":"daily"}}`)}
		added, err := store.Save(t.Context(), actor, Changes{Operations: []Operation{create}})
		if err != nil {
			t.Fatalf("%s: %v", collection, err)
		}
		if _, err := store.Save(t.Context(), actor, Changes{Operations: []Operation{create}}); err == nil {
			t.Fatalf("%s: one ID was added twice", collection)
		}
		remove := Operation{Op: "delete", Collection: collection, ID: id, ExpectedVersion: &added.SavedVersion}
		if _, err := store.Save(t.Context(), actor, Changes{Operations: []Operation{remove}}); err != nil {
			t.Fatalf("%s: %v", collection, err)
		}
		if _, err := store.Save(t.Context(), actor, Changes{Operations: []Operation{create}}); err != nil {
			t.Fatalf("%s: add it again: %v", collection, err)
		}
	}
}

func TestAddonRecoveryDisabledZoneMalformedSecretAndReinstall(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.SetCatalog(addon.NewCatalogSource(testCatalog(t)))
	actor := authz.Actor{Kind: "system", ID: "root"}

	zRes, err := store.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "create", Collection: "zones", LocalID: "ts", Value: json.RawMessage(`{"name":"Tailscale"}`)},
		{Op: "create", Collection: "zones", LocalID: "fb", Value: json.RawMessage(`{"name":"Fallback"}`)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	tsZone, fbZone := zRes.Created["ts"], zRes.Created["fb"]

	// Malformed secretWrite (non-string set / unknown field / missing or non-string secret key) must be rejected.
	for _, bad := range []string{
		`{"id":"org.andaru.tailscale","enabled":false,"settings":{"authKey":{"secret":"auth_key","set":123,"expectedVersion":"0"}}}`,
		`{"id":"org.andaru.tailscale","enabled":false,"settings":{"authKey":{"secret":"auth_key","bogus":1}}}`,
		`{"id":"org.andaru.tailscale","enabled":false,"settings":{"authKey":{"secret":123,"set":"plaintext","expectedVersion":"0"}}}`,
		`{"id":"org.andaru.tailscale","enabled":false,"settings":{"authKey":{"set":"plaintext"}}}`,
		`{"id":"org.andaru.tailscale","enabled":false,"settings":{"hostname":{"secret":"not_a_secret_prop","set":"x","expectedVersion":"0"}}}`,
	} {
		if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{
			{Op: "create", Collection: "addons", Value: json.RawMessage(bad)},
		}}); err == nil {
			t.Fatalf("expected rejection for malformed secretWrite: %s", bad)
		}
	}

	// Single-object ObjectChange create populates Created["object"].
	objCh, err := ObjectChange("create", "addons", "", nil, json.RawMessage(
		`{"id":"org.andaru.tailscale","enabled":false,"settings":{"hostname":"gw","fallbackZone":"`+fbZone+`","authKey":{"secret":"auth_key","set":"tskey-1","expectedVersion":"0"}},"interfaces":[{"name":"tailscale0","zone":"`+tsZone+`"}]}`,
	))
	if err != nil {
		t.Fatalf("ObjectChange: %v", err)
	}
	createRes, err := store.Save(ctx, actor, confirmed(t, store, objCh))
	if err != nil {
		t.Fatalf("ObjectChange create addon: %v", err)
	}
	if createRes.Created["object"] != "org.andaru.tailscale" {
		t.Fatalf("Created = %+v", createRes.Created)
	}

	// Cold recovery verification must succeed with scoped add-on secrets.
	if err := VerifyRecoveryState(ctx, dir); err != nil {
		t.Fatalf("VerifyRecoveryState failed with add-on secret: %v", err)
	}

	// Deleting a zone referenced by a DISABLED add-on (either interface or zone-reference setting) must fail.
	v1 := createRes.SavedVersion
	if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "delete", Collection: "zones", ID: tsZone, ExpectedVersion: &zRes.SavedVersion},
	}}); err == nil {
		t.Fatal("expected deleting zone referenced by disabled add-on interface to fail")
	}
	if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "delete", Collection: "zones", ID: fbZone, ExpectedVersion: &zRes.SavedVersion},
	}}); err == nil {
		t.Fatal("expected deleting zone referenced by disabled add-on setting to fail")
	}

	// Uninstall then reinstall under the same catalog id succeeds (no UNIQUE creation constraint collision).
	if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "delete", Collection: "addons", ID: "org.andaru.tailscale", ExpectedVersion: &v1},
	}}); err != nil {
		t.Fatalf("uninstall addon: %v", err)
	}
	if _, err := store.Save(ctx, actor, confirmed(t, store, Changes{Operations: []Operation{
		{Op: "create", Collection: "addons", Value: json.RawMessage(`{"id":"org.andaru.tailscale","enabled":false,"settings":{"hostname":"gw2","authKey":{"secret":"auth_key","set":"tskey-2","expectedVersion":"0"}},"interfaces":[{"name":"tailscale0","zone":"` + tsZone + `"}]}`)},
	}})); err != nil {
		t.Fatalf("reinstall addon: %v", err)
	}

	// Config-only restore without the add-on prunes its orphaned addon:<id> secret scope.
	emptyStore := openAddonTestStore(t)
	emptyExport, err := emptyStore.Export(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	headSnap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Restore(ctx, actor, headSnap.SavedVersion, RestoreDocuments{Configuration: emptyExport.Configuration}); err != nil {
		t.Fatalf("config-only restore: %v", err)
	}
	afterRestore, err := store.Export(ctx, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterRestore.ConfigurationSecrets), "addon:org.andaru.tailscale") {
		t.Fatalf("orphaned addon secret scope survived config-only restore: %s", afterRestore.ConfigurationSecrets)
	}
}

// A settings list saves with its rows' defaults materialized and hidden fields stripped, and a zone a row names
// cannot be deleted while the row names it.
func TestAddonSettingsListSave(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := strings.NewReplacer(`"org.andaru.tailscale"`, `"org.andaru.proxy"`, `"slug": "tailscale"`, `"slug": "proxy"`, `addon.tailscale`, `addon.proxy`).Replace(testTailscaleCatalogManifest)
	manifest = strings.Replace(manifest, `"properties": [`, `"properties": [
    { "name": "backends", "type": "object-list", "title": "Backends", "key": "name",
      "binding": { "type": "file", "name": "backends", "format": "json" },
      "items": [
        { "name": "name", "type": "string", "required": true, "title": "Name" },
        { "name": "mode", "type": "enum", "minItems": 1, "maxItems": 1, "default": ["http"], "title": "Mode",
          "options": [{ "value": "http", "title": "HTTP" }, { "value": "tcp", "title": "TCP" }] },
        { "name": "httpCheck", "type": "boolean", "default": true, "title": "Check", "visibleWhen": { "property": "mode", "in": ["http"] } },
        { "name": "zone", "type": "zone-reference", "title": "Zone" }
      ] },`, 1)
	if err := os.WriteFile(filepath.Join(dir, "proxy", "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.SetCatalog(addon.NewCatalogSource(cat))
	actor := authz.Actor{Kind: "system", ID: "root"}
	zRes, err := store.Save(ctx, actor, Changes{Operations: []Operation{
		{Op: "create", Collection: "zones", LocalID: "lan", Value: json.RawMessage(`{"name":"LAN"}`)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	zone := zRes.Created["lan"]
	if _, err := store.Save(ctx, actor, confirmed(t, store, Changes{Operations: []Operation{{Op: "create", Collection: "addons",
		Value: json.RawMessage(`{"id":"org.andaru.proxy","enabled":false,"settings":{"backends":[{"name":"web","zone":"` + zone + `"},{"name":"db","mode":["tcp"],"httpCheck":false}]}}`)}}})); err != nil {
		t.Fatalf("save: %v", err)
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"backends":[{"httpCheck":true,"mode":["http"],"name":"web","zone":"` + zone + `"},{"mode":["tcp"],"name":"db"}]`; !strings.Contains(string(snap.Value), want) {
		t.Fatalf("saved settings lack %s:\n%s", want, snap.Value)
	}
	if _, err := store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "delete", Collection: "zones", ID: zone, ExpectedVersion: &zRes.SavedVersion}}}); !strings.Contains(faultText(err), "org.andaru.proxy remains referenced") {
		t.Fatalf("deleted a zone a list row names: %s", faultText(err))
	}
}

// An add-on is installed disabled and configured later: its required settings may be missing until it is enabled.
func TestAddonInstalledDisabledWithoutRequiredSettings(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tailscale"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := strings.Replace(testTailscaleCatalogManifest, `"properties": [`, `"properties": [
    { "name": "token", "type": "string", "required": true, "title": "Token" },`, 1)
	if err := os.WriteFile(filepath.Join(dir, "tailscale", "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.SetCatalog(addon.NewCatalogSource(cat))
	actor := authz.Actor{Kind: "system", ID: "root"}
	res, err := store.Save(ctx, actor, confirmed(t, store, Changes{Operations: []Operation{{Op: "create", Collection: "addons",
		Value: json.RawMessage(`{"id":"org.andaru.tailscale","enabled":false}`)}}}))
	if err != nil {
		t.Fatalf("install disabled: %s", faultText(err))
	}
	_, err = store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "replace", Collection: "addons", ID: "org.andaru.tailscale",
		ExpectedVersion: &res.SavedVersion, Value: json.RawMessage(`{"id":"org.andaru.tailscale","enabled":true}`)}}})
	if !strings.Contains(faultText(err), "addon.settings.required") {
		t.Fatalf("enabled without its required setting: %s", faultText(err))
	}
}
