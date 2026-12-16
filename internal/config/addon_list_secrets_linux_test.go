package config

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
)

// A row's secret syncs with its list: shared when the list is, and joined back unchanged.
func TestSyncAddonListSecrets(t *testing.T) {
	cat := shipperCatalog(t)
	backup := syncBackup(t, func(d map[string]any) {
		d["addons"] = append(d["addons"].([]any), map[string]any{"id": shipperID, "enabled": false, "settings": map[string]any{
			"destinations": []any{map[string]any{"name": "a", "password": map[string]any{"secret": "password_aaaaaaaaaaaa"}}}}})
	})
	var secrets map[string]any
	_ = json.Unmarshal(backup.ConfigurationSecrets, &secrets)
	secrets["secrets"].(map[string]any)[addonSecretScope(shipperID)] = map[string]any{"password_aaaaaaaaaaaa": map[string]any{"kind": "addon", "value": "alpha-pass"}}
	backup.ConfigurationSecrets, _ = canonical(secrets)
	tree, err := SplitForSync(backup, cat, "fw1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := secretNames(t, tree, "shared/secrets.json"); !slices.Contains(got, "addon:"+shipperID+"/password_aaaaaaaaaaaa") {
		t.Fatalf("shared secrets %v", got)
	}
	joined, err := JoinFromSync(tree, cat, "fw1")
	if err != nil || !bytes.Equal(joined.Configuration, backup.Configuration) || !bytes.Equal(joined.ConfigurationSecrets, backup.ConfigurationSecrets) {
		t.Fatalf("round trip %v", err)
	}
}
