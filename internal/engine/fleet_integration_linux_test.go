//go:build integration

package engine

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/config"
	npdriver "github.com/andaru-project/andaru/internal/netplane/driver"
)

// The devices are saved in the configuration store: moved into it once, changed with versions, and there after a
// restart. No backup's configuration names them.
func TestFleetSavesInTheConfiguration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned stores require root")
	}
	stateDir := t.TempDir() + "/state"
	configuration, err := config.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer configuration.Close()
	bad := oldTarget("bad")
	bad.Endpoint = "unix:///run/andaru/engine.sock"
	oldInstallation(t, stateDir, []npdriver.TargetConfig{oldTarget("a"), bad}, map[string]map[string]string{"a": {"community": "one"}, "bad": {"community": "x"}})
	log := &strings.Builder{}
	fleet := openMoved(t, stateDir, configuration, log)
	if !strings.Contains(log.String(), "Unix socket") || strings.Contains(log.String(), `\"a\"`) {
		t.Fatalf("log %s", log)
	}
	if rec := callFleet(fleet, "DELETE", "/targets/bad", "", ""); rec.Code != 200 {
		t.Fatalf("remove = %d: %s", rec.Code, rec.Body)
	}
	for i, step := range []struct {
		method, path, body, version string
		want                        int
	}{
		{"POST", "/targets", `{"id":"b","driver":"snmp","endpoint":"192.0.2.8","enabled":false,"expected_version":"0","secrets":{"community":"two"}}`, "", 200},
		{"POST", "/targets", `{"id":"b","driver":"snmp","endpoint":"192.0.2.8","enabled":false,"expected_version":"0","secrets":{"community":"two"}}`, "", 412},
		{"POST", "/targets", `{"id":"b","driver":"snmp","endpoint":"192.0.2.9","enabled":false,"expected_version":"2"}`, "", 200},
		{"DELETE", "/targets/a", "", `"a.2"`, 412},
		{"DELETE", "/targets/a", "", `"a.1"`, 200},
		{"DELETE", "/targets/a", "", `"a.1"`, 412}, // from another session, which still showed it
	} {
		if rec := callFleet(fleet, step.method, step.path, step.body, step.version); rec.Code != step.want {
			t.Fatalf("step %d = %d, want %d: %s", i, rec.Code, step.want, rec.Body)
		}
	}
	docs, err := configuration.Export(t.Context(), "", true)
	if err != nil || strings.Contains(string(docs.Configuration)+string(docs.ConfigurationSecrets), "two") {
		t.Fatalf("export: %v %s", err, docs.Configuration)
	}
	if err := fleet.Close(); err != nil {
		t.Fatal(err)
	}
	fleet = openMoved(t, stateDir, configuration, log)
	ids := []string{}
	for id := range fleet.targets {
		ids = append(ids, id)
	}
	if b := fleet.targets["b"]; !slices.Equal(ids, []string{"b"}) || b.Endpoint != "192.0.2.9" || b.ResolvedSecrets["community"] != "two" || len(filesLeft(t, stateDir)) != 0 {
		t.Fatalf("after a restart %v %+v, files %v", ids, b, filesLeft(t, stateDir))
	}
}

// Older versions took settings that the configuration does not: such a device stays behind alone, and the log names it.
func TestFleetMoveLeavesOnlyRefusedDevices(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned stores require root")
	}
	stateDir := t.TempDir() + "/state"
	configuration, err := config.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer configuration.Close()
	null, fraction, deep := oldTarget("null"), oldTarget("fraction"), oldTarget("deep")
	null.Settings, fraction.Settings = map[string]any{"port": nil}, map[string]any{"timeout": 1.5}
	var nested any = "x" // only the configuration's own reader refuses it, as it counts the levels around the settings
	for range 31 {
		nested = []any{nested}
	}
	deep.Settings = map[string]any{"nested": nested}
	oldInstallation(t, stateDir, []npdriver.TargetConfig{oldTarget("a"), null, fraction, deep, oldTarget("z")}, map[string]map[string]string{"a": {"community": "one"}, "z": {"community": "two"}})
	log := &strings.Builder{}
	fleet := openMoved(t, stateDir, configuration, log)
	if len(fleet.targets) != 2 || fleet.targets["a"].ResolvedSecrets["community"] != "one" || fleet.targets["z"].ResolvedSecrets["community"] != "two" {
		t.Fatalf("moved %d, log %s", len(fleet.targets), log)
	}
	text := strings.ReplaceAll(log.String(), `\\`, "")
	for _, want := range []string{`device \"null\": /settings: The setting port`, `device \"fraction\": /settings: The setting timeout`, `device \"deep\": `} {
		if !strings.Contains(strings.ReplaceAll(text, `\"`, `"`), strings.ReplaceAll(want, `\"`, `"`)) {
			t.Errorf("the log lacks %s: %s", want, log)
		}
	}
	if strings.Contains(text, `device \"a`) || strings.Contains(text, `device \"z`) {
		t.Errorf("the log names a moved device: %s", log)
	}
}
