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
	if !strings.Contains(log.String(), "Unix socket") || strings.Contains(log.String(), `"a"`) {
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
