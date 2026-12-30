package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func netplaneFixture(t *testing.T, devices ...map[string]any) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	var list []any
	for _, fields := range devices {
		device := map[string]any{"id": "sw", "name": "Switch", "driver": "snmp", "endpoint": "192.0.2.20", "enabled": true, "pollInterval": 30,
			"settings": map[string]any{"version": "2c"}, "secrets": map[string]any{"community": map[string]any{"secret": "netplane_a"}}}
		for k, v := range fields {
			device[k] = v
		}
		list = append(list, device)
	}
	d["netplane"] = map[string]any{"devices": list}
	return d
}

func TestNetplaneDeviceValidation(t *testing.T) {
	got := accepted(t, netplaneFixture(t, map[string]any{"id": "z.1"}, map[string]any{"id": "a", "name": "", "endpoint": "https://192.0.2.1", "pollInterval": 600}))
	if got.Netplane.Devices[0].ID != "a" || got.Netplane.Devices[1].Secrets["community"].Secret != "netplane_a" {
		t.Fatalf("devices %+v", got.Netplane.Devices)
	}
	for name, c := range map[string]struct {
		field string
		value any
		path  string
	}{
		"a reserved ID":          {"id", NetplaneLocalID, "/id"},
		"no path segment":        {"id", "..", "/id"},
		"an ID with a slash":     {"id", "a/b", "/id"},
		"a long name":            {"name", strings.Repeat("é", netplaneMaxName+1), "/name"},
		"no driver":              {"driver", "", "/driver"},
		"no endpoint":            {"endpoint", " ", "/endpoint"},
		"the engine's socket":    {"endpoint", "UNIX:///run/andaru/engine.sock", "/endpoint"},
		"the built-in endpoint":  {"endpoint", "local://engine", "/endpoint"},
		"a user in the endpoint": {"endpoint", "https://admin:pw@192.0.2.1", "/endpoint"},
		"too fast":               {"pollInterval", 4, "/pollInterval"},
		"too slow":               {"pollInterval", 601, "/pollInterval"},
		"beyond a duration":      {"pollInterval", int64(1) << 62, "/pollInterval"},
	} {
		raw, err := json.Marshal(netplaneFixture(t, map[string]any{c.field: c.value}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = decodeDeclaration(raw)
		details, _ := err.(validationError)
		if !slices.ContainsFunc(details, func(d FieldError) bool { return d.Path == "/netplane/devices/0"+c.path }) {
			t.Errorf("%s: %v", name, err)
		}
	}
	raw, _ := json.Marshal(netplaneFixture(t, nil, nil))
	if _, err := decodeDeclaration(raw); err == nil {
		t.Error("two devices of one ID accepted")
	}
}

// A device takes effect when saved: the version that adds it needs no apply.
func TestNetplaneDevicesAreNotRealized(t *testing.T) {
	with, _ := json.Marshal(netplaneFixture(t, nil))
	without, _ := json.Marshal(fixtureMap(t))
	if !SameRealization(RealizationInput{Value: with}, RealizationInput{Value: without}) {
		t.Fatal("a device asks for an apply")
	}
}

func TestNetplaneDevicesReadWithCredentials(t *testing.T) {
	raw, _ := json.Marshal(netplaneFixture(t, map[string]any{"secrets": map[string]any{"community": map[string]any{"secret": "netplane_a"}, "lost": map[string]any{"secret": "netplane_b", "unresolved": true}}}))
	d, err := decodeDeclaration(raw)
	if err != nil {
		t.Fatal(err)
	}
	devices, err := netplaneDevicesOf(&savedState{Config: d, Versions: map[objectKey]objectVersion{{CollectionNetplaneDevices, "sw"}: {Version: "7"}},
		Secrets: secretDocument{Scopes: map[string]map[string]secretEntry{"core": {"netplane_a": {Kind: netplaneSecretKind, Value: "TEST_ONLY"}}}}})
	if err != nil || len(devices) != 1 {
		t.Fatal(err, devices)
	}
	if n := devices[0]; n.Version != "7" || n.PollInterval != 30*time.Second || n.Settings["version"] != "2c" || len(n.Secrets) != 1 || n.Secrets["community"] != "TEST_ONLY" {
		t.Fatalf("device %+v", n)
	}
}
