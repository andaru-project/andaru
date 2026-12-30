//go:build integration

package config

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/secret"
)

func testDevice(id string, version Version, community string) NetplaneDevice {
	return NetplaneDevice{ID: id, Name: "Switch " + id, Driver: "snmp", Endpoint: "192.0.2.20", Enabled: true, PollInterval: 30 * time.Second,
		Settings: map[string]any{"version": "2c"}, Secrets: map[string]secret.SecretValue{"community": secret.SecretValue(community)}, Version: version}
}

func devicesByID(t *testing.T, s *Store) map[string]NetplaneDevice {
	t.Helper()
	devices, err := s.NetplaneDevices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]NetplaneDevice{}
	for _, d := range devices {
		out[d.ID] = d
	}
	return out
}

// deviceSecrets counts the devices' credentials in the head's secrets document.
func deviceSecrets(t *testing.T, s *Store) (n int) {
	t.Helper()
	if err := s.read(context.Background(), "", nil, func(state savedState, _ VersionInfo) error {
		for _, e := range state.Secrets.Scopes["core"] {
			if e.Kind == netplaneSecretKind {
				n++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return
}

func TestNetplaneDeviceLifecycle(t *testing.T) {
	ctx, root := context.Background(), ownedDir(t)
	s := openTestStore(t, root)
	save := func(d ...NetplaneDevice) error { return s.SaveNetplaneDevices(ctx, systemRootActor, d...) }
	refused := func(err error, code string) {
		t.Helper()
		if !IsFault(err, code) {
			t.Fatalf("error %v, want %s", err, code)
		}
	}
	if err := save(testDevice("a", "0", "one"), testDevice("b", "0", "two")); err != nil {
		t.Fatal(err)
	}
	got := devicesByID(t, s)
	if len(got) != 2 || got["a"].Version != "1" || got["a"].Secrets["community"] != "one" || got["b"].Secrets["community"] != "two" {
		t.Fatalf("saved %+v", got)
	}
	// The version guards every change, and what it refuses changes nothing.
	refused(save(testDevice("a", "0", "x")), "PRECONDITION_FAILED")
	refused(save(testDevice("a", "", "x")), "PRECONDITION_REQUIRED")
	refused(save(testDevice("new", "0", "x"), testDevice("a", "9", "x")), "PRECONDITION_FAILED")
	refused(s.DeleteNetplaneDevice(ctx, systemRootActor, "a", nil), "PRECONDITION_REQUIRED")
	refused(s.DeleteNetplaneDevice(ctx, systemRootActor, "a", new(Version("9"))), "PRECONDITION_FAILED")
	refused(s.DeleteNetplaneDevice(ctx, systemRootActor, "none", new(Version("1"))), "NOT_FOUND")
	if after := devicesByID(t, s); len(after) != 2 || !maps.Equal(after["a"].Secrets, got["a"].Secrets) {
		t.Fatalf("a refused save changed %+v", after)
	}
	// An unchanged device is no new version; one given another credential drops the one it had.
	if err := save(testDevice("a", "1", "one")); err != nil || devicesByID(t, s)["a"].Version != "1" {
		t.Fatal("an unchanged device was saved again", err)
	}
	if err := save(testDevice("a", "1", "three")); err != nil {
		t.Fatal(err)
	}
	if after := devicesByID(t, s); after["a"].Version != "2" || after["b"].Version != "1" || after["a"].Secrets["community"] != "three" || deviceSecrets(t, s) != 2 {
		t.Fatalf("after a new credential: %+v, %d secrets", after, deviceSecrets(t, s))
	}
	// A removed device leaves no credential, an old edit does not bring it back, and its ID can be used again.
	if err := s.DeleteNetplaneDevice(ctx, systemRootActor, "a", new(Version("2"))); err != nil {
		t.Fatal(err)
	}
	if deviceSecrets(t, s) != 1 {
		t.Fatal("the removed device's credential stays")
	}
	refused(save(testDevice("a", "2", "three")), "PRECONDITION_FAILED")
	if err := save(testDevice("a", "0", "four")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNetplaneDevice(ctx, systemRootActor, "a", new(devicesByID(t, s)["a"].Version)); err != nil {
		t.Fatal(err)
	}
	if err := save(testDevice("a", "0", "five")); err != nil {
		t.Fatal("a device added a third time:", err)
	}
	s.Close()
	s = openTestStore(t, root)
	if after := devicesByID(t, s); after["a"].Secrets["community"] != "five" {
		t.Fatalf("after reopening %+v", after)
	}
	view, err := s.Snapshot(ctx)
	if err != nil || !strings.Contains(string(view.Value), `"netplane"`) || strings.Contains(string(view.Value), "five") {
		t.Fatalf("snapshot %v: %s", err, view.Value)
	}
}

// The texts scrubbed of secrets keep a device's user name and a well-known community, which are ordinary words.
func TestSecretValuesLeaveOutNetplanesOrdinaryWords(t *testing.T) {
	s := openTestStore(t, ownedDir(t))
	router := testDevice("router", "0", "")
	router.Secrets = map[string]secret.SecretValue{"username": "andaru", "password": "a-password"}
	if err := s.SaveNetplaneDevices(context.Background(), systemRootActor, router, testDevice("a", "0", "public"), testDevice("b", "0", "private"), testDevice("c", "0", "a-community")); err != nil {
		t.Fatal(err)
	}
	values, err := s.SecretValues(context.Background())
	slices.Sort(values)
	if err != nil || !slices.Equal(values, []secret.SecretValue{"a-community", "a-password"}) {
		t.Fatalf("%d values, %v", len(values), err)
	}
}

// Only the devices' own route writes them, after the driver's checks.
func TestNetplaneDevicesAreNotInTheChangesContract(t *testing.T) {
	c, err := DecodeChanges([]byte(`{"operations":[{"op":"create","collection":"netplane.devices","value":{"id":"a","name":"A","driver":"snmp","endpoint":"192.0.2.1","enabled":true,"pollInterval":30}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = openTestStore(t, ownedDir(t)).Save(context.Background(), systemRootActor, c); !IsFault(err, "VALIDATION_FAILED") {
		t.Fatalf("error %v", err)
	}
}

func TestBackupLeavesNetplaneDevicesOut(t *testing.T) {
	ctx := context.Background()
	source, target := openTestStore(t, ownedDir(t)), openTestStore(t, ownedDir(t))
	for i, s := range []*Store{source, target} {
		if _, err := s.Save(ctx, systemRootActor, networkInput(t)); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveNetplaneDevices(ctx, systemRootActor, testDevice(fmt.Sprintf("dev-%d", i), "0", fmt.Sprintf("community-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	docs, err := source.Export(ctx, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if both := string(docs.Configuration) + string(docs.ConfigurationSecrets); strings.Contains(both, "netplane") || strings.Contains(both, "community-0") {
		t.Fatalf("exported a device: %s", both)
	}
	for name, input := range map[string]RestoreDocuments{
		"configuration":             {Configuration: docs.Configuration},
		"configuration and secrets": {Configuration: docs.Configuration, ConfigurationSecrets: docs.ConfigurationSecrets},
		"secrets":                   {ConfigurationSecrets: docs.ConfigurationSecrets},
		// A document made by hand cannot bring one.
		"a device in it": {Configuration: withDevice(t, docs.Configuration)},
	} {
		before := devicesByID(t, target)
		head, err := target.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := target.PrepareRestore(ctx, systemRootActor, head.SavedVersion, input)
		if err != nil {
			t.Fatal(name, err)
		}
		journal, version := prepared.TargetDocuments(), prepared.TargetVersion()
		if _, err = prepared.Publish(ctx); err != nil {
			t.Fatal(name, err)
		}
		prepared.Close()
		after := devicesByID(t, target)
		if len(after) != 1 || after["dev-1"].Secrets["community"] != "community-1" || after["dev-1"].Version != before["dev-1"].Version {
			t.Fatalf("%s: devices %+v", name, after)
		}
		if same, err := target.RestoreMatches(ctx, version, journal); err != nil || !same {
			t.Fatalf("%s: the journal does not match what was saved: %v", name, err)
		}
		// An interrupted restore is prepared again from its journal, with the secrets it had.
		portable, err := journal.Portable(version)
		if err != nil || (portable.ConfigurationSecrets != nil) != (input.ConfigurationSecrets != nil) || strings.Contains(string(portable.ConfigurationSecrets), "community-1") {
			t.Fatalf("%s: portable %v: %s", name, err, portable.ConfigurationSecrets)
		}
	}
}

func withDevice(t *testing.T, configuration []byte) []byte {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(configuration, &d); err != nil {
		t.Fatal(err)
	}
	d["netplane"] = map[string]any{"devices": []any{map[string]any{"id": "smuggled", "name": "", "driver": "snmp", "endpoint": "192.0.2.9", "enabled": true, "pollInterval": 30}}}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A credential that cannot be written fails the whole save: neither the device nor its other fields are saved.
func TestNetplaneDeviceIsNeverHalfSaved(t *testing.T) {
	ctx, root := context.Background(), ownedDir(t)
	s := openTestStore(t, root)
	if err := s.SaveNetplaneDevices(ctx, systemRootActor, testDevice("a", "0", "one")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.secretDB.Exec(`CREATE TRIGGER refuse BEFORE INSERT ON documents BEGIN SELECT RAISE(ABORT,'refused'); END`); err != nil {
		t.Fatal(err)
	}
	moved := testDevice("a", "1", "two")
	moved.Endpoint = "192.0.2.99"
	if err := s.SaveNetplaneDevices(ctx, systemRootActor, moved); err == nil {
		t.Fatal("saved without its credential")
	}
	s.Close()
	s = openTestStore(t, root)
	if got := devicesByID(t, s)["a"]; got.Endpoint != "192.0.2.20" || got.Secrets["community"] != "one" || got.Version != "1" {
		t.Fatalf("half saved: %+v", got)
	}
}
