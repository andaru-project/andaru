//go:build integration

package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
			prepared.Close() // else closing the store waits for it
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

// With its own document, a restore replaces the devices and their credentials, alone or beside the other parts, and one
// interrupted before it was saved is finished from its journal as the same version.
func TestRestoreReplacesNetplaneDevices(t *testing.T) {
	ctx := context.Background()
	source := openTestStore(t, ownedDir(t))
	if _, err := source.Save(ctx, systemRootActor, networkInput(t)); err != nil {
		t.Fatal(err)
	}
	added := testDevice("added", "0", "third")
	added.Settings["limit"] = json.Number("9007199254740993") // which no float64 holds
	if err := source.SaveNetplaneDevices(ctx, systemRootActor, testDevice("both", "0", "new"), testDevice("same", "0", "kept"), added); err != nil {
		t.Fatal(err)
	}
	docs, err := source.Export(ctx, "", true)
	if err != nil || !strings.Contains(string(docs.Netplane), "third") {
		t.Fatalf("export %v: %s", err, docs.Netplane)
	}
	if plain, err := source.Export(ctx, "", false); err != nil || plain.Netplane != nil {
		t.Fatalf("exported credentials without being asked: %v", err)
	}
	for name, input := range map[string]RestoreDocuments{
		"alone":           {Netplane: docs.Netplane},
		"with everything": {Configuration: docs.Configuration, ConfigurationSecrets: docs.ConfigurationSecrets, Netplane: docs.Netplane},
		"with secrets":    {ConfigurationSecrets: docs.ConfigurationSecrets, Netplane: docs.Netplane},
		"with settings":   {Configuration: docs.Configuration, Netplane: docs.Netplane},
	} {
		t.Run(name, func(t *testing.T) {
			target := openTestStore(t, ownedDir(t))
			if _, err := target.Save(ctx, systemRootActor, networkInput(t)); err != nil {
				t.Fatal(err)
			}
			if err := target.SaveNetplaneDevices(ctx, systemRootActor, testDevice("both", "0", "old"), testDevice("same", "0", "kept"), testDevice("gone", "0", "x")); err != nil {
				t.Fatal(err)
			}
			head, err := target.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			prepare := func(input RestoreDocuments) *PreparedRestore {
				t.Helper()
				prepared, err := target.PrepareRestore(ctx, systemRootActor, head.SavedVersion, input)
				if err != nil {
					t.Fatal(err)
				}
				return prepared
			}
			interrupted := prepare(input)
			journal, version, preview := interrupted.TargetDocuments(), interrupted.TargetVersion(), interrupted.Preview()
			if err := interrupted.Close(); err != nil {
				t.Fatal(err)
			}
			if *preview.NetplaneChanges != (RestoreCounts{Created: 1, Updated: 1, Deleted: 1}) || preview.SecretChanges != (RestoreCounts{}) || name == "alone" && (preview.ConfigurationChanges != (RestoreCounts{}) || preview.ChangeCount != 3 || !preview.Changes[0].OnSave) {
				t.Fatalf("preview %+v", preview)
			}
			raw, err := json.Marshal(journal) // as the journal keeps it
			if err != nil {
				t.Fatal(err)
			}
			var read RestoreDocuments
			if err = json.Unmarshal(raw, &read); err != nil {
				t.Fatal(err)
			}
			portable, err := read.Portable(version)
			if err != nil {
				t.Fatal(err)
			}
			finished := prepare(portable)
			_, err = finished.Publish(ctx)
			if err = errors.Join(err, finished.Close()); err != nil {
				t.Fatal(err)
			}
			if same, err := target.RestoreMatches(ctx, version, read); err != nil || !same {
				t.Fatalf("the restore finished from its journal is another: %v", err)
			}
			got := devicesByID(t, target)
			if len(got) != 3 || got["both"].Secrets["community"] != "new" || got["same"].Secrets["community"] != "kept" || got["added"].Secrets["community"] != "third" || deviceSecrets(t, target) != 3 {
				t.Fatalf("devices %+v", got)
			}
			if got["added"].Settings["limit"] != added.Settings["limit"] {
				t.Fatalf("settings %v", got["added"].Settings)
			}
			if got["same"].Version != "2" || got["both"].Version != version {
				t.Fatalf("versions %s and %s", got["same"].Version, got["both"].Version)
			}
		})
	}
	target := openTestStore(t, ownedDir(t))
	for name, document := range map[string]string{
		"a socket":     strings.Replace(string(docs.Netplane), "192.0.2.20", "unix:///run/andaru/engine.sock", 1),
		"another form": `{"schemaVersion":1,"devices":[],"more":1}`,
	} {
		if _, err := target.PreviewRestore(ctx, RestoreDocuments{Netplane: json.RawMessage(document)}); !IsFault(err, "VALIDATION_FAILED") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := target.PreviewRestore(ctx, RestoreDocuments{Netplane: json.RawMessage(strings.Replace(string(docs.Netplane), `"driver":"snmp"`, `"driver":"`+strings.Repeat("d", 65)+`"`, 1))}); !IsFault(err, "VALIDATION_FAILED") {
		t.Errorf("a driver outside the schema: %v", err)
	}
}
