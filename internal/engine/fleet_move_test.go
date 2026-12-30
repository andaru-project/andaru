// SPDX-License-Identifier: AGPL-3.0-or-later
package engine

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	npdriver "github.com/andaru-project/andaru/internal/netplane/driver"
	npmodel "github.com/andaru-project/andaru/internal/netplane/model"
	"github.com/andaru-project/andaru/internal/secret"
)

// memoryDevices stands for the configuration store, with its versions; TestFleetSavesInTheConfiguration uses the real
// one.
type memoryDevices struct {
	saved   map[string]config.NetplaneDevice
	version int
	err     error
	readErr error
}

func (m *memoryDevices) NetplaneDevices(context.Context) ([]config.NetplaneDevice, error) {
	if m.readErr != nil {
		return nil, m.readErr
	}
	return slices.SortedFunc(maps.Values(m.saved), func(a, b config.NetplaneDevice) int { return strings.Compare(a.ID, b.ID) }), nil
}

func (m *memoryDevices) check(id string, expected config.Version) error {
	have := config.Version("0")
	if d, ok := m.saved[id]; ok {
		have = d.Version
	}
	if have != expected {
		return &config.Fault{Code: "PRECONDITION_FAILED"}
	}
	return m.err
}

func (m *memoryDevices) SaveNetplaneDevices(_ context.Context, _ authz.Actor, devices ...config.NetplaneDevice) error {
	if len(devices) > 100 { // as the store does
		return &config.Fault{Code: "VALIDATION_FAILED"}
	}
	for _, d := range devices {
		if path, refused := d.Check(); refused != nil {
			return &config.Fault{Code: "VALIDATION_FAILED", Details: []config.FieldError{{Path: path, Message: refused.Error()}}}
		}
		if err := m.check(d.ID, d.Version); err != nil {
			return err
		}
	}
	m.version++
	for _, d := range devices {
		if m.saved == nil {
			m.saved = map[string]config.NetplaneDevice{}
		}
		d.Version = config.Version(strconv.Itoa(m.version))
		m.saved[d.ID] = d
	}
	return nil
}

func (m *memoryDevices) DeleteNetplaneDevice(_ context.Context, _ authz.Actor, id string, expected *config.Version) error {
	if expected == nil {
		return &config.Fault{Code: "PRECONDITION_REQUIRED"}
	}
	if _, ok := m.saved[id]; !ok {
		return &config.Fault{Code: "NOT_FOUND"}
	}
	if err := m.check(id, *expected); err != nil {
		return err
	}
	m.version++
	delete(m.saved, id)
	return nil
}

// oldTargetsTable and oldReadings are tables of an older version's netplane.db, which held the devices and what was read
// from them.
const (
	oldTargetsTable = `CREATE TABLE targets (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	driver TEXT NOT NULL,
	endpoint TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	poll_interval_ms INTEGER NOT NULL DEFAULT 15000,
	config_json TEXT NOT NULL,
	updated_at INTEGER NOT NULL
)`
	oldReadings = `
CREATE TABLE target_snapshots (target_id TEXT PRIMARY KEY, collected_at INTEGER NOT NULL, snapshot_json TEXT NOT NULL);
CREATE TABLE diagnostic_runs (id TEXT PRIMARY KEY, result_json TEXT NOT NULL);
INSERT INTO target_snapshots VALUES ('slow', 1, '{"target_id":"slow","devices":[{"id":"seen"}]}');
INSERT INTO diagnostic_runs VALUES ('diag-1', '{}')`
)

func openOldDatabase(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: filepath.Join(dir, "netplane.db")}).EscapedPath()+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// oldInstallation writes what an older version left: targets in netplane.db, and credentials in the encrypted file.
func oldInstallation(t *testing.T, dir string, targets []npdriver.TargetConfig, credentials map[string]map[string]string) {
	t.Helper()
	db := openOldDatabase(t, dir)
	if _, err := db.ExecContext(t.Context(), oldTargetsTable+";"+oldReadings); err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		raw, err := json.Marshal(target)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(t.Context(), `INSERT INTO targets (id, name, driver, endpoint, config_json, updated_at) VALUES (?, ?, ?, ?, ?, 1)`,
			target.ID, target.Name, target.Driver, target.Endpoint, string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(credentials)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	for name, data := range map[string][]byte{"fleet.key": key, "fleet-secrets.enc": aead.Seal(nonce, nonce, plain, nil)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func oldTarget(id string) npdriver.TargetConfig {
	return npdriver.TargetConfig{ID: id, Name: "Old " + id, Driver: "snmp", Endpoint: "192.0.2.7", Enabled: false, PollInterval: 30 * time.Second, Settings: map[string]any{"version": "2c"}}
}

// filesLeft are the files of an older version that are still there.
func filesLeft(t *testing.T, dir string) []string {
	t.Helper()
	var left []string
	for _, pattern := range []string{"fleet*", "netplane.db*"} {
		names, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			t.Fatal(err)
		}
		left = append(left, names...)
	}
	return left
}

// devicesLeft are the IDs of the devices still in the old database.
func devicesLeft(t *testing.T, dir string) []string {
	t.Helper()
	db, targets, err := (&oldTargets{dir: dir}).targets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if db != nil {
		_ = db.Close()
	}
	var ids []string
	for _, target := range targets {
		ids = append(ids, target.ID)
	}
	return ids
}

func openMoved(t *testing.T, dir string, devices fleetDevices, log *strings.Builder) *fleetService {
	t.Helper()
	fleet := openFleetService(t.Context(), dir, "", devices, localHostSource{}, slog.New(slog.NewTextHandler(log, nil)))
	t.Cleanup(fleet.Close)
	return fleet
}

func TestFleetMovesOldDevices(t *testing.T) {
	dir, devices, log := t.TempDir(), &memoryDevices{}, &strings.Builder{}
	slow, fast := oldTarget("slow"), oldTarget("fast")
	slow.PollInterval, fast.PollInterval, slow.Enabled = time.Hour, time.Second, true
	oldInstallation(t, dir, []npdriver.TargetConfig{slow, fast, {ID: fleetLocalTargetID}}, map[string]map[string]string{"slow": {"community": "one", "empty": ""}, "gone": {"community": "x"}})
	fleet := openMoved(t, dir, devices, log)
	got := devices.saved
	if len(got) != 2 || devices.version != 1 || got["slow"].PollInterval != config.NetplaneMaxPollInterval || got["fast"].PollInterval != config.NetplaneMinPollInterval ||
		got["slow"].Settings["version"] != "2c" || len(got["slow"].Secrets) != 1 || got["slow"].Secrets["community"] != "one" || got["slow"].Name != "Old slow" {
		t.Fatalf("moved %+v in %d versions", got, devices.version)
	}
	if !got["slow"].Enabled || got["fast"].Enabled {
		t.Fatalf("turned on or off by the move: %+v", got)
	}
	if fleet.targets["slow"].ResolvedSecrets["community"] != "one" {
		t.Fatal("the moved device is not polled with its credential")
	}
	if len(filesLeft(t, dir)) != 0 || log.Len() != 0 {
		t.Fatalf("left behind: %v %s", filesLeft(t, dir), log)
	}
	// What is read from now on is written to no file.
	if err := fleet.poller.IngestSnapshot(&npdriver.Snapshot{TargetID: "slow", Devices: []npmodel.Device{{ID: "seen"}}}, nil); err != nil {
		t.Fatal(err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 || fleet.store.LoadState().Device("seen") == nil {
		t.Fatalf("files %v, %v, state %+v", files, err, fleet.store.LoadState())
	}
}

// An interruption after the save finds the devices saved, and removes what is left without saving them again.
func TestFleetMoveResumes(t *testing.T) {
	dir, log := t.TempDir(), &strings.Builder{}
	changed := config.NetplaneDevice{ID: "a", Name: "Changed since", Driver: "snmp", Endpoint: "192.0.2.8", PollInterval: time.Minute, Version: "4"}
	devices := &memoryDevices{saved: map[string]config.NetplaneDevice{"a": changed}, version: 4}
	oldInstallation(t, dir, []npdriver.TargetConfig{oldTarget("a")}, map[string]map[string]string{"a": {"community": "one"}})
	fleet := openMoved(t, dir, devices, log)
	if devices.version != 4 || devices.saved["a"].Name != "Changed since" || len(filesLeft(t, dir)) != 0 || fleet.old != nil {
		t.Fatalf("resumed: %+v, files %v", devices.saved, filesLeft(t, dir))
	}
	// Only the key was left.
	if err := os.WriteFile(filepath.Join(dir, "fleet.key"), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (&oldTargets{dir: dir}).move(t.Context(), devices); err != nil || len(filesLeft(t, dir)) != 0 {
		t.Fatalf("the key stays: %v %v", err, filesLeft(t, dir))
	}
}

// The files go one after another once the devices are saved. A stop after any of them loses nothing, and the next start
// removes the rest.
func TestFleetMoveResumesAtEveryFile(t *testing.T) {
	files := []string{"netplane.db", "netplane.db-wal", "netplane.db-shm", "fleet-secrets.enc", "fleet.key"}
	for removed := range len(files) + 1 {
		dir, devices, log := t.TempDir(), &memoryDevices{}, &strings.Builder{}
		saved := oldDevice(oldTarget("a"))
		saved.Secrets = map[string]secret.SecretValue{"community": "one"}
		if err := devices.SaveNetplaneDevices(t.Context(), config.SystemActor(), saved); err != nil {
			t.Fatal(err)
		}
		oldInstallation(t, dir, []npdriver.TargetConfig{oldTarget("a")}, map[string]map[string]string{"a": {"community": "one"}})
		for _, name := range files[1:3] { // gone when the database is closed, but not when the engine is killed
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range files[:removed] {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		fleet := openMoved(t, dir, devices, log)
		if fleet.targets["a"].ResolvedSecrets["community"] != "one" || devices.version != 1 || len(filesLeft(t, dir)) != 0 || log.Len() != 0 {
			t.Errorf("stopped after %d files: follows %+v, version %d, files %v, log %s", removed, fleet.targets, devices.version, filesLeft(t, dir), log)
		}
	}
}

// An engine killed soon after its first device was added has it in the write-ahead log only.
func TestFleetMovesDevicesOfTheWriteAheadLog(t *testing.T) {
	was, dir, devices, log := t.TempDir(), t.TempDir(), &memoryDevices{}, &strings.Builder{}
	db := openOldDatabase(t, was)
	if _, err := db.ExecContext(t.Context(), oldTargetsTable+`;INSERT INTO targets VALUES ('a', '', 'snmp', '192.0.2.7', 1, 15000,
		'{"id":"a","driver":"snmp","endpoint":"192.0.2.7","enabled":true}', 1)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"netplane.db", "netplane.db-wal"} {
		data, err := os.ReadFile(filepath.Join(was, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "netplane.db" && strings.Contains(string(data), "CREATE TABLE") {
			t.Fatal("the table is in the database file already")
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	openMoved(t, dir, devices, log)
	if devices.saved["a"].Endpoint != "192.0.2.7" || len(filesLeft(t, dir)) != 0 || log.Len() != 0 {
		t.Fatalf("saved %+v, files %v, log %s", devices.saved, filesLeft(t, dir), log)
	}
}

// Another program's database at that path, whatever its rows say, is reported and stays.
func TestFleetLeavesAnotherDatabaseAlone(t *testing.T) {
	dir, devices, log := t.TempDir(), &memoryDevices{}, &strings.Builder{}
	db := openOldDatabase(t, dir)
	if _, err := db.ExecContext(t.Context(), `CREATE TABLE notes (text TEXT); INSERT INTO notes VALUES ('CREATE TABLE targets')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	openMoved(t, dir, devices, log)
	if len(filesLeft(t, dir)) != 1 || !strings.Contains(log.String(), "no such table") {
		t.Fatalf("files %v, log %s", filesLeft(t, dir), log)
	}
}

// A device whose old copy could not be deleted, and that was removed since, by the operator or by a restore, does not
// come back.
func TestFleetMoveBringsNoRemovedDeviceBack(t *testing.T) {
	dir, devices, log := t.TempDir(), &memoryDevices{}, &strings.Builder{}
	oldInstallation(t, dir, []npdriver.TargetConfig{oldTarget("a"), oldTarget("b")}, nil)
	db := openOldDatabase(t, dir)
	if _, err := db.ExecContext(t.Context(), `CREATE TRIGGER stuck BEFORE DELETE ON targets BEGIN SELECT RAISE(ABORT, 'stuck'); END`); err != nil {
		t.Fatal(err)
	}
	fleet := openMoved(t, dir, devices, log)
	if left := devicesLeft(t, dir); len(devices.saved) != 2 || len(left) != 2 {
		t.Fatalf("saved %+v, left %+v", devices.saved, left)
	}
	if rec := callFleet(fleet, "DELETE", "/targets/a", "", `"a.1"`); rec.Code != 200 {
		t.Fatalf("remove = %d: %s", rec.Code, rec.Body)
	}
	delete(devices.saved, "b") // as a restore does
	fleet.catchUp(t.Context())
	if len(devices.saved) != 0 {
		t.Fatalf("back again: %+v", devices.saved)
	}
	if _, err := db.ExecContext(t.Context(), `DROP TRIGGER stuck`); err != nil {
		t.Fatal(err)
	}
	fleet.catchUp(t.Context())
	if left := devicesLeft(t, dir); len(devices.saved) != 0 || len(left) != 0 || len(filesLeft(t, dir)) != 0 {
		t.Fatalf("saved %+v, left %+v %v", devices.saved, left, filesLeft(t, dir))
	}
}

func TestFleetMoveIsTriedAgain(t *testing.T) {
	dir, log := filepath.Join(t.TempDir(), "what?#%20"), &strings.Builder{} // characters that mean something in a URI
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	devices := &memoryDevices{err: errors.New("the disk is full")}
	oldInstallation(t, dir, []npdriver.TargetConfig{oldTarget("a")}, map[string]map[string]string{"a": {"community": "TEST_ONLY"}})
	fleet := openMoved(t, dir, devices, log)
	if len(devices.saved) != 0 || len(filesLeft(t, dir)) != 3 || !strings.Contains(log.String(), "the disk is full") || strings.Contains(log.String(), "TEST_ONLY") {
		t.Fatalf("after a failed save: %+v %v %s", devices.saved, filesLeft(t, dir), log)
	}
	devices.err = nil
	fleet.catchUp(t.Context())
	if devices.saved["a"].Secrets["community"] != "TEST_ONLY" || len(filesLeft(t, dir)) != 0 || fleet.targets["a"].Name != "Old a" {
		t.Fatalf("after the next save: %+v %v", devices.saved, filesLeft(t, dir))
	}
}

// A device the configuration refuses holds back no other, and stays with its credentials until it is settled.
func TestFleetMoveKeepsRefusedDevices(t *testing.T) {
	dir, devices, log := t.TempDir(), &memoryDevices{}, &strings.Builder{}
	bad := oldTarget("bad")
	bad.Endpoint = "https://admin:pw@192.0.2.9"
	oldInstallation(t, dir, []npdriver.TargetConfig{oldTarget("a"), bad, oldTarget("c")}, map[string]map[string]string{"bad": {"community": "one"}})
	fleet := openMoved(t, dir, devices, log)
	left := devicesLeft(t, dir)
	if len(devices.saved) != 2 || len(left) != 1 || left[0] != "bad" || len(filesLeft(t, dir)) != 3 || !strings.Contains(log.String(), "bad") || strings.Contains(log.String(), "admin:pw") {
		t.Fatalf("saved %+v, left %+v %v, log %s", devices.saved, left, filesLeft(t, dir), log)
	}
	// Removing it leaves nothing to move.
	if rec := callFleet(fleet, "DELETE", "/targets/bad", "", ""); rec.Code != 200 {
		t.Fatalf("remove = %d: %s", rec.Code, rec.Body)
	}
	fleet.catchUp(t.Context())
	if len(filesLeft(t, dir)) != 0 || fleet.old != nil {
		t.Fatalf("files left: %v", filesLeft(t, dir))
	}
}

func TestFleetMoveWithUnreadableCredentials(t *testing.T) {
	for name, spoil := range map[string]func(string) error{
		"another key": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "fleet.key"), []byte(strings.Repeat("k", 32)), 0o600)
		},
		"no key": func(dir string) error { return os.Remove(filepath.Join(dir, "fleet.key")) },
		"a short file": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "fleet-secrets.enc"), []byte("x"), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, devices, log := t.TempDir(), &memoryDevices{}, &strings.Builder{}
			oldInstallation(t, dir, []npdriver.TargetConfig{oldTarget("a")}, map[string]map[string]string{"a": {"community": "one"}})
			if err := spoil(dir); err != nil {
				t.Fatal(err)
			}
			fleet := openMoved(t, dir, devices, log)
			left := devicesLeft(t, dir)
			want := 3 // the credentials too: the right key may be found
			if name == "no key" {
				want--
			}
			if len(devices.saved) != 0 || len(left) != 1 || len(filesLeft(t, dir)) != want || log.Len() == 0 {
				t.Fatalf("saved %+v, left %+v %v, log %q", devices.saved, left, filesLeft(t, dir), log)
			}
			// Added again, it needs nothing of the file.
			if rec := callFleet(fleet, "POST", "/targets", `{"id":"a","driver":"snmp","endpoint":"192.0.2.7","expected_version":"0","secrets":{"community":"two"}}`, ""); rec.Code != 200 {
				t.Fatalf("add = %d: %s", rec.Code, rec.Body)
			}
			fleet.catchUp(t.Context())
			if len(filesLeft(t, dir)) != 0 || devices.saved["a"].Secrets["community"] != "two" {
				t.Fatalf("files left %v, saved %+v", filesLeft(t, dir), devices.saved)
			}
		})
	}
}

func TestFleetMovesManyDevices(t *testing.T) {
	dir, devices, log := t.TempDir(), &memoryDevices{}, &strings.Builder{}
	var targets []npdriver.TargetConfig
	for i := range 101 { // one more than a save takes
		targets = append(targets, oldTarget(fmt.Sprintf("d%d", i)))
	}
	oldInstallation(t, dir, targets, nil)
	openMoved(t, dir, devices, log)
	if len(devices.saved) != len(targets) || devices.version != len(targets) {
		t.Fatalf("moved %d devices in %d versions", len(devices.saved), devices.version)
	}
}

// A database that cannot be read is reported and left alone, and keeps no saved device from being followed.
func TestFleetStartsWithADamagedOldDatabase(t *testing.T) {
	dir, log := t.TempDir(), &strings.Builder{}
	devices := &memoryDevices{saved: map[string]config.NetplaneDevice{"a": {ID: "a", Driver: "snmp", Endpoint: "192.0.2.7", Version: "1"}}}
	if err := os.WriteFile(filepath.Join(dir, "netplane.db"), []byte(strings.Repeat("damaged ", 1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	fleet := openMoved(t, dir, devices, log)
	if len(fleet.targets) != 1 || len(filesLeft(t, dir)) != 1 || !strings.Contains(log.String(), "netplane.db") {
		t.Fatalf("follows %+v, files %v, log %s", fleet.targets, filesLeft(t, dir), log)
	}
	// Whether it holds the device is not known.
	if rec := callFleet(fleet, "DELETE", "/targets/old", "", ""); rec.Code != 503 || len(filesLeft(t, dir)) != 1 {
		t.Errorf("remove = %d: %s, files %v", rec.Code, rec.Body, filesLeft(t, dir))
	}
}
