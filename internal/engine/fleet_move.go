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
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/andaru-project/andaru/internal/config"
	npdriver "github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/secret"
)

// oldTargets are the devices as older versions kept them: the list in Netplane's own database, which also held
// what it had read from them, and the credentials encrypted in fleet-secrets.enc with the key beside it, fleet.key.
type oldTargets struct {
	dir string
	// settled are the IDs the saved configuration has, or had since the engine started. Their old copies are only
	// deleted, so that a device removed after its move does not come back when deleting its copy had failed.
	settled map[string]bool
}

// settleOld is what to do about a device that cannot be moved. The web form gives each device it adds a new ID, so
// adding it again there does not replace the old one.
const settleOld = "add it again, and drop the old one with DELETE /api/v1/fleet/targets/<id>"

func (o *oldTargets) secretsFile() string { return filepath.Join(o.dir, "fleet-secrets.enc") }
func (o *oldTargets) keyFile() string     { return filepath.Join(o.dir, "fleet.key") }
func (o *oldTargets) databaseFile() string {
	return filepath.Join(o.dir, "netplane.db")
}

// targets reads the devices from the old database, which the caller closes; nil when there is none.
func (o *oldTargets) targets(ctx context.Context) (*sql.DB, []npdriver.TargetConfig, error) {
	if _, err := os.Stat(o.databaseFile()); errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	db, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: o.databaseFile()}).EscapedPath()+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, nil, err
	}
	targets, err := readTargets(ctx, db)
	if err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("read the devices in %s: %w", o.databaseFile(), err)
	}
	return db, targets, nil
}

func readTargets(ctx context.Context, db *sql.DB) ([]npdriver.TargetConfig, error) {
	rows, err := db.QueryContext(ctx, `SELECT config_json FROM targets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []npdriver.TargetConfig
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var target npdriver.TargetConfig
		if err := json.Unmarshal(raw, &target); err != nil {
			return nil, err
		}
		out = append(out, target)
	}
	return out, rows.Err()
}

func deleteTarget(ctx context.Context, db *sql.DB, id string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM targets WHERE id = ?`, id)
	return err
}

// move puts the devices in the saved configuration with their credentials, and then removes them and the files, with
// all that older versions kept of what they read from the devices. Every step can be repeated, so the next call
// finishes an interrupted one. done says nothing is left. A device the configuration already has was moved, or saved
// again since. One it refuses stays, with the files, and is in err.
func (o *oldTargets) move(ctx context.Context, devices fleetDevices) (done bool, err error) {
	db, targets, err := o.targets(ctx)
	if err != nil {
		return false, err
	}
	if db != nil {
		defer func() { _ = db.Close() }()
	}
	saved, err := devices.NetplaneDevices(ctx)
	if err != nil {
		return false, err
	}
	if o.settled == nil {
		o.settled = map[string]bool{fleetLocalTargetID: true}
	}
	for _, device := range saved {
		o.settled[device.ID] = true
	}
	var pending []config.NetplaneDevice
	for _, t := range targets {
		if !o.settled[t.ID] {
			pending = append(pending, oldDevice(t))
		}
	}
	var refused []error
	if len(pending) > 0 {
		// Without its credentials a device would look moved and not work: with a file that does not read, none is.
		credentials, err := o.credentials()
		if err != nil {
			ids := make([]string, len(pending))
			for i, device := range pending {
				ids[i] = device.ID
			}
			return false, fmt.Errorf("devices %q: %w; %s", ids, err, settleOld)
		}
		for i := range pending {
			pending[i].Secrets = map[string]secret.SecretValue{}
			for key, v := range credentials[pending[i].ID] {
				if v.SecretValue != "" {
					pending[i].Secrets[key] = v.SecretValue
				}
			}
		}
		var moved []config.NetplaneDevice
		moved, refused, err = saveOld(ctx, devices, pending)
		for _, device := range moved {
			o.settled[device.ID] = true
		}
		if err != nil {
			return false, err
		}
	}
	for _, t := range targets {
		if o.settled[t.ID] {
			if err := deleteTarget(ctx, db, t.ID); err != nil {
				return false, err
			}
		}
	}
	if len(refused) > 0 {
		return false, errors.Join(refused...)
	}
	if db != nil {
		if err := db.Close(); err != nil {
			return false, err
		}
	}
	// The key last: without it, a file left by an interruption here could not be read.
	database := o.databaseFile()
	for _, path := range []string{database, database + "-wal", database + "-shm", o.secretsFile(), o.keyFile()} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return true, nil
}

// oldDevice is a target of an older version as a new device, its interval in the whole seconds and limits set since.
func oldDevice(t npdriver.TargetConfig) config.NetplaneDevice {
	return config.NetplaneDevice{ID: t.ID, Name: t.Name, Driver: t.Driver, Endpoint: t.Endpoint, Enabled: t.Enabled, Settings: t.Settings, Version: "0",
		PollInterval: min(max(t.PollInterval.Round(time.Second), config.NetplaneMinPollInterval), config.NetplaneMaxPollInterval)}
}

// saveOld saves devices, in one version if it can. If not, it saves each by itself, so that one that is refused holds back
// no other, and more than fit in one version are moved. It returns those saved, and why each other was refused.
func saveOld(ctx context.Context, store fleetDevices, devices []config.NetplaneDevice) (moved []config.NetplaneDevice, refused []error, err error) {
	err = store.SaveNetplaneDevices(ctx, config.SystemActor(), devices...)
	if err == nil {
		return devices, nil, nil
	}
	if !refusedDevice(err) {
		return nil, nil, err
	}
	for _, device := range devices {
		err := store.SaveNetplaneDevices(ctx, config.SystemActor(), device)
		switch {
		case err == nil:
			moved = append(moved, device)
		case refusedDevice(err):
			refused = append(refused, fmt.Errorf("device %q: %s; %s", device.ID, faultText(err), settleOld))
		default:
			return moved, refused, err
		}
	}
	return moved, refused, nil
}

// refusedDevice says a save was refused for what it holds, so other devices can still be saved.
func refusedDevice(err error) bool {
	return config.IsFault(err, "VALIDATION_FAILED") || config.IsFault(err, "INVALID_REQUEST")
}

// faultText says what a refused save's first detail says.
func faultText(err error) string {
	var f *config.Fault
	if errors.As(err, &f) && len(f.Details) > 0 {
		return f.Details[0].Path + ": " + f.Details[0].Message
	}
	return err.Error()
}

// credentials reads the old file; no file holds none.
func (o *oldTargets) credentials() (map[string]map[string]requestSecret, error) {
	raw, err := os.ReadFile(o.secretsFile())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the old credentials: %w", err)
	}
	key, err := os.ReadFile(o.keyFile())
	if err != nil {
		return nil, fmt.Errorf("read the key of the old credentials: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("the key of the old credentials: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < aead.NonceSize() {
		return nil, errors.New("the old credentials are cut short")
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt the old credentials: %w", err)
	}
	var out map[string]map[string]requestSecret
	if json.Unmarshal(plain, &out) != nil { // its error could quote them
		return nil, errors.New("the old credentials do not read")
	}
	return out, nil
}

// drop removes one device that was not moved; false when there is none of that ID.
func (o *oldTargets) drop(ctx context.Context, id string) (bool, error) {
	if o == nil {
		return false, nil
	}
	db, targets, err := o.targets(ctx)
	if db == nil {
		return false, err
	}
	defer func() { _ = db.Close() }()
	for _, t := range targets {
		if t.ID == id {
			return true, deleteTarget(ctx, db, id)
		}
	}
	return false, nil
}
