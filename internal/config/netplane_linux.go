package config

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/netplane/devices"
	"github.com/andaru-project/andaru/internal/secret"
)

// SystemActor is who a change the engine makes by itself is saved as.
func SystemActor() authz.Actor { return systemActor }

// NetplaneDevices are the saved head's devices with their credentials.
func (s *Store) NetplaneDevices(ctx context.Context) (saved []NetplaneDevice, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		saved, err = netplaneDevicesOf(&state)
		return err
	})
	return
}

// SaveNetplaneDevices adds the changed devices of version "0" and replaces the others with their credentials, in one
// saved version: all of it is saved or none. A device changed since its Version is refused as PRECONDITION_FAILED.
func (s *Store) SaveNetplaneDevices(ctx context.Context, actor authz.Actor, changed ...NetplaneDevice) error {
	saved, err := s.NetplaneDevices(ctx)
	if err != nil {
		return err
	}
	held := make(map[string]NetplaneDevice, len(saved))
	for _, device := range saved {
		held[device.ID] = device
	}
	changes := Changes{single: len(changed) == 1}
	for _, device := range changed {
		if path, m := device.Check(); m != nil {
			return fault("VALIDATION_FAILED", path, m)
		}
		value, err := device.write(held[device.ID].Secrets)
		if err != nil {
			return err
		}
		op := Operation{Op: OpCreate, Collection: CollectionNetplaneDevices, Value: value}
		if device.Version != "0" {
			op.Op, op.ID = OpReplace, device.ID
			if device.Version != "" {
				op.ExpectedVersion = &device.Version
			}
		}
		changes.Operations = append(changes.Operations, op)
	}
	_, err = s.Save(ctx, actor, changes)
	return err
}

// write is the device as a change writes it. A credential held already has keeps its secret, which the device's version
// guards; any other gets a new one, so a secret's name never comes to mean another value.
func (n NetplaneDevice) write(held map[string]secret.SecretValue) (json.RawMessage, error) {
	value := map[string]any{"id": n.ID, "name": n.Name, "driver": n.Driver, "endpoint": n.Endpoint, "enabled": n.Enabled,
		"pollInterval": int64(n.PollInterval / time.Second)}
	if len(n.Settings) > 0 {
		value["settings"] = n.Settings
	}
	secrets := map[string]any{}
	for key, v := range n.Secrets {
		if old, ok := held[key]; ok && old == v {
			secrets[key] = map[string]any{}
			continue
		}
		name, err := newNetplaneSecretName()
		if err != nil {
			return nil, err
		}
		secrets[key] = map[string]any{"secret": name, "set": string(v), "expectedVersion": "0"}
	}
	if len(secrets) > 0 {
		value["secrets"] = secrets
	}
	return json.Marshal(value)
}

func newNetplaneSecretName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return netplaneSecretPrefix + hex.EncodeToString(b[:]), nil
}

// DeleteNetplaneDevice removes a device with its credentials; a nil expected version is refused, as for any object.
func (s *Store) DeleteNetplaneDevice(ctx context.Context, actor authz.Actor, id string, expected *Version) error {
	_, err := s.Save(ctx, actor, Changes{single: true, Operations: []Operation{{Op: OpDelete, Collection: CollectionNetplaneDevices, ID: id, ExpectedVersion: expected}}})
	return err
}

// IsFault says err is a fault of code.
func IsFault(err error, code string) bool {
	var f *Fault
	return errors.As(err, &f) && f.Code == code
}

// exportNetplane is the document of state's devices, with their credentials.
func exportNetplane(state *savedState) (json.RawMessage, error) {
	out := make([]devices.Device, 0, len(state.Config.Netplane.Devices))
	for _, n := range state.Config.Netplane.Devices {
		device := devices.Device{ID: n.ID, Name: n.Name, Driver: n.Driver, Endpoint: n.Endpoint, Enabled: n.Enabled, PollInterval: n.PollInterval, Secrets: map[string]secret.SecretValue{}}
		var err error
		if device.Settings, err = n.settings(); err != nil {
			return nil, err
		}
		for key, ref := range n.Secrets {
			if _, ok := state.Secrets.Scopes["core"][ref.Secret]; ok && !ref.Unresolved {
				device.Secrets[key] = coreValue(state.Secrets, ref.Secret)
			}
		}
		out = append(out, device)
	}
	return devices.Encode(out)
}

// decodeNetplane reads a document of devices, and refuses the first that may not be saved.
func decodeNetplane(raw []byte) ([]devices.Device, error) {
	out, err := devices.Decode(raw)
	if err != nil {
		return nil, fault("VALIDATION_FAILED", "/netplane", msg.New(netplaneDocumentInvalid))
	}
	for _, d := range out {
		n := NetplaneDevice{ID: d.ID, Name: d.Name, Driver: d.Driver, Endpoint: d.Endpoint, PollInterval: netplaneInterval(d.PollInterval)}
		if _, m := n.Check(); m != nil {
			return nil, fault("VALIDATION_FAILED", "/netplane", msg.New(netplaneDeviceRefused).With(map[string]any{"id": d.ID, "detail": m}))
		}
	}
	return out, nil
}

// restoreNetplane are the devices of a restore as the saved configuration holds them, their credentials put in secrets
// and those of replaced devices taken out. A credential the device already has keeps its secret. A new one is named
// after the saved version, the device and the field, so that a restore finished after a crash names it the same.
func restoreNetplane(current *savedState, restored []devices.Device, secrets *secretDocument, next Version, now time.Time) netplaneSettings {
	core := maps.Clone(secrets.Scopes["core"])
	if core == nil {
		core = map[string]secretEntry{}
	}
	maps.DeleteFunc(core, func(_ string, entry secretEntry) bool { return entry.Kind == netplaneSecretKind })
	secrets.Scopes = maps.Clone(secrets.Scopes)
	secrets.Scopes["core"] = core

	was := current.Secrets.Scopes["core"]
	held := map[[2]string]*secretReference{}
	for _, n := range current.Config.Netplane.Devices {
		for key, ref := range n.Secrets {
			held[[2]string{n.ID, key}] = ref
		}
	}
	var out netplaneSettings
	for _, d := range restored {
		n := netplaneDevice{ID: d.ID, Name: d.Name, Driver: d.Driver, Endpoint: d.Endpoint, Enabled: d.Enabled, PollInterval: d.PollInterval}
		if len(d.Settings) > 0 {
			n.Settings, _ = json.Marshal(d.Settings) // decoded from JSON
		}
		for _, key := range slices.Sorted(maps.Keys(d.Secrets)) {
			value := d.Secrets[key]
			if value == "" { // no credential
				continue
			}
			if n.Secrets == nil {
				n.Secrets = map[string]*secretReference{}
			}
			if old := held[[2]string{d.ID, key}]; old != nil && coreValue(current.Secrets, old.Secret) == value {
				core[old.Secret] = was[old.Secret]
				n.Secrets[key] = &secretReference{Secret: old.Secret}
				continue
			}
			sum := sha256.Sum256([]byte(string(next) + "\x00" + d.ID + "\x00" + key))
			name := netplaneSecretPrefix + hex.EncodeToString(sum[:16])
			core[name] = secretEntry{Kind: netplaneSecretKind, Value: string(value), Version: next, UpdatedAt: now.Format(time.RFC3339Nano)}
			n.Secrets[key] = &secretReference{Secret: name}
		}
		out.Devices = append(out.Devices, n)
	}
	return out
}
