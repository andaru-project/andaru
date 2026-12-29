package config

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/secret"
)

// SystemActor is who a change the engine makes by itself is saved as.
func SystemActor() authz.Actor { return systemActor }

// NetplaneDevices are the saved head's devices with their credentials.
func (s *Store) NetplaneDevices(ctx context.Context) (devices []NetplaneDevice, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		devices, err = netplaneDevicesOf(&state)
		return err
	})
	return
}

// SaveNetplaneDevices adds the devices of version "0" and replaces the others with their credentials, in one saved
// version: all of it is saved or none. A device changed since its Version is refused as PRECONDITION_FAILED.
func (s *Store) SaveNetplaneDevices(ctx context.Context, actor authz.Actor, devices ...NetplaneDevice) error {
	saved, err := s.NetplaneDevices(ctx)
	if err != nil {
		return err
	}
	held := make(map[string]NetplaneDevice, len(saved))
	for _, device := range saved {
		held[device.ID] = device
	}
	changes := Changes{single: len(devices) == 1}
	for _, device := range devices {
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
		"pollInterval": int64(n.PollInterval.Round(time.Second) / time.Second)}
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
	return "netplane_" + hex.EncodeToString(b[:]), nil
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
