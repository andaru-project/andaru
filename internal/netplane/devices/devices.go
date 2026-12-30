// SPDX-License-Identifier: AGPL-3.0-or-later

// Package devices is the document that carries the devices Netplane polls out of one installation and into another:
// the netplane.json of a backup, of Andaru or of standalone Netplane alike.
package devices

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/andaru-project/andaru/internal/jsonprofile"
	"github.com/andaru-project/andaru/internal/secret"
)

// SchemaVersion is the newest form of the document, the one written.
const SchemaVersion = 1

type document struct {
	SchemaVersion int           `json:"schemaVersion"`
	Devices       []plainDevice `json:"devices"`
}

// plainDevice is a device as the document writes it, its credentials in the clear: it is only ever kept encrypted.
type plainDevice struct {
	Device
	Secrets map[string]string `json:"secrets,omitempty"`
}

// Device is a device with its credentials.
type Device struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Driver   string `json:"driver"`
	Endpoint string `json:"endpoint"`
	Enabled  bool   `json:"enabled"`
	// PollInterval is in seconds.
	PollInterval int64          `json:"pollInterval"`
	Settings     map[string]any `json:"settings,omitempty"`
	// Secrets are the credentials, by the name the driver knows them by.
	Secrets map[string]secret.SecretValue `json:"-"`
}

// Encode writes the document of devices.
func Encode(devices []Device) (json.RawMessage, error) {
	doc := document{SchemaVersion: SchemaVersion, Devices: make([]plainDevice, len(devices))}
	for i, device := range devices {
		plain := make(map[string]string, len(device.Secrets))
		for key, v := range device.Secrets {
			plain[key] = string(v)
		}
		doc.Devices[i] = plainDevice{device, plain}
	}
	return json.Marshal(doc)
}

// Decode reads a document from outside. Its errors quote nothing but a device's ID. Whether a device may be polled is for the caller. The
// numbers of the settings are json.Number, as written.
func Decode(raw []byte) ([]Device, error) {
	if !jsonprofile.Valid(raw, false) {
		return nil, errors.New("the devices are not valid JSON")
	}
	var doc document
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if decoder.Decode(&doc) != nil || doc.Devices == nil {
		return nil, errors.New("the devices do not read")
	}
	if doc.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("the devices are in form %d, which this version does not know", doc.SchemaVersion)
	}
	out := make([]Device, len(doc.Devices))
	seen := map[string]bool{}
	for i, plain := range doc.Devices {
		device := plain.Device
		switch {
		case device.ID == "":
			return nil, errors.New("a device has no ID")
		case seen[device.ID]:
			return nil, fmt.Errorf("device %q is there twice", device.ID)
		case device.Driver == "" || device.Endpoint == "":
			return nil, fmt.Errorf("device %q has no driver or no address", device.ID)
		}
		seen[device.ID] = true
		device.Secrets = make(map[string]secret.SecretValue, len(plain.Secrets))
		for key, v := range plain.Secrets {
			device.Secrets[key] = secret.SecretValue(v)
		}
		out[i] = device
	}
	return out, nil
}
