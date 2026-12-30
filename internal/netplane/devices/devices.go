// SPDX-License-Identifier: AGPL-3.0-or-later

// Package devices is the document that carries the devices Netplane polls out of one installation and into another:
// the netplane.json of a backup, of Andaru or of standalone Netplane alike.
package devices

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/andaru-project/andaru/internal/jsonprofile"
)

// SchemaVersion is the newest form of the document, the one written.
const SchemaVersion = 1

type document struct {
	SchemaVersion int      `json:"schemaVersion"`
	Devices       []Device `json:"devices"`
}

// Device is a device with its credentials in the clear: a document of them is only ever kept encrypted.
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
	Secrets map[string]string `json:"secrets,omitempty"`
}

// Format prints the device without its settings and credentials, for every fmt verb.
func (d Device) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "device %q (%d credentials)", d.ID, len(d.Secrets))
}

// LogValue implements slog.LogValuer the same way.
func (d Device) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(d)) }

// Encode writes the document of devices.
func Encode(devices []Device) (json.RawMessage, error) {
	if devices == nil {
		devices = []Device{}
	}
	return json.Marshal(document{SchemaVersion: SchemaVersion, Devices: devices})
}

// Decode reads a document from outside. Its errors never quote it. Whether a device may be polled is for the caller.
func Decode(raw []byte) ([]Device, error) {
	if !jsonprofile.Valid(raw, false) {
		return nil, errors.New("the devices are not valid JSON")
	}
	var doc document
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil || doc.Devices == nil {
		return nil, errors.New("the devices do not read")
	}
	if doc.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("the devices are in form %d, which this version does not know", doc.SchemaVersion)
	}
	seen := map[string]bool{}
	for _, device := range doc.Devices {
		if device.ID == "" || device.Driver == "" || device.Endpoint == "" || seen[device.ID] {
			return nil, errors.New("a device has no ID, driver or address, or its ID is there twice")
		}
		seen[device.ID] = true
	}
	return doc.Devices, nil
}
