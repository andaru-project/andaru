// SPDX-License-Identifier: AGPL-3.0-or-later
package devices

import (
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

func TestDocumentRoundTrip(t *testing.T) {
	in := []Device{{ID: "sw", Name: "Switch", Driver: "snmp", Endpoint: "192.0.2.1", Enabled: true, PollInterval: 30,
		Settings: map[string]any{"version": "2c"}, Secrets: map[string]string{"community": "s3cret"}}}
	raw, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Decode(raw)
	if err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("%+v %v", out, err)
	}
	if raw, err = Encode(nil); err != nil || string(raw) != `{"schemaVersion":1,"devices":[]}` {
		t.Fatalf("no devices: %s %v", raw, err)
	}
}

func TestDecodeRefuses(t *testing.T) {
	const device = `{"id":"sw","name":"","driver":"snmp","endpoint":"192.0.2.1","enabled":true,"pollInterval":30,"secrets":{"community":"s3cret"}}`
	for name, raw := range map[string]string{
		"nothing":          ``,
		"no list":          `{"schemaVersion":1}`,
		"a newer form":     `{"schemaVersion":2,"devices":[]}`,
		"an unknown field": `{"schemaVersion":1,"devices":[],"more":"s3cret"}`,
		"an ID twice":      `{"schemaVersion":1,"devices":[` + device + `,` + device + `]}`,
		"no driver":        `{"schemaVersion":1,"devices":[` + strings.Replace(device, `"snmp"`, `""`, 1) + `]}`,
		"a wrong type":     `{"schemaVersion":1,"devices":[` + strings.Replace(device, `"s3cret"`, `["s3cret"]`, 1) + `]}`,
	} {
		if out, err := Decode([]byte(raw)); err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %+v %v", name, out, err)
		}
	}
}

func TestDevicePrintsNoCredential(t *testing.T) {
	d := Device{ID: "sw", Secrets: map[string]string{"community": "a-community"}}
	log := &strings.Builder{}
	slog.New(slog.NewJSONHandler(log, nil)).Info("saved", "device", d)
	slog.New(slog.NewTextHandler(log, nil)).Info("saved", "devices", []Device{d})
	for _, text := range []string{log.String(), fmt.Sprintf("%v %+v %#v %s", d, &d, []Device{d}, d)} {
		if strings.Contains(text, "a-community") || !strings.Contains(text, "sw") {
			t.Errorf("printed %s", text)
		}
	}
}
