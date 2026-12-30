// SPDX-License-Identifier: AGPL-3.0-or-later
package devices

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/secret"
)

func TestDocumentRoundTrip(t *testing.T) {
	in := []Device{{ID: "sw", Name: "Switch", Driver: "snmp", Endpoint: "192.0.2.1", Enabled: true, PollInterval: 30,
		// A number no float64 holds.
		Settings: map[string]any{"version": "2c", "limit": json.Number("9007199254740993")}, Secrets: map[string]secret.SecretValue{"community": "s3cret"}}}
	raw, err := Encode(in)
	if err != nil || !strings.Contains(string(raw), `"secrets":{"community":"s3cret"}`) {
		t.Fatalf("%s %v", raw, err)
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
