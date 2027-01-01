package config

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// A write of the IP settings takes the switch for CrowdSec's log, as the page sends it, and nothing unknown beside it.
func TestPfBlockerNGCrowdSecLogWrite(t *testing.T) {
	set, err := schemas()
	if err != nil {
		t.Fatal(err)
	}
	write := func(more string) error {
		v, err := jsonschema.UnmarshalJSON(strings.NewReader(`{"place":"listsFirst","scheduledUpdates":true,"updateAt":{"weekday":7,"hour":0,"minute":0},"checkText":false,"blockPrivateHosts":true,"reservedFilter":true,"crowdsec":{"enabled":true,"url":"http://c.example:8080","key":{}` + more + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		return set.objects[CollectionPfBlockerNGIPSettings].Validate(v)
	}
	if err := write(""); err != nil {
		t.Fatalf("without the switch: %v", err)
	}
	if err := write(`,"log":true`); err != nil {
		t.Fatalf("with the switch: %v", err)
	}
	if write(`,"log":"yes"`) == nil {
		t.Error("a switch that is no boolean is taken")
	}
	if write(`,"logs":true`) == nil {
		t.Error("an unknown field is taken")
	}
}

func TestZoneOptionalColorSchemaAndCanonical(t *testing.T) {
	set, err := schemas()
	if err != nil {
		t.Fatal(err)
	}
	zoneSchema := set.objects["zones"]

	unmarshal := func(raw []byte) any {
		t.Helper()
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	// Valid zone with optional color passes schema and preserves color.
	valid := []byte(`{"name":"DMZ","description":"Public servers","color":"violet"}`)
	if err := zoneSchema.Validate(unmarshal(valid)); err != nil {
		t.Fatalf("expected valid zone with color, got: %v", err)
	}
	var colored zone
	if err := json.Unmarshal(valid, &colored); err != nil {
		t.Fatal(err)
	}
	if colored.Color != "violet" {
		t.Fatalf("zone color = %q, want violet", colored.Color)
	}

	// Valid zone without color passes schema and omits color on marshal.
	plain := []byte(`{"name":"LAN"}`)
	if err := zoneSchema.Validate(unmarshal(plain)); err != nil {
		t.Fatalf("expected valid zone without color, got: %v", err)
	}
	var z zone
	if err := json.Unmarshal(plain, &z); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(z)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"color"`) {
		t.Fatalf("expected empty color to be omitted, got %s", raw)
	}

	// Unknown color value is rejected by schema.
	invalid := []byte(`{"name":"DMZ","color":"chartreuse"}`)
	if err := zoneSchema.Validate(unmarshal(invalid)); err == nil {
		t.Fatal("expected schema rejection for unsupported zone color")
	}
}
