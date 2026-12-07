package config

import (
	"bytes"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// A missing required field is named in the error at its object's path, and the object's other fields, which an
// unevaluatedProperties schema refuses only because the branch that declares them failed, are not reported with it.
func TestSchemaErrorsNameAMissingField(t *testing.T) {
	s, err := schemas()
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(`{"segment":"seg_efddc700-f152-4ac3-9ab0-c822983bc851","ranges":[{"first":"192.168.1.100","last":"192.168.1.199"}]}`)))
	if err != nil {
		t.Fatal(err)
	}
	ve, ok := schemaErrors(s.objects["dhcp"].Validate(v)).(validationError)
	if !ok {
		t.Fatal("not a validation error")
	}
	if len(ve) != 1 || ve[0].Path != "" || ve[0].Key != string(schemaFieldsRequired) || ve[0].Params["fields"] != "name" {
		t.Fatalf("details = %+v, want one %s naming name", ve, schemaFieldsRequired)
	}
}

// An unknown field alone is still reported.
func TestSchemaErrorsReportAnUnknownField(t *testing.T) {
	s, err := schemas()
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(`{"name":"LAN","segment":"seg_efddc700-f152-4ac3-9ab0-c822983bc851","ranges":[{"first":"192.168.1.100","last":"192.168.1.199"}],"leases":[]}`)))
	if err != nil {
		t.Fatal(err)
	}
	ve, ok := schemaErrors(s.objects["dhcp"].Validate(v)).(validationError)
	if !ok || len(ve) == 0 {
		t.Fatalf("details = %+v, want the unknown field refused", ve)
	}
}

// An empty object misses fields of more than one branch: one message names them all.
func TestSchemaErrorsJoinMissingFields(t *testing.T) {
	s, err := schemas()
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatal(err)
	}
	ve, ok := schemaErrors(s.objects["dhcp"].Validate(v)).(validationError)
	if !ok || len(ve) != 1 {
		t.Fatalf("details = %+v, want one", ve)
	}
	fields, _ := ve[0].Params["fields"].(string)
	for _, name := range []string{"name", "segment", "ranges"} {
		if !strings.Contains(fields, name) {
			t.Errorf("fields = %q, missing %s", fields, name)
		}
	}
}

// Fields one alternative of a oneOf requires are not named: the other alternatives may forbid them.
func TestSchemaErrorsNameNoAlternativesFields(t *testing.T) {
	s, err := schemas()
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(`{"name":"Alerts","kind":"webhook"}`)))
	if err != nil {
		t.Fatal(err)
	}
	ve, ok := schemaErrors(s.objects["notifications.channels"].Validate(v)).(validationError)
	if !ok || len(ve) == 0 {
		t.Fatalf("details = %+v, want the channel refused", ve)
	}
	for _, d := range ve {
		if fields, _ := d.Params["fields"].(string); strings.Contains(fields, "ntfy") {
			t.Fatalf("details = %+v name another alternative's field", ve)
		}
	}
}
