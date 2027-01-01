package config

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Each text that the schema lets a client write is trimmed, wherever it is in its object, unless textAsTyped names it; and each name
// there is a field of the schema, with a reason.
func TestWrittenTextsTrimmed(t *testing.T) {
	set, err := schemas()
	if err != nil {
		t.Fatal(err)
	}
	for collection, object := range set.objects {
		fields := map[string]bool{} // by path, whether it is a text
		schemaFields(object, "", fields, nil)
		asTyped := textAsTyped[collection]
		for path, reason := range asTyped {
			if _, ok := fields[path]; !ok || reason == "" {
				t.Errorf("%s: %s is no field, or has no reason", collection, path)
			}
		}
		for path, text := range fields {
			if !text {
				continue
			}
			want := " a  b\n"
			if asTyped[path] == "" {
				want = "a  b"
			}
			steps := strings.Split(path, "/")[1:]
			value := any(" a  b\n")
			for _, step := range slices.Backward(steps) {
				if step == "#" {
					value = []any{"first ", value}
				} else {
					value = map[string]any{step: value}
				}
			}
			trimWritten(collection, value.(map[string]any))
			for _, step := range steps {
				if step == "#" {
					value = value.([]any)[1]
				} else {
					value = value.(map[string]any)[step]
				}
			}
			if value != want {
				t.Errorf("%s%s: %q, want %q", collection, path, value, want)
			}
		}
	}
}

// schemaFields puts the fields that s allows in fields, by their paths below path.
func schemaFields(s *jsonschema.Schema, path string, fields map[string]bool, within []*jsonschema.Schema) {
	if s == nil || slices.Contains(within, s) {
		return
	}
	within = append(slices.Clone(within), s)
	if path != "" {
		fields[path] = fields[path] || s.Types != nil && slices.Contains(s.Types.ToStrings(), "string")
	}
	for _, same := range slices.Concat([]*jsonschema.Schema{s.Ref, s.If, s.Then, s.Else}, s.AllOf, s.AnyOf, s.OneOf) {
		schemaFields(same, path, fields, within)
	}
	for name, field := range s.Properties {
		schemaFields(field, path+"/"+name, fields, within)
	}
	for field := range maps.Values(s.PatternProperties) {
		schemaFields(field, path+"/any", fields, within)
	}
	if field, ok := s.AdditionalProperties.(*jsonschema.Schema); ok {
		schemaFields(field, path+"/any", fields, within)
	}
	schemaFields(s.Items2020, path+"/#", fields, within)
}

// A name that differs from another by white space alone is that name, and a space before an address is no fault. What was saved
// before loads and can be saved beside, also with both names.
func TestWrittenTextTrimmedBeforeChecks(t *testing.T) {
	s := seededState(t)
	create := func(name string) string {
		return `{"operations":[{"op":"create","collection":"zones","value":{"name":"` + name + `","description":"  "}}]}`
	}
	mustRun(t, &s, create(" OFFICE"))
	i := slices.IndexFunc(s.Config.Zones, func(z zone) bool { return z.Name == "OFFICE" })
	if i < 0 || s.Config.Zones[i].Description != "" {
		t.Fatalf("%+v", s.Config.Zones)
	}
	if _, err := run(t, &s, create(`OFFICE\t`)); !strings.Contains(faultText(err), "/value/name") {
		t.Fatalf("the same name: %s", faultText(err))
	}
	// A secret of blanks alone is an empty one, which none may be.
	if _, err := run(t, &s, `{"operations":[{"op":"create","collection":"links","value":{"name":"wan","kind":"pppoe","enabled":true,"parent":"lnk_x","username":"u","password":{"secret":"BLANK","set":"  ","expectedVersion":"0"}}}]}`); !strings.Contains(faultText(err), "/value/password") {
		t.Fatalf("a secret of blanks: %s", faultText(err))
	}
	mustRun(t, &s, `{"operations":[{"op":"create","collection":"aliases.addresses","value":{"name":"host","kind":"host","address":" 192.0.2.7 "}}]}`)

	// The limit of a length counts after it, in the check of the batch's shape too.
	mustRun(t, &s, create(strings.Repeat(" ", 100)+strings.Repeat("N", 100)))

	mustRun(t, &s, create("OTHER"))
	j := slices.IndexFunc(s.Config.Zones, func(z zone) bool { return z.Name == "OTHER" })
	s.Config.Zones[j].Name = "OFFICE "
	raw, err := canonical(s.Config)
	if err != nil {
		t.Fatal(err)
	}
	read, err := decodeDeclaration(raw)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := canonical(read); err != nil || string(again) != string(raw) {
		t.Fatalf("it reads back differently: %v", err)
	}
	mustRun(t, &s, create("THIRD"))
}
