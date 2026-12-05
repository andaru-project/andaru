package addon

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// listsManifest is an HAProxy-shaped manifest: tabbed pages, two list levels, references, conditional fields, a
// JSON file binding, certificates inside a list, and a rootless runtime.
const listsManifest = `{
  "manifestVersion": 1, "description": "Test add-on.", "id": "org.andaru.haproxy", "slug": "haproxy", "name": "HAProxy", "version": "1.0.0",
  "application": { "name": "HAProxy", "version": "3.2.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [{ "name": "view", "title": "View" }],
  "runtime": { "image": "ghcr.io/example/haproxy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "3.2", "network": "host" },
  "pages": [
    { "name": "frontends", "title": "Frontends", "properties": ["frontends"] },
    { "name": "backends", "title": "Backends", "description": "Server pools.", "properties": ["backends"] }
  ],
  "properties": [
    { "name": "backends", "type": "object-list", "title": "Backends", "key": "name", "columns": ["name", "mode"], "maxItems": 8,
      "binding": { "type": "file", "name": "backends", "format": "json" },
      "items": [
        { "name": "name", "type": "string", "required": true, "pattern": "^[a-z][a-z0-9-]{0,31}$", "title": "Name" },
        { "name": "mode", "type": "enum", "minItems": 1, "maxItems": 1, "default": ["http"], "title": "Mode",
          "options": [{ "value": "http", "title": "HTTP", "group": "Layer 7" }, { "value": "tcp", "title": "TCP", "group": { "i18n": "group.l4" }, "deprecated": { "note": "Old.", "replacement": "Use http." } }] },
        { "name": "httpCheck", "type": "boolean", "default": true, "title": "HTTP check", "visibleWhen": { "property": "mode", "in": ["http"] } },
        { "name": "servers", "type": "object-list", "key": "name", "columns": ["name", "port"], "title": "Servers", "minItems": 1,
          "items": [
            { "name": "name", "type": "string", "required": true, "title": "Name" },
            { "name": "port", "type": "integer", "minimum": 1, "maximum": 65535, "default": 80, "title": "Port" },
            { "name": "tls", "type": "boolean", "default": false, "title": "TLS" },
            { "name": "sni", "type": "string", "required": true, "title": "SNI", "visibleWhen": { "property": "tls", "in": ["true"] } }
          ] }
      ] },
    { "name": "frontends", "type": "object-list", "title": "Frontends", "key": "name", "columns": ["name"],
      "binding": { "type": "file", "name": "frontends", "format": "json" },
      "items": [
        { "name": "name", "type": "string", "required": true, "title": "Name" },
        { "name": "backend", "type": "reference", "list": "/backends", "required": true, "title": "Backend" },
        { "name": "certificate", "type": "certificate-reference", "title": "Certificate" },
        { "name": "type", "type": "enum", "minItems": 1, "maxItems": 1, "default": ["http"], "title": "Type",
          "options": [{ "value": "http", "title": "HTTP" }, { "value": "https", "title": "HTTPS" }] },
        { "name": "shared", "type": "boolean", "default": false, "title": "Shared" },
        { "name": "hsts", "type": "boolean", "title": "HSTS", "visibleWhen": [{ "property": "type", "in": ["https"] }, { "property": "shared", "in": ["false"] }] },
        { "name": "extra", "type": "text", "maxLength": 200, "title": "Extra lines", "advanced": true }
      ] },
    { "name": "defaultBackend", "type": "reference", "list": "/backends", "title": "Default backend" },
    { "name": "logLevel", "type": "string", "title": "Log level", "deprecated": {} },
    { "name": "httpBackend", "type": "reference", "list": "/backends", "where": { "property": "mode", "in": ["http"] }, "title": "HTTP backend" },
    { "name": "globalExtra", "type": "text", "title": "Global lines" }
  ]
}`

func mustParseLists(t *testing.T) *Manifest {
	t.Helper()
	m, err := ParseManifest([]byte(listsManifest))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	return m
}

func TestListsManifestParses(t *testing.T) {
	m := mustParseLists(t)
	if len(m.Pages) != 2 || m.Pages[1].Description == nil || m.Pages[1].Properties[0] != "backends" {
		t.Fatalf("pages = %+v", m.Pages)
	}
	b := m.Properties[0]
	if b.Key != "name" || len(b.Items) != 4 || b.Items[3].Type != "object-list" || b.Items[2].VisibleWhen.All[0].Property != "mode" {
		t.Fatalf("backends = %+v", b)
	}
	if g := b.Items[1].Options[1].Group; g == nil || g.I18n != "group.l4" {
		t.Fatalf("option group = %+v", g)
	}
	// The API view serves the manifest as parsed: pages and the new property fields round-trip unchanged.
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"pages":[{"name":"frontends"`, `"items":[`, `"key":"name"`, `"columns":["name","mode"]`,
		`"list":"/backends"`, `"visibleWhen":{"property":"mode","in":["http"]}`, `"group":"Layer 7"`, `"group":{"i18n":"group.l4"}`, `"format":"json"`,
		`"visibleWhen":[{"property":"type","in":["https"]},{"property":"shared","in":["false"]}]`, `"where":{"property":"mode","in":["http"]}`,
		`"deprecated":{"note":"Old.","replacement":"Use http."}`, `"deprecated":{}`, `"advanced":true`, `"type":"text"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("marshalled manifest lacks %s", want)
		}
	}
}

func TestListsManifestRejections(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"duplicate page name", `"name": "backends", "title": "Backends", "description"`, `"name": "frontends", "title": "Backends", "description"`, "/pages/1/name"},
		{"invalid page name", `"name": "backends", "title": "Backends", "description"`, `"name": "back ends", "title": "Backends", "description"`, "/pages/1/name"},
		{"page names an unknown property", `"properties": ["backends"] }`, `"properties": ["servers"] }`, "/pages/1/properties/0"},
		{"property on two pages", `"properties": ["backends"] }`, `"properties": ["frontends"] }`, "/pages/1/properties/0"},
		{"page without title", `{ "name": "frontends", "title": "Frontends",`, `{ "name": "frontends",`, "/pages/0/title"},
		{"unknown page field", `"properties": ["frontends"] }`, `"properties": ["frontends"], "icon": "x" }`, "/pages/0/icon"},
		{"unknown item field", `"title": "Port" }`, `"title": "Port", "bogus": 1 }`, "/properties/0/items/3/items/1/bogus"},
		{"unknown visibleWhen field", `"in": ["http"] }`, `"in": ["http"], "not": true }`, "/properties/0/items/2/visibleWhen/not"},
		{"empty items", `"columns": ["name"],
      "binding": { "type": "file", "name": "frontends", "format": "json" },
      "items": [`, `"columns": ["name"],
      "binding": { "type": "file", "name": "frontends", "format": "json" },
      "items": [], "x": [`, "/properties/1/x"},
		{"key names no item", `"key": "name", "columns": ["name", "mode"]`, `"key": "id", "columns": ["name", "mode"]`, "/properties/0/key"},
		{"key names an optional item", `{ "name": "name", "type": "string", "required": true, "title": "Name" },
            { "name": "port"`, `{ "name": "name", "type": "string", "title": "Name" },
            { "name": "port"`, "/properties/0/items/3/key"},
		{"key with a default", `{ "name": "name", "type": "string", "required": true, "pattern"`, `{ "name": "name", "type": "string", "required": true, "default": "web", "pattern"`, "/properties/0/key"},
		{"key names a non-string item", `"key": "name", "columns": ["name", "port"]`, `"key": "port", "columns": ["name", "port"]`, "/properties/0/items/3/key"},
		{"column names no item", `"columns": ["name", "mode"]`, `"columns": ["name", "weight"]`, "/properties/0/columns/1"},
		{"duplicate item name", `{ "name": "tls", "type": "boolean"`, `{ "name": "port", "type": "boolean"`, "/properties/0/items/3/items/2/name"},
		{"three list levels", `{ "name": "tls", "type": "boolean", "default": false, "title": "TLS" }`, `{ "name": "tls", "type": "object-list", "key": "k", "title": "TLS", "items": [{ "name": "k", "type": "string", "required": true, "title": "K" }] }`, "/properties/0/items/3/items/2/type"},
		{"item binding", `"default": 80, "title": "Port" }`, `"default": 80, "title": "Port", "binding": { "type": "environment", "name": "PORT" } }`, "/properties/0/items/3/items/1/binding"},
		{"list default", `"title": "Servers", "minItems": 1,`, `"title": "Servers", "minItems": 1, "default": [],`, "/properties/0/items/3/default"},
		{"secret item default", `{ "name": "certificate", "type": "certificate-reference", "title": "Certificate" }`, `{ "name": "certificate", "type": "secret-reference", "default": {}, "title": "Certificate" }`, "/properties/1/items/2/default"},
		{"secret item binding", `{ "name": "certificate", "type": "certificate-reference", "title": "Certificate" }`, `{ "name": "certificate", "type": "secret-reference", "binding": { "type": "file", "name": "x" }, "title": "Certificate" }`, "/properties/1/items/2/binding"},
		{"certificate item format", `{ "name": "certificate", "type": "certificate-reference", "title": "Certificate" }`, `{ "name": "certificate", "type": "certificate-reference", "format": "ca", "title": "Certificate" }`, "/properties/1/items/2/format"},
		{"bad cardinality", `"title": "Servers", "minItems": 1,`, `"title": "Servers", "minItems": 3, "maxItems": 2,`, "/properties/0/items/3/minItems"},
		{"reference to no list", `"list": "/backends", "title": "Default backend"`, `"list": "/servers", "title": "Default backend"`, "/properties/2/list"},
		{"reference to a non-list", `"list": "/backends", "title": "Default backend"`, `"list": "/logLevel", "title": "Default backend"`, "/properties/2/list"},
		{"reference not a pointer", `"list": "/backends", "title": "Default backend"`, `"list": "backends", "title": "Default backend"`, "/properties/2/list"},
		{"reference default", `"list": "/backends", "title": "Default backend"`, `"list": "/backends", "default": "web", "title": "Default backend"`, "/properties/2/default"},
		{"list on a non-reference", `"name": "logLevel", "type": "string",`, `"name": "logLevel", "type": "string", "list": "/backends",`, "/properties/3/list"},
		{"items on a non-list", `"name": "logLevel", "type": "string",`, `"name": "logLevel", "type": "string", "key": "x",`, "/properties/3"},
		{"visibleWhen names no sibling", `"visibleWhen": { "property": "mode", "in": ["http"] }`, `"visibleWhen": { "property": "port", "in": ["http"] }`, "/properties/0/items/2/visibleWhen/property"},
		{"visibleWhen names a string", `"visibleWhen": { "property": "mode", "in": ["http"] }`, `"visibleWhen": { "property": "name", "in": ["http"] }`, "/properties/0/items/2/visibleWhen/property"},
		{"visibleWhen value not an option", `"in": ["http"]`, `"in": ["udp"]`, "/properties/0/items/2/visibleWhen/in/0"},
		{"visibleWhen boolean value", `"in": ["true"]`, `"in": ["yes"]`, "/properties/0/items/3/items/3/visibleWhen/in/0"},
		{"visibleWhen empty in", `"in": ["http"]`, `"in": []`, "/properties/0/items/2/visibleWhen/in"},
		{"visibleWhen chain", `{ "name": "tls", "type": "boolean", "default": false, "title": "TLS" }`, `{ "name": "tls", "type": "boolean", "default": false, "title": "TLS", "visibleWhen": { "property": "tls", "in": ["true"] } }`, "/properties/0/items/3/items/2/visibleWhen/property"},
		{"json format on a scalar", `"name": "logLevel", "type": "string", "title": "Log level"`, `"name": "logLevel", "type": "string", "title": "Log level", "binding": { "type": "file", "name": "log", "format": "json" }`, "/properties/3/binding/type"},
		{"list file without json", `"name": "frontends", "format": "json"`, `"name": "frontends", "format": "raw"`, "/properties/1/binding/format"},
		{"list file name shared with list", `"name": "frontends", "format": "json"`, `"name": "backends", "format": "json"`, "/properties/1/binding/name"},
		{"list file with env", `"name": "frontends", "format": "json"`, `"name": "frontends", "format": "json", "env": "FRONTENDS"`, "/properties/1/binding"},
		{"list environment binding", `"binding": { "type": "file", "name": "frontends", "format": "json" }`, `"binding": { "type": "environment", "name": "FRONTENDS" }`, "/properties/1/binding/type"},
		{"empty option group", `"group": "Layer 7"`, `"group": ""`, "must not be empty"},
		{"where names no enum item", `"where": { "property": "mode"`, `"where": { "property": "name"`, "/properties/4/where/property"},
		{"where value not an option", `"where": { "property": "mode", "in": ["http"] }`, `"where": { "property": "mode", "in": ["udp"] }`, "/properties/4/where/in/0"},
		{"where empty in", `"where": { "property": "mode", "in": ["http"] }`, `"where": { "property": "mode", "in": [] }`, "/properties/4/where/in"},
		{"where on a non-reference", `"title": "Log level", "deprecated": {} }`, `"title": "Log level", "deprecated": {}, "where": { "property": "mode", "in": ["http"] } }`, "/properties/3/where"},
		{"unknown where field", `"in": ["http"] }, "title": "HTTP backend"`, `"in": ["http"], "x": 1 }, "title": "HTTP backend"`, "/properties/4/where/x"},
		{"visibleWhen list names a string", `{ "property": "shared", "in": ["false"] }]`, `{ "property": "name", "in": ["false"] }]`, "/properties/1/items/5/visibleWhen/1/property"},
		{"visibleWhen list value", `{ "property": "shared", "in": ["false"] }]`, `{ "property": "shared", "in": ["no"] }]`, "/properties/1/items/5/visibleWhen/1/in/0"},
		{"visibleWhen empty list", `"visibleWhen": [{ "property": "type", "in": ["https"] }, { "property": "shared", "in": ["false"] }]`, `"visibleWhen": []`, "/properties/1/items/5/visibleWhen"},
		{"unknown visibleWhen list field", `[{ "property": "type", "in": ["https"] },`, `[{ "property": "type", "in": ["https"], "y": 1 },`, "/properties/1/items/5/visibleWhen/0/y"},
		{"key is conditional", `{ "name": "name", "type": "string", "required": true, "title": "Name" },
        { "name": "backend"`, `{ "name": "name", "type": "string", "required": true, "title": "Name", "visibleWhen": { "property": "shared", "in": ["true"] } },
        { "name": "backend"`, "/properties/1/key"},
		{"unknown deprecated field", `"deprecated": {} }`, `"deprecated": { "since": "1" } }`, "/properties/3/deprecated/since"},
		{"empty deprecated note", `"deprecated": {} }`, `"deprecated": { "note": "" } }`, "must not be empty"},
		{"unknown option deprecated field", `"replacement": "Use http." }`, `"replacement": "Use http.", "x": 1 }`, "/properties/0/items/1/options/1/deprecated/x"},
		{"advanced not boolean", `"advanced": true`, `"advanced": "yes"`, "advanced"},
		{"top-level text environment binding", `"title": "Global lines" }`, `"title": "Global lines", "binding": { "type": "environment", "name": "GLOBAL" } }`, "/properties/5/binding"},
		{"top-level text raw file binding", `"title": "Global lines" }`, `"title": "Global lines", "binding": { "type": "file", "name": "global", "format": "raw" } }`, "/properties/5/binding"},
		{"top-level text file name shared", `"title": "Global lines" }`, `"title": "Global lines", "binding": { "type": "file", "name": "backends", "format": "json" } }`, "/properties/5/binding/name"},
		{"text pattern", `"title": "Global lines" }`, `"title": "Global lines", "pattern": "^a" }`, "/properties/5"},
		{"rootless capability", `"network": "host" },`, `"network": "host", "capabilities": ["NET_BIND_SERVICE"] },`, "/runtime/capabilities: only an add-on with systemAccess"},
		{"unprivileged extra capability", `"network": "host" },`, `"network": "host", "capabilities": ["NET_BIND_SERVICE", "NET_ADMIN"] }, "systemAccess": { "reasons": ["Test."] },`, "/runtime/capabilities/1"},
		{"unprivileged duplicate capability", `"network": "host" },`, `"network": "host", "capabilities": ["NET_BIND_SERVICE", "NET_BIND_SERVICE"] }, "systemAccess": { "reasons": ["Test."] },`, "/runtime/capabilities/1"},
		{"unknown sync", `"title": "Backends", "key": "name"`, `"title": "Backends", "sync": "everywhere", "key": "name"`, "/properties/0/sync"},
		{"empty sync", `"title": "Backends", "key": "name"`, `"title": "Backends", "sync": "", "key": "name"`, "/properties/0/sync"},
		{"sync on an item", `"title": "Extra lines", "advanced": true`, `"title": "Extra lines", "advanced": true, "sync": "shared"`, "/properties/1/items/6/sync"},
		{"network-interface stays NET_ADMIN and NET_RAW", `"network": "host" },`, `"network": "host", "profile": "network-interface", "capabilities": ["NET_BIND_SERVICE"] }, "systemAccess": { "reasons": ["Test."] },`, "/runtime/capabilities/0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(listsManifest, tc.old, tc.new, 1)
			if raw == listsManifest {
				t.Fatal("mutation did not apply")
			}
			_, err := ParseManifest([]byte(raw))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want path %s", err, tc.want)
			}
		})
	}
}

// A property's sync is parsed and served; the lint warns about the top-level properties that declare none.
func TestPropertySync(t *testing.T) {
	raw := strings.Replace(listsManifest, `"title": "Backends", "key": "name"`, `"title": "Backends", "sync": "shared", "key": "name"`, 1)
	raw = strings.Replace(raw, `"title": "Frontends", "key": "name"`, `"title": "Frontends", "sync": "node", "key": "name"`, 1)
	m, err := ParseManifest([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.Properties[0].Sync != "shared" || m.Properties[1].Sync != "node" {
		t.Fatalf("sync = %q, %q", m.Properties[0].Sync, m.Properties[1].Sync)
	}
	if got := m.UndeclaredSync(); slices.Contains(got, "backends") || slices.Contains(got, "frontends") || !slices.Contains(got, "defaultBackend") {
		t.Fatalf("undeclared = %q", got)
	}
}

// A long visibleWhen.in is fine: an enum generated from HAProxy's sample fetches has hundreds of options.
func TestVisibleWhenLongIn(t *testing.T) {
	var opts, in []string
	for i := range 300 {
		v := "fetch" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + strings.Repeat("y", i/26)
		opts = append(opts, `{ "value": "`+v+`", "title": "T", "group": "G" }`)
		in = append(in, `"`+v+`"`)
	}
	raw := strings.Replace(listsManifest, `"options": [{ "value": "http", "title": "HTTP", "group": "Layer 7" }, { "value": "tcp", "title": "TCP", "group": { "i18n": "group.l4" }, "deprecated": { "note": "Old.", "replacement": "Use http." } }]`, `"options": [`+strings.Join(opts, ",")+`]`, 1)
	raw = strings.Replace(raw, `"in": ["http"]`, `"in": [`+strings.Join(in, ",")+`]`, 1)
	raw = strings.Replace(raw, `"default": ["http"]`, `"default": [`+in[0]+`]`, 1)
	raw = strings.Replace(raw, `"where": { "property": "mode", "in": ["http"] }`, `"where": { "property": "mode", "in": [`+strings.Join(in, ",")+`] }`, 1)
	if _, err := ParseManifest([]byte(raw)); err != nil {
		t.Fatal(err)
	}
}

const testCert = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"

func TestValidateSettingsLists(t *testing.T) {
	m := mustParseLists(t)
	good := func() map[string]any {
		return map[string]any{
			"backends": []any{
				map[string]any{"name": "web", "servers": []any{map[string]any{"name": "a"}, map[string]any{"name": "b", "tls": true, "sni": "b.example"}}},
				map[string]any{"name": "db", "mode": []any{"tcp"}, "httpCheck": false, "servers": []any{map[string]any{"name": "a", "port": 5432}}},
			},
			"frontends":      []any{map[string]any{"name": "www", "backend": "web", "certificate": testCert}},
			"defaultBackend": "db",
		}
	}
	certs := map[string]bool{testCert: true}
	out, errs := ValidateSettings(m, good(), nil, certs)
	if len(errs) != 0 {
		t.Fatalf("errors: %+v", errs)
	}
	want := []any{
		// Defaults materialize inside rows, at both levels.
		map[string]any{"name": "web", "mode": []any{"http"}, "httpCheck": true, "servers": []any{
			map[string]any{"name": "a", "port": 80, "tls": false},
			map[string]any{"name": "b", "port": 80, "tls": true, "sni": "b.example"},
		}},
		// A hidden property present in the input is dropped silently.
		map[string]any{"name": "db", "mode": []any{"tcp"}, "servers": []any{map[string]any{"name": "a", "port": 5432, "tls": false}}},
	}
	if got := out["backends"]; !reflect.DeepEqual(normalizeInts(got), normalizeInts(want)) {
		t.Fatalf("backends = %#v", got)
	}

	cases := []struct {
		name   string
		mutate func(s map[string]any)
		path   string
		msg    string
	}{
		{"row not an object", func(s map[string]any) { s["backends"].([]any)[1] = "db" }, "/backends/1", "expected object"},
		{"list not an array", func(s map[string]any) { s["frontends"] = "www" }, "/frontends", "expected array"},
		{"unknown row field", func(s map[string]any) { row(s, "backends", 0)["weight"] = 1 }, "/backends/0/weight", "unknown setting"},
		{"null row field", func(s map[string]any) { row(s, "backends", 0)["mode"] = nil }, "/backends/0/mode", "null"},
		{"duplicate key", func(s map[string]any) { row(s, "backends", 1)["name"] = "web" }, "/backends/1/name", "duplicate"},
		{"duplicate nested key", func(s map[string]any) { srv(s, 0, 1)["name"] = "a" }, "/backends/0/servers/1/name", "duplicate"},
		{"missing key", func(s map[string]any) { delete(row(s, "backends", 0), "name") }, "/backends/0/name", "required"},
		{"empty nested key", func(s map[string]any) { srv(s, 0, 0)["name"] = "" }, "/backends/0/servers/0/name", "empty"},
		{"nested value", func(s map[string]any) { srv(s, 1, 0)["port"] = 70000 }, "/backends/1/servers/0/port", "<= 65535"},
		{"nested pattern", func(s map[string]any) { row(s, "backends", 0)["name"] = "Web" }, "/backends/0/name", "pattern"},
		{"visible required", func(s map[string]any) { delete(srv(s, 0, 1), "sni") }, "/backends/0/servers/1/sni", "required"},
		{"too few nested rows", func(s map[string]any) { row(s, "backends", 0)["servers"] = []any{} }, "/backends/0/servers", "at least 1"},
		{"too many rows", func(s map[string]any) {
			var rows []any
			for i := range 9 {
				rows = append(rows, map[string]any{"name": "b" + string(rune('a'+i)), "servers": []any{map[string]any{"name": "a"}}})
			}
			s["backends"] = rows
			s["frontends"] = []any{}
			delete(s, "defaultBackend")
		}, "/backends", "at most 8"},
		{"dangling reference", func(s map[string]any) { row(s, "frontends", 0)["backend"] = "api" }, "/frontends/0/backend", `unknown "api"`},
		{"dangling top-level reference", func(s map[string]any) { s["defaultBackend"] = "api" }, "/defaultBackend", `unknown "api"`},
		{"renamed referenced row", func(s map[string]any) { row(s, "backends", 0)["name"] = "www" }, "/frontends/0/backend", `unknown "web"`},
		{"reference not a string", func(s map[string]any) { s["defaultBackend"] = 1 }, "/defaultBackend", "expected"},
		{"unknown list certificate", func(s map[string]any) {
			row(s, "frontends", 0)["certificate"] = "crt_00000000-0000-4000-8000-000000000000"
		}, "/frontends/0/certificate", "unknown certificate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := good()
			tc.mutate(s)
			_, errs := ValidateSettings(m, s, nil, certs)
			for _, fe := range errs {
				if fe.Path == tc.path && strings.Contains(fe.Message, tc.msg) {
					return
				}
			}
			t.Fatalf("errors %+v, want %s: %s", errs, tc.path, tc.msg)
		})
	}

	// A hidden required property is not required, and a hidden invalid one is not validated.
	s := good()
	srv(s, 0, 1)["tls"] = false
	srv(s, 0, 1)["sni"] = 42
	if out, errs := ValidateSettings(m, s, nil, certs); len(errs) != 0 {
		t.Fatalf("hidden property validated: %+v", errs)
	} else if _, kept := out["backends"].([]any)[0].(map[string]any)["servers"].([]any)[1].(map[string]any)["sni"]; kept {
		t.Fatal("hidden property kept")
	}
	// The input is not changed by defaults or by dropping hidden values.
	s = good()
	ValidateSettings(m, s, nil, certs)
	if !reflect.DeepEqual(s, good()) {
		t.Fatalf("input changed: %#v", s)
	}
}

func row(s map[string]any, list string, i int) map[string]any {
	return s[list].([]any)[i].(map[string]any)
}
func srv(s map[string]any, b, i int) map[string]any {
	return row(s, "backends", b)["servers"].([]any)[i].(map[string]any)
}

// normalizeInts makes defaults (float64 from the manifest's JSON) and literal ints compare equal.
func normalizeInts(v any) any {
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeInts(item)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, item := range x {
			out[k] = normalizeInts(item)
		}
		return out
	case int:
		return float64(x)
	}
	return v
}

func TestValidateSettingsWhereConditionsAndText(t *testing.T) {
	m := mustParseLists(t)
	base := func() map[string]any {
		return map[string]any{
			"backends": []any{
				map[string]any{"name": "web", "servers": []any{map[string]any{"name": "a"}}},
				map[string]any{"name": "db", "mode": []any{"tcp"}, "servers": []any{map[string]any{"name": "a"}}},
			},
			"frontends": []any{map[string]any{"name": "www", "backend": "db", "type": []any{"https"}, "hsts": true, "extra": "option forwardfor\nhttp-request deny if { path /x }"}},
		}
	}
	// where: only rows whose enum field has one of the values may be referenced.
	s := base()
	s["httpBackend"] = "web"
	if _, errs := ValidateSettings(m, s, nil, nil); len(errs) != 0 {
		t.Fatalf("errors: %+v", errs)
	}
	s["httpBackend"] = "db"
	if _, errs := ValidateSettings(m, s, nil, nil); len(errs) != 1 || errs[0].Path != "/httpBackend" {
		t.Fatalf("reference outside where: %+v", errs)
	}

	// visibleWhen as a list: every condition must hold.
	hsts := func(s map[string]any) (any, bool) {
		out, errs := ValidateSettings(m, s, nil, nil)
		if len(errs) != 0 {
			t.Fatalf("errors: %+v", errs)
		}
		v, ok := out["frontends"].([]any)[0].(map[string]any)["hsts"]
		return v, ok
	}
	if v, ok := hsts(base()); !ok || v != true {
		t.Fatalf("hsts = %v %v, want shown", v, ok)
	}
	s = base()
	row(s, "frontends", 0)["shared"] = true
	if _, ok := hsts(s); ok {
		t.Fatal("hsts kept with shared=true")
	}
	s = base()
	delete(row(s, "frontends", 0), "type") // the default, http
	if _, ok := hsts(s); ok {
		t.Fatal("hsts kept with type=http")
	}

	// text: newlines allowed, NUL and overlong values refused; string keeps refusing newlines.
	s = base()
	s["globalExtra"] = "a\nb\r\n"
	if _, errs := ValidateSettings(m, s, nil, nil); len(errs) != 0 {
		t.Fatalf("text with newlines: %+v", errs)
	}
	for _, tc := range []struct {
		mutate func(map[string]any)
		path   string
	}{
		{func(s map[string]any) { s["globalExtra"] = "a\x00b" }, "/globalExtra"},
		{func(s map[string]any) { row(s, "frontends", 0)["extra"] = strings.Repeat("x", 201) }, "/frontends/0/extra"},
		{func(s map[string]any) { row(s, "frontends", 0)["extra"] = 1 }, "/frontends/0/extra"},
		{func(s map[string]any) { s["logLevel"] = "info\nx" }, "/logLevel"},
	} {
		s := base()
		tc.mutate(s)
		if _, errs := ValidateSettings(m, s, nil, nil); len(errs) != 1 || errs[0].Path != tc.path {
			t.Errorf("errors %+v, want one at %s", errs, tc.path)
		}
	}
}

func TestDeprecations(t *testing.T) {
	m := mustParseLists(t)
	s := map[string]any{
		"backends": []any{
			map[string]any{"name": "web", "mode": []any{"http"}},
			map[string]any{"name": "db", "mode": []any{"tcp"}},
		},
		"logLevel": "info",
	}
	got, _ := json.Marshal(Deprecations(m, s))
	want := `[{"path":"/backends/1/mode/0","note":"Old.","replacement":"Use http."},{"path":"/logLevel"}]`
	if string(got) != want {
		t.Fatalf("deprecations = %s, want %s", got, want)
	}
	if d := Deprecations(m, nil); len(d) != 0 {
		t.Fatalf("no settings: %+v", d)
	}
}

// A boolean a condition names, unset and without a default, is false: the UI shows it unchecked.
func TestConditionOnUnsetBoolean(t *testing.T) {
	raw := strings.Replace(listsManifest, `{ "name": "tls", "type": "boolean", "default": false, "title": "TLS" }`, `{ "name": "tls", "type": "boolean", "title": "TLS" }`, 1)
	raw = strings.Replace(raw, `"visibleWhen": { "property": "tls", "in": ["true"] }`, `"visibleWhen": { "property": "tls", "in": ["false"] }`, 1)
	m, err := ParseManifest([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	_, errs := ValidateSettings(m, map[string]any{"backends": []any{map[string]any{"name": "web", "servers": []any{map[string]any{"name": "a"}}}}}, nil, nil)
	if len(errs) != 1 || errs[0].Path != "/backends/0/servers/0/sni" {
		t.Fatalf("errors %+v, want sni required", errs)
	}
}
