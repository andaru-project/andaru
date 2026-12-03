package engine

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/render"
)

// The preview serializes render.File as it is, so the contract names each of its fields and every mode a renderer gives.
func TestRenderedFileContract(t *testing.T) {
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Enum []any `json:"enum"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openAPIDocument, &doc); err != nil {
		t.Fatal(err)
	}
	schema := doc.Components.Schemas["RenderedFile"]
	for f := range reflect.TypeFor[render.File]().Fields() {
		if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); f.IsExported() {
			if _, ok := schema.Properties[name]; !ok {
				t.Errorf("RenderedFile lacks %q", name)
			}
		}
	}
	// WireGuard's key files are 0640, readable by systemd-network.
	if !slices.Contains(schema.Properties["mode"].Enum, any("0640")) {
		t.Errorf("modes %v", schema.Properties["mode"].Enum)
	}
}
