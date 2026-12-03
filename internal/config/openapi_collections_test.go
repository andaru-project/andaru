package config

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// The engine's API names a changed object's collection from a closed list: it is every collection a change can touch.
func TestOpenAPIListsEveryCollection(t *testing.T) {
	raw, err := os.ReadFile("../engine/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas struct {
				ChangedObject struct {
					Properties struct {
						Collection struct {
							Enum []string `json:"enum"`
						} `json:"collection"`
					} `json:"properties"`
				} `json:"ChangedObject"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	got, want := slices.Sorted(slices.Values(doc.Components.Schemas.ChangedObject.Properties.Collection.Enum)), slices.Sorted(slices.Values(collections))
	if !slices.Equal(got, want) {
		t.Fatalf("ChangedObject collections %q, want %q", got, want)
	}
}
