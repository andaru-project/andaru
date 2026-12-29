package config

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
)

// The engine's API names a changed object's collection from a closed list: every collection a change can touch, in
// each place the contract lists them.
func TestOpenAPIListsEveryCollection(t *testing.T) {
	raw, err := os.ReadFile("../engine/openapi.json")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("no source tree:", err)
	} else if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	want, found := slices.Sorted(slices.Values(collections)), 0
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if c, ok := v["collection"].(map[string]any); ok {
				if enum, ok := c["enum"].([]any); ok {
					found++
					var got []Collection
					for _, e := range enum {
						got = append(got, Collection(e.(string)))
					}
					if slices.Sort(got); !slices.Equal(got, want) {
						t.Errorf("a collection enum lists %q, want %q", got, want)
					}
				}
			}
			for _, x := range v {
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(doc)
	if found < 2 {
		t.Fatalf("found %d collection enums", found)
	}
}
