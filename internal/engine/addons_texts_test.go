package engine

import (
	"reflect"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
)

// A list item carries its description's text alone, in each locale that has it.
func TestDescriptionTexts(t *testing.T) {
	m := &addon.Manifest{Description: &addon.Text{I18n: "desc"}, I18n: map[string]map[string]string{
		"en": {"desc": "A proxy.", "title": "Sites"},
		"de": {"title": "Seiten"},
	}}
	if got, want := descriptionTexts(m), map[string]map[string]string{"en": {"desc": "A proxy."}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("texts = %v, want %v", got, want)
	}
	if got := descriptionTexts(&addon.Manifest{}); got != nil {
		t.Fatalf("no description: %v", got)
	}
}
