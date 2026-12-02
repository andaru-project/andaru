package engine

import (
	"reflect"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
)

// A list item carries its description's and its metrics' titles' texts alone, in each locale that has them.
func TestSummaryTexts(t *testing.T) {
	m := &addon.Manifest{Description: &addon.Text{I18n: "desc"}, I18n: map[string]map[string]string{
		"en": {"desc": "A proxy.", "title": "Sites"},
		"de": {"title": "Seiten"},
	}}
	if got, want := summaryTexts(m, nil), map[string]map[string]string{"en": {"desc": "A proxy."}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("texts = %v, want %v", got, want)
	}
	if got := summaryTexts(&addon.Manifest{}, nil); got != nil {
		t.Fatalf("no description: %v", got)
	}
	metrics := []addonMetricView{{Name: "/", Title: addon.Text{I18n: "title"}}, {Name: "x", Title: addon.Text{Literal: "X"}}}
	want := map[string]map[string]string{"en": {"desc": "A proxy.", "title": "Sites"}, "de": {"title": "Seiten"}}
	if got := summaryTexts(m, metrics); !reflect.DeepEqual(got, want) {
		t.Fatalf("with metrics: %v, want %v", got, want)
	}
}
