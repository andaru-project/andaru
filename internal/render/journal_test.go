package render

import (
	"slices"
	"testing"
)

// The drop-in comes with a retention setting only: without one the image's 30 days apply.
func TestJournalRetention(t *testing.T) {
	has := func(r Result) bool {
		return slices.ContainsFunc(r.Files, func(f File) bool { return f.Path == JournaldDropIn })
	}
	if has(render(t, fixture(t, "openvpn"))) {
		t.Fatal("a drop-in without a setting")
	}
	r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) { d["logs"] = map[string]any{"retentionDays": 7} }))
	f := metricsFile(t, r, JournaldDropIn)
	if f.Content != "[Journal]\nMaxRetentionSec=7day\n" || f.Mode != "0644" || !slices.Equal(f.Sources, []string{"/logs"}) {
		t.Fatalf("drop-in %+v", f)
	}
}
