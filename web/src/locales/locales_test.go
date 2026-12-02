package locales

import "testing"

func TestText(t *testing.T) {
	Catalogs()["xx"] = map[string]string{"k": "x {a}"}
	defer delete(Catalogs(), "xx")
	for _, c := range []struct {
		locale, key string
		params      map[string]any
		want        string
	}{
		{"en", "engine.common.notFound", nil, "Resource not found."},
		{"en", "addons.busToReview", map[string]any{"count": 1}, "1 bus permission to review"},
		{"en", "addons.busToReview", map[string]any{"count": 2}, "2 bus permissions to review"},
		{"en", "addons.busToReview", map[string]any{"count": 1.5}, "1.5 bus permissions to review"},
		{"en", "addons.busToReview", map[string]any{"count": int32(1)}, "1 bus permission to review"},
		{"en", "addons.busToReview", map[string]any{"count": uint(1)}, "1 bus permission to review"},
		{"en", "addons.busToReview", map[string]any{"count": -1}, "-1 bus permission to review"},
		{"xx", "k", map[string]any{"a": true}, "x true"},
		{"xx", "engine.common.notFound", nil, "Resource not found."}, // falls back to English
		{"en", "aliases.literal.icmpTypes.one", nil, "{protocol} type"},
		{"en", "no.such.key", nil, "no.such.key"},
		{"xx", "k", map[string]any{"a": map[string]any{"key": "common.notFound", "message": "ignored"}}, "x Resource not found."},
		{"xx", "k", map[string]any{"a": inLocale{}}, "x in xx"},
		{"xx", "k", map[string]any{"a": map[string]any{"key": "no.such.key", "message": "fallback english"}}, "x fallback english"},
		{"xx", "k", map[string]any{"a": map[string]any{"key": "", "message": "fallback english"}}, "x fallback english"},
		{"xx", "k", map[string]any{"a": map[string]any{"key": 7, "message": "fallback english"}}, "x fallback english"},
		{"xx", "k", map[string]any{"a": map[string]any{"key": "no.such.key"}}, "x {a}"},
		{"xx", "k", map[string]any{"a": map[string]any{}}, "x {a}"},
	} {
		if got := Text(c.locale, c.key, c.params); got != c.want {
			t.Errorf("Text(%q, %q, %v) = %q, want %q", c.locale, c.key, c.params, got, c.want)
		}
	}
}

type inLocale struct{}

func (inLocale) In(locale string) string { return "in " + locale }
