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

// An add-on's message renders as engineText does: its text in the closest locale it ships, else English, filled from
// its arguments; one missing an argument, or empty, is the key's own text, its English as the {detail}.
func TestTextAddonMessage(t *testing.T) {
	texts := map[string]any{"en": "{name} is down", "pt": "{name} está fora", "zh-Hant": "{name} 停止"}
	add := func(texts any, args any) map[string]any {
		return map[string]any{"detail": "English", "texts": texts, "args": args}
	}
	for _, c := range []struct {
		locale string
		params map[string]any
		want   string
	}{
		{"en", add(texts, map[string]any{"name": "db"}), "db is down"},
		{"pt-BR", add(texts, map[string]any{"name": "db"}), "db está fora"},
		{"PT", add(texts, map[string]string{"name": "db"}), "db está fora"},
		{"zh-Hant-TW", add(texts, map[string]any{"name": "db"}), "db 停止"},
		{"zh-Hans", add(texts, map[string]any{"name": "db"}), "db 停止"}, // same base language
		{"de", add(map[string]string{"en": "{name} is down"}, map[string]string{"name": "db"}), "db is down"},
		{"de", add(map[string]any{"pt": "{name}"}, map[string]any{"name": "db"}), "English"}, // no English: the detail
		{"pt", add(texts, map[string]any{}), "English"},                                      // an argument missing
		{"pt", add(map[string]any{"pt": ""}, map[string]any{}), "English"},                   // empty
		{"pt", add(map[string]any{"pt": 7}, map[string]any{}), "English"},                    // not texts
		{"pt", add(texts, map[string]any{"name": 7}), "English"},                             // not arguments
		{"pt", map[string]any{"detail": "English", "texts": texts}, "English"},               // no arguments
	} {
		if got := Text(c.locale, "engine.common.detail", c.params); got != c.want {
			t.Errorf("Text(%q, %v) = %q, want %q", c.locale, c.params, got, c.want)
		}
	}
}
