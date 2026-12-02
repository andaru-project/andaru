// Package locales is the presentation layer's catalogs, one JSON file per locale, for the Go code that renders text
// where no web UI does: the English of an engine message for logs and the CLI, and notifications sent by email or
// Telegram. It follows web/src/i18n.ts, which renders the same files in the browser.
package locales

import (
	"embed"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

//go:embed *.json
var files embed.FS

// Catalogs are the catalogs by locale, read once, on first use.
var Catalogs = sync.OnceValue(load)

func load() map[string]map[string]string {
	entries, err := files.ReadDir(".")
	if err != nil {
		panic(err)
	}
	out := map[string]map[string]string{}
	for _, e := range entries {
		raw, err := files.ReadFile(e.Name())
		if err != nil {
			panic(err)
		}
		var c map[string]string
		if err := json.Unmarshal(raw, &c); err != nil {
			panic(fmt.Sprintf("locales/%s: %v", e.Name(), err))
		}
		out[strings.TrimSuffix(e.Name(), ".json")] = c
	}
	return out
}

var placeholder = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)

var formNames = map[plural.Form]string{plural.Zero: "zero", plural.One: "one", plural.Two: "two", plural.Few: "few", plural.Many: "many"}

// forms is the keys to try for key in locale: with a numeric count, the plural form its rules pick, then other.
// shortcut: a fractional count takes other, which is wrong for a few languages (fr 1.5 is one); fix when one needs it.
func forms(key string, params map[string]any, locale string) []string {
	var n int64
	switch c := reflect.ValueOf(params["count"]); {
	case c.CanInt():
		n = c.Int()
	case c.CanUint():
		n = int64(c.Uint())
	case c.CanFloat():
		if f := c.Float(); f != float64(int64(f)) {
			return []string{key + ".other", key}
		}
		n = int64(c.Float())
	default:
		return []string{key}
	}
	if n < 0 {
		n = -n
	}
	out := []string{key + ".other", key}
	if form, ok := formNames[plural.Cardinal.MatchPlural(language.Make(locale), int(n), 0, 0, 0, 0)]; ok {
		out = append([]string{key + "." + form}, out...)
	}
	return out
}

// Text is key in locale, else in English, its {name} placeholders filled from params; a placeholder without a value
// stays as written, and a key missing everywhere renders as itself. A param that is an engine message, as a value
// with In(locale) or as its JSON ({key, params}), is its text in locale; JSON with a key the catalog lacks is its message.
// An add-on's message, params with its texts by locale and its arguments, is its text in the closest locale it ships,
// else English, filled from the arguments; one that names an argument it lacks, or is empty, is key's own text, as
// engineText does in the web UI.
func Text(locale, key string, params map[string]any) string {
	texts, ok := strs(params["texts"])
	args, ok2 := strs(params["args"])
	if ok && ok2 {
		text, ok := texts[closest(locale, texts)]
		if !ok {
			text, ok = texts["en"]
		}
		missing := false
		filled := placeholder.ReplaceAllStringFunc(text, func(written string) string {
			v, has := args[written[1:len(written)-1]]
			missing = missing || !has
			return v
		})
		if ok && !missing && filled != "" {
			return filled
		}
	}
	for _, l := range []string{locale, "en"} {
		for _, form := range forms(key, params, l) {
			if text, ok := Catalogs()[l][form]; ok {
				return placeholder.ReplaceAllStringFunc(text, func(written string) string {
					switch v := params[written[1:len(written)-1]].(type) {
					case nil:
					case interface{ In(string) string }:
						return v.In(locale)
					case map[string]any:
						// A message decoded from JSON: its key's text when the catalog knows it, else the English it came with.
						p, _ := v["params"].(map[string]any)
						if k, ok := v["key"].(string); ok && k != "" && Known("engine."+k, p) {
							return Text(locale, "engine."+k, p)
						}
						if m, ok := v["message"].(string); ok && m != "" {
							return m
						}
					default:
						return fmt.Sprint(v)
					}
					return written
				})
			}
		}
	}
	return key
}

// Known reports whether the English catalog has key, in the form its params pick.
func Known(key string, params map[string]any) bool {
	for _, form := range forms(key, params, "en") {
		if _, ok := Catalogs()["en"][form]; ok {
			return true
		}
	}
	return false
}

// strs is v as a map of strings, as Go builds it or JSON decodes it; false for anything else.
func strs(v any) (map[string]string, bool) {
	switch v := v.(type) {
	case map[string]string:
		return v, true
	case map[string]any:
		out := make(map[string]string, len(v))
		for k, s := range v {
			text, ok := s.(string)
			if !ok {
				return nil, false
			}
			out[k] = text
		}
		return out, true
	}
	return nil, false
}

// closest is the locale of available closest to locale, as the web UI's pickLocale finds it: the same tag, else the
// tag less its last subtags, else one of the same base language; "" when none is.
func closest(locale string, available map[string]string) string {
	sorted := slices.Sorted(maps.Keys(available))
	exact := func(tag string) string {
		if i := slices.IndexFunc(sorted, func(l string) bool { return strings.EqualFold(l, tag) }); i >= 0 {
			return sorted[i]
		}
		return ""
	}
	for tag := locale; tag != ""; {
		if l := exact(tag); l != "" {
			return l
		}
		i := strings.LastIndex(tag, "-")
		if i < 0 {
			break
		}
		tag = tag[:i]
	}
	base := func(tag string) string { b, _, _ := strings.Cut(strings.ToLower(tag), "-"); return b }
	for _, l := range sorted {
		if base(l) == base(locale) {
			return l
		}
	}
	return ""
}
