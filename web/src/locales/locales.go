// Package locales is the presentation layer's catalogs, one JSON file per locale, for the Go code that renders text
// where no web UI does: the English of an engine message for logs and the CLI, and notifications sent by email or
// Telegram. It follows web/src/i18n.ts, which renders the same files in the browser.
package locales

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

//go:embed *.json
var files embed.FS

// Catalogs are the catalogs by locale.
var Catalogs = load()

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

// forms is the keys to try for key in locale: with a whole-number count, the plural form its rules pick, then other.
// shortcut: a fractional count takes other, which is wrong for a few languages (fr 1.5 is one); fix when one needs it.
func forms(key string, params map[string]any, locale string) []string {
	var n int64
	switch c := params["count"].(type) {
	case int:
		n = int64(c)
	case int64:
		n = c
	case uint64:
		n = int64(c)
	case float64:
		if c != float64(int64(c)) {
			return []string{key + ".other", key}
		}
		n = int64(c)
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
// stays as written, and a key missing everywhere renders as itself.
func Text(locale, key string, params map[string]any) string {
	for _, l := range []string{locale, "en"} {
		for _, form := range forms(key, params, l) {
			if text, ok := Catalogs[l][form]; ok {
				return placeholder.ReplaceAllStringFunc(text, func(written string) string {
					if v, ok := params[written[1:len(written)-1]]; ok {
						return fmt.Sprint(v)
					}
					return written
				})
			}
		}
	}
	return key
}
