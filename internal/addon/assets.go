package addon

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Files an add-on's catalog directory may hold next to manifest.json.
const (
	ChangelogFile = "CHANGELOG.md"
	IconFile      = "icon.svg"
	i18nDir       = "i18n"
	// DefaultLocale must exist whenever a manifest uses an {"i18n": "key"} text.
	DefaultLocale = "en"

	MaxDescriptionRunes = 200
	MaxChangelogBytes   = 1 << 20
	MaxIconBytes        = 64 << 10
	MaxLocaleBytes      = 256 << 10
)

var localePattern = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$`)

// checkDescription returns why a catalog description is unusable, or "".
func checkDescription(s string) string {
	switch {
	case strings.TrimSpace(s) == "":
		return ""
	case utf8.RuneCountInString(s) > MaxDescriptionRunes:
		return fmt.Sprintf("description exceeds %d characters", MaxDescriptionRunes)
	case strings.ContainsAny(s, "\r\n"):
		return "description must be a single line"
	}
	return ""
}

// ChangelogPath returns the add-on's release notes file, or "" when it ships none.
func (m *Manifest) ChangelogPath() string { return m.changelogPath }

// Icon returns the add-on's validated SVG icon, or nil when it ships none.
func (m *Manifest) Icon() []byte { return m.icon }

// loadAssets validates the files beside manifest.json, resolves i18n texts to DefaultLocale, and records
// the changelog and icon on m.
func loadAssets(dir string, m *Manifest) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		switch {
		case name == "manifest.json" && e.Type().IsRegular():
		case name == ChangelogFile && e.Type().IsRegular():
			raw, err := readBoundedFile(filepath.Join(dir, name), MaxChangelogBytes)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if !utf8.Valid(raw) || len(bytes.TrimSpace(raw)) == 0 {
				return fmt.Errorf("%s: must be non-empty UTF-8 Markdown", name)
			}
			m.changelogPath = filepath.Join(dir, name)
		case name == IconFile && e.Type().IsRegular():
			raw, err := readBoundedFile(filepath.Join(dir, name), MaxIconBytes)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if err := checkSVG(raw); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			m.icon = raw
		case name == i18nDir && e.IsDir():
		default:
			return fmt.Errorf("unexpected file %q (allowed: manifest.json, %s, %s, %s/)", name, ChangelogFile, IconFile, i18nDir)
		}
	}
	locales, err := loadLocales(filepath.Join(dir, i18nDir))
	if err != nil {
		return err
	}
	return resolveTexts(m, locales)
}

func loadLocales(dir string) (map[string]map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	locales := map[string]map[string]string{}
	for _, e := range entries {
		locale, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !e.Type().IsRegular() || !localePattern.MatchString(locale) {
			return nil, fmt.Errorf("%s/%s: expected <locale>.json with a BCP 47 locale such as en or pt-BR", i18nDir, e.Name())
		}
		raw, err := readBoundedFile(filepath.Join(dir, e.Name()), MaxLocaleBytes)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", i18nDir, e.Name(), err)
		}
		var strs map[string]string
		if err := checkStrictJSON(raw); err != nil {
			return nil, fmt.Errorf("%s/%s: %w", i18nDir, e.Name(), err)
		}
		if err := json.Unmarshal(raw, &strs); err != nil {
			return nil, fmt.Errorf("%s/%s: must be an object of key to string: %w", i18nDir, e.Name(), err)
		}
		for k, v := range strs {
			if !i18nKeyPattern.MatchString(k) || strings.TrimSpace(v) == "" {
				return nil, fmt.Errorf("%s/%s: key %q needs a valid name and a non-empty string", i18nDir, e.Name(), k)
			}
		}
		locales[locale] = strs
	}
	return locales, nil
}

// resolveTexts checks every locale against the keys m uses and replaces each i18n text with its
// DefaultLocale string.
// shortcut: the UI has no locale selection yet, so other locales are validated but not served; serve them
// once the UI sends Accept-Language.
func resolveTexts(m *Manifest, locales map[string]map[string]string) error {
	used := map[string]bool{}
	eachText(reflect.ValueOf(m).Elem(), func(t *Text) {
		if t.I18n != "" {
			used[t.I18n] = true
		}
	})
	if len(used) > 0 && locales[DefaultLocale] == nil {
		return fmt.Errorf("%s/%s.json is required when the manifest uses i18n texts", i18nDir, DefaultLocale)
	}
	for _, locale := range slices.Sorted(maps.Keys(locales)) {
		strs := locales[locale]
		for k, v := range strs {
			if !used[k] {
				return fmt.Errorf("%s/%s.json: key %q is not used by the manifest", i18nDir, locale, k)
			}
			if m.Description != nil && k == m.Description.I18n {
				if msg := checkDescription(v); msg != "" {
					return fmt.Errorf("%s/%s.json: %q: %s", i18nDir, locale, k, msg)
				}
			}
		}
	}
	en := locales[DefaultLocale]
	for k := range used {
		if _, ok := en[k]; !ok {
			return fmt.Errorf("%s/%s.json: missing key %q", i18nDir, DefaultLocale, k)
		}
	}
	eachText(reflect.ValueOf(m).Elem(), func(t *Text) {
		if t.I18n != "" {
			*t = Text{Literal: en[t.I18n]}
		}
	})
	return nil
}

// eachText calls fn on every Text reachable from v, which must be addressable.
func eachText(v reflect.Value, fn func(*Text)) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			eachText(v.Elem(), fn)
		}
	case reflect.Struct:
		if t, ok := v.Addr().Interface().(*Text); ok {
			fn(t)
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				eachText(v.Field(i), fn)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			eachText(v.Index(i), fn)
		}
	}
}

// checkSVG rejects icons that could run script or load anything outside the file. The UI also shows icons
// only through <img> and the API serves them under a CSP of default-src 'none', so this is defence in depth
// and an early error for add-on maintainers.
func checkSVG(raw []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	root := true
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if root {
				return errors.New("empty SVG")
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid SVG: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return errors.New("DOCTYPE and other directives are not allowed")
		case xml.ProcInst:
			if t.Target != "xml" {
				return fmt.Errorf("processing instruction %q is not allowed", t.Target)
			}
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if root && name != "svg" {
				return errors.New("root element must be <svg>")
			}
			root = false
			if name == "script" || name == "foreignobject" {
				return fmt.Errorf("<%s> is not allowed", t.Name.Local)
			}
			for _, a := range t.Attr {
				attr := strings.ToLower(a.Name.Local)
				if strings.HasPrefix(attr, "on") {
					return fmt.Errorf("event attribute %q is not allowed", a.Name.Local)
				}
				if attr == "href" && !strings.HasPrefix(strings.TrimSpace(a.Value), "#") {
					return fmt.Errorf("%s=%q: only same-file #fragment references are allowed", a.Name.Local, a.Value)
				}
				if hasExternalURL(a.Value) {
					return fmt.Errorf("attribute %q references an external url()", a.Name.Local)
				}
			}
		case xml.CharData:
			if hasExternalURL(string(t)) {
				return errors.New("style references an external url()")
			}
		}
	}
}

// hasExternalURL reports a CSS url() or @import that does not point at a same-file #fragment.
func hasExternalURL(s string) bool {
	s = strings.ToLower(s)
	if strings.Contains(s, "@import") {
		return true
	}
	for rest := s; ; {
		_, after, ok := strings.Cut(rest, "url(")
		if !ok {
			return false
		}
		after = strings.TrimLeft(after, " \t\n\"'")
		if !strings.HasPrefix(after, "#") {
			return true
		}
		rest = after
	}
}
