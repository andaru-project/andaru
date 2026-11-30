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
	"unicode"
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
	if utf8.RuneCountInString(s) > MaxDescriptionRunes {
		return fmt.Sprintf("description exceeds %d characters", MaxDescriptionRunes)
	}
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) {
		return "description must be a single line without control characters"
	}
	return ""
}

// HasChangelog reports whether the add-on ships release notes.
func (m *Manifest) HasChangelog() bool { return m.changelogPath != "" }

// Changelog reads the add-on's release notes, bounded as at catalog load. They are read per request rather
// than held, since they may reach MaxChangelogBytes per add-on.
func (m *Manifest) Changelog() ([]byte, error) {
	return readBoundedFile(m.changelogPath, MaxChangelogBytes)
}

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
		if !e.Type().IsRegular() && !e.IsDir() {
			return fmt.Errorf("%s must be a regular file or directory, not a symlink or device", name)
		}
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
		if !e.Type().IsRegular() {
			return nil, fmt.Errorf("%s/%s must be a regular file", i18nDir, e.Name())
		}
		locale, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !localePattern.MatchString(locale) {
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
		for _, k := range slices.Sorted(maps.Keys(strs)) {
			if v := strs[k]; !i18nKeyPattern.MatchString(k) || strings.TrimSpace(v) == "" {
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
	var texts []*Text
	eachText(reflect.ValueOf(m).Elem(), func(t *Text) {
		if t.I18n != "" {
			used[t.I18n] = true
			texts = append(texts, t)
		}
	})
	if len(used) > 0 && locales[DefaultLocale] == nil {
		return fmt.Errorf("%s/%s.json is required when the manifest uses i18n texts", i18nDir, DefaultLocale)
	}
	for _, locale := range slices.Sorted(maps.Keys(locales)) {
		strs := locales[locale]
		for _, k := range slices.Sorted(maps.Keys(strs)) {
			v := strs[k]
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
	for _, k := range slices.Sorted(maps.Keys(used)) {
		if _, ok := en[k]; !ok {
			return fmt.Errorf("%s/%s.json: missing key %q", i18nDir, DefaultLocale, k)
		}
	}
	for _, t := range texts {
		*t = Text{Literal: en[t.I18n]}
	}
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

// svgElements are the static drawing elements an icon may use. Anything that links, animates, embeds or
// scripts (a, animate, set, image, feImage, script, foreignObject, any non-SVG namespace) is left out.
var svgElements = map[string]bool{
	"svg": true, "g": true, "defs": true, "title": true, "desc": true, "symbol": true, "use": true, "style": true,
	"path": true, "rect": true, "circle": true, "ellipse": true, "line": true, "polyline": true, "polygon": true,
	"text": true, "tspan": true, "linearGradient": true, "radialGradient": true, "stop": true, "pattern": true,
	"clipPath": true, "mask": true, "filter": true, "feBlend": true, "feColorMatrix": true, "feComposite": true,
	"feDropShadow": true, "feFlood": true, "feGaussianBlur": true, "feMerge": true, "feMergeNode": true, "feOffset": true,
}

const (
	svgNS   = "http://www.w3.org/2000/svg"
	xlinkNS = "http://www.w3.org/1999/xlink"
	xmlNS   = "http://www.w3.org/XML/1998/namespace"
)

// checkSVG accepts one <svg> document built only from svgElements, with no references outside the file. The
// UI also shows icons only through <img> and the API serves them under a sandboxing CSP, so this is an early
// error for maintainers and defence in depth, not the only guard.
func checkSVG(raw []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	depth, roots, inStyle := 0, 0, false
	var css strings.Builder // one <style>'s text, checked whole: CDATA and entities can split a token
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if roots == 0 {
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
			if depth == 0 {
				if roots++; roots > 1 || t.Name.Local != "svg" {
					return errors.New("the document must be a single <svg> root element")
				}
			}
			if inStyle {
				return errors.New("<style> may hold only CSS text")
			}
			depth++
			inStyle = t.Name.Local == "style"
			if t.Name.Space != svgNS || !svgElements[t.Name.Local] {
				return fmt.Errorf("element <%s> is not allowed (SVG namespace %s, static drawing elements only)", t.Name.Local, svgNS)
			}
			for _, a := range t.Attr {
				if err := checkSVGAttr(a); err != nil {
					return err
				}
			}
		case xml.EndElement:
			depth--
			if inStyle && hasExternalRef(css.String()) {
				return errors.New("style references something outside the file")
			}
			inStyle = false
			css.Reset()
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				return errors.New("text outside the <svg> root element")
			}
			if inStyle {
				css.Write(t)
			}
		}
	}
}

func checkSVGAttr(a xml.Attr) error {
	switch {
	case a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns",
		a.Name.Space == xmlNS && (a.Name.Local == "space" || a.Name.Local == "lang"):
		return nil
	case a.Name.Space != "" && !(a.Name.Space == xlinkNS && a.Name.Local == "href"):
		return fmt.Errorf("namespaced attribute %s (%s) is not allowed; export the icon as plain SVG", a.Name.Local, a.Name.Space)
	case strings.HasPrefix(strings.ToLower(a.Name.Local), "on"):
		return fmt.Errorf("event attribute %q is not allowed", a.Name.Local)
	case a.Name.Local == "href" && !strings.HasPrefix(strings.TrimSpace(a.Value), "#"):
		return fmt.Errorf("href=%q: only same-file #fragment references are allowed", a.Value)
	case hasExternalRef(a.Value):
		return fmt.Errorf("attribute %q references something outside the file", a.Name.Local)
	}
	return nil
}

// hasExternalRef reports CSS that could reach outside the file: @import, image-set(), a url() that is not a
// same-file #fragment, src(), or a backslash escape that could spell any of those.
func hasExternalRef(s string) bool {
	s = strings.ToLower(s)
	if strings.ContainsAny(s, "\\") || strings.Contains(s, "@import") || strings.Contains(s, "image-set(") || strings.Contains(s, "src(") {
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

// ScriptFileName is a file of an add-on's scripts/ directory, and DataFileName one of its data/ directory.
var (
	ScriptFileName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}\.star$`)
	DataFileName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)
