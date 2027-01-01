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

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of catalog descriptions.
const (
	manifestDescriptionNotOneLine msg.Key = "addon.manifest.descriptionNotOneLine"
	manifestDescriptionTooLong    msg.Key = "addon.manifest.descriptionTooLong"
)

// Files an add-on's catalog directory may hold next to manifest.json.
const (
	ChangelogFile = "CHANGELOG.md"
	IconFile      = "icon.svg"
	i18nDir       = "i18n"
	scriptsDir    = "scripts"
	dataDir       = "data"
	// DefaultLocale must exist whenever a manifest uses an {"i18n": "key"} text.
	DefaultLocale = "en"

	MaxDescriptionRunes = 200
	MaxChangelogBytes   = 1 << 20
	MaxIconBytes        = 64 << 10
	MaxLocaleBytes      = 256 << 10
	// MaxScriptBytes bounds one file of scripts/ or data/, and MaxScriptFilesBytes all of them: a generation carries
	// them for the add-on's handlers.
	MaxScriptBytes      = 1 << 20
	MaxScriptFilesBytes = 4 << 20
)

var localePattern = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$`)

// checkDescription returns why a catalog description is unusable, nil when it is usable.
func checkDescription(s string) *msg.Error {
	if utf8.RuneCountInString(s) > MaxDescriptionRunes {
		return msg.New(manifestDescriptionTooLong).With(map[string]any{"max": MaxDescriptionRunes})
	}
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) {
		return msg.New(manifestDescriptionNotOneLine)
	}
	return nil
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

// loadAssets validates the files beside manifest.json, checks its i18n texts against them, and records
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
		case name == i18nDir && e.IsDir(), name == scriptsDir && e.IsDir(), name == dataDir && e.IsDir():
		default:
			return fmt.Errorf("unexpected file %q (allowed: manifest.json, %s, %s, %s/, %s/, %s/)", name, ChangelogFile, IconFile, i18nDir, scriptsDir, dataDir)
		}
	}
	if err := loadScripts(dir, m); err != nil {
		return err
	}
	locales, err := loadLocales(filepath.Join(dir, i18nDir))
	if err != nil {
		return err
	}
	return checkTexts(m, locales)
}

// loadScripts reads the files of scripts/ and data/ into m, and checks that the manifest's entry points are among them.
func loadScripts(dir string, m *Manifest) error {
	files := map[string]string{}
	total := 0
	for _, sub := range []struct {
		dir     string
		pattern *regexp.Regexp
		want    string
	}{{scriptsDir, ScriptFileName, "<name>.star"}, {dataDir, DataFileName, "<name>"}} {
		entries, err := os.ReadDir(filepath.Join(dir, sub.dir))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := sub.dir + "/" + e.Name()
			if !e.Type().IsRegular() || !sub.pattern.MatchString(e.Name()) {
				return fmt.Errorf("%s: expected %s/%s, a regular file", p, sub.dir, sub.want)
			}
			raw, err := readBoundedFile(filepath.Join(dir, sub.dir, e.Name()), MaxScriptBytes)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			if !utf8.Valid(raw) {
				return fmt.Errorf("%s: must be UTF-8 text", p)
			}
			if total += len(raw); total > MaxScriptFilesBytes {
				return fmt.Errorf("%s/ and %s/ exceed %d bytes together", scriptsDir, dataDir, MaxScriptFilesBytes)
			}
			files[p] = string(raw)
		}
	}
	if sc := m.Scripts; sc != nil {
		for _, entry := range append([]string{sc.Render, sc.Reload}, slices.Collect(maps.Values(sc.Events))...) {
			if _, ok := files[entry]; entry != "" && !ok {
				return fmt.Errorf("%s: no such script", entry)
			}
		}
	}
	if len(files) > 0 {
		m.scriptFiles = files
	}
	return nil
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

// checkTexts checks every locale against the keys m uses, then keeps the locales on m for the UI, which resolves
// each text in its own language: the engine resolves none. A text written in English, not as a key, is recorded for
// andaru-addon-lint to refuse.
func checkTexts(m *Manifest, locales map[string]map[string]string) error {
	used := map[string]bool{}
	eachText(reflect.ValueOf(m).Elem(), func(t *Text) {
		if t.I18n != "" {
			used[t.I18n] = true
		} else {
			m.literalTexts = append(m.literalTexts, t.Literal)
		}
	})
	if len(used) > 0 && locales[DefaultLocale] == nil {
		return fmt.Errorf("%s/%s.json is required when the manifest uses i18n texts", i18nDir, DefaultLocale)
	}
	en := locales[DefaultLocale]
	for _, locale := range slices.Sorted(maps.Keys(locales)) {
		strs := locales[locale]
		for _, k := range slices.Sorted(maps.Keys(strs)) {
			v := strs[k]
			// The UI fills a script message's translation with the arguments its English names, so it may name no
			// others. The manifest's texts, under messages. too, are filled with nothing: any braces in them are prose.
			for _, p := range placeholder.FindAllStringSubmatch(v, -1) {
				if english, ok := en[k]; strings.HasPrefix(k, MessagesPrefix) && !used[k] && locale != DefaultLocale && ok && !strings.Contains(english, p[0]) {
					return fmt.Errorf("%s/%s.json: %q: %s is not in its English", i18nDir, locale, k, p[0])
				}
			}
			// A script's messages are not the manifest's: they are kept for render to resolve (Manifest.Message).
			if strings.HasPrefix(k, MessagesPrefix) && !used[k] {
				if _, ok := locales[DefaultLocale][k]; !ok {
					return fmt.Errorf("%s/%s.json: key %q is not in %s.json", i18nDir, locale, k, DefaultLocale)
				}
				continue
			}
			if !used[k] {
				return fmt.Errorf("%s/%s.json: key %q is not used by the manifest", i18nDir, locale, k)
			}
			if m.Description != nil && k == m.Description.I18n {
				if d := checkDescription(v); d != nil {
					return fmt.Errorf("%s/%s.json: %q: %s", i18nDir, locale, k, d.Error())
				}
			}
			grant := ""
			switch reason := (Text{I18n: k}); {
			case m.SystemAccess != nil && slices.Contains(m.SystemAccess.Reasons, reason):
				grant = "systemAccess"
			case m.JournalAccess != nil && slices.Contains(m.JournalAccess.Reasons, reason):
				grant = "journalAccess"
			case m.PfBlockerNGAccess != nil && slices.Contains(m.PfBlockerNGAccess.Reasons, reason):
				grant = "pfblockerngAccess"
			}
			if grant != "" && !validReason(v) {
				return fmt.Errorf("%s/%s.json: %q: a %s reason must be 1 to 200 characters with no control characters", i18nDir, locale, k, grant)
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(used)) {
		if _, ok := en[k]; !ok {
			return fmt.Errorf("%s/%s.json: missing key %q", i18nDir, DefaultLocale, k)
		}
	}
	m.I18n = locales
	for k, v := range en {
		if strings.HasPrefix(k, MessagesPrefix) {
			if m.messages == nil {
				m.messages = map[string]string{}
			}
			m.messages[k] = v
		}
	}
	return nil
}

// MessagesPrefix starts the keys of the messages an add-on's scripts return, such as refusals of its settings.
const MessagesPrefix = "messages."

// placeholder is a {name} in a message.
var placeholder = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)

// Message is the add-on's message key in English, each {name} replaced by its argument, for logs and the CLI: the UI
// shows MessageTexts in its own language. A key the add-on's en.json lacks, or a placeholder with no argument, is
// refused: the script is wrong, not the settings.
func (m *Manifest) Message(key string, args map[string]string) (string, error) {
	text, ok := m.messages[key]
	if !ok {
		return "", fmt.Errorf("message %q is not in %s/%s.json", key, i18nDir, DefaultLocale)
	}
	var missing string
	// A placeholder repeated with a long argument could grow the text without end: count before writing.
	size, over := len(text), false
	out := placeholder.ReplaceAllStringFunc(text, func(p string) string {
		name := p[1 : len(p)-1]
		v, ok := args[name]
		if !ok {
			missing = name
		}
		if size += len(v); size > maxMessage {
			over = true
			return ""
		}
		return v
	})
	switch {
	case missing != "":
		return "", fmt.Errorf("message %q has no argument %q", key, missing)
	case over:
		return "", fmt.Errorf("message %q is longer than %d bytes with its arguments", key, maxMessage)
	}
	return out, nil
}

// MessageTexts are the message key's text in each locale the add-on ships, for the UI to fill with its arguments.
func (m *Manifest) MessageTexts(key string) map[string]string {
	texts := map[string]string{}
	for locale, strs := range m.I18n {
		if v, ok := strs[key]; ok {
			texts[locale] = v
		}
	}
	return texts
}

// maxMessage bounds a message with its arguments: a finding is a sentence, not a file.
const maxMessage = 64 << 10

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
