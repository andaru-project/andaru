package addon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDescriptionRules(t *testing.T) {
	for name, tc := range map[string]struct{ old, new, want string }{
		"missing":   {`"description": "Test add-on.",`, ``, "description is required"},
		"too long":  {`"Test add-on."`, `"` + strings.Repeat("x", MaxDescriptionRunes+1) + `"`, "exceeds 200 characters"},
		"multiline": {`"Test add-on."`, `"Mesh\nVPN."`, "single line"},
		"separator": {`"Test add-on."`, `"Mesh\u2028VPN."`, "single line"},
		"control":   {`"Test add-on."`, `"Mesh\u001bVPN."`, "control characters"},
	} {
		t.Run(name, func(t *testing.T) {
			raw := strings.Replace(validTailscaleManifest, tc.old, tc.new, 1)
			if _, err := ParseManifest([]byte(raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// Exactly at the limit, counted in characters rather than bytes.
	raw := strings.Replace(validTailscaleManifest, `"Test add-on."`, `"`+strings.Repeat("é", MaxDescriptionRunes)+`"`, 1)
	if _, err := ParseManifest([]byte(raw)); err != nil {
		t.Fatalf("200-character description rejected: %v", err)
	}
}

func TestLoadCatalogI18n(t *testing.T) {
	i18nDesc := strings.Replace(validTailscaleManifest, `"Test add-on."`, `{"i18n": "desc"}`, 1)
	cases := map[string]struct {
		files map[string]string
		want  string
	}{
		"missing en":              {map[string]string{"i18n/de.json": `{"perm.configure": "Konfigurieren"}`}, "i18n/en.json is required"},
		"missing key":             {map[string]string{"i18n/en.json": `{}`}, `missing key "perm.configure"`},
		"unused key":              {map[string]string{"i18n/en.json": `{"perm.configure": "C", "stale": "x"}`}, `"stale" is not used`},
		"bad locale name":         {map[string]string{"i18n/en.json": `{"perm.configure": "C"}`, "i18n/english.json": `{}`}, "BCP 47"},
		"non-string":              {map[string]string{"i18n/en.json": `{"perm.configure": 1}`}, "key to string"},
		"empty string":            {map[string]string{"i18n/en.json": `{"perm.configure": " "}`}, "non-empty string"},
		"duplicate key":           {map[string]string{"i18n/en.json": `{"perm.configure": "a", "perm.configure": "b"}`}, "duplicate"},
		"null locale":             {map[string]string{"i18n/en.json": `null`}, "null"},
		"message only translated": {map[string]string{"i18n/en.json": `{"perm.configure": "C"}`, "i18n/de.json": `{"messages.short": "Zu kurz"}`}, `"messages.short" is not in en.json`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), validTailscaleManifest)
			for p, c := range tc.files {
				writeFile(t, filepath.Join(dir, "tailscale", p), c)
			}
			if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}

	t.Run("translated description too long", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), i18nDesc)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "desc": "Mesh VPN."}`)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "pt-BR.json"), `{"desc": "`+strings.Repeat("x", 201)+`"}`)
		if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), "pt-BR.json") {
			t.Fatalf("err = %v, want pt-BR description error", err)
		}
	})

	i18nReason := strings.Replace(validTailscaleManifest, `"Creates the tailscale0 interface."]`, `{"i18n": "reason"}]`, 1)
	t.Run("translated reason checked in every locale", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), i18nReason)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "reason": "Create the tailscale0 network interface"}`)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "pt-BR.json"), `{"reason": "`+strings.Repeat("x", 201)+`"}`)
		if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), "pt-BR.json") || !strings.Contains(err.Error(), "a systemAccess reason must be") {
			t.Fatalf("err = %v, want the pt-BR reason refused", err)
		}
	})

	t.Run("translated pfblockerngAccess reason checked in every locale", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), withPfbAccess(rootlessManifest(), `{"i18n": "asks"}`))
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "asks": "Refuse listed clients"}`)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "pt-BR.json"), `{"asks": "a\tb"}`)
		if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), `pt-BR.json: "asks": a pfblockerngAccess reason must be`) {
			t.Fatalf("err = %v, want the pt-BR pfblockerngAccess reason refused", err)
		}
	})

	t.Run("translated journalAccess reason checked in every locale", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), withJournalAccess(rootlessManifest(), `{"i18n": "journal"}`))
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "journal": "Ship the box's logs"}`)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "pt-BR.json"), `{"journal": "a\tb"}`)
		if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), `pt-BR.json: "journal": a journalAccess reason must be`) {
			t.Fatalf("err = %v, want the pt-BR journalAccess reason refused", err)
		}
	})

	t.Run("a translated reason stays a key", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), i18nReason)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "reason": "Create the tailscale0 network interface"}`)
		cat, err := LoadCatalog(dir)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := cat.BySlug("tailscale")
		// The page gets the key, and resolves it in its own language.
		raw, _ := json.Marshal(m.SystemAccess)
		if string(raw) != `{"reasons":[{"i18n":"reason"}]}` {
			t.Fatalf("json = %s", raw)
		}
	})

	t.Run("a manifest text under messages. is still checked", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), strings.Replace(validTailscaleManifest, `"Test add-on."`, `{"i18n": "messages.desc"}`, 1))
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "messages.desc": "`+strings.Repeat("x", 201)+`"}`)
		if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), "description") {
			t.Fatalf("err = %v, want the long description refused", err)
		}
	})

	t.Run("keeps the scripts' messages", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), validTailscaleManifest)
		// The manifest uses no messages key, and en.json may hold them all the same.
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "messages.short": "{name} is shorter than {min}"}`)
		cat, err := LoadCatalog(dir)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := cat.BySlug("tailscale")
		if got, err := m.Message("messages.short", map[string]string{"name": "web", "min": "3"}); err != nil || got != "web is shorter than 3" {
			t.Fatalf("message = %q, %v", got, err)
		}
		if _, err := m.Message("messages.short", map[string]string{"name": strings.Repeat("x", 70<<10), "min": "3"}); err == nil {
			t.Fatal("a message past its bound was resolved")
		}
	})

	t.Run("keeps the keys and ships every locale", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), i18nDesc)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "Configure", "desc": "Mesh VPN."}`)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "pt-BR.json"), `{"desc": "VPN em malha."}`)
		cat, err := LoadCatalog(dir)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := cat.BySlug("tailscale")
		if *m.Description != (Text{I18n: "desc"}) || m.Permissions[1].Title != (Text{I18n: "perm.configure"}) {
			t.Fatalf("resolved in Go: %+v %+v", m.Description, m.Permissions[1].Title)
		}
		if m.I18n["pt-BR"]["desc"] != "VPN em malha." || m.I18n["en"]["desc"] != "Mesh VPN." {
			t.Fatalf("i18n = %v", m.I18n)
		}
	})

	t.Run("a translation names only its English's placeholders", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), validTailscaleManifest)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "messages.short": "{name} is shorter than {min}"}`)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "de.json"), `{"messages.short": "{name} ist kürzer als {max}"}`)
		if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), "{max} is not in its English") {
			t.Fatalf("err = %v, want {max} refused", err)
		}
		// A manifest text is filled with nothing: its braces are prose, translated freely.
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), i18nDesc)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "desc": "Serves https://{host}/."}`)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "de.json"), `{"desc": "Dient https://{Rechner}/."}`)
		if _, err := LoadCatalog(dir); err != nil {
			t.Fatal(err)
		}
		// So is a manifest text under messages.
		writeFile(t, filepath.Join(dir, "tailscale", "manifest.json"), strings.Replace(validTailscaleManifest, `"Test add-on."`, `{"i18n": "messages.desc"}`, 1))
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "en.json"), `{"perm.configure": "C", "messages.desc": "Serves https://{host}/."}`)
		writeFile(t, filepath.Join(dir, "tailscale", "i18n", "de.json"), `{"messages.desc": "Dient https://{Rechner}/."}`)
		if _, err := LoadCatalog(dir); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLoadCatalogFiles(t *testing.T) {
	const goodSVG = `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" xml:space="preserve" viewBox="0 0 8 8">` +
		`<title>C:\\icons\\url(x)</title><defs><linearGradient id="g"/></defs><rect fill="url(#g)" width="8" height="8"/><use xlink:href="#g"/></svg>`
	load := func(t *testing.T, files map[string]string) error {
		t.Helper()
		dir := t.TempDir()
		writeTestAddon(t, dir, "tailscale", validTailscaleManifest)
		for p, c := range files {
			writeFile(t, filepath.Join(dir, "tailscale", p), c)
		}
		writeFile(t, filepath.Join(dir, ".github", "workflows", "ci.yml"), "on: push\n")
		_, err := LoadCatalog(dir)
		return err
	}

	dir := t.TempDir()
	writeTestAddon(t, dir, "tailscale", validTailscaleManifest)
	writeFile(t, filepath.Join(dir, "tailscale", ChangelogFile), "## 1.0.0\n\nFirst release.\n")
	writeFile(t, filepath.Join(dir, "tailscale", IconFile), goodSVG)
	cat, err := LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := cat.BySlug("tailscale")
	if notes, err := m.Changelog(); err != nil || string(notes) != "## 1.0.0\n\nFirst release.\n" || string(m.Icon()) != goodSVG {
		t.Fatalf("assets not recorded: %q (%v) %q", notes, err, m.Icon())
	}

	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"unexpected file":        {map[string]string{"icon.png": "x"}, `unexpected file "icon.png"`},
		"empty changelog":        {map[string]string{ChangelogFile: "\n"}, "non-empty UTF-8"},
		"huge changelog":         {map[string]string{ChangelogFile: strings.Repeat("x", MaxChangelogBytes+1)}, "exceeds"},
		"binary changelog":       {map[string]string{ChangelogFile: "\xff\xfe"}, "non-empty UTF-8"},
		"huge icon":              {map[string]string{IconFile: "<svg>" + strings.Repeat(" ", MaxIconBytes) + "</svg>"}, "exceeds"},
		"not svg":                {map[string]string{IconFile: `<html/>`}, "single <svg> root"},
		"no namespace":           {map[string]string{IconFile: `<svg viewBox="0 0 1 1"/>`}, "SVG namespace"},
		"xhtml root":             {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/1999/xhtml"/>`}, "SVG namespace"},
		"two roots":              {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg"/><svg xmlns="http://www.w3.org/2000/svg"/>`}, "single <svg> root"},
		"trailing text":          {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg"/>junk`}, "outside the <svg> root"},
		"script":                 {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><script>alert(1)</script></svg>`}, "<script>"},
		"foreignObject":          {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><foreignObject/></svg>`}, "<foreignObject>"},
		"smil href":              {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><set attributeName="href" to="https://x"/></svg>`}, "<set>"},
		"xhtml iframe":           {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><h:iframe xmlns:h="http://www.w3.org/1999/xhtml" src="https://x"/></svg>`}, "<iframe>"},
		"xml:base":               {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><g xml:base="https://x/"/></svg>`}, "not allowed"},
		"event handler":          {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`}, "event attribute"},
		"external href":          {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><use href="https://x/y.svg#a"/></svg>`}, "#fragment"},
		"external xlink":         {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="other.svg#a"/></svg>`}, "#fragment"},
		"external url attr":      {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><rect fill="url( 'https://x/#a')"/></svg>`}, "outside the file"},
		"external css":           {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><style>rect{fill:url(https://x)}</style></svg>`}, "outside the file"},
		"css escape":             {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><style>rect{fill:\\75rl(https://x)}</style></svg>`}, "outside the file"},
		"image-set":              {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><rect style="fill:image-set('https://x' 1x)"/></svg>`}, "outside the file"},
		"style child":            {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg"><style><desc/>@import url(https://x/y.css);</style></svg>`}, "only CSS text"},
		"css split by CDATA":     {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg"><style>rect{fill:u<![CDATA[rl(https://x)]]>}</style></svg>`}, "outside the file"},
		"css split by entity":    {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg"><style>@imp&#111;rt "https://x";</style></svg>`}, "outside the file"},
		"css src()":              {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg"><style>rect{fill:src("https://x")}</style></svg>`}, "outside the file"},
		"css import":             {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><style>@import "https://x";</style></svg>`}, "outside the file"},
		"processing instruction": {map[string]string{IconFile: `<?xml-stylesheet href="https://x"?><svg xmlns="http://www.w3.org/2000/svg"/>`}, "processing instruction"},
		"doctype":                {map[string]string{IconFile: `<!DOCTYPE svg [<!ENTITY x "y">]><svg/>`}, "DOCTYPE"},
		"malformed":              {map[string]string{IconFile: `<svg xmlns="http://www.w3.org/2000/svg">`}, "invalid SVG"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := load(t, tc.files); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoadCatalogRejectsSymlinks(t *testing.T) {
	for _, name := range []string{ChangelogFile, IconFile, "i18n/en.json"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestAddon(t, dir, "tailscale", validTailscaleManifest)
			target := filepath.Join(dir, "tailscale", name)
			real := filepath.Join(t.TempDir(), "real")
			writeFile(t, real, `{"perm.configure": "Configure"}`)
			if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := os.Symlink(real, target); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
				t.Fatalf("err = %v, want a regular-file error", err)
			}
		})
	}
	dir := t.TempDir()
	writeTestAddon(t, dir, "tailscale", validTailscaleManifest)
	if err := os.Symlink(filepath.Join(dir, "tailscale"), filepath.Join(dir, "evil")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked add-on directory: err = %v", err)
	}
	// A symlinked top-level file (README.md) is skipped like any other top-level file.
	if err := os.Remove(filepath.Join(dir, "evil")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".docs", "README.md"), "# Catalog\n")
	if err := os.Symlink(filepath.Join(dir, ".docs", "README.md"), filepath.Join(dir, "README.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCatalog(dir); err != nil {
		t.Fatalf("symlinked top-level files: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "broken")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("dangling top-level symlink: err = %v", err)
	}
}

func TestLoadCatalogScripts(t *testing.T) {
	manifest := strings.Replace(validTailscaleManifest, `"interfaces": [`, `"scripts": { "render": "scripts/main.star" }, "interfaces": [`, 1)
	load := func(t *testing.T, files map[string]string) (*Manifest, error) {
		t.Helper()
		dir := t.TempDir()
		writeTestAddon(t, dir, "tailscale", manifest)
		for p, c := range files {
			writeFile(t, filepath.Join(dir, "tailscale", p), c)
		}
		cat, err := LoadCatalog(dir)
		if err != nil {
			return nil, err
		}
		m, _ := cat.BySlug("tailscale")
		return m, nil
	}
	files := map[string]string{"scripts/main.star": "def render(ctx): pass\n", "scripts/main_test.star": "", "data/conditions.json": "{}"}
	m, err := load(t, files)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.ScriptFiles(); len(got) != 3 || got["scripts/main.star"] != files["scripts/main.star"] || got["data/conditions.json"] != "{}" {
		t.Fatalf("script files = %v", got)
	}
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"missing entry":   {map[string]string{"scripts/lib.star": ""}, "scripts/main.star: no such script"},
		"bad script name": {map[string]string{"scripts/main.star": "", "scripts/run.sh": ""}, `scripts/run.sh: expected scripts/<name>.star`},
		"script subdir":   {map[string]string{"scripts/main.star": "", "scripts/lib/a.star": ""}, `scripts/lib: expected scripts/<name>.star`},
		"bad data name":   {map[string]string{"scripts/main.star": "", "data/.hidden": ""}, `data/.hidden: expected data/<name>`},
		"huge script":     {map[string]string{"scripts/main.star": strings.Repeat("#", MaxScriptBytes+1)}, "exceeds"},
		"not UTF-8":       {map[string]string{"scripts/main.star": "\xff"}, "UTF-8"},
		"too many bytes":  {map[string]string{"scripts/main.star": "#", "data/a": strings.Repeat("x", MaxScriptBytes), "data/b": strings.Repeat("x", MaxScriptBytes), "data/c": strings.Repeat("x", MaxScriptBytes), "data/d": strings.Repeat("x", MaxScriptBytes)}, "exceed"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, tc.files); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
