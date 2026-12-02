package interp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
)

// sampleManifest is a rootless add-on with every kind of script and an admin socket.
const sampleManifest = `{
  "manifestVersion": 1, "requires": [{"name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0"}],
  "id": "org.andaru.sample", "slug": "sample", "name": "Sample", "description": "Sample add-on", "version": "1.0.0",
  "application": {"name": "Sample", "version": "1.0.0"},
  "permissions": [{"name": "view", "title": "View"}],
  "runtime": {"image": "ghcr.io/example/sample@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1.0.0",
    "network": "host", "settingsActivation": "reload"},
  "bus": {"subscribe": [{"topic": "certificate/renewed", "title": "Certificate renewals"}]},
  "scripts": {"render": "scripts/main.star", "events": {"certificate/renewed": "scripts/events.star"}, "reload": "scripts/main.star"},
  "sockets": ["admin"]
}`

// sample loads the sample add-on with files as its scripts/ and data/.
func sample(t *testing.T, files map[string]string) *addon.Manifest {
	t.Helper()
	dir := t.TempDir()
	files["manifest.json"] = sampleManifest
	for name, body := range files {
		p := filepath.Join(dir, "sample", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := cat.BySlug("sample")
	return m
}

func TestLint(t *testing.T) {
	good := map[string]string{
		"scripts/main.star":      "load(\"lib.star\", lib_render=\"render\")\nrender = lib_render\ndef reload(ctx):\n  return [socket(\"admin\", \"reload\"), socket(name=\"admin\", data=\"x\"), socket(ctx[\"s\"], \"x\")]\n",
		"scripts/lib.star":       "if True:\n  PREFIX, (SUFFIX,) = \"p\", (\"s\",)\nd = {}\nd[\"k\"] = 1\ndef _render(ctx): return {\"files\": {\"a\": PREFIX + data(\"words\") + SUFFIX}}\nrender = _render\n",
		"scripts/events.star":    "load(\"lib.star\", \"PREFIX\", \"SUFFIX\")\ndef on_event(ctx, topic, event): return [log(PREFIX + json.encode(event) + label(\"x\"))]\ndef label(name):\n  socket = lambda n: n\n  return socket(\"label\")\n",
		"scripts/main_test.star": "load(\"main.star\", \"reload\")\ndef test_reload():\n  if len(reload({\"s\": \"admin\"})) != 3: fail(\"x\")\n",
		"data/words":             "w",
	}
	if errs := Lint(sample(t, good)); len(errs) > 0 {
		t.Fatalf("good scripts: %v", errs)
	}
	for name, tc := range map[string]struct {
		file, src, want string
	}{
		"syntax":       {"scripts/lib.star", "def render(ctx):\n  return {", "scripts/lib.star:2"},
		"undefined":    {"scripts/lib.star", "def render(ctx): return open(\"/etc/passwd\")", "undefined: open"},
		"load outside": {"scripts/lib.star", "load(\"../x.star\", \"y\")\ndef render(ctx): pass", `load("../x.star"): not a file of the add-on's scripts/`},
		"load missing": {"scripts/lib.star", "load(\"gone.star\", \"y\")\ndef render(ctx): pass", `load("gone.star")`},
		"no render":    {"scripts/lib.star", "def other(ctx): pass", `load("lib.star"): it defines no render`},
		"no reload":    {"scripts/main.star", "load(\"lib.star\", _r=\"render\")\nrender = _r\ndef other(ctx): pass", "scripts/main.star: defines no function reload"},
		"only loads":   {"scripts/events.star", "load(\"lib.star\", \"render\")", "scripts/events.star: defines no function on_event"},
		"loaded entry": {"scripts/main.star", "load(\"lib.star\", \"render\")\ndef reload(ctx): pass", "scripts/main.star: defines no function render"},
		"loaded twice": {"scripts/events.star", "load(\"main.star\", \"lib_render\")\ndef on_event(ctx, t, e): pass", `load("main.star"): it defines no lib_render`},
		"index target": {"scripts/events.star", "load(\"lib.star\", \"k\")\ndef on_event(ctx, t, e): pass", `load("lib.star"): it defines no k`},
		"no on_event":  {"scripts/events.star", "def handle(ctx, topic, event): pass", "scripts/events.star: defines no function on_event"},
		"socket":       {"scripts/main.star", "load(\"lib.star\", _r=\"render\")\nrender = _r\ndef reload(ctx): return [socket(\"master\", \"reload\")]", `socket "master" is not declared`},
		"socket kw":    {"scripts/main.star", "load(\"lib.star\", _r=\"render\")\nrender = _r\ndef reload(ctx): return [socket(data=\"x\", name=\"master\")]", `socket "master" is not declared`},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{}
			for k, v := range good {
				files[k] = v
			}
			files[tc.file] = tc.src
			errs := Lint(sample(t, files))
			if !strings.Contains(fmt.Sprint(errs), tc.want) {
				t.Fatalf("errors %v, want %q", errs, tc.want)
			}
		})
	}
}
