package render

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/secret"
)

const renderTestListsManifest = `{
  "manifestVersion": 1, "description": "Test add-on.", "id": "org.andaru.tailscale", "slug": "tailscale", "name": "Proxy", "version": "1.0.0",
  "application": { "name": "Proxy", "version": "1.0.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [{ "name": "view", "title": "View" }],
  "runtime": { "image": "` + renderTestTailscaleDigest + `", "imageTag": "v1", "network": "host" },
  "properties": [
    { "name": "backends", "type": "object-list", "title": "Backends", "key": "name",
      "binding": { "type": "file", "name": "backends", "format": "json" },
      "items": [
        { "name": "name", "type": "string", "required": true, "title": "Name" },
        { "name": "servers", "type": "object-list", "key": "name", "title": "Servers", "items": [
          { "name": "name", "type": "string", "required": true, "title": "Name" },
          { "name": "port", "type": "integer", "default": 80, "title": "Port" },
          { "name": "ca", "type": "certificate-reference", "title": "CA" }
        ] }
      ] },
    { "name": "frontends", "type": "object-list", "title": "Frontends", "key": "name",
      "binding": { "type": "file", "name": "frontends", "format": "json" },
      "items": [
        { "name": "name", "type": "string", "required": true, "title": "Name" },
        { "name": "backend", "type": "reference", "list": "/backends", "title": "Backend" },
        { "name": "certificate", "type": "certificate-reference", "title": "Certificate" },
        { "name": "extra", "type": "text", "title": "Extra" }
      ] },
    { "name": "notes", "type": "object-list", "title": "Notes", "key": "name",
      "items": [{ "name": "name", "type": "string", "required": true, "title": "Name" }] },
    { "name": "mode", "type": "enum", "minItems": 1, "maxItems": 1, "default": ["tcp"], "title": "Mode",
      "options": [{ "value": "tcp", "title": "TCP" }, { "value": "http", "title": "HTTP" }] },
    { "name": "redirect", "type": "boolean", "default": true, "title": "Redirect", "visibleWhen": { "property": "mode", "in": ["http"] },
      "binding": { "type": "environment", "name": "REDIRECT" } },
    { "name": "global", "type": "text", "title": "Global", "binding": { "type": "file", "name": "global", "format": "json" } },
    { "name": "defaults", "type": "text", "title": "Defaults", "binding": { "type": "file", "name": "defaults", "format": "json" } },
    { "name": "defaultBackend", "type": "reference", "list": "/backends", "title": "Default backend", "binding": { "type": "environment", "name": "DEFAULT_BACKEND" } },
    { "name": "listeners", "type": "object-list", "title": "Listeners", "key": "name",
      "binding": { "type": "file", "name": "listeners", "format": "json" },
      "items": [{ "name": "name", "type": "string", "required": true, "title": "Name" }, { "name": "certificate", "type": "certificate-reference", "title": "Certificate" }] },
    { "name": "tags", "type": "object-list", "title": "Tags", "key": "name",
      "binding": { "type": "file", "name": "tags", "format": "json" },
      "items": [{ "name": "name", "type": "string", "required": true, "title": "Name" }] }
  ]
}`

func TestRenderAddonSettingsLists(t *testing.T) {
	cat := testAddonCatalog(t, renderTestListsManifest)
	facts := allFacts
	facts.PodmanTool = true
	facts.StagedImages = []string{addon.StagedKey("tailscale", "user", renderTestTailscaleDigest)}
	facts.AddonUsers = map[string]addon.User{"tailscale": {UID: 901, GID: 901, SubUID: 1000000, SubGID: 1000000}}
	const crt = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	decl := json.RawMessage(`{
		"links": [{"id":"lnk_lan","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"02:00:00:00:00:01"}],
		"segments": [{"id":"seg_lan","link":"lnk_lan","zone":"zon_lan","addressing":{"ipv4":{"mode":"static","addresses":["10.0.0.1/24"]},"ipv6":{"mode":"none"}}}],
		"zones": [{"id":"zon_lan"}],
		"management": {"segment":"seg_lan"},
		"pki": {"certificates": [{"id":"` + crt + `","certPem":"CERT\n","chainPem":"CHAIN\n"}]},
		"addons": [{"id": "org.andaru.tailscale", "enabled": true, "settings": {
			"backends": [{"name": "web", "servers": [{"name": "a", "ca": "` + crt + `"}]}, {"name": "empty"}],
			"frontends": [{"name": "www", "backend": "web", "certificate": "` + crt + `", "extra": "a\nb"}],
			"notes": [{"name": "n"}],
			"global": "maxconn 100\nnbproc 1",
			"defaultBackend": "web",
			"listeners": [{"name": "l", "certificate": "` + crt + `"}]
		}}]
	}`)
	in := Input{
		Declaration:     decl,
		CertificateKeys: map[string]secret.SecretValue{crt: "KEY_SECRET_MATERIAL\n"},
		Catalog:         cat,
		Links:           []host.LinkStatus{{IfIndex: 2, Name: "enp1s0", LinkType: "ether", LinkAddress: "02:00:00:00:00:01", PermanentAddress: "02:00:00:00:00:01"}},
		Facts:           facts,
	}
	res, err := Network(in)
	if err != nil || !res.Realizable {
		t.Fatalf("Network: %v %+v", err, res.Findings)
	}
	byPath := map[string]File{}
	for _, f := range res.Files {
		byPath[f.Path] = f
	}
	paths := func(id string) string {
		return `{"bundle":"/run/andaru/certs/cert-` + id + `.pem","cert":"/run/andaru/certs/cert-` + id + `.crt","id":"` + id + `","key":"/run/andaru/certs/cert-` + id + `.key"}`
	}
	for path, want := range map[string]string{
		"/run/andaru-addons/tailscale/settings/backends.json": `[{"name":"web","servers":[{"ca":` + paths(crt) + `,"name":"a","port":80}]},{"name":"empty","servers":[]}]` + "\n",
		"/run/andaru-addons/tailscale/settings/global.json":   `"maxconn 100\nnbproc 1"` + "\n",
		"/run/andaru-addons/tailscale/settings/defaults.json": `""` + "\n",
		// An unset list is written empty, so the add-on always finds its file.
		"/run/andaru-addons/tailscale/settings/tags.json":      "[]\n",
		"/run/andaru-addons/tailscale/settings/frontends.json": `[{"backend":"web","certificate":` + paths(crt) + `,"extra":"a\nb","name":"www"}]` + "\n",
	} {
		f, ok := byPath[path]
		if !ok || f.Mode != "0400" || f.Real() != want {
			t.Fatalf("%s = %+v\nwant %s", path, f, want)
		}
	}
	if _, ok := byPath["/run/andaru-addons/tailscale/settings/notes.json"]; ok {
		t.Fatal("an unbound list was written")
	}
	for path, real := range map[string]string{
		"/run/andaru-addons/tailscale/certs/cert-" + crt + ".crt": "CERT\nCHAIN\n",
		"/run/andaru-addons/tailscale/certs/cert-" + crt + ".key": "KEY_SECRET_MATERIAL\n",
		"/run/andaru-addons/tailscale/certs/cert-" + crt + ".pem": "CERT\nCHAIN\nKEY_SECRET_MATERIAL\n",
	} {
		f, ok := byPath[path]
		if !ok || f.Mode != "0400" || !f.Secret || f.Real() != real || strings.Contains(f.Content, "KEY_SECRET") {
			t.Fatalf("%s = %+v (real %q)", path, f, f.Real())
		}
	}
	// A certificate two lists name is placed once.
	seen := map[string]int{}
	for _, f := range res.Files {
		seen[f.Path]++
		if seen[f.Path] > 1 {
			t.Fatalf("%s rendered twice", f.Path)
		}
	}
	// A hidden setting does not reach the container through its default.
	env := byPath["/run/andaru-addons/tailscale/andaru-addon-tailscale.env"].Content
	if strings.Contains(env, "REDIRECT") {
		t.Fatalf("hidden setting bound:\n%s", env)
	}
	// A reference binds as the key it names.
	if !strings.Contains(env, "DEFAULT_BACKEND=web\n") {
		t.Fatalf("reference not bound:\n%s", env)
	}
	ctr := byPath["/run/systemd/system/andaru-addon-tailscale.service"].Content
	for _, want := range []string{
		" -v /run/andaru-addons/tailscale/settings:/run/andaru/settings:ro,Z,U ",
		" -v /run/andaru-addons/tailscale/certs:/run/andaru/certs:ro,Z,U ",
		" --cap-drop=all ",
	} {
		if !strings.Contains(ctr, want) {
			t.Errorf("container lacks %q:\n%s", want, ctr)
		}
	}

	// A list certificate without its key does not render.
	in.CertificateKeys = nil
	if res, _ := Network(in); res.Realizable || !slices.ContainsFunc(res.Findings, func(f Finding) bool {
		return f.Code == "CERTIFICATE_UNRESOLVED" && f.Path == "/addons/0/settings/backends"
	}) {
		t.Fatalf("unresolved list certificate rendered: %+v", res.Findings)
	}
}
