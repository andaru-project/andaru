package render

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/addonscript/interp"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/secret"
)

// scriptManifest is the rootless add-on with a render script, a reload handler, an event handler and an admin socket.
var scriptManifest = strings.NewReplacer(
	`"stopTimeoutSeconds": 3,`, `"stopTimeoutSeconds": 3, "settingsActivation": "reload",`,
	`"bus": { "publish": [{ "topic": "notification/addon.proxy", "title": "Alerts" }] },`,
	`"bus": { "publish": [{ "topic": "notification/addon.proxy", "title": "Alerts" }], "subscribe": [{ "topic": "certificate/renewed", "title": "Certificate renewals" }] },
	"scripts": { "render": "scripts/proxy.star", "events": { "certificate/renewed": "scripts/proxy.star" }, "reload": "scripts/proxy.star" },
	"sockets": ["admin"],
	"ports": { "userDefined": true },`,
	`"properties": [`, `"properties": [{ "name": "site", "type": "string", "default": "example.org", "title": "Site" },
	{ "name": "backends", "type": "object-list", "title": "Backends", "key": "name", "items": [{ "name": "name", "type": "string", "required": true, "title": "Name" }, { "name": "certificate", "type": "certificate-reference", "title": "Certificate" }] },`,
).Replace(renderTestRootlessManifest)

var scriptFiles = map[string]string{"scripts/proxy.star": "def render(ctx): pass\n", "data/words.txt": "w\n"}

// scriptFixture renders the add-on with scripts, script running its jobs.
func scriptFixture(t *testing.T, script func(string, addonscript.Request) (addonscript.Answer, error)) Result {
	t.Helper()
	return scriptFixtureWith(t, `"settings":{"token":{"secret":"token"}}`, script)
}

// scriptFixtureWith is scriptFixture with settings, the entry's "settings" member.
func scriptFixtureWith(t *testing.T, settings string, script func(string, addonscript.Request) (addonscript.Answer, error)) Result {
	t.Helper()
	return scriptFixtureWithManifest(t, scriptManifest, "", settings, script)
}

func scriptFixtureWithManifest(t *testing.T, manifest, section, settings string, script func(string, addonscript.Request) (addonscript.Answer, error)) Result {
	t.Helper()
	dir := t.TempDir()
	for name, body := range maps.All(map[string]string{"manifest.json": manifest, "i18n/en.json": scriptMessages, "scripts/proxy.star": scriptFiles["scripts/proxy.star"], "data/words.txt": scriptFiles["data/words.txt"]}) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, "proxy", name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "proxy", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	facts := allFacts
	facts.PodmanTool = true
	facts.StagedImages = []string{addon.StagedKey("proxy", "user", renderTestTailscaleDigest)}
	facts.AddonUsers = map[string]addon.User{"proxy": {UID: 901, GID: 901, SubUID: 1065536, SubGID: 1065536}}
	var lists *Lists
	if section != "" {
		lists = &Lists{Place: ListsFirst}
	}
	res, err := Network(Input{
		Lists:   lists,
		Secrets: map[string]secret.SecretValue{"ck": "bouncer-key", "private-ref": "provider-secret"},
		Declaration: json.RawMessage(`{` + section + `
			"links": [{"id":"lnk_lan","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"02:00:00:00:00:01"}],
			"segments": [{"id":"seg_lan","link":"lnk_lan","zone":"zon_lan","addressing":{"ipv4":{"mode":"static","addresses":["10.0.0.1/24"]},"ipv6":{"mode":"none"}}}],
			"zones": [{"id":"zon_lan"}],
			"management": {"segment":"seg_lan"},
			"pki": {"certificates": [{"id":"` + scriptCert + `","certPem":"CERT\n","chainPem":"CHAIN\n"}]},
			"addons": [{"id":"org.andaru.proxy","enabled":true,` + settings + `,
				"busGrants":{"publish":{"notification/addon.proxy":"granted"},"subscribe":{"certificate/renewed":"granted"}},
				"ports":[{"name":"web","protocol":"tcp","port":8080,"listen":["10.0.0.1"]}]}]
		}`),
		AddonSecrets:    map[string]map[string]string{"org.andaru.proxy": {"token": "s3cret"}},
		CertificateKeys: map[string]secret.SecretValue{scriptCert: "KEY\n"},
		Catalog:         cat,
		Links:           []host.LinkStatus{{IfIndex: 2, Name: "enp1s0", LinkType: "ether", LinkAddress: "02:00:00:00:00:01", PermanentAddress: "02:00:00:00:00:01"}},
		Facts:           facts,
		Script:          script,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRenderAddonScriptCrowdSec(t *testing.T) {
	manifest := strings.Replace(scriptManifest, `"storage": [`,
		`"pfblockerngAccess":{"reasons":["Checks requests."]},"storage": [`, 1)
	manifest = strings.Replace(manifest, `">=1.0.0 <2.0.0"`, `">=1.1.0 <2.0.0"`, 1)
	const section = `"pfblockerng":{"ipSettings":{"place":"listsFirst","haproxy":true,"crowdsec":{
		"enabled":true,"url":"http://crowdsec.example:8080","key":{"secret":"ck"},
		"appsec":{"url":"http://crowdsec.example:7422","timeout":"750ms","failureAction":"deny"},
		"captcha":{"provider":"turnstile","siteKey":"site-key","secret":{"secret":"private-ref"}}
	}}},`
	for _, tc := range []struct {
		name, manifest, section string
		want                    map[string]any
	}{
		{"with grant", manifest, section, map[string]any{"pages": "/run/andaru/pfblockerng-pages", "appsec": true, "captcha": true, "denyOnError": true, "processingMillis": float64(4000)}},
		{"HAProxy off", manifest, strings.Replace(section, `"haproxy":true`, `"haproxy":false`, 1), map[string]any{"pages": "/run/andaru/pfblockerng-pages", "appsec": false, "captcha": false, "denyOnError": false, "processingMillis": float64(100)}},
		{"without grant", scriptManifest, section, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string]any
			result := scriptFixtureWithManifest(t, tc.manifest, tc.section, `"settings":{}`, func(_ string, req addonscript.Request) (addonscript.Answer, error) {
				if err := json.Unmarshal(req.Context, &got); err != nil {
					t.Fatal(err)
				}
				return addonscript.Answer{}, nil
			})
			if !result.Realizable || got == nil {
				t.Fatalf("findings: %+v", result.Findings)
			}
			options, _ := got["pfblockerng"].(map[string]any)
			if !reflect.DeepEqual(options, tc.want) {
				t.Errorf("pfblockerng script context = %#v, want %#v", options, tc.want)
			}
			service := fileEnding(t, result, "/andaru-addon-proxy.service").Content
			mount := strings.Contains(service, "/usr/lib/pfblockerng/haproxy:/run/andaru/pfblockerng-pages:ro")
			if mount != (tc.want != nil) {
				t.Errorf("pfBlockerNG visitor page mount present = %t", mount)
			}
		})
	}
}

func TestRenderRejectsOldHAProxyWithAppSec(t *testing.T) {
	const document = `{"pfblockerng":{"ipSettings":{"place":"listsFirst","haproxy":true,"crowdsec":{
		"enabled":true,"url":"http://crowdsec.example:8080","key":{"secret":"ck"},
		"appsec":{"url":"http://crowdsec.example:7422","failureAction":"deny"}
	}}}}`
	for _, tc := range []struct {
		version   string
		frontends []any
		block     bool
	}{
		{"0.1.6", []any{map[string]any{"type": []any{"http"}, "pfblockerng": true}}, true},
		{"0.1.6", []any{map[string]any{"type": []any{"https"}, "pfblockerng": true}}, true},
		{"0.1.6", []any{map[string]any{"type": []any{"http"}, "pfblockerng": false}}, false},
		{"0.1.6", []any{map[string]any{"type": []any{"tcp"}, "pfblockerng": true}}, false},
		{"0.1.6", []any{map[string]any{"type": []any{"http"}, "pfblockerng": true, "shared": true}}, false},
		{"0.1.7", []any{map[string]any{"type": []any{"http"}, "pfblockerng": true}}, false},
	} {
		called := false
		r := &renderer{In: Input{Declaration: json.RawMessage(document), Script: func(_ string, _ addonscript.Request) (addonscript.Answer, error) {
			called = true
			return addonscript.Answer{}, nil
		}}}
		m := &addon.Manifest{ID: "org.andaru.haproxy", Slug: "haproxy", Version: tc.version, PfBlockerNGAccess: &addon.PfBlockerNGAccess{}}
		m.Scripts = &addon.Scripts{Render: "scripts/haproxy.star"}
		_, _, ok := r.addonScripts("/addons/0", m, addonEntry{}, map[string]any{"frontends": tc.frontends}, nil, nil, nil, nil)
		if ok == tc.block || called == tc.block {
			t.Errorf("version %s with frontends %v: block = %t, script ran = %t, findings = %+v", tc.version, tc.frontends, !ok, called, r.result.Findings)
		}
		if tc.block && (len(r.result.Findings) != 1 || r.result.Findings[0].Code != "ADDON_HAPROXY_UPDATE_REQUIRED") {
			t.Errorf("missing the HAProxy update finding: %+v", r.result.Findings)
		}
	}
}

const scriptCert = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"

const wantScriptContext = `{"addon":{"id":"org.andaru.proxy","slug":"proxy","version":"1.0.0"},"certificates":[],` +
	`"ports":[{"name":"web","protocol":"tcp","port":8080,"listen":["10.0.0.1"],"fd":"fd@3"}],` +
	`"secrets":[{"secret":"token","file":"/run/andaru/secrets/andaru-addon-proxy-token.secret"}],` +
	`"settings":{"motd":"50% off; \"$5\"","site":"example.org","token":{"secret":"token"},"verbose":true}}`

// Render runs at preview and apply: its files join the settings directory, and the scripts and their context join the
// generation for the handlers.
func TestRenderAddonScript(t *testing.T) {
	var got addonscript.Request
	res := scriptFixture(t, func(slug string, req addonscript.Request) (addonscript.Answer, error) {
		if slug != "proxy" {
			t.Errorf("slug %q", slug)
		}
		got = req
		return addonscript.Answer{Files: map[string]string{"proxy.cfg": "site example.org\n"}}, nil
	})
	if !res.Realizable {
		t.Fatalf("findings: %+v", res.Findings)
	}
	if got.Job != addonscript.JobRender || got.Entry != "scripts/proxy.star" || !reflect.DeepEqual(got.Files, scriptFiles) || string(got.Context) != wantScriptContext {
		t.Fatalf("request = %+v\ncontext %s", got, got.Context)
	}
	cfg := fileEnding(t, res, "/run/andaru-addons/proxy/settings/proxy.cfg")
	if cfg.Mode != "0400" || cfg.Content != "site example.org\n" {
		t.Fatalf("rendered file = %+v", cfg)
	}
	bundle := fileEnding(t, res, "/run/andaru-addon-scripts/proxy.json")
	var b addonscript.Bundle
	if err := json.Unmarshal([]byte(bundle.Content), &b); err != nil || bundle.Mode != "0600" {
		t.Fatalf("bundle %+v: %v", bundle, err)
	}
	if b.Scripts.Reload != "scripts/proxy.star" || b.Scripts.Events["certificate/renewed"] != "scripts/proxy.star" || !reflect.DeepEqual(b.Files, scriptFiles) ||
		string(b.Context) != wantScriptContext || !reflect.DeepEqual(b.Sockets, []string{"admin"}) {
		t.Fatalf("bundle = %+v", b)
	}
	svc := fileEnding(t, res, "/andaru-addon-proxy.service").Content
	for _, want := range []string{
		"RuntimeDirectory=andaru-addon-proxy andaru-addon-proxy/sockets\n",
		" -v /run/andaru-addon-proxy/sockets:/run/andaru/sockets:Z,U ",
		" -v /run/andaru-addons/proxy/settings:/run/andaru/settings:ro,Z,U ",
	} {
		if !strings.Contains(svc, want) {
			t.Errorf("service lacks %q:\n%s", want, svc)
		}
	}
	if strings.Contains(svc, "ExecReload=") {
		t.Errorf("the reload is Andaru's, not the service's:\n%s", svc)
	}
}

// scriptMessages are the fixture's script messages, which its tests return.
const scriptMessages = `{"messages.unknownSite": "No site {site}.", "messages.noFrontends": "No frontends."}`

func TestRenderAddonScriptFindings(t *testing.T) {
	for name, tc := range map[string]struct {
		answer addonscript.Answer
		err    error
		code   string
		path   string
	}{
		"error":       {answer: addonscript.Answer{Errors: []addonscript.FieldError{{Path: "/site", Message: "messages.unknownSite", Args: map[string]string{"site": "x"}}}}, code: "ADDON_SCRIPT_ERROR", path: "/addons/0/settings/site"},
		"unknown key": {answer: addonscript.Answer{Errors: []addonscript.FieldError{{Path: "/site", Message: "messages.nope"}}}, code: "ADDON_SCRIPT_FAILED", path: "/addons/0"},
		"no argument": {answer: addonscript.Answer{Errors: []addonscript.FieldError{{Path: "/site", Message: "messages.unknownSite"}}}, code: "ADDON_SCRIPT_FAILED", path: "/addons/0"},
		"failure":     {err: &addonscript.Error{Msg: "scripts/proxy.star:1:5: boom"}, code: "ADDON_SCRIPT_FAILED", path: "/addons/0"},
		"sandbox":     {err: errors.New("systemd-run: no such file"), code: "ADDON_SCRIPT_FAILED", path: "/addons/0"},
		"ports.json":  {answer: addonscript.Answer{Files: map[string]string{"ports.json": "[]"}}, code: "ADDON_SCRIPT_FAILED", path: "/addons/0"},
		"bad name":    {answer: addonscript.Answer{Files: map[string]string{"../x": ""}}, code: "ADDON_SCRIPT_FAILED", path: "/addons/0"},
		"bad pointer": {answer: addonscript.Answer{Errors: []addonscript.FieldError{{Path: "/a\nb", Message: "m"}}}, code: "ADDON_SCRIPT_FAILED", path: "/addons/0"},
		"no settings": {answer: addonscript.Answer{Errors: []addonscript.FieldError{{Message: "messages.noFrontends"}}}, code: "ADDON_SCRIPT_ERROR", path: "/addons/0/settings"},
	} {
		t.Run(name, func(t *testing.T) {
			res := scriptFixture(t, func(string, addonscript.Request) (addonscript.Answer, error) { return tc.answer, tc.err })
			if res.Realizable || !hasFinding(res, "error", tc.code, tc.path) {
				t.Fatalf("findings: %+v", res.Findings)
			}
		})
	}
	// The UI gets the message's key resolved nowhere: its text in every locale the add-on ships, and the arguments.
	keyed := scriptFixture(t, func(string, addonscript.Request) (addonscript.Answer, error) {
		return addonscript.Answer{Errors: []addonscript.FieldError{{Path: "/site", Message: "messages.unknownSite", Args: map[string]string{"site": "x"}}}}, nil
	})
	found := false
	for _, f := range keyed.Findings {
		if f.Code == "ADDON_SCRIPT_ERROR" {
			found = true
			want := map[string]any{"detail": "No site x.", "texts": map[string]string{"en": "No site {site}."}, "args": map[string]string{"site": "x"}}
			if f.Message != "No site x." || !reflect.DeepEqual(f.Params, want) {
				t.Fatalf("finding = %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("no script message in %+v", keyed.Findings)
	}
	// A message with no placeholders still gets an args map, as the UI takes it.
	bare := scriptFixture(t, func(string, addonscript.Request) (addonscript.Answer, error) {
		return addonscript.Answer{Errors: []addonscript.FieldError{{Message: "messages.noFrontends"}}}, nil
	})
	for _, f := range bare.Findings {
		if f.Code == "ADDON_SCRIPT_ERROR" && !reflect.DeepEqual(f.Params["args"], map[string]string{}) {
			t.Fatalf("args = %#v", f.Params["args"])
		}
	}
	// Messages that resolve past the answer's own bound fail the script.
	many := make([]addonscript.FieldError, 300)
	for i := range many {
		many[i] = addonscript.FieldError{Path: "/site", Message: "messages.unknownSite", Args: map[string]string{"site": strings.Repeat("x", 60<<10)}}
	}
	if res := scriptFixture(t, func(string, addonscript.Request) (addonscript.Answer, error) {
		return addonscript.Answer{Errors: many}, nil
	}); !hasFinding(res, "error", "ADDON_SCRIPT_FAILED", "/addons/0") {
		t.Fatalf("messages past the bound: %+v", res.Findings)
	}
	// The finding reads the message in English, its placeholders filled.
	res := scriptFixture(t, func(string, addonscript.Request) (addonscript.Answer, error) {
		return addonscript.Answer{Errors: []addonscript.FieldError{{Path: "/site", Message: "messages.unknownSite", Args: map[string]string{"site": "x"}}}}, nil
	})
	if !slices.ContainsFunc(res.Findings, func(f Finding) bool { return f.Message == "No site x." }) {
		t.Fatalf("message: %+v", res.Findings)
	}
	res = scriptFixture(t, nil)
	if res.Realizable || !hasFinding(res, "error", "ADDON_SCRIPT_FAILED", "/addons/0") {
		t.Fatalf("no script runner: %+v", res.Findings)
	}
	// Invalid settings are no input for a script.
	ran := false
	res = scriptFixtureWith(t, `"settings":{"token":{"secret":"token"},"site":7}`, func(string, addonscript.Request) (addonscript.Answer, error) {
		ran = true
		return addonscript.Answer{}, nil
	})
	if ran || !hasFinding(res, "error", "ADDON_SETTING_INVALID", "/addons/0/settings/site") {
		t.Fatalf("ran %v on invalid settings: %+v", ran, res.Findings)
	}
}

// A script reads a settings list that no file binds: the certificates it names are placed and listed for it.
func TestRenderAddonScriptListCertificates(t *testing.T) {
	var got addonscript.Request
	res := scriptFixtureWith(t, `"settings":{"token":{"secret":"token"},"backends":[{"name":"web","certificate":"`+scriptCert+`"}]}`,
		func(_ string, req addonscript.Request) (addonscript.Answer, error) {
			got = req
			return addonscript.Answer{}, nil
		})
	if !res.Realizable {
		t.Fatalf("findings: %+v", res.Findings)
	}
	if !strings.Contains(string(got.Context), `"certificates":[{"id":"`+scriptCert+`","files":{"cert-`+scriptCert+`.crt":"/run/andaru/certs/cert-`+scriptCert+`.crt"`) {
		t.Fatalf("context %s", got.Context)
	}
	fileEnding(t, res, "/run/andaru-addons/proxy/certs/cert-"+scriptCert+".pem")
	if svc := fileEnding(t, res, "/andaru-addon-proxy.service").Content; !strings.Contains(svc, "/run/andaru-addons/proxy/certs:/run/andaru/certs:ro,Z,U") {
		t.Fatalf("no certs mount:\n%s", svc)
	}
}

// The install gate's add-on (image/iso/gate) renders at preview with its image never staged, as on the gate's box,
// which has no network: its render script runs and its file is in the preview.
func TestRenderGateAddon(t *testing.T) {
	cat, err := addon.LoadCatalog("../../image/iso/gate/catalog")
	if err != nil {
		t.Fatal(err)
	}
	facts := allFacts
	facts.PodmanTool = true
	res, err := Network(Input{
		Declaration: json.RawMessage(`{
			"links": [{"id":"lnk_lan","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"02:00:00:00:00:01"}],
			"segments": [{"id":"seg_lan","link":"lnk_lan","zone":"zon_lan","addressing":{"ipv4":{"mode":"static","addresses":["10.0.0.1/24"]},"ipv6":{"mode":"none"}}}],
			"zones": [{"id":"zon_lan"}],
			"management": {"segment":"seg_lan"},
			"addons": [{"id":"org.andaru.gate","enabled":true,"settings":{"word":"0123abcd"}}]
		}`),
		Catalog: cat,
		Links:   []host.LinkStatus{{IfIndex: 2, Name: "enp1s0", LinkType: "ether", LinkAddress: "02:00:00:00:00:01", PermanentAddress: "02:00:00:00:00:01"}},
		Facts:   facts,
		Script: func(_ string, req addonscript.Request) (addonscript.Answer, error) {
			return interp.Run(req, io.Discard)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Code != "ADDON_IMAGE_NOT_STAGED" {
			t.Errorf("finding %+v", f)
		}
	}
	if got := fileEnding(t, res, "/run/andaru-addons/gate/settings/gate.txt").Content; got != "0123abcd\n" {
		t.Fatalf("gate.txt = %q", got)
	}
}
