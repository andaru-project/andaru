package addon

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const validTailscaleManifest = `{
  "manifestVersion": 1, "description": "Test add-on.",
  "id": "org.andaru.tailscale",
  "slug": "tailscale",
  "name": "Tailscale",
  "version": "1.0.0",
  "application": { "name": "Tailscale", "version": "1.82.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [
    { "name": "view", "title": "View status" },
    { "name": "configure", "title": { "i18n": "perm.configure" } },
    { "name": "apply", "title": "Apply configuration" },
    { "name": "manage", "title": "Start and stop Tailscale" },
    { "name": "logs", "title": "Read logs" }
  ],
  "runtime": {
    "image": "ghcr.io/tailscale/tailscale@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1.82.0",
    "network": "host",
    "profile": "network-interface",
    "capabilities": ["NET_ADMIN"],
    "devices": ["/dev/net/tun"],
    "env": {
      "TS_USERSPACE": "false",
      "TS_EXTRA_ARGS": "--netfilter-mode=off"
    }
  },
  "systemAccess": { "reasons": ["Creates the tailscale0 interface."] },
  "interfaces": [
    { "name": "tailscale0", "title": "Tailscale tunnel", "zoneRequired": true }
  ],
  "storage": [
    { "name": "state", "purpose": "state", "mountPath": "/var/lib/tailscale", "backup": false }
  ],
  "bus": {
    "publish": [
      { "topic": "notification/addon.tailscale", "title": "Tailscale alerts" }
    ],
    "subscribe": [
      { "topic": "certificate/renewed", "title": "Certificate renewals" }
    ]
  },
  "logs": [
    { "name": "application", "title": "Application", "permission": "logs", "source": { "type": "runtime" }, "format": "text" }
  ],
  "properties": [
    {
      "name": "authKey",
      "type": "secret-reference",
      "title": "Auth key",
      "binding": { "type": "file", "name": "auth_key", "format": "raw", "env": "TS_AUTHKEY", "prefix": "file:" }
    },
    {
      "name": "hostname",
      "type": "string",
      "format": "hostname",
      "title": "Node hostname",
      "binding": { "type": "environment", "name": "TS_HOSTNAME" }
    },
    {
      "name": "advertiseRoutes",
      "type": "string-list",
      "itemFormat": "cidr",
      "title": "Advertised routes",
      "binding": { "type": "environment", "name": "TS_ROUTES", "encoding": { "mode": "join", "separator": "," } }
    },
    {
      "name": "acceptRoutes",
      "type": "boolean",
      "default": false,
      "title": "Accept routes",
      "binding": { "type": "argument", "name": "--accept-routes", "style": "flag" }
    },
    {
      "name": "logLevel",
      "type": "enum",
      "options": [
        { "value": "INFO", "title": "Info" },
        { "value": "DEBUG", "title": "Debug" }
      ],
      "minItems": 1,
      "maxItems": 1,
      "default": ["INFO"],
      "title": "Log level",
      "binding": { "type": "argument", "name": "--log-level" }
    }
  ]
}`

// writeTestAddon writes manifest into dir/slug with the en locale validTailscaleManifest's i18n title needs.
func writeTestAddon(t *testing.T, dir, slug, manifest string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, slug, "i18n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, slug, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, slug, "i18n", "en.json"), []byte(`{"perm.configure": "Configure"}`), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseManifestValid(t *testing.T) {
	m, err := ParseManifest([]byte(validTailscaleManifest))
	if err != nil {
		t.Fatalf("ParseManifest failed: %v", err)
	}
	if m.ID != "org.andaru.tailscale" || m.Slug != "tailscale" {
		t.Fatalf("identity = %q/%q", m.ID, m.Slug)
	}
	if m.Runtime.StopTimeoutSeconds == nil || *m.Runtime.StopTimeoutSeconds != 5 || m.Runtime.SettingsActivation != "recreate" {
		t.Fatalf("defaults not applied: %+v", m.Runtime)
	}
}

func TestImageTagMayRepeatDigest(t *testing.T) {
	raw := strings.Replace(validTailscaleManifest, `"v1.82.0"`, `"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`, 1)
	if _, err := ParseManifest([]byte(raw)); err != nil {
		t.Fatalf("digest as imageTag: %v", err)
	}
}

func TestParseManifestRejections(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(string) string
		wantErr string
		isVer   bool
	}{
		{
			name:   "unsupported manifest version precedes unknown fields",
			mutate: func(s string) string { return `{"manifestVersion": 2, "futureField": true}` },
			isVer:  true,
		},
		{
			name:   "incompatible extension API version",
			mutate: func(s string) string { return strings.Replace(s, `">=1.0.0 <2.0.0"`, `">=2.0.0"`, 1) },
			isVer:  true,
		},
		{
			name: "unknown field with json pointer",
			mutate: func(s string) string {
				return strings.Replace(s, `"version": "1.0.0",`, `"version": "1.0.0", "bogus": 1,`, 1)
			},
			wantErr: "/bogus",
		},
		{
			name: "duplicate json key rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"slug": "tailscale",`, `"slug": "tailscale", "slug": "other",`, 1)
			},
			wantErr: "invalid JSON",
		},
		{
			name: "tag-only image rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`, `:latest`, 1)
			},
			wantErr: "/runtime/image",
		},
		{
			name:    "missing image tag rejected",
			mutate:  func(s string) string { return strings.Replace(s, ` "imageTag": "v1.82.0",`, ``, 1) },
			wantErr: "/runtime/imageTag",
		},
		{
			name:    "image tag with invalid characters rejected",
			mutate:  func(s string) string { return strings.Replace(s, `"v1.82.0"`, `"v1.82.0 latest"`, 1) },
			wantErr: "/runtime/imageTag",
		},
		{
			name: "image tag naming another digest rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"v1.82.0"`, `"sha256:`+strings.Repeat("f", 64)+`"`, 1)
			},
			wantErr: "/runtime/imageTag",
		},
		{
			name: "image tag longer than 128 characters rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"v1.82.0"`, `"v1.82.0-`+strings.Repeat("x", 121)+`"`, 1)
			},
			wantErr: "/runtime/imageTag",
		},
		{
			name:    "bridge networking rejected",
			mutate:  func(s string) string { return strings.Replace(s, `"network": "host"`, `"network": "bridge"`, 1) },
			wantErr: "/runtime/network",
		},
		{
			name:    "reserved ANDARU_ env rejected",
			mutate:  func(s string) string { return strings.Replace(s, `"TS_HOSTNAME"`, `"ANDARU_HOSTNAME"`, 1) },
			wantErr: "ANDARU_",
		},
		{
			name:    "duplicate env binding collision with runtime.env",
			mutate:  func(s string) string { return strings.Replace(s, `"TS_HOSTNAME"`, `"TS_USERSPACE"`, 1) },
			wantErr: "already bound",
		},
		{
			name:    "bus subscribe wildcard bypass rejected",
			mutate:  func(s string) string { return strings.Replace(s, `"certificate/renewed"`, `"#"`, 1) },
			wantErr: "not one add-ons may use",
		},
		{
			name:    "bus subscribe notification/# rejected",
			mutate:  func(s string) string { return strings.Replace(s, `"certificate/renewed"`, `"notification/+"`, 1) },
			wantErr: "not one add-ons may use",
		},
		{
			name: "bus publish forged notification source rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"notification/addon.tailscale"`, `"notification/engine"`, 1)
			},
			wantErr: "not one add-ons may use",
		},
		{
			name:    "reserved interface en* rejected",
			mutate:  func(s string) string { return strings.Replace(s, `"tailscale0"`, `"ens99"`, 1) },
			wantErr: "/interfaces/0/name",
		},
		{
			name: "certificate-reference without certificate binding rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"type": "secret-reference"`, `"type": "certificate-reference"`, 1)
			},
			wantErr: `requires a "certificate" binding`,
		},
		{
			name: "certificate binding on a string property rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"binding": { "type": "environment", "name": "TS_HOSTNAME" }`, `"binding": { "type": "certificate", "name": "web", "format": "split" }`, 1)
			},
			wantErr: "only supported for certificate-reference",
		},
		{
			name: "certificate binding with unknown format rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"type": "secret-reference",
      "title": "Auth key",
      "binding": { "type": "file", "name": "auth_key", "format": "raw", "env": "TS_AUTHKEY", "prefix": "file:" }`, `"type": "certificate-reference",
      "title": "Certificate",
      "binding": { "type": "certificate", "name": "web", "format": "pkcs12" }`, 1)
			},
			wantErr: "/properties/0/binding/format",
		},
		{
			name: "certificate bundleEnv on split binding rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"type": "secret-reference",
      "title": "Auth key",
      "binding": { "type": "file", "name": "auth_key", "format": "raw", "env": "TS_AUTHKEY", "prefix": "file:" }`, `"type": "certificate-reference",
      "title": "Certificate",
      "binding": { "type": "certificate", "name": "web", "format": "split", "bundleEnv": "TLS_BUNDLE" }`, 1)
			},
			wantErr: "/properties/0/binding/bundleEnv",
		},
		{
			name: "certificate keyEnv colliding with another binding rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"type": "secret-reference",
      "title": "Auth key",
      "binding": { "type": "file", "name": "auth_key", "format": "raw", "env": "TS_AUTHKEY", "prefix": "file:" }`, `"type": "certificate-reference",
      "title": "Certificate",
      "binding": { "type": "certificate", "name": "web", "format": "split", "keyEnv": "TS_HOSTNAME" }`, 1)
			},
			wantErr: "already bound",
		},
		{
			name: "add-on cannot publish certificate events",
			mutate: func(s string) string {
				return strings.Replace(s, `"topic": "notification/addon.tailscale"`, `"topic": "certificate/renewed"`, 1)
			},
			wantErr: `publish topic "certificate/renewed" is not one add-ons may use`,
		},
		{
			name: "add-on cannot subscribe to ACME orders",
			mutate: func(s string) string {
				return strings.Replace(s, `"topic": "certificate/renewed"`, `"topic": "acme-order/+"`, 1)
			},
			wantErr: `subscribe topic "acme-order/+" is not one add-ons may use`,
		},
		{
			name: "add-on cannot publish another add-on's notifications",
			mutate: func(s string) string {
				return strings.Replace(s, `"notification/addon.tailscale"`, `"notification/addon.other"`, 1)
			},
			wantErr: `publish topic "notification/addon.other" is not one add-ons may use`,
		},
		{
			name: "add-on cannot subscribe to dynamic DNS jobs",
			mutate: func(s string) string {
				return strings.Replace(s, `"topic": "certificate/renewed"`, `"topic": "ddns-update/#"`, 1)
			},
			wantErr: `subscribe topic "ddns-update/#" is not one add-ons may use`,
		},
		{
			name: "add-on cannot subscribe to a topic not allowed for add-ons",
			mutate: func(s string) string {
				return strings.Replace(s, `"topic": "certificate/renewed"`, `"topic": "certificate/+"`, 1)
			},
			wantErr: `subscribe topic "certificate/+" is not one add-ons may use`,
		},
		{
			name:    "add-on cannot claim a WireGuard interface name",
			mutate:  func(s string) string { return strings.Replace(s, `"name": "tailscale0"`, `"name": "wg0"`, 1) },
			wantErr: "/interfaces/0/name",
		},
		{
			name: "stopTimeoutSeconds above 10 rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `"network": "host",`, `"network": "host", "stopTimeoutSeconds": 15,`, 1)
			},
			wantErr: "/runtime/stopTimeoutSeconds",
		},
		{
			name: "unprivileged profile cannot request capabilities",
			mutate: func(s string) string {
				return strings.Replace(s, `"profile": "network-interface"`, `"profile": "unprivileged"`, 1)
			},
			wantErr: "/runtime/capabilities",
		},
		{
			name:    "network-interface profile needs systemAccess",
			mutate:  dropSystemAccess,
			wantErr: "/systemAccess: the network-interface profile requires systemAccess",
		},
		{
			name: "capabilities need systemAccess",
			mutate: func(s string) string {
				return strings.Replace(dropSystemAccess(s), `"profile": "network-interface"`, `"profile": "unprivileged"`, 1)
			},
			wantErr: "/runtime/capabilities: only an add-on with systemAccess may request capabilities",
		},
		{
			name: "devices need systemAccess",
			mutate: func(s string) string {
				s = strings.Replace(dropSystemAccess(s), `"capabilities": ["NET_ADMIN"],`, ``, 1)
				return strings.Replace(s, `"profile": "network-interface",`, ``, 1)
			},
			wantErr: "/runtime/devices: only an add-on with systemAccess may request devices",
		},
		{
			name:    "systemAccess needs a reason",
			mutate:  func(s string) string { return strings.Replace(s, `["Creates the tailscale0 interface."]`, `[]`, 1) },
			wantErr: "/systemAccess/reasons",
		},
		{
			name: "a systemAccess reason is not blank",
			mutate: func(s string) string {
				return strings.Replace(s, `"Creates the tailscale0 interface."]`, `"Creates the tailscale0 interface.", " "]`, 1)
			},
			wantErr: "text must not be empty",
		},
		{
			name: "systemAccess takes at most 8 reasons",
			mutate: func(s string) string {
				return strings.Replace(s, `["Creates the tailscale0 interface."]`, `["1", "2", "3", "4", "5", "6", "7", "8", "9"]`, 1)
			},
			wantErr: "/systemAccess/reasons: systemAccess needs 1 to 8 reasons",
		},
		{
			name: "a systemAccess reason is at most 200 characters",
			mutate: func(s string) string {
				return strings.Replace(s, `"Creates the tailscale0 interface."]`, `"Creates the tailscale0 interface.", "`+strings.Repeat("é", 201)+`"]`, 1)
			},
			wantErr: "/systemAccess/reasons/1",
		},
		{
			name: "a systemAccess reason has no control characters",
			mutate: func(s string) string {
				return strings.Replace(s, `"Creates the tailscale0 interface."]`, `"Creates the\ttailscale0 interface."]`, 1)
			},
			wantErr: "/systemAccess/reasons/0",
		},
		{
			name: "a systemAccess reason ends in no control character either",
			mutate: func(s string) string {
				return strings.Replace(s, `"Creates the tailscale0 interface."]`, `"Creates the tailscale0 interface.\n"]`, 1)
			},
			wantErr: "/systemAccess/reasons/0",
		},
		{
			name: "systemAccess reasons name different translations",
			mutate: func(s string) string {
				return strings.Replace(s, `["Creates the tailscale0 interface."]`, `[{"i18n": "r"}, {"i18n": "r"}]`, 1)
			},
			wantErr: "/systemAccess/reasons/1: duplicate",
		},
		{
			name: "systemAccess reasons differ",
			mutate: func(s string) string {
				return strings.Replace(s, `"Creates the tailscale0 interface."]`, `"Creates the tailscale0 interface.", "Creates the tailscale0 interface."]`, 1)
			},
			wantErr: "/systemAccess/reasons/1: duplicate",
		},
		{
			name:    "systemAccess takes only reasons",
			mutate:  func(s string) string { return strings.Replace(s, `"reasons": `, `"root": true, "reasons": `, 1) },
			wantErr: "/systemAccess/root",
		},
		{
			name:    "hostAccess needs a protocol",
			mutate:  func(s string) string { return withHostAccess(s, `{ "protocol": "icmp", "port": 1 }`) },
			wantErr: "/runtime/hostAccess/0/protocol",
		},
		{
			name:    "hostAccess needs a port",
			mutate:  func(s string) string { return withHostAccess(s, `{ "protocol": "tcp", "port": 0 }`) },
			wantErr: "/runtime/hostAccess/0/port",
		},
		{
			name: "hostAccess refuses duplicates",
			mutate: func(s string) string {
				return withHostAccess(s, `{ "protocol": "tcp", "port": 8443 }, { "protocol": "tcp", "port": 8443 }`)
			},
			wantErr: "/runtime/hostAccess/1: duplicate",
		},
		{
			name:    "null in manifest rejected",
			mutate:  func(s string) string { return strings.Replace(s, `"backup": false`, `"backup": null`, 1) },
			wantErr: "null",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseManifest([]byte(tc.mutate(validTailscaleManifest)))
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if tc.isVer && !errors.Is(err, ErrUnsupportedManifestVersion) {
				t.Fatalf("got %v, want ErrUnsupportedManifestVersion", err)
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestValidateSettingsDefaultsNullAndConstraints(t *testing.T) {
	m, err := ParseManifest([]byte(validTailscaleManifest))
	if err != nil {
		t.Fatal(err)
	}

	// Empty input materializes defaults (acceptRoutes=false, logLevel=["INFO"]).
	out, errs := ValidateSettings(m, map[string]any{}, nil, nil)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %+v", errs)
	}
	if out["acceptRoutes"] != false {
		t.Fatalf("acceptRoutes = %v, want false", out["acceptRoutes"])
	}
	if got, ok := out["logLevel"].([]any); !ok || len(got) != 1 || got[0] != "INFO" {
		t.Fatalf("logLevel = %#v, want [INFO]", out["logLevel"])
	}

	// Explicit null rejected; unknown setting rejected; invalid CIDR rejected; duplicate CIDR rejected.
	_, errs = ValidateSettings(m, map[string]any{
		"hostname":        nil,
		"unknownKey":      "x",
		"advertiseRoutes": []any{"192.168.10.0/24", "192.168.10.0/24", "not-a-cidr"},
	}, nil, nil)
	if len(errs) < 4 {
		t.Fatalf("expected >=4 errors, got %+v", errs)
	}

	// Valid settings with secret ref and CIDR list pass.
	out, errs = ValidateSettings(m, map[string]any{
		"hostname":        "andaru-gw",
		"advertiseRoutes": []any{"192.168.10.0/24", "fd00::/48"},
		"authKey":         map[string]any{"secret": "auth_key"},
	}, nil, nil)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %+v", errs)
	}
	if out["hostname"] != "andaru-gw" {
		t.Fatalf("hostname = %v", out["hostname"])
	}
}

func TestLoadCatalog(t *testing.T) {
	// Missing dir returns empty catalog.
	empty, err := LoadCatalog(filepath.Join(t.TempDir(), "missing"))
	if err != nil || len(empty.All()) != 0 {
		t.Fatalf("missing dir: %v %+v", err, empty)
	}

	dir := t.TempDir()
	writeTestAddon(t, dir, "tailscale", validTailscaleManifest)
	cat, err := LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.All()) != 1 {
		t.Fatalf("len = %d", len(cat.All()))
	}
	if m, ok := cat.ByID("org.andaru.tailscale"); !ok || m.Slug != "tailscale" {
		t.Fatalf("ByID: %v %+v", ok, m)
	}
	if m, ok := cat.BySlug("tailscale"); !ok || m.ID != "org.andaru.tailscale" {
		t.Fatalf("BySlug: %v %+v", ok, m)
	}

	// Duplicate interface across two add-ons fails catalog load.
	other := strings.Replace(validTailscaleManifest, `"org.andaru.tailscale"`, `"org.andaru.other"`, 1)
	other = strings.Replace(other, `"slug": "tailscale"`, `"slug": "other"`, 1)
	other = strings.Replace(other, `"notification/addon.tailscale"`, `"notification/addon.other"`, 1)
	writeTestAddon(t, dir, "other", other)
	if _, err := LoadCatalog(dir); err == nil || !strings.Contains(err.Error(), "tailscale0") {
		t.Fatalf("expected duplicate interface error, got %v", err)
	}
}

func TestManifestCaseCollisionAndWebUIOrigin(t *testing.T) {
	// Storage names differing only by case collide on ANDARU_STORAGE_<UPPER_NAME>.
	dupStorage := strings.Replace(validTailscaleManifest,
		`{ "name": "state", "purpose": "state", "mountPath": "/var/lib/tailscale", "backup": false }`,
		`{ "name": "state", "purpose": "state", "mountPath": "/var/lib/tailscale", "backup": false }, { "name": "STATE", "purpose": "data", "mountPath": "/var/lib/other", "backup": false }`, 1)
	if _, err := ParseManifest([]byte(dupStorage)); err == nil || !strings.Contains(err.Error(), "ANDARU_STORAGE_STATE") {
		t.Fatalf("expected storage env collision, got %v", err)
	}

	// Secret file names differing only by case collide on ANDARU_SECRET_<UPPER_NAME>_FILE.
	dupSecret := strings.Replace(validTailscaleManifest,
		`"binding": { "type": "file", "name": "auth_key", "format": "raw", "env": "TS_AUTHKEY", "prefix": "file:" }`,
		`"binding": { "type": "file", "name": "auth_key", "format": "raw", "env": "TS_AUTHKEY", "prefix": "file:" } }, { "name": "secondKey", "type": "secret-reference", "title": "Second", "binding": { "type": "file", "name": "AUTH_KEY" }`, 1)
	if _, err := ParseManifest([]byte(dupSecret)); err == nil || !strings.Contains(err.Error(), "ANDARU_SECRET_AUTH_KEY_FILE") {
		t.Fatalf("expected secret file env collision, got %v", err)
	}

	// WebUI without hostnameSetting is rejected so add-on WebUI never shares Andaru's host.
	noHostWebUI := strings.Replace(validTailscaleManifest,
		`"logs": [`,
		`"endpoints": [{ "name": "ui", "protocol": "https", "port": 8443, "exposure": "managed" }], "webui": { "title": "UI", "permission": "view", "endpoint": "ui", "path": "/" }, "logs": [`, 1)
	if _, err := ParseManifest([]byte(noHostWebUI)); err == nil || !strings.Contains(err.Error(), "/webui/hostnameSetting") {
		t.Fatalf("expected missing hostnameSetting rejection, got %v", err)
	}
}

func TestManifestHardeningRegressions(t *testing.T) {
	// Registry with host:port accepted; unqualified image rejected.
	withPort := strings.Replace(validTailscaleManifest, "ghcr.io/tailscale/tailscale@sha256:", "registry.local:5000/org/tailscale@sha256:", 1)
	if _, err := ParseManifest([]byte(withPort)); err != nil {
		t.Fatalf("expected host:port registry to pass, got %v", err)
	}
	unqualified := strings.Replace(validTailscaleManifest, "ghcr.io/tailscale/tailscale@sha256:", "tailscale/tailscale@sha256:", 1)
	if _, err := ParseManifest([]byte(unqualified)); err == nil {
		t.Fatal("expected unqualified image without registry domain to be rejected")
	}

	// Explicit stopTimeoutSeconds: 0 rejected rather than defaulted.
	zeroStop := strings.Replace(validTailscaleManifest, `"network": "host",`, `"network": "host", "stopTimeoutSeconds": 0,`, 1)
	if _, err := ParseManifest([]byte(zeroStop)); err == nil || !strings.Contains(err.Error(), "stopTimeoutSeconds") {
		t.Fatalf("expected stopTimeoutSeconds=0 rejection, got %v", err)
	}

	// Newline in static runtime.env value rejected.
	nlEnv := strings.Replace(validTailscaleManifest, `"TS_USERSPACE": "false"`, `"TS_USERSPACE": "false\nEVIL=1"`, 1)
	if _, err := ParseManifest([]byte(nlEnv)); err == nil {
		t.Fatal("expected newline in runtime.env to be rejected")
	}

	// Storage mountPath under /run/andaru rejected.
	reservedMount := strings.Replace(validTailscaleManifest, `"/var/lib/tailscale"`, `"/run/andaru/secrets"`, 1)
	if _, err := ParseManifest([]byte(reservedMount)); err == nil || !strings.Contains(err.Error(), "/run/andaru") {
		t.Fatalf("expected /run/andaru storage mount rejection, got %v", err)
	}

	// Reserved "number" type rejected (Andaru canonical JSON profile is integer-only).
	numProp := strings.Replace(validTailscaleManifest, `"type": "boolean",`, `"type": "number",`, 1)
	if _, err := ParseManifest([]byte(numProp)); err == nil || !strings.Contains(err.Error(), "integer-only") {
		t.Fatalf("expected reserved number type rejection, got %v", err)
	}

	// Settings hostile inputs: NUL byte, newline in env-bound setting, IPv6 zone ID.
	m, err := ParseManifest([]byte(`{
	  "manifestVersion": 1, "description": "Test add-on.", "id": "org.test.probe", "slug": "probe", "name": "Probe", "version": "1.0.0",
	  "application": {"name":"Probe","version":"1"}, "requires": [{"name":"andaru.extension-api","version":">=1.0.0 <2.0.0"}],
	  "permissions": [{"name":"view","title":"View"}],
	  "runtime": {"image":"ghcr.io/org/probe@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1","network":"host"},
	  "properties": [
	    {"name":"note","type":"string","title":"Note","binding":{"type":"environment","name":"NOTE"}},
	    {"name":"addr","type":"string","format":"ipv6","title":"Addr"}
	  ]
	}`))
	if err != nil {
		t.Fatalf("parse probe manifest: %v", err)
	}
	if _, errs := ValidateSettings(m, map[string]any{"note": "a\nB=1"}, nil, nil); len(errs) == 0 {
		t.Fatal("expected newline in env-bound string setting to be rejected")
	}
	if _, errs := ValidateSettings(m, map[string]any{"note": "a\x00b"}, nil, nil); len(errs) == 0 {
		t.Fatal("expected NUL byte in string setting to be rejected")
	}
	if _, errs := ValidateSettings(m, map[string]any{"addr": "fe80::1%eth0"}, nil, nil); len(errs) == 0 {
		t.Fatal("expected IPv6 zone ID to be rejected")
	}
}

func TestEndpointPortSetting(t *testing.T) {
	good := `{
	  "manifestVersion": 1, "description": "Test add-on.", "id": "org.test.web", "slug": "web", "name": "Web", "version": "1.0.0",
	  "application": {"name":"Web","version":"1"}, "requires": [{"name":"andaru.extension-api","version":">=1.0.0 <2.0.0"}],
	  "permissions": [{"name":"view","title":"View"}],
	  "runtime": {"image":"ghcr.io/org/web@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1","network":"host"},
	  "endpoints": [{"name":"http","protocol":"http","port":8080,"portSetting":"/httpPort","exposure":"internal"}],
	  "properties": [
	    {"name":"httpPort","type":"integer","minimum":1024,"maximum":65535,"default":8080,"title":"HTTP port","binding":{"type":"environment","name":"PORT"}}
	  ]
	}`
	m, err := ParseManifest([]byte(good))
	if err != nil {
		t.Fatalf("ParseManifest good portSetting: %v", err)
	}
	if p, ok := m.EndpointPort("http", map[string]any{"httpPort": 8181}); !ok || p != 8181 {
		t.Fatalf("EndpointPort override = %d, %v; want 8181, true", p, ok)
	}
	if p, ok := m.EndpointPort("http", nil); !ok || p != 8080 {
		t.Fatalf("EndpointPort default = %d, %v; want 8080, true", p, ok)
	}

	unbounded := strings.Replace(good, `"maximum":65535,`, `"maximum":70000,`, 1)
	if _, err := ParseManifest([]byte(unbounded)); err == nil || !strings.Contains(err.Error(), "/endpoints/0/portSetting") {
		t.Fatalf("expected unbounded portSetting rejection, got %v", err)
	}
	privileged := strings.Replace(good, `"minimum":1024,`, `"minimum":80,`, 1)
	if _, err := ParseManifest([]byte(privileged)); err == nil || !strings.Contains(err.Error(), "only an add-on with systemAccess may listen below port 1024") {
		t.Fatalf("expected a rootless port setting reaching below 1024 rejected, got %v", err)
	}
	wrongType := strings.Replace(good, `"type":"integer","minimum":1024,"maximum":65535,"default":8080`, `"type":"string","default":"8080"`, 1)
	if _, err := ParseManifest([]byte(wrongType)); err == nil || !strings.Contains(err.Error(), "/endpoints/0/portSetting") {
		t.Fatalf("expected non-integer portSetting rejection, got %v", err)
	}
}

func TestReservedSlugsRejected(t *testing.T) {
	for _, slug := range []string{"bus-socket", "catalog"} {
		if ValidSlug(slug) {
			t.Fatalf("ValidSlug accepted reserved slug %s", slug)
		}
		raw := strings.Replace(validTailscaleManifest, `"slug": "tailscale"`, `"slug": "`+slug+`"`, 1)
		if _, err := ParseManifest([]byte(raw)); err == nil {
			t.Fatalf("ParseManifest accepted reserved slug %s", slug)
		}
	}
}

func TestCertificateReferenceManifestAndSettings(t *testing.T) {
	raw := strings.Replace(validTailscaleManifest, `"type": "secret-reference",
      "title": "Auth key",
      "binding": { "type": "file", "name": "auth_key", "format": "raw", "env": "TS_AUTHKEY", "prefix": "file:" }`, `"type": "certificate-reference",
      "title": "Certificate",
      "binding": { "type": "certificate", "name": "web", "format": "split", "certEnv": "TLS_CERT", "keyEnv": "TLS_KEY" }`, 1)
	m, err := ParseManifest([]byte(raw))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	b := m.Properties[0].Binding
	if b.Type != "certificate" || b.Format != "split" || b.CertEnv != "TLS_CERT" || b.KeyEnv != "TLS_KEY" {
		t.Fatalf("binding = %+v", b)
	}
	const id = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	if _, errs := ValidateSettings(m, map[string]any{"authKey": id}, nil, map[string]bool{id: true}); len(errs) != 0 {
		t.Fatalf("known certificate refused: %+v", errs)
	}
	if _, errs := ValidateSettings(m, map[string]any{"authKey": id}, nil, map[string]bool{}); len(errs) == 0 || !strings.Contains(errs[0].Message, "unknown certificate") {
		t.Fatalf("dangling certificate accepted: %+v", errs)
	}
	if _, errs := ValidateSettings(m, map[string]any{"authKey": "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"}, nil, nil); len(errs) == 0 {
		t.Fatal("non-certificate id accepted")
	}
}

// dropSystemAccess removes the systemAccess object from the valid manifest.
func dropSystemAccess(s string) string {
	return strings.Replace(s, `"systemAccess": { "reasons": ["Creates the tailscale0 interface."] },`, ``, 1)
}

// withJournalAccess gives the manifest a journalAccess grant with reasons, JSON items.
func withJournalAccess(s, reasons string) string {
	return strings.Replace(s, `"interfaces": [`, `"journalAccess": { "reasons": [`+reasons+`] }, "interfaces": [`, 1)
}

func TestJournalAccess(t *testing.T) {
	m, err := ParseManifest([]byte(withJournalAccess(rootlessManifest(), `"Ships the box's logs."`)))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if m.JournalAccess == nil || len(m.JournalAccess.Reasons) != 1 || m.JournalAccess.Reasons[0] != (Text{Literal: "Ships the box's logs."}) {
		t.Fatalf("journalAccess = %+v", m.JournalAccess)
	}
	for _, tc := range []struct{ name, manifest, wantErr string }{
		{"needs a reason", withJournalAccess(rootlessManifest(), ``), "/journalAccess/reasons: journalAccess needs 1 to 8 reasons"},
		{"at most 8 reasons", withJournalAccess(rootlessManifest(), `"1", "2", "3", "4", "5", "6", "7", "8", "9"`), "/journalAccess/reasons: journalAccess needs 1 to 8 reasons"},
		{"a reason has no control characters", withJournalAccess(rootlessManifest(), `"a\tb"`), "/journalAccess/reasons/0: a journalAccess reason must be"},
		{"a reason is at most 200 characters", withJournalAccess(rootlessManifest(), `"`+strings.Repeat("é", 201)+`"`), "/journalAccess/reasons/0"},
		{"reasons differ", withJournalAccess(rootlessManifest(), `"Logs.", " Logs. "`), "/journalAccess/reasons/1: duplicate journalAccess reason"},
		{"takes only reasons", strings.Replace(withJournalAccess(rootlessManifest(), `"Logs."`), `"journalAccess": {`, `"journalAccess": { "write": true,`, 1), "/journalAccess/write"},
		{"only rootless", withJournalAccess(validTailscaleManifest, `"Logs."`), "/journalAccess: only a rootless add-on takes journalAccess"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseManifest([]byte(tc.manifest)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// withPfbAccess gives the manifest a pfblockerngAccess grant with reasons, JSON items, and the extension API that has it.
func withPfbAccess(s, reasons string) string {
	s = strings.Replace(s, `">=1.0.0 <2.0.0"`, `">=1.1.0 <2.0.0"`, 1)
	return strings.Replace(s, `"interfaces": [`, `"pfblockerngAccess": { "reasons": [`+reasons+`] }, "interfaces": [`, 1)
}

// Andaru's extension API is 1.1.0: a range that starts there is met, and one that needs more is for a newer Andaru.
func TestExtensionAPIVersion(t *testing.T) {
	for _, r := range []string{">=1.1.0 <2.0.0", "1.1.0", ">1.0.0"} {
		if _, err := ParseManifest([]byte(strings.Replace(validTailscaleManifest, `">=1.0.0 <2.0.0"`, `"`+r+`"`, 1))); err != nil {
			t.Errorf("range %q: %v", r, err)
		}
	}
	for _, r := range []string{">=1.2.0 <2.0.0", "1.0.0", "<1.1.0", ">=1.0.0 <1.1.0"} {
		_, err := ParseManifest([]byte(strings.Replace(validTailscaleManifest, `">=1.0.0 <2.0.0"`, `"`+r+`"`, 1)))
		if !errors.Is(err, ErrUnsupportedManifestVersion) || !strings.Contains(err.Error(), "is not satisfied by 1.1.0") {
			t.Errorf("range %q: err = %v, want it left to another Andaru", r, err)
		}
	}
	// A range for a newer API counts before a key that this Andaru does not know, which is what lets an older Andaru
	// leave out an entry with a new key and keep the rest of the catalog.
	newer := strings.Replace(strings.Replace(validTailscaleManifest, `">=1.0.0 <2.0.0"`, `">=1.2.0 <2.0.0"`, 1), `"interfaces": [`, `"laterAccess": {}, "interfaces": [`, 1)
	if _, err := ParseManifest([]byte(newer)); !errors.Is(err, ErrUnsupportedManifestVersion) {
		t.Errorf("a newer range with an unknown key: err = %v, want it left to another Andaru", err)
	}
	if _, err := ParseManifest([]byte(strings.Replace(newer, `">=1.2.0 <2.0.0"`, `">=1.1.0 <2.0.0"`, 1))); err == nil || errors.Is(err, ErrUnsupportedManifestVersion) || !strings.Contains(err.Error(), "laterAccess") {
		t.Errorf("a met range with an unknown key: err = %v, want the key refused", err)
	}
}

func TestPfBlockerNGAccess(t *testing.T) {
	m, err := ParseManifest([]byte(withPfbAccess(rootlessManifest(), `"Refuses listed clients."`)))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if m.PfBlockerNGAccess == nil || len(m.PfBlockerNGAccess.Reasons) != 1 || m.PfBlockerNGAccess.Reasons[0] != (Text{Literal: "Refuses listed clients."}) {
		t.Fatalf("pfblockerngAccess = %+v", m.PfBlockerNGAccess)
	}
	// Any range that leaves API 1.0.0 out and has 1.1.0 will do.
	if _, err := ParseManifest([]byte(strings.Replace(withPfbAccess(rootlessManifest(), `"Asks."`), `">=1.1.0 <2.0.0"`, `">1.0.0"`, 1))); err != nil {
		t.Fatalf("with the range >1.0.0: %v", err)
	}
	if _, err := ParseManifest([]byte(withJournalAccess(withPfbAccess(rootlessManifest(), `"Asks."`), `"Logs."`))); err != nil {
		t.Fatalf("with journalAccess too: %v", err)
	}
	for _, tc := range []struct{ name, manifest, wantErr string }{
		{"needs a reason", withPfbAccess(rootlessManifest(), ``), "/pfblockerngAccess/reasons: pfblockerngAccess needs 1 to 8 reasons"},
		{"a reason has no control characters", withPfbAccess(rootlessManifest(), `"a\tb"`), "/pfblockerngAccess/reasons/0: a pfblockerngAccess reason must be"},
		{"reasons differ", withPfbAccess(rootlessManifest(), `"Asks.", " Asks. "`), "/pfblockerngAccess/reasons/1: duplicate pfblockerngAccess reason"},
		{"takes only reasons", strings.Replace(withPfbAccess(rootlessManifest(), `"Asks."`), `"pfblockerngAccess": {`, `"pfblockerngAccess": { "api": true,`, 1), "/pfblockerngAccess/api"},
		{"only rootless", withPfbAccess(validTailscaleManifest, `"Asks."`), "/pfblockerngAccess: only a rootless add-on takes pfblockerngAccess"},
		// An Andaru with API 1.0.0 refuses the key and the whole catalog with it, so the range must leave that Andaru out.
		{"not with a range that API 1.0.0 meets", strings.Replace(withPfbAccess(rootlessManifest(), `"Asks."`), `">=1.1.0 <2.0.0"`, `">=1.0.0 <2.0.0"`, 1), "/pfblockerngAccess: pfblockerngAccess needs andaru.extension-api 1.1.0 or newer"},
		{"not with a range that API 1.0.0 meets, whatever its form", strings.Replace(withPfbAccess(rootlessManifest(), `"Asks."`), `">=1.1.0 <2.0.0"`, `"<=1.1.0"`, 1), "/pfblockerngAccess: pfblockerngAccess needs andaru.extension-api 1.1.0 or newer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseManifest([]byte(tc.manifest)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// withHostAccess gives the valid manifest's runtime a hostAccess list.
func withHostAccess(s, items string) string {
	return strings.Replace(s, `"network": "host",`, `"network": "host", "hostAccess": [`+items+`],`, 1)
}

// rootlessManifest is the valid manifest as an add-on without systemAccess: no capabilities, devices or interface.
func rootlessManifest() string {
	s := dropSystemAccess(validTailscaleManifest)
	s = strings.Replace(s, `"profile": "network-interface",`, ``, 1)
	s = strings.Replace(s, `"capabilities": ["NET_ADMIN"],`, ``, 1)
	return strings.Replace(s, `"devices": ["/dev/net/tun"],`, ``, 1)
}

func TestRootlessManifest(t *testing.T) {
	m, err := ParseManifest([]byte(withHostAccess(rootlessManifest(), `{ "protocol": "tcp", "port": 8443 }`)))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if m.SystemAccess != nil || m.Runtime.Profile != "unprivileged" || len(m.Runtime.HostAccess) != 1 || m.Runtime.HostAccess[0] != (HostAccess{Protocol: "tcp", Port: 8443}) {
		t.Fatalf("rootless manifest = %+v, %+v", m.SystemAccess, m.Runtime)
	}
	low := strings.Replace(rootlessManifest(), `"interfaces": [`, `"endpoints": [{ "name": "web", "protocol": "http", "port": 80, "exposure": "internal" }], "interfaces": [`, 1)
	if _, err := ParseManifest([]byte(low)); err == nil || !strings.Contains(err.Error(), "/endpoints/0/port: only an add-on with systemAccess") {
		t.Fatalf("rootless port 80: %v", err)
	}
	withCmd := strings.Replace(rootlessManifest(), `"interfaces": [`, `"health": { "healthCmd": ["true"] }, "interfaces": [`, 1)
	if _, err := ParseManifest([]byte(withCmd)); err == nil || !strings.Contains(err.Error(), "/health/healthCmd") {
		t.Fatalf("rootless healthCmd: %v", err)
	}
	full, err := ParseManifest([]byte(validTailscaleManifest))
	if err != nil || full.SystemAccess == nil || len(full.SystemAccess.Reasons) != 1 || full.SystemAccess.Reasons[0] != (Text{Literal: "Creates the tailscale0 interface."}) {
		t.Fatalf("systemAccess = %+v, %v", full.SystemAccess, err)
	}
	// A reason's 200 characters are characters, not bytes.
	wide := strings.Replace(validTailscaleManifest, `"Creates the tailscale0 interface."]`, `"`+strings.Repeat("界", 200)+`"]`, 1)
	if _, err := ParseManifest([]byte(wide)); err != nil {
		t.Fatalf("200-character reason: %v", err)
	}
}

// withPorts gives the rootless manifest a ports section.
func withPorts(ports string) string {
	return strings.Replace(rootlessManifest(), `"interfaces": [`, `"ports": `+ports+`, "interfaces": [`, 1)
}

func TestManifestPorts(t *testing.T) {
	m, err := ParseManifest([]byte(withPorts(`{ "fixed": [{ "name": "dns", "protocol": "udp", "port": 53 }, { "name": "media", "protocol": "udp", "port": 10000, "lastPort": 10255 }], "userDefined": true }`)))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	want := []PortSpec{{Name: "dns", Protocol: "udp", Port: 53}, {Name: "media", Protocol: "udp", Port: 10000, LastPort: 10255}}
	if m.Ports == nil || !m.Ports.UserDefined || len(m.Ports.Fixed) != 2 || m.Ports.Fixed[0] != want[0] || m.Ports.Fixed[1] != want[1] {
		t.Fatalf("ports = %+v", m.Ports)
	}
	for _, tc := range []struct{ ports, want string }{
		{`{ "fixed": [{ "name": "Web", "protocol": "tcp", "port": 80 }] }`, "/ports/fixed/0/name"},
		{`{ "fixed": [{ "name": "web", "protocol": "sctp", "port": 80 }] }`, "/ports/fixed/0/protocol"},
		{`{ "fixed": [{ "name": "web", "protocol": "tcp", "port": 0 }] }`, "/ports/fixed/0/port"},
		{`{ "fixed": [{ "name": "web", "protocol": "tcp", "port": 80, "lastPort": 80 }] }`, "/ports/fixed/0/lastPort"},
		{`{ "fixed": [{ "name": "web", "protocol": "tcp", "port": 1000, "lastPort": 1256 }] }`, "/ports/fixed/0/lastPort"},
		{`{ "fixed": [{ "name": "web", "protocol": "tcp", "port": 80 }, { "name": "web", "protocol": "udp", "port": 80 }] }`, "/ports/fixed/1/name"},
		{`{ "fixed": [{ "name": "web", "protocol": "tcp", "port": 80, "title": "Web" }] }`, "/ports/fixed/0/title"},
		{`{ "userDefined": false }`, "/ports: a ports section needs fixed ports or userDefined"},
		{`{ "fixed": [{ "name": "rtp", "protocol": "udp", "port": 10000, "lastPort": 10010 }, { "name": "rtp_10000", "protocol": "tcp", "port": 80 }] }`, "/ports/fixed/1/name: port name is a per-port variable of range rtp"},
	} {
		if _, err := ParseManifest([]byte(withPorts(tc.ports))); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want %s", tc.ports, err, tc.want)
		}
	}
	// Root binds an add-on's ports through socket units; an add-on with system access binds its own.
	withSystem := strings.Replace(validTailscaleManifest, `"interfaces": [`, `"ports": { "userDefined": true }, "interfaces": [`, 1)
	if _, err := ParseManifest([]byte(withSystem)); err == nil || !strings.Contains(err.Error(), "/ports: only a rootless add-on") {
		t.Fatalf("system access with ports: %v", err)
	}
	// ports.json is the descriptor map's file in the settings directory.
	reserved := strings.Replace(rootlessManifest(), `"properties": [`, `"properties": [{ "name": "notes", "type": "text", "title": "Notes", "binding": { "type": "file", "name": "ports", "format": "json" } },`, 1)
	if _, err := ParseManifest([]byte(reserved)); err == nil || !strings.Contains(err.Error(), "ports is reserved") {
		t.Fatalf("settings file named ports: %v", err)
	}
}

func TestManifestSettingsActivation(t *testing.T) {
	reload := withScripts(strings.Replace(rootlessManifest(), `"network": "host",`, `"network": "host", "settingsActivation": "reload",`, 1), `{ "reload": "scripts/main.star" }`)
	m, err := ParseManifest([]byte(reload))
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if m.Runtime.SettingsActivation != "reload" {
		t.Fatalf("settingsActivation = %q", m.Runtime.SettingsActivation)
	}
	// An add-on with system access runs a Quadlet, which has no reload.
	withSystem := strings.Replace(validTailscaleManifest, `"network": "host",`, `"network": "host", "settingsActivation": "reload",`, 1)
	if _, err := ParseManifest([]byte(withSystem)); err == nil || !strings.Contains(err.Error(), "/runtime/settingsActivation: only a rootless add-on reloads") {
		t.Fatalf("system access with reload: %v", err)
	}
	other := strings.Replace(rootlessManifest(), `"network": "host",`, `"network": "host", "settingsActivation": "restart",`, 1)
	if _, err := ParseManifest([]byte(other)); err == nil || !strings.Contains(err.Error(), `/runtime/settingsActivation: settingsActivation must be "recreate" or "reload"`) {
		t.Fatalf("unknown activation: %v", err)
	}
}

// withScripts gives a manifest a scripts section.
func withScripts(s, scripts string) string {
	return strings.Replace(s, `"interfaces": [`, `"scripts": `+scripts+`, "interfaces": [`, 1)
}

func TestManifestScripts(t *testing.T) {
	reload := strings.Replace(rootlessManifest(), `"network": "host",`, `"network": "host", "settingsActivation": "reload",`, 1)
	sockets := strings.Replace(reload, `"interfaces": [`, `"sockets": ["admin", "master"], "interfaces": [`, 1)
	m, err := ParseManifest([]byte(withScripts(sockets, `{ "render": "scripts/main.star", "events": { "certificate/renewed": "scripts/events.star" }, "reload": "scripts/main.star" }`)))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	want := Scripts{Render: "scripts/main.star", Events: map[string]string{"certificate/renewed": "scripts/events.star"}, Reload: "scripts/main.star"}
	if m.Scripts == nil || !reflect.DeepEqual(*m.Scripts, want) || !slices.Equal(m.Sockets, []string{"admin", "master"}) {
		t.Fatalf("scripts = %+v, sockets = %v", m.Scripts, m.Sockets)
	}
	for _, tc := range []struct{ manifest, want string }{
		{withScripts(rootlessManifest(), `{ "render": "main.star" }`), "/scripts/render: a script is scripts/<name>.star"},
		{withScripts(rootlessManifest(), `{ "render": "scripts/../x.star" }`), "/scripts/render: a script is scripts/<name>.star"},
		{withScripts(rootlessManifest(), `{ "render": "scripts/main_test.star" }`), "/scripts/render: a test file is no entry point"},
		{withScripts(rootlessManifest(), `{ "events": { "dns/changed": "scripts/main.star" } }`), "/scripts/events/dns~1changed: the topic is not in bus.subscribe"},
		{withScripts(rootlessManifest(), `{ "reload": "scripts/main.star" }`), `/scripts/reload: only an add-on whose settingsActivation is "reload" has a reload handler`},
		{withScripts(rootlessManifest(), `{ "colour": "scripts/main.star" }`), "/scripts/colour"},
		{withScripts(rootlessManifest(), `{}`), "/scripts: a scripts section names at least one script"},
		{reload, `/scripts/reload: an add-on whose settingsActivation is "reload" needs a reload handler`},
		{strings.Replace(rootlessManifest(), `"interfaces": [`, `"sockets": ["Admin"], "interfaces": [`, 1), "/sockets/0: invalid socket name"},
		{strings.Replace(rootlessManifest(), `"interfaces": [`, `"sockets": ["a", "a"], "interfaces": [`, 1), "/sockets/1: duplicate socket name"},
		{strings.Replace(validTailscaleManifest, `"interfaces": [`, `"sockets": ["admin"], "interfaces": [`, 1), "/sockets: only a rootless add-on has sockets"},
		{withScripts(validTailscaleManifest, `{ "events": { "certificate/renewed": "scripts/main.star" } }`), "/scripts/events: only a rootless add-on handles events"},
	} {
		if _, err := ParseManifest([]byte(tc.manifest)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("error %v, want %s", err, tc.want)
		}
	}
	// An add-on with system access may still render its settings files.
	if _, err := ParseManifest([]byte(withScripts(validTailscaleManifest, `{ "render": "scripts/main.star" }`))); err != nil {
		t.Fatalf("system access render: %v", err)
	}
}

// A disabled add-on may still lack a required setting: it is installed disabled, then configured. Any other error
// stays an error.
func TestValidateDisabledSettingsAllowsMissingRequired(t *testing.T) {
	m, err := ParseManifest([]byte(validTailscaleManifest))
	if err != nil {
		t.Fatal(err)
	}
	m.Properties = append(m.Properties, Property{Name: "authKey", Type: "string", Required: true})
	if _, errs := ValidateSettings(m, map[string]any{}, nil, nil); len(errs) != 1 || errs[0].Key != string(settingsRequired) {
		t.Fatalf("enabled: %+v", errs)
	}
	if _, errs := ValidateDisabledSettings(m, map[string]any{}, nil, nil); len(errs) != 0 {
		t.Fatalf("disabled: %+v", errs)
	}
	if _, errs := ValidateDisabledSettings(m, map[string]any{"unknown": 1}, nil, nil); len(errs) == 0 {
		t.Fatal("disabled accepted an unknown setting")
	}
	// A row missing a required item keeps its list: the list is not dropped as if invalid.
	m.Properties = append(m.Properties, Property{Name: "peers", Type: "object-list", Key: "name", Items: []Property{
		{Name: "name", Type: "string", Required: true},
		{Name: "port", Type: "integer", Required: true},
	}})
	rows := []any{map[string]any{"name": "a", "port": 1.0}, map[string]any{"name": "b"}}
	out, errs := ValidateDisabledSettings(m, map[string]any{"peers": rows}, nil, nil)
	if got, _ := out["peers"].([]any); len(errs) != 0 || len(got) != 2 {
		t.Fatalf("disabled list: errs %+v, peers %+v", errs, out["peers"])
	}
	if _, errs := ValidateSettings(m, map[string]any{"peers": rows}, nil, nil); !slices.ContainsFunc(errs, func(fe FieldError) bool {
		return fe.Path == "/peers/1/port" && fe.Key == string(settingsRequired)
	}) {
		t.Fatalf("enabled list: %+v", errs)
	}
}

// A metric named "/" is the add-on's default; a second one is refused with its own message.
func TestManifestDefaultMetric(t *testing.T) {
	with := func(metrics string) string {
		return strings.Replace(validTailscaleManifest, `"logs": [`, `"endpoints": [{ "name": "stats", "protocol": "http", "port": 9100, "exposure": "internal" }], "metrics": [`+metrics+`], "logs": [`, 1)
	}
	metric := func(name string) string {
		return `{ "name": "` + name + `", "title": "M", "permission": "view", "endpoint": "stats", "path": "/metrics", "format": "prometheus" }`
	}
	m, err := ParseManifest([]byte(with(metric("/") + "," + metric("dns"))))
	if err != nil || len(m.Metrics) != 2 || m.Metrics[0].Name != DefaultMetric {
		t.Fatalf("default metric: %v %+v", err, m)
	}
	for body, key := range map[string]string{
		metric("/") + "," + metric("/"):     "addon.manifest.metricDefaultDuplicate",
		metric("dns") + "," + metric("dns"): "addon.manifest.metricNameDuplicate",
		metric("a/b"):                       "addon.manifest.metricNameInvalid",
	} {
		var v ValidationError
		if _, err := ParseManifest([]byte(with(body))); !errors.As(err, &v) || len(v) != 1 || v[0].Key != key || !strings.HasPrefix(v[0].Path, "/metrics/") {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// A value of the wrong JSON type is reported in the author's terms, not by the name of a Go type.
func TestManifestWrongTypeNamesNoGoType(t *testing.T) {
	_, err := ParseManifest([]byte(`{"manifestVersion": 1, "requires": [{"name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0"}], "runtime": {"profile": 42}}`))
	if err == nil || !strings.Contains(err.Error(), "Manifest.runtime.profile of type string") {
		t.Fatalf("error = %v", err)
	}
	// Only a text's type is renamed: a number stays one.
	_, err = ParseManifest([]byte(`{"manifestVersion": 1, "requires": [{"name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0"}], "runtime": {"stopTimeoutSeconds": "x"}}`))
	if err == nil || !strings.HasSuffix(err.Error(), "Manifest.runtime.stopTimeoutSeconds of type int") {
		t.Fatalf("error = %v", err)
	}
}

// Grants names each grant that a manifest declares, and no other: the server asks for a confirmation by these names.
func TestGrants(t *testing.T) {
	for want, m := range map[string]*Manifest{
		"":                  {},
		"systemAccess":      {SystemAccess: &SystemAccess{}},
		"journalAccess":     {JournalAccess: &JournalAccess{}},
		"pfblockerngAccess": {PfBlockerNGAccess: &PfBlockerNGAccess{}},
		"systemAccess,journalAccess,pfblockerngAccess": {SystemAccess: &SystemAccess{}, JournalAccess: &JournalAccess{}, PfBlockerNGAccess: &PfBlockerNGAccess{}},
	} {
		if got := strings.Join(m.Grants(), ","); got != want {
			t.Errorf("Grants() = %q, not %q", got, want)
		}
	}
}
