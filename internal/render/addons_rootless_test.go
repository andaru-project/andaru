package render

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/host"
)

const renderTestRootlessManifest = `{
  "manifestVersion": 1, "description": "Test add-on.", "id": "org.andaru.proxy", "slug": "proxy", "name": "Proxy", "version": "1.0.0",
  "application": { "name": "Proxy", "version": "1.0.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [{ "name": "view", "title": "View" }],
  "runtime": {
    "image": "` + renderTestTailscaleDigest + `", "imageTag": "v1", "network": "host",
    "command": ["/usr/bin/proxy", "--serve"],
    "env": { "PROXY_MODE": "100% $HOME" },
    "stopTimeoutSeconds": 3,
    "hostAccess": [{ "protocol": "tcp", "port": 8443 }, { "protocol": "udp", "port": 5353 }, { "protocol": "tcp", "port": 9000 }]
  },
  "storage": [{ "name": "data", "purpose": "state", "mountPath": "/var/lib/proxy", "backup": false }],
  "bus": { "publish": [{ "topic": "notification/addon.proxy", "title": "Alerts" }] },
  "endpoints": [{ "name": "health", "protocol": "http", "port": 8405, "exposure": "internal" }],
  "health": { "endpoint": "health", "path": "/healthz" },
  "properties": [
    { "name": "token", "type": "secret-reference", "title": "Token", "binding": { "type": "file", "name": "token", "format": "raw" } },
    { "name": "verbose", "type": "boolean", "default": true, "title": "Verbose", "binding": { "type": "argument", "name": "--verbose", "style": "flag" } },
    { "name": "motd", "type": "string", "default": "50% off; \"$5\"", "title": "Message", "binding": { "type": "argument", "name": "--motd" } }
  ]
}`

// rootlessFixture renders the rootless add-on with management set, so the packet filter renders too.
func rootlessFixture(t *testing.T, users map[string]addon.User) Result {
	t.Helper()
	return rootlessFixtureDecl(t, users, true)
}

// rootlessFixtureDecl renders the rootless add-on, with management set when managed.
func rootlessFixtureDecl(t *testing.T, users map[string]addon.User, managed bool) Result {
	t.Helper()
	return rootlessFixtureOf(t, renderTestRootlessManifest, users, managed)
}

// rootlessFixtureOf renders manifest as the rootless add-on, with management set when managed.
func rootlessFixtureOf(t *testing.T, manifest string, users map[string]addon.User, managed bool) Result {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy", "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	facts := allFacts
	facts.PodmanTool = true
	facts.StagedImages = []string{addon.StagedKey("proxy", "user", renderTestTailscaleDigest)}
	facts.AddonUsers = users
	res, err := Network(Input{
		Declaration: json.RawMessage(strings.Replace(`{
			"links": [{"id":"lnk_lan","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"02:00:00:00:00:01"}],
			"segments": [{"id":"seg_lan","link":"lnk_lan","zone":"zon_lan","addressing":{"ipv4":{"mode":"static","addresses":["10.0.0.1/24"]},"ipv6":{"mode":"none"}}}],
			"zones": [{"id":"zon_lan"}],
			"management": {"segment":"seg_lan"},
			"addons": [{"id":"org.andaru.proxy","enabled":true,"settings":{"token":{"secret":"token"}},
				"busGrants":{"publish":{"notification/addon.proxy":"granted"}}}]
		}`, `"management": {"segment":"seg_lan"},`, map[bool]string{true: `"management": {"segment":"seg_lan"},`, false: ""}[managed], 1)),
		AddonSecrets: map[string]map[string]string{"org.andaru.proxy": {"token": "s3cret"}},
		Catalog:      cat,
		Links:        []host.LinkStatus{{IfIndex: 2, Name: "enp1s0", LinkType: "ether", LinkAddress: "02:00:00:00:00:01", PermanentAddress: "02:00:00:00:00:01"}},
		Facts:        facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRenderRootlessAddonService(t *testing.T) {
	res := rootlessFixture(t, map[string]addon.User{"proxy": {UID: 901, GID: 901, SubUID: 1065536, SubGID: 1065536}})
	if !res.Realizable {
		t.Fatalf("findings: %+v", res.Findings)
	}
	byPath := map[string]File{}
	for _, f := range res.Files {
		byPath[f.Path] = f
	}
	if _, ok := byPath["/run/containers/systemd/andaru-addon-proxy.container"]; ok {
		t.Fatal("a rootless add-on rendered a Quadlet")
	}
	svc, ok := byPath["/run/systemd/system/andaru-addon-proxy.service"]
	if !ok || svc.Mode != "0644" {
		t.Fatalf("service = %+v", svc)
	}
	// No socket unit before ports exist.
	for path := range byPath {
		if strings.HasSuffix(path, ".socket") {
			t.Fatalf("socket unit rendered: %s", path)
		}
	}
	file := filepath.Join("testdata", "addon-rootless.service.golden")
	if *update {
		if err := os.WriteFile(file, []byte(svc.Content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil || string(want) != svc.Content {
		t.Fatalf("golden mismatch (%v); run go test -update and review the diff.\n%s", err, svc.Content)
	}
	if env := byPath["/run/andaru-addons/proxy/andaru-addon-proxy.env"].Content; !strings.Contains(env, "ANDARU_STORAGE_DATA=/var/lib/proxy\n") || !strings.Contains(env, "ANDARU_BUS_SOCKET=") {
		t.Fatalf("env:\n%s", env)
	}

	// The add-on's user and its whole range may reach the box only for DNS and the ports its manifest declares.
	nft := byPath[nftPath].Content
	match := `meta skuid { 901, 1065536-1131071 } ct state new fib daddr type { local, broadcast, multicast }`
	for _, want := range []string{
		"\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n",
		match + ` meta l4proto { tcp, udp } th dport 53 accept comment "addon proxy"`,
		match + ` tcp dport { 8443, 9000 } accept comment "addon proxy"`,
		// Its own endpoint (8405) only on loopback: an add-on may talk to itself, not to the box on that port.
		match + ` ip daddr 127.0.0.0/8 tcp dport { 8405 } accept comment "addon proxy"`,
		match + ` ip6 daddr ::1 tcp dport { 8405 } accept comment "addon proxy"`,
		match + ` udp dport { 5353 } accept comment "addon proxy"`,
		match + ` reject comment "addon proxy"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("filter lacks %q:\n%s", want, nft)
		}
	}
	if strings.Index(nft, match+" reject") < strings.Index(nft, match+" udp dport") {
		t.Fatal("the reject comes before the exceptions")
	}
}

// Without a management segment there is no packet filter, so nothing would keep a rootless add-on off the box.
func TestRenderRootlessAddonNeedsThePacketFilter(t *testing.T) {
	res := rootlessFixtureDecl(t, map[string]addon.User{"proxy": {UID: 901, GID: 901, SubUID: 1065536, SubGID: 1065536}}, false)
	if res.Realizable || !hasFinding(res, "error", "MANAGEMENT_REQUIRED", "/management") {
		t.Fatalf("findings: %+v", res.Findings)
	}
	for _, f := range res.Files {
		if strings.HasSuffix(f.Path, ".service") {
			t.Fatalf("rendered %s without a packet filter", f.Path)
		}
	}
}

func TestRenderRootlessAddonNeedsItsUser(t *testing.T) {
	res := rootlessFixture(t, nil)
	if res.Realizable || !hasFinding(res, "error", "ADDON_USER_MISSING", "/addons/0") {
		t.Fatalf("findings: %+v", res.Findings)
	}
	for _, f := range res.Files {
		if f.Path == nftPath && strings.Contains(f.Content, "skuid") {
			t.Fatalf("rules for a missing user:\n%s", f.Content)
		}
	}
}

// A copy in another storage is not staged for this runtime: an update that drops system access with the same digest
// needs the image in the add-on user's storage, which root's copy does not give it.
func TestRenderNeedsTheCopyInTheRuntimesStorage(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy", "manifest.json"), []byte(renderTestRootlessManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := cat.BySlug("proxy")
	facts := allFacts
	facts.PodmanTool = true
	facts.AddonUsers = map[string]addon.User{"proxy": {UID: 901, GID: 901, SubUID: 1065536, SubGID: 1065536}}
	facts.StagedImages = []string{addon.StagedKey("proxy", "root", m.Runtime.Image)}
	res, err := Network(Input{
		Declaration:  json.RawMessage(`{"links":[],"segments":[],"zones":[],"management":{"segment":"x"},"addons":[{"id":"org.andaru.proxy","enabled":true,"settings":{"token":{"secret":"token"}}}]}`),
		AddonSecrets: map[string]map[string]string{"org.andaru.proxy": {"token": "s"}},
		Catalog:      cat,
		Facts:        facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(res, "error", "ADDON_IMAGE_NOT_STAGED", "/addons/0") {
		t.Fatalf("root's copy counted for a rootless add-on: %+v", res.Findings)
	}
	if addon.StagedKeyOf(m) != addon.StagedKey("proxy", "user", m.Runtime.Image) {
		t.Fatalf("StagedKeyOf = %q", addon.StagedKeyOf(m))
	}
}

// A journalAccess grant mounts the host's journal read-only without relabelling it, keeps the service's
// systemd-journal group for the container, and copies the machine ID for it.
func TestRenderRootlessAddonJournalAccess(t *testing.T) {
	manifest := strings.Replace(renderTestRootlessManifest, `"storage": [`, `"journalAccess": { "reasons": ["Ships the box's logs."] }, "storage": [`, 1)
	res := rootlessFixtureOf(t, manifest, map[string]addon.User{"proxy": {UID: 901, GID: 901, SubUID: 1065536, SubGID: 1065536}}, true)
	if !res.Realizable {
		t.Fatalf("findings: %+v", res.Findings)
	}
	var svc string
	for _, f := range res.Files {
		if f.Path == "/run/systemd/system/andaru-addon-proxy.service" {
			svc = f.Content
		}
	}
	matchGolden(t, "addon-rootless-journal.service.golden", svc)
}

// A pfblockerngAccess grant mounts the folder of Core's SPOA socket read-only and keeps the service's pfb-spoa group for
// the container: nothing of the journal's grant, and with it the group option once.
func TestRenderRootlessAddonPfBlockerNGAccess(t *testing.T) {
	service := func(grants string) string {
		t.Helper()
		manifest := strings.Replace(renderTestRootlessManifest, `"storage": [`, grants+` "storage": [`, 1)
		// pfblockerngAccess came with extension API 1.1.0.
		manifest = strings.Replace(manifest, `">=1.0.0 <2.0.0"`, `">=1.1.0 <2.0.0"`, 1)
		res := rootlessFixtureOf(t, manifest, map[string]addon.User{"proxy": {UID: 901, GID: 901, SubUID: 1065536, SubGID: 1065536}}, true)
		if !res.Realizable {
			t.Fatalf("findings: %+v", res.Findings)
		}
		for _, f := range res.Files {
			if f.Path == "/run/systemd/system/andaru-addon-proxy.service" {
				return f.Content
			}
		}
		t.Fatal("no service")
		return ""
	}
	const pfb, journal = `"pfblockerngAccess": { "reasons": ["Refuses listed clients."] },`, `"journalAccess": { "reasons": ["Ships the box's logs."] },`
	const mount = " -v /run/pfblockerng-spoa:/run/andaru/pfblockerng-spoa:ro "
	alone := service(pfb)
	for _, want := range []string{" --group-add=keep-groups ", mount, "\nSupplementaryGroups=pfb-spoa\n"} {
		if !strings.Contains(alone, want) {
			t.Errorf("no %q in:\n%s", want, alone)
		}
	}
	if strings.Contains(alone, "logreader") || strings.Contains(alone, "journal") {
		t.Errorf("the journal's grant in:\n%s", alone)
	}
	both := service(pfb + journal)
	if strings.Count(both, "--group-add=keep-groups") != 1 || !strings.Contains(both, mount) ||
		!strings.Contains(both, "\nSupplementaryGroups=systemd-journal pfb-spoa\n") || !strings.Contains(both, "label=type:container_logreader_t") {
		t.Errorf("both grants:\n%s", both)
	}
	if none := service(""); strings.Contains(none, "pfblockerng") || strings.Contains(none, "keep-groups") {
		t.Errorf("without the grant:\n%s", none)
	}
}
