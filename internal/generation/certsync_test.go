package generation

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestSyncCertificates(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"/run/andaru-web", "/run/andaru-addons/proxy/certs"} {
		if err := os.MkdirAll(root+dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	owner := os.Getuid()
	if owner == 0 {
		owner = 4321 // as root, show the file takes the directory's owner, as Podman's :U leaves it
		if err := os.Chown(root+"/run/andaru-addons/proxy/certs", owner, owner); err != nil {
			t.Fatal(err)
		}
	}
	saved := lookupWebUser
	lookupWebUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	defer func() { lookupWebUser = saved }()
	var ran []string
	r := Realizer{Root: root, Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Errorf("%s %q ran without the sync's limit", name, args)
		}
		ran = append(ran, filepath.Base(name)+" "+strings.Join(args, " "))
		return nil, nil
	}}
	payload := CertSync{
		Web: &CertPair{Cert: "CERT\n", Key: "KEY\n"},
		Addons: map[string]map[string]string{"proxy": {"web.crt": "CERT\n", "web.key": "KEY\n", "cert-crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.pem": "PEM\n",
			"cert-ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.crt": "CA\n"}, "absent": {"web.pem": "X"}},
	}
	if err := r.SyncCertificates(context.Background(), payload); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{WebCertificate: "CERT\n", WebKey: "KEY\n", "/run/andaru-addons/proxy/certs/web.key": "KEY\n", "/run/andaru-addons/proxy/certs/cert-crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.pem": "PEM\n",
		"/run/andaru-addons/proxy/certs/cert-ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.crt": "CA\n"} {
		info, err := os.Stat(root + path)
		got, _ := os.ReadFile(root + path)
		mode := fs.FileMode(0o400)
		if path == WebCertificate {
			mode = 0o444
		}
		if err != nil || info.Mode().Perm() != mode || string(got) != want {
			t.Fatalf("%s: %v %v %q", path, err, info, got)
		}
	}
	if info, _ := os.Stat(root + "/run/andaru-addons/proxy/certs/web.key"); int(info.Sys().(*syscall.Stat_t).Uid) != owner {
		t.Fatal("add-on certificate did not keep its directory's owner")
	}
	if _, err := os.Stat(root + "/run/andaru-addons/absent"); err == nil {
		t.Fatal("an add-on that is not realized got a directory")
	}
	if len(ran) != 1 || ran[0] != "systemctl try-reload-or-restart andaru-web.service" {
		t.Fatalf("ran %q", ran)
	}
	// Nothing changed: nothing is written or reloaded.
	ran = nil
	if err := r.SyncCertificates(context.Background(), payload); err != nil || len(ran) != 0 {
		t.Fatalf("unchanged sync: %v %q", err, ran)
	}
	// Unbound, the managed certificate goes and andaru-web reloads onto its bootstrap one.
	if err := r.SyncCertificates(context.Background(), CertSync{}); err != nil || len(ran) != 1 {
		t.Fatalf("clear: %v %q", err, ran)
	}
	if _, err := os.Stat(root + WebKey); err == nil {
		t.Fatal("managed key kept")
	}
	for _, bad := range []CertSync{
		{Addons: map[string]map[string]string{"proxy": {"../escape.crt": "x"}}},
		{Addons: map[string]map[string]string{"proxy": {"cert-../escape.crt": "x"}}},
		{Addons: map[string]map[string]string{"proxy": {"cert-crt_x.txt": "x"}}},
		{Addons: map[string]map[string]string{"Bad/Slug": {"web.crt": "x"}}},
		{Web: &CertPair{Cert: "x"}},
	} {
		if err := r.SyncCertificates(context.Background(), bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

// Settings lists, files a render script writes, and the certificates they name are add-on files: allowed, 0400, and
// part of the add-on's sum, so a change recreates its container.
func TestAddonSettingsFiles(t *testing.T) {
	for _, path := range []string{
		"/run/andaru-addons/haproxy/settings/backends.json",
		"/run/andaru-addons/haproxy/settings/haproxy.cfg",
		"/run/andaru-addons/haproxy/certs/cert-crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.pem",
		// A CA a trust reference in a list names, and the secret a list's row holds.
		"/run/andaru-addons/haproxy/certs/cert-ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.crt",
		"/run/andaru-addons/haproxy/secrets/andaru-addon-haproxy-item-password_0a1b2c3d4e5f.secret",
	} {
		if slug, ok := addonSlugFromPath(path); !allowed(path) || modeFor(path) != "0400" || !ok || slug != "haproxy" {
			t.Errorf("%s: allowed %v mode %s slug %q", path, allowed(path), modeFor(path), slug)
		}
	}
	for _, path := range []string{
		"/run/andaru-addons/haproxy/settings/../x.json",
		"/run/andaru-addons/haproxy/settings/..",
		"/run/andaru-addons/haproxy/settings/.hidden",
		"/run/andaru-addon-scripts/haproxy/x.json",
		"/run/andaru-addons/haproxy/settings/sub/backends.json",
		"/run/andaru-addons/haproxy/certs/cert-x.pem",
		"/run/andaru-addons/haproxy/secrets/andaru-addon-haproxy-item-../x.secret",
		"/run/andaru-addons/haproxy/secrets/andaru-addon-other-item-password.secret",
	} {
		if allowed(path) {
			t.Errorf("%s allowed", path)
		}
	}
	// A slug that ends in -item still names its own row secrets.
	if slug, ok := addonSlugFromPath("/run/andaru-addons/haproxy-item/secrets/andaru-addon-haproxy-item-item-password_0a1b2c3d4e5f.secret"); !ok || slug != "haproxy-item" {
		t.Errorf("slug %q %v", slug, ok)
	}
	if bundle := "/run/andaru-addon-scripts/haproxy.json"; !allowed(bundle) || modeFor(bundle) != "0600" {
		t.Errorf("%s: allowed %v mode %s", bundle, allowed(bundle), modeFor(bundle))
	}
	a := []placed{{path: "/run/andaru-addons/haproxy/settings/backends.json", data: []byte("[]")}}
	b := []placed{{path: "/run/andaru-addons/haproxy/settings/backends.json", data: []byte(`[{"name":"web"}]`)}}
	if addonSum("haproxy", a) == addonSum("haproxy", b) {
		t.Fatal("a settings change leaves the add-on's sum unchanged")
	}
}

// The reload's marker comes before the files: one that cannot be written leaves them, so a retry still finds the change
// and reloads (#603).
func TestWebCertificateMarkedBeforeItChanges(t *testing.T) {
	saved := lookupWebUser
	lookupWebUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	defer func() { lookupWebUser = saved }()
	b := newBench(t)
	writeFile(t, b.r.Root+"/run/andaru-web/x", "")
	sync := func(pair *CertPair) error { return b.r.SyncCertificates(t.Context(), CertSync{Web: pair}) }
	reloads := func() int { return b.net.ran("systemctl try-reload-or-restart " + webUnit) }
	if err := sync(&CertPair{Cert: "ONE", Key: "ONE"}); err != nil || reloads() != 1 {
		t.Fatalf("placed: %v %q", err, b.net.argv)
	}
	held := "ONE"
	for _, next := range []*CertPair{{Cert: "TWO", Key: "TWO"}, nil} {
		blocked := b.r.Root + webReloadPending
		if err := os.Mkdir(blocked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := sync(next); err == nil {
			t.Fatal("an unwritten marker went unreported")
		}
		for _, path := range []string{WebKey, WebCertificate} {
			if got, _ := os.ReadFile(b.r.Root + path); string(got) != held {
				t.Fatalf("%s changed to %q without its marker", path, got)
			}
		}
		if err := os.Remove(blocked); err != nil {
			t.Fatal(err)
		}
		b.net.argv, b.net.fail = nil, "systemctl try-reload-or-restart"
		if err := sync(next); err == nil {
			t.Fatal("a failed reload went unreported")
		}
		b.net.argv, b.net.fail = nil, ""
		if err := sync(next); err != nil || reloads() != 1 {
			t.Fatalf("reload not retried: %v %q", err, b.net.argv)
		}
		held = "TWO"
	}
}
