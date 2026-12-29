package host

import (
	"maps"

	"github.com/andaru-project/andaru/internal/addon"

	"context"
	_ "embed"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReadRealizerFacts(t *testing.T) {
	root := t.TempDir()
	etc, run := filepath.Join(root, "etc"), filepath.Join(root, "run")
	for _, path := range []string{
		filepath.Join(etc, "99-admin.link"), filepath.Join(etc, "notes.txt"),
		filepath.Join(run, "10-netplan-eth0.network"), filepath.Join(run, "50-andaru-x.network"),
		// Only the catch-all's exact name is Andaru's, not its 51-andaru- prefix.
		filepath.Join(run, "51-andaru-unclassified.network"), filepath.Join(run, "51-andaru-other.network"),
		// A drop-in is merged over Andaru's own file, from /etc or /run alike; Andaru never writes one.
		filepath.Join(etc, "50-andaru-x.network.d", "override.conf"), filepath.Join(etc, "50-andaru-x.network.d", "README"),
		filepath.Join(run, "50-andaru-x.network.d", "10-other.conf"), filepath.Join(etc, "unrelated.d", "x.conf"),
		filepath.Join(root, "pppd"), filepath.Join(root, "2.5.2", "pppoe.so"),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(run, "x.network"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Andaru's prefix does not make a file in /etc its own: /etc always wins over /run.
	if err := os.WriteFile(filepath.Join(etc, "50-andaru-y.network"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// The real wiring: the fact must come from the host's own resolv.conf.
	if err := os.MkdirAll(filepath.Join(root, "run/systemd/resolve"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "run/systemd/resolve/stub-resolv.conf"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(etc, "resolv.conf")); err != nil {
		t.Fatal(err)
	}
	got, err := readRealizerFacts(etc, run, filepath.Join(root, "pppd"), filepath.Join(root, "*", "pppoe.so"), filepath.Join(root, "ppp"), root)
	if !got.ResolvedInCharge {
		t.Fatal("systemd-resolved manages resolv.conf, yet the facts say it does not")
	}
	want := []string{
		filepath.Join(etc, "50-andaru-x.network.d", "override.conf"), filepath.Join(etc, "50-andaru-y.network"), filepath.Join(etc, "99-admin.link"),
		filepath.Join(run, "10-netplan-eth0.network"), filepath.Join(run, "50-andaru-x.network.d", "10-other.conf"),
		filepath.Join(run, "51-andaru-other.network"),
	}
	if err != nil || !slices.Equal(got.ForeignFiles, want) || !got.PPPDaemon || !got.PPPoEPlugin || got.PPPDevice {
		t.Fatalf("%v %+v", err, got)
	}
	if err = os.WriteFile(filepath.Join(root, "ppp"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if kernel, err := readRealizerFacts(etc, run, filepath.Join(root, "pppd"), filepath.Join(root, "*", "pppoe.so"), filepath.Join(root, "ppp"), root); err != nil || !kernel.PPPDevice {
		t.Fatalf("present PPP device not observed: %v %+v", err, kernel)
	}
	empty, err := readRealizerFacts(filepath.Join(root, "absent"), filepath.Join(root, "absent2"), "/absent", "/absent/*", "/absent", filepath.Join(root, "absent"))
	if err != nil || empty.ForeignFiles == nil || len(empty.ForeignFiles) != 0 || empty.PPPDaemon || empty.PPPoEPlugin || empty.ResolvedInCharge {
		t.Fatalf("missing directories are an empty host, not an error: %v %+v", err, empty)
	}
	if _, err = readRealizerFacts(filepath.Join(root, "pppd"), run, "", "", "", root); err == nil {
		t.Fatal("an unreadable configuration directory was reported as empty")
	}
	// Podman tool and staged add-on image index under root are observed.
	if err := os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr/bin/podman"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "var/lib/andaru/engine"), 0o700); err != nil {
		t.Fatal(err)
	}
	const digest = "ghcr.io/tailscale/tailscale@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(filepath.Join(root, "var/lib/andaru/engine/addons-staged.json"), []byte(`{"images":{"`+digest+`":{"digest":"`+digest+`","imageId":"sha256:abc"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	withPodman, err := readRealizerFacts(etc, run, filepath.Join(root, "pppd"), filepath.Join(root, "*", "pppoe.so"), filepath.Join(root, "ppp"), root)
	if err != nil || !withPodman.PodmanTool || !slices.Equal(withPodman.StagedImages, []string{digest}) {
		t.Fatalf("podman/staged facts = %+v, err=%v", withPodman, err)
	}
	// Add-on users with both subordinate ranges are observed; one without them is left out.
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"passwd": "core:x:1000:1000::/var/home/core:/bin/bash\nandaru-addon-web:x:901:902::/var/lib/andaru/addons/web:/usr/sbin/nologin\nandaru-addon-half:x:903:903::/:/usr/sbin/nologin\n",
		"subuid": "andaru-addon-web:1000000:65536\nandaru-addon-half:1065536:65536\n",
		"subgid": "andaru-addon-web:1000000:65536\n",
	} {
		if err := os.WriteFile(filepath.Join(root, "etc", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	withUsers, err := readRealizerFacts(etc, run, filepath.Join(root, "pppd"), filepath.Join(root, "*", "pppoe.so"), filepath.Join(root, "ppp"), root)
	if want := map[string]addon.User{"web": {UID: 901, GID: 902, SubUID: 1000000, SubGID: 1000000}}; err != nil || !maps.Equal(withUsers.AddonUsers, want) {
		t.Fatalf("add-on users = %+v, err=%v", withUsers.AddonUsers, err)
	}
}

//go:embed testdata/networkctl-list.json
var networkctlList []byte

func TestParseManaged(t *testing.T) {
	got, err := ParseManaged(networkctlList)
	want := []Managed{{Name: "eth0", NetworkFile: "/run/systemd/network/10-netplan-eth0.network", State: "configured"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("managed = %+v, %v; want only the link networkd configures", got, err)
	}
	if _, err := ParseManaged([]byte(`[]`)); err == nil {
		t.Fatal("a reply that is not networkctl's object was accepted")
	}
}

func TestReadBootUnit(t *testing.T) {
	root := t.TempDir()
	wanted := filepath.Join(root, "etc/systemd/system/sysinit.target.wants/andaru-network-boot.service")
	if readBootUnit(root) {
		t.Fatal("a unit that is not enabled counted as enabled")
	}
	if err := os.MkdirAll(filepath.Dir(wanted), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wanted, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !readBootUnit(root) {
		t.Fatal("an enabled unit not seen")
	}
	// A masked unit is a link to /dev/null: it resolves, and it never runs.
	if err := os.Remove(wanted); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", wanted); err != nil {
		t.Fatal(err)
	}
	if readBootUnit(root) {
		t.Fatal("a masked boot unit counted as enabled")
	}
	// Or the mask sits beside a wants link that still points at the vendor unit.
	if err := os.Remove(wanted); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wanted, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(root, "etc/systemd/system/andaru-network-boot.service")); err != nil {
		t.Fatal(err)
	}
	if readBootUnit(root) {
		t.Fatal("a unit masked in /etc/systemd/system counted as enabled")
	}
}

func TestResolvedInCharge(t *testing.T) {
	for name, tc := range map[string]struct {
		links map[string]string // path under root -> link target
		files []string
		want  bool
	}{
		"absolute link to the stub":       {map[string]string{"etc/resolv.conf": "/run/systemd/resolve/stub-resolv.conf"}, []string{"run/systemd/resolve/stub-resolv.conf"}, true},
		"relative link, Debian's default": {map[string]string{"etc/resolv.conf": "../run/systemd/resolve/stub-resolv.conf"}, []string{"run/systemd/resolve/stub-resolv.conf"}, true},
		// A link to resolved's static file says nothing about resolved running; only its /run files do.
		"static stub in /usr/lib":            {map[string]string{"etc/resolv.conf": "/usr/lib/systemd/resolv.conf"}, []string{"usr/lib/systemd/resolv.conf"}, false},
		"directory where the stub should be": {map[string]string{"etc/resolv.conf": "/run/systemd/resolve/stub-resolv.conf"}, []string{"run/systemd/resolve/stub-resolv.conf/x"}, false},
		"chain of two links":                 {map[string]string{"etc/resolv.conf": "resolv.link", "etc/resolv.link": "/run/systemd/resolve/resolv.conf"}, []string{"run/systemd/resolve/resolv.conf"}, true},
		"plain file":                         {nil, []string{"etc/resolv.conf"}, false},
		"link to another manager":            {map[string]string{"etc/resolv.conf": "/run/resolvconf/resolv.conf"}, []string{"run/resolvconf/resolv.conf"}, false},
		"dangling link":                      {map[string]string{"etc/resolv.conf": "/run/systemd/resolve/stub-resolv.conf"}, nil, false},
		"link loop":                          {map[string]string{"etc/resolv.conf": "loop", "etc/loop": "resolv.conf"}, nil, false},
		"no file":                            {nil, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, path := range tc.files {
				full := filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for path, target := range tc.links {
				if err := os.Symlink(target, filepath.Join(root, path)); err != nil {
					t.Fatal(err)
				}
			}
			if got := ResolvedInCharge(root); got != tc.want {
				t.Fatalf("ResolvedInCharge = %v, want %v", got, tc.want)
			}
		})
	}
}

//go:embed testdata/resolvectl-dns.txt
var resolvectlDNS []byte

func TestParseResolvedDNS(t *testing.T) {
	got, err := ParseResolvedDNS(resolvectlDNS)
	want := []netip.Addr{netip.MustParseAddr("172.16.53.53"), netip.MustParseAddr("fd00:53:53:53:53:53:53:53")}
	if err != nil || len(got) != 1 || !slices.Equal(got["eth0"], want) {
		t.Fatalf("servers = %v, %v", got, err)
	}
	got, err = ParseResolvedDNS([]byte("Global: 192.0.2.1\nLink 2 (eth0):\nLink 3 (vl0aa29874febd): 192.0.2.53\n"))
	if err != nil || len(got) != 2 || len(got["eth0"]) != 0 || !slices.Equal(got["vl0aa29874febd"], []netip.Addr{netip.MustParseAddr("192.0.2.53")}) {
		t.Fatalf("servers = %v, %v", got, err)
	}
	// Another link may carry servers in forms Andaru never writes; that must not hide the link being verified.
	got, err = ParseResolvedDNS([]byte("Link 2 (eth0): 192.0.2.53\nLink 3 (eth1): 1.1.1.1#one.one.one.one 192.0.2.9:5353\nLink 4 (a)b): 192.0.2.54\n"))
	if err != nil || !slices.Equal(got["eth0"], []netip.Addr{netip.MustParseAddr("192.0.2.53")}) || !slices.Equal(got["a)b"], []netip.Addr{netip.MustParseAddr("192.0.2.54")}) {
		t.Fatalf("servers = %v, %v", got, err)
	}
	if slices.Equal(got["eth1"], []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("192.0.2.9")}) || len(got["eth1"]) != 2 {
		t.Fatalf("an unreadable server must stay unequal to any declared one: %v", got["eth1"])
	}
	for _, bad := range []string{"eth0: 192.0.2.53\n", "Link 2 eth0: 192.0.2.53\n"} {
		if _, err := ParseResolvedDNS([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

//go:embed testdata/resolvectl-dns-wrapped.txt
var resolvectlWrapped []byte

// resolvectl wraps a long server list onto indented lines, at 80 columns when it has no terminal.
func TestParseResolvedDNSWrapped(t *testing.T) {
	got, err := ParseResolvedDNS(resolvectlWrapped)
	var want []netip.Addr
	for _, s := range []string{"2001:db8:1111:2222:3333:4444:5555:1", "2001:db8:1111:2222:3333:4444:5555:2", "2001:db8:1111:2222:3333:4444:5555:3", "2001:db8:1111:2222:3333:4444:5555:4", "192.0.2.53"} {
		want = append(want, netip.MustParseAddr(s))
	}
	if err != nil || !slices.Equal(got["d0"], want) || len(got["eth0"]) != 2 {
		t.Fatalf("servers = %v, %v", got, err)
	}
	// A wrapped global list belongs to no interface.
	got, err = ParseResolvedDNS([]byte("Global: 192.0.2.1\n        192.0.2.2\nLink 2 (eth0): 192.0.2.53\n"))
	if err != nil || len(got) != 1 || !slices.Equal(got["eth0"], []netip.Addr{netip.MustParseAddr("192.0.2.53")}) {
		t.Fatalf("servers = %v, %v", got, err)
	}
	if _, err := ParseResolvedDNS([]byte("        192.0.2.2\n")); err == nil {
		t.Fatal("a continuation with nothing to continue was accepted")
	}
}

// On a host still on ifupdown networkd is stopped, and networkctl then fails instead of listing nothing.
func TestReadManagedWithoutNetworkd(t *testing.T) {
	var asked []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		asked = append(asked, name+" "+strings.Join(args, " "))
		if name == "/usr/bin/systemctl" {
			return []byte("inactive\n"), nil
		}
		return nil, errors.New("networkctl must not be asked")
	}
	got, err := readManaged(context.Background(), run)
	if err != nil || got == nil || len(got) != 0 || len(asked) != 1 || asked[0] != "/usr/bin/systemctl show --property=ActiveState --value systemd-networkd.service" {
		t.Fatalf("got %v, %v after %q", got, err, asked)
	}
	run = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "/usr/bin/systemctl" {
			return nil, errors.New("cannot reach systemd")
		}
		return nil, nil
	}
	if _, err := readManaged(context.Background(), run); err == nil {
		t.Fatal("a broken systemctl read as networkd stopped")
	}
	// A networkd starting or stopping is not stopped, though is-active says 3 for it (#596).
	for _, state := range []string{"activating\n", "deactivating\n", ""} {
		run = func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if name == "/usr/bin/systemctl" {
				return []byte(state), nil
			}
			return nil, errors.New("networkctl must not be asked")
		}
		if got, err := readManaged(context.Background(), run); err == nil {
			t.Fatalf("networkd %q read as %v", state, got)
		}
	}
}

func TestParseResolvectl(t *testing.T) {
	global, links, err := parseResolvectl([]byte("Global: 192.0.2.1 2001:db8::1\nLink 2 (ens18): 192.0.2.53\n  192.0.2.54\nLink 3 (lo):\n"))
	if err != nil || !slices.Equal(global, []string{"192.0.2.1", "2001:db8::1"}) || !slices.Equal(links["ens18"], []string{"192.0.2.53", "192.0.2.54"}) || links["lo"] == nil || len(links["lo"]) != 0 {
		t.Fatalf("dns: %v %v %v", global, links, err)
	}
	global, links, err = parseResolvectl([]byte("Global: lab.example\nLink 2 (ens18): corp.example ~.\n"))
	if err != nil || !slices.Equal(global, []string{"lab.example"}) || !slices.Equal(links["ens18"], []string{"corp.example", "~."}) {
		t.Fatalf("domain: %v %v %v", global, links, err)
	}
	if _, _, err := parseResolvectl([]byte("garbage\n")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestFilterFacts(t *testing.T) {
	root := t.TempDir()
	read := func() RealizerFacts {
		t.Helper()
		f, err := readRealizerFacts(root+"/etc/systemd/network", root+"/run/systemd/network", root+"/pppd", root+"/none", root+"/dev/ppp", root)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := read(); f.NftTool || len(f.FilterUnits) != 0 {
		t.Fatalf("empty host: %+v", f)
	}
	for _, p := range []string{"/usr/sbin/nft", "/etc/systemd/system/sysinit.target.wants/nftables.service", "/etc/systemd/system/multi-user.target.wants/ufw.service"} {
		if err := os.MkdirAll(filepath.Dir(root+p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if f := read(); !f.NftTool || !slices.Equal(f.FilterUnits, []string{"nftables.service", "ufw.service"}) {
		t.Fatalf("facts %+v", f)
	}
	// A link to the unit file itself is no mask.
	if err := os.Symlink("/usr/lib/systemd/system/ufw.service", root+"/etc/systemd/system/ufw.service"); err != nil {
		t.Fatal(err)
	}
	if f := read(); !slices.Equal(f.FilterUnits, []string{"nftables.service", "ufw.service"}) {
		t.Fatalf("linked: facts %+v", f)
	}
	// Masked for this boot only, it does not start either.
	if err := os.MkdirAll(root+"/run/systemd/system", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", root+"/run/systemd/system/nftables.service"); err != nil {
		t.Fatal(err)
	}
	if f := read(); !slices.Equal(f.FilterUnits, []string{"ufw.service"}) {
		t.Fatalf("runtime mask: facts %+v", f)
	}
	if err := os.Remove(root + "/run/systemd/system/nftables.service"); err != nil {
		t.Fatal(err)
	}
	// A confirmed takeover masks nftables.service and leaves its wants link; masked, it never starts.
	if err := os.Symlink("/dev/null", root+"/etc/systemd/system/nftables.service"); err != nil {
		t.Fatal(err)
	}
	if f := read(); !slices.Equal(f.FilterUnits, []string{"ufw.service"}) {
		t.Fatalf("masked: facts %+v", f)
	}
}

// A unit enabled for this boot only, or pulled in by a requires link, still replaces Andaru's ruleset.
func TestFilterFactsRuntimeAndRequires(t *testing.T) {
	for _, link := range []string{"run/systemd/system/multi-user.target.wants/nftables.service", "etc/systemd/system/sysinit.target.requires/nftables.service"} {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, link)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, link), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := readRealizerFacts(root+"/etc/systemd/network", root+"/run/systemd/network", root+"/pppd", root+"/none", root+"/dev/ppp", root)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(f.FilterUnits, []string{"nftables.service"}) {
			t.Errorf("%s: facts %+v", link, f)
		}
	}
}
