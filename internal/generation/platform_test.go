package generation

import (
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const platformChanged = "PlatformChanged "

// withPlatform is a generation with the DNS service on address, and its platform document.
func withPlatform(address string) map[string]string {
	files := served(leaseKea)
	files[pfblockerng.PlatformFile] = string(platformDocument(address))
	return files
}

func platformDocument(address string) []byte {
	return pfblockerng.Platform{Listen: []string{address}, Clients: []string{"192.168.40.0/24"}, Domain: "home.arpa"}.Document()
}

func (b *bench) platform() string {
	b.t.Helper()
	raw, err := os.ReadFile(b.net.root + pfblockerng.PlatformFile)
	if err != nil {
		b.t.Fatal(err)
	}
	return string(raw)
}

// wantPlatform fails unless the platform document on the box is that of address with names.
func (b *bench) wantPlatform(what, address string, names ...pfblockerng.Name) {
	b.t.Helper()
	want, err := pfblockerng.WithLeases(platformDocument(address), names)
	if err != nil {
		b.t.Fatal(err)
	}
	if got := b.platform(); got != string(want) {
		b.t.Fatalf("%s: %s", what, got)
	}
}

var (
	laptopLease = lease{"192.168.40.130", "laptop", 0, 1, 7200, 100}
	laptop      = pfblockerng.Name{Hostname: "laptop", Domain: "home.arpa", Address: "192.168.40.130"}
)

func (f *fakePfBlockerNG) refuse(method string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refuses = method
}

func (f *fakePfBlockerNG) runs(run bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.end(); run {
		f.start()
	}
}

// An apply places the document for Core's group and tells a Core that runs when it changed. A rollback brings the one before
// back, and it goes with the DNS service. The DHCP clients' names stay through all of it while a DHCP server runs.
func TestPlatformDocumentFollowsTheGeneration(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(one)
	f.runs(true)
	confirm := func(id int) {
		t.Helper()
		if err := b.r.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	step := func(what string, want string) {
		t.Helper()
		if got := f.took(); got != want {
			t.Fatalf("%s: Core was asked %q, not %q", what, got, want)
		}
	}
	confirm(b.applied(withPlatform("192.168.40.1")))
	b.wantPlatform("the first apply", "192.168.40.1")
	step("the first apply", platformChanged)
	if info, err := os.Stat(b.net.root + pfblockerng.PlatformFile); err != nil || info.Mode().Perm() != 0o640 ||
		!strings.Contains(strings.Join(b.net.chowns, "\n"), "/run/pfblockerng/") || !strings.HasSuffix(b.net.chowns[len(b.net.chowns)-1], " 0:195") {
		t.Fatalf("not for Core's group: %v %v %q", info, err, b.net.chowns)
	}
	// The bench's own Kea, which the apply started, has no lease.
	if err := os.RemoveAll(b.net.root + keaSocket); err != nil {
		t.Fatal(err)
	}
	b.kea(laptopLease)
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.wantPlatform("the lease sync", "192.168.40.1", laptop)
	step("the lease sync", platformChanged)

	same := withPlatform("192.168.40.1")
	same["50-andaru-eth0.network"] = uplinkStatic
	confirm(b.applied(same))
	b.wantPlatform("another change", "192.168.40.1", laptop)
	step("another change", "")

	id := b.applied(withPlatform("192.168.40.2"))
	b.wantPlatform("another address", "192.168.40.2", laptop)
	step("another address", platformChanged)
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	b.wantPlatform("rolled back", "192.168.40.1", laptop)
	step("rolled back", platformChanged)

	noDHCP := withPlatform("192.168.40.1")
	delete(noDHCP, keaFile)
	confirm(b.applied(noDHCP))
	b.wantPlatform("no DHCP server", "192.168.40.1")
	step("no DHCP server", platformChanged)

	confirm(b.applied(one))
	if b.exists(pfblockerng.PlatformFile[1:]) {
		t.Fatal("the document outlived the DNS service")
	}
	step("no DNS service", "")
}

// Boot places the document of the confirmed generation, without a name of the DHCP clients', and tells nobody. The rollback
// of the first apply, which goes back to nothing, removes it.
func TestPlatformDocumentAtBootAndReset(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(withPlatform("192.168.40.1"))
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.wantPlatform("booted", "192.168.40.1")
	if got := f.took(); got != "" {
		t.Fatalf("booted: %q", got)
	}

	b = newBench(t)
	newFakePfBlockerNG(b)
	id := b.applied(withPlatform("192.168.40.1"))
	b.wantPlatform("the first apply", "192.168.40.1")
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	if b.exists(pfblockerng.PlatformFile[1:]) {
		t.Fatal("the document stayed")
	}
}

// A Core that refuses, or does not answer, that the platform changed fails no apply.
func TestPlatformChangeRefusedInAnApply(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(one)
	f.runs(true)
	f.refuse("PlatformChanged")
	b.applied(withPlatform("192.168.40.1"))
	b.wantPlatform("refused", "192.168.40.1")
}

// The lease sync writes the names that Unbound gets into the document and tells Core once for each change. A Core that does
// not run, or refuses, changes nothing for Unbound; one that refused is told again by the next sync.
func TestLeaseSyncFollowsThePlatformDocument(t *testing.T) {
	for name, c := range map[string]struct {
		core       func(*fakePfBlockerNG)
		first, one string // what Core is asked by a sync that changes the names, and by the next one, which does not
	}{
		"runs":    {func(f *fakePfBlockerNG) { f.runs(true) }, platformChanged, ""},
		"absent":  {func(*fakePfBlockerNG) {}, "", ""},
		"refuses": {func(f *fakePfBlockerNG) { f.runs(true); f.refuse("PlatformChanged") }, platformChanged, platformChanged},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			f := newFakePfBlockerNG(b)
			b.live(withPlatform("192.168.40.1"))
			b.kea(laptopLease)
			c.core(f)
			for i, want := range []string{c.first, c.one} {
				before, _ := os.Stat(b.net.root + pfblockerng.PlatformFile)
				if err := b.r.SyncLeases(t.Context()); err != nil {
					t.Fatal(err)
				}
				b.wantPlatform("synced", "192.168.40.1", laptop)
				if !strings.Contains(b.leaseNames(), "laptop.home.arpa.") || b.net.ran("unbound-control reload_keep_cache") != 1 {
					t.Fatalf("Unbound: %q %q", b.leaseNames(), b.net.argv)
				}
				if got := f.took(); got != want {
					t.Fatalf("sync %d: Core was asked %q, not %q", i, got, want)
				}
				if after, _ := os.Stat(b.net.root + pfblockerng.PlatformFile); os.SameFile(before, after) != (i == 1) {
					t.Fatalf("sync %d: replaced %v", i, i == 1)
				}
			}
			f.refuse("")
			f.runs(true)
			f.took()
			if err := b.r.SyncLeases(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := f.took(); (got == "") != (name == "runs") {
				t.Fatalf("once Core runs and takes it: %q", got)
			}
		})
	}
}

// The address sync tells Core when the box has an address that DNS is served on and that it lacked, although the document is
// the same: one that IPv6 still checks for a duplicate cannot be bound. Another address is nothing to Core.
func TestAddressSyncTellsCoreOfUsableListeners(t *testing.T) {
	const listener = "fd00:1::1"
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(withPlatform(listener))
	f.runs(true)
	b.net.held = map[string][]string{"ens19": {listener}}
	b.net.tentative = map[string]bool{listener: true}
	if err := os.MkdirAll(b.net.root+leasesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	was := b.platform()
	for _, step := range []struct {
		what   string
		change func()
		want   string
	}{
		{"the first sync", func() {}, platformChanged},
		{"nothing new", func() {}, ""},
		{"another address", func() { b.net.held["ens18"] = []string{"192.0.2.7"} }, ""},
		{"usable", func() { maps.DeleteFunc(b.net.tentative, func(string, bool) bool { return true }) }, platformChanged},
		{"still usable", func() {}, ""},
	} {
		b.net.mu.Lock()
		step.change()
		b.net.mu.Unlock()
		if err := b.r.SyncPrefixes(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := f.took(); got != step.want || b.platform() != was {
			t.Fatalf("%s: Core was asked %q, not %q", step.what, got, step.want)
		}
	}
}

// Without a DNS service the address sync does not look at the box's addresses for one.
func TestAddressSyncWithoutPlatformDocument(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(one)
	f.runs(true)
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.took(); got != "" || b.net.ran("ip -j address show") != 0 {
		t.Fatalf("%q %q", got, b.net.argv)
	}
}
