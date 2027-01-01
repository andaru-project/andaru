package generation

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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
	return pfblockerng.Platform{Listen: [][]string{{address}}, Clients: []string{"192.168.40.0/24"}, Domain: "home.arpa"}.Document()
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
	want, err := pfblockerng.Placed(platformDocument(address), nil, names, nil)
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

func (f *fakePfBlockerNG) hang(method string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hangs = method
}

func (f *fakePfBlockerNG) runs(run bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.end(coreUnit, OutpostUnit); run {
		f.start(coreUnit, OutpostUnit)
	}
}

// An apply places the document for Core's group and tells a Core that runs. A rollback brings the one before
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
	step("another change", platformChanged)

	// A Core that reads the document in the middle of an apply finds the names too.
	run, looks := b.r.Run, 0
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if on := b.platform(); strings.Contains(on, "192.168.40.2") {
			if looks++; !strings.Contains(on, laptop.Address) {
				t.Errorf("no names in the document at %s %q", name, args)
			}
		}
		return run(ctx, name, args...)
	}
	id := b.applied(withPlatform("192.168.40.2"))
	if b.r.Run = run; looks == 0 {
		t.Fatal("nothing ran while the document was new")
	}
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

// A Core that refuses that the platform changed, or never answers, fails no apply.
func TestPlatformChangeRefusedInAnApply(t *testing.T) {
	for name, breaks := range map[string]func(*fakePfBlockerNG){
		"refuses":       func(f *fakePfBlockerNG) { f.refuse("PlatformChanged") },
		"never answers": func(f *fakePfBlockerNG) { f.hang("PlatformChanged") },
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			f := newFakePfBlockerNG(b)
			b.live(one)
			f.runs(true)
			breaks(f)
			b.applied(withPlatform("192.168.40.1"))
			b.wantPlatform("applied", "192.168.40.1")
			if got := f.took(); got != platformChanged {
				t.Fatalf("Core was asked %q", got)
			}
		})
	}
}

// The lease sync writes the names that Unbound gets into the document, which it leaves alone when they are the same, and
// tells a Core that runs. A Core that does not run, or refuses, changes nothing for Unbound.
func TestLeaseSyncFollowsThePlatformDocument(t *testing.T) {
	for name, c := range map[string]struct {
		core func(*fakePfBlockerNG)
		want string // what Core is asked by each sync
	}{
		"runs":    {func(f *fakePfBlockerNG) { f.runs(true) }, platformChanged},
		"absent":  {func(*fakePfBlockerNG) {}, ""},
		"refuses": {func(f *fakePfBlockerNG) { f.runs(true); f.refuse("PlatformChanged") }, platformChanged},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			f := newFakePfBlockerNG(b)
			b.live(withPlatform("192.168.40.1"))
			b.kea(laptopLease)
			c.core(f)
			for i := range 2 {
				before, _ := os.Stat(b.net.root + pfblockerng.PlatformFile)
				if err := b.r.SyncLeases(t.Context()); err != nil {
					t.Fatal(err)
				}
				b.wantPlatform("synced", "192.168.40.1", laptop)
				if !strings.Contains(b.leaseNames(), "laptop.home.arpa.") || b.net.ran("unbound-control reload_keep_cache") != 1 {
					t.Fatalf("Unbound: %q %q", b.leaseNames(), b.net.argv)
				}
				if got := f.took(); got != c.want {
					t.Fatalf("sync %d: Core was asked %q, not %q", i, got, c.want)
				}
				if after, _ := os.Stat(b.net.root + pfblockerng.PlatformFile); os.SameFile(before, after) != (i == 1) {
					t.Fatalf("sync %d: replaced %v", i, i == 1)
				}
			}
		})
	}
}

// Each address sync tells Core, though the document is the same: Core does not see by itself that the box got an address it
// could not bind, and a Core that started anew may lack one that the Core before it had.
func TestAddressSyncTellsCore(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(withPlatform("192.168.40.1"))
	was := b.platform()
	for i, run := range []bool{true, true, false, true} {
		f.runs(run)
		if err := b.r.SyncPrefixes(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := f.took(); (got == platformChanged) != run || b.platform() != was {
			t.Fatalf("sync %d: Core was asked %q", i, got)
		}
	}
	// What keeps the document from being brought up to date is an error of the sync's.
	if err := os.MkdirAll(b.net.root+leaseNamesFile, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := b.r.SyncPrefixes(t.Context()); err == nil || !strings.Contains(err.Error(), "follow the platform document") {
		t.Fatalf("%v", err)
	}
}

// A record of the lease sync says whether its name is a static lease's, whatever else has the name.
func TestLeaseNames(t *testing.T) {
	var cfg kea6Config
	if err := json.Unmarshal([]byte(`{"Dhcp6":{"subnet6":[{"id":1,"valid-lifetime":7200,
		"user-context":{"andaru":{"delegated":true,"names":true,"register":true,"domain":"home.arpa"}},
		"reservations":[{"hostname":"NAS","ip-addresses":["2001:db8::10"]}]}]}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	records := lease6Records(cfg, []keaLease{{Address: "2001:db8::130", Hostname: "phone", Subnet: 1, Valid: 7200, Type: "IA_NA"}}, nil)
	records = append(records, `local-data: "nas.home.arpa. 2400 IN A 192.0.2.130"`) // a client's, from before the static lease
	static, leases := leaseNames("server:\n\t" + strings.Join(records, "\n\t") + "\n")
	if want := []pfblockerng.Name{{Hostname: "nas", Domain: "home.arpa", Address: "2001:db8::10"}}; !slices.Equal(static, want) {
		t.Errorf("static %+v", static)
	}
	if want := []pfblockerng.Name{{Hostname: "phone", Domain: "home.arpa", Address: "2001:db8::130"},
		{Hostname: "nas", Domain: "home.arpa", Address: "192.0.2.130"}}; !slices.Equal(leases, want) {
		t.Errorf("clients %+v", leases)
	}
}

// A static lease's name stays a static one in the document while the DHCPv6 server does not answer.
func TestStaticNameSurvivesADeadDHCPv6(t *testing.T) {
	b := newBench(t)
	newFakePfBlockerNG(b) // Core's group
	b.live(withPlatform("192.168.40.1"))
	b.kea(laptopLease)
	writeFile(t, b.net.root+kea6File, kea6Served)
	const record = `local-data: "nas.home.arpa. 1333 IN AAAA fd00:1::1002"` + staticMark
	writeFile(t, b.net.root+leaseNamesFile, "server:\n\t"+record+"\n")
	if err := b.r.SyncLeases(t.Context()); err == nil {
		t.Fatal("a dead DHCPv6 server went unreported")
	}
	if !strings.Contains(b.leaseNames(), "\t"+record+"\n") {
		t.Fatalf("the record changed:\n%s", b.leaseNames())
	}
	want, err := pfblockerng.Placed(platformDocument("192.168.40.1"),
		[]pfblockerng.Name{{Hostname: "nas", Domain: "home.arpa", Address: "fd00:1::1002"}}, []pfblockerng.Name{laptop}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.platform(); got != string(want) {
		t.Fatalf("the document: %s", got)
	}
}

// Without a DNS service the address sync tells Core nothing.
func TestAddressSyncWithoutPlatformDocument(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.live(one)
	f.runs(true)
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.took(); got != "" {
		t.Fatalf("Core was asked %q", got)
	}
}

// A renewed certificate of encrypted DNS takes the place of the one there, for Core's group, and Core is told once.
func TestDNSCertificateSync(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	path := b.net.root + pfblockerng.DNSCertificateFile
	b.live(withPlatform("192.168.40.1"))
	f.runs(true)
	sync := func(what, pem, want string, told bool) {
		t.Helper()
		if err := b.r.SyncCertificates(t.Context(), CertSync{DNS: pem}); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got, _ := os.ReadFile(path); string(got) != want || (f.took() == platformChanged) != told {
			t.Fatalf("%s: %q", what, got)
		}
	}
	sync("encrypted DNS is off", "NEW", "", false)
	files := withPlatform("192.168.40.1")
	files[pfblockerng.DNSCertificateFile] = "OLD"
	b.live(files)
	sync("none to serve", "", "OLD", false)
	sync("a renewal", "NEW", "NEW", true)
	// Core's group has its directory: here that of whoever runs the test, or as root the one of the group file.
	group := " 0:" + strconv.Itoa(cmp.Or(os.Getgid(), 195))
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 || !strings.HasSuffix(b.net.chowns[len(b.net.chowns)-1], group) {
		t.Fatalf("not for Core's group: %v %v %q", info, err, b.net.chowns)
	}
	sync("the same again", "NEW", "NEW", false)
}

// The policies for DNS clients follow the members of the aliases that a source fills.
func TestPlatformDocumentFollowsAliases(t *testing.T) {
	b := newBench(t)
	f := newFakePfBlockerNG(b)
	b.aliasState("adr_0001-aa", liveFeed, "198.51.100.0/24")
	files := withPlatform("192.168.40.1")
	files[pfblockerng.PlatformFile] = string(pfblockerng.Platform{Aliases: map[string]pfblockerng.Alias{"adr_0001-aa": {Feed: liveFeed}, "adr_0009-never": {Feed: liveFeed}}}.Document())
	b.live(files)
	f.runs(true)
	placed := func(want ...string) {
		t.Helper()
		if err := b.r.FillAliases(t.Context()); err != nil || f.took() != platformChanged {
			t.Fatalf("%v, or Core was not told", err)
		}
		var d struct {
			Aliases struct{ Aliases map[string][]string }
		}
		if err := json.Unmarshal([]byte(b.platform()), &d); err != nil {
			t.Fatal(err)
		}
		if never, ok := d.Aliases.Aliases["adr_0009-never"]; !slices.Equal(d.Aliases.Aliases["adr_0001-aa"], want) || !ok || len(never) != 0 {
			t.Fatalf("%v, not %v", d.Aliases.Aliases, want)
		}
	}
	placed("198.51.100.0/24")
	b.aliasState("adr_0001-aa", liveFeed, "192.0.2.7")
	placed("192.0.2.7/32")
}

// Core gets the time zone itself where a generation has its name, also after a boot, and UTC for one that does not read: without
// a file that reads, each Update of it fails.
func TestZoneFile(t *testing.T) {
	b := newBench(t)
	zone, err := os.ReadFile("/usr/share/zoneinfo/Europe/Paris")
	if err != nil {
		t.Skip("no time zones here")
	}
	writeFile(t, b.net.root+"/usr/share/zoneinfo/Europe/Paris", string(zone))
	writeFile(t, b.net.root+"/usr/share/zoneinfo/Broken", "no zone")
	writeFile(t, b.net.root+"/etc/group", "root:x:0:\npfb-core:x:195:\n")
	activate := func(name string) {
		t.Helper()
		id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, filterEntry: script("aa"), pfblockerng.ZoneFile: name + "\n"})
		if err := errors.Join(b.r.Activate(t.Context(), id), b.r.Confirm(t.Context(), id)); err != nil {
			t.Fatal(err)
		}
	}
	activate("Europe/Paris")
	if got, err := os.ReadFile(b.net.root + pfblockerng.ZoneFile); err != nil || string(got) != string(zone) {
		t.Fatalf("%q %v", got, err)
	}
	// A reboot empties /run.
	if err := errors.Join(os.Remove(b.net.root+pfblockerng.ZoneFile), b.r.Boot(t.Context())); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(b.net.root + pfblockerng.ZoneFile); err != nil || string(got) != string(zone) {
		t.Fatalf("after a boot: %q %v", got, err)
	}
	for _, name := range []string{"Broken", "Gone"} {
		activate(name)
		got, err := os.ReadFile(b.net.root + pfblockerng.ZoneFile)
		if err != nil {
			t.Fatal(err)
		}
		utc, err := time.LoadLocationFromTZData(name, got)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if abbreviation, offset := time.Date(2027, 7, 1, 0, 0, 0, 0, utc).Zone(); abbreviation != "UTC" || offset != 0 {
			t.Fatalf("%s: %s %d", name, abbreviation, offset)
		}
	}
}
