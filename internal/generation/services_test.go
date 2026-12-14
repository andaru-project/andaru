package generation

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// served is one generation's network file plus the DHCP server, the DNS service and the host resolver.
func served(kea string) map[string]string {
	out := map[string]string{keaFile: kea, unboundFile: "server:\n", resolvedFile: "[Resolve]\nDNS=127.0.0.1 ::1\n"}
	maps.Copy(out, one)
	return out
}

func TestActivateStartsServicesAfterNetworkd(t *testing.T) {
	b := newBench(t)
	id := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	order := []string{"networkctl reload", "kea-dhcp4 -t " + keaFile, "systemctl restart kea-dhcp4.service", "systemctl start unbound-anchor.service", "unbound-checkconf", "systemctl restart unbound.service", "systemctl try-reload-or-restart systemd-resolved.service"}
	last := -1
	for _, c := range order {
		i := b.lastIndex(c) // the checks before the apply place anything come first
		if i <= last {
			t.Fatalf("%q out of order in %q", c, b.net.argv)
		}
		last = i
	}
	// The sync is started, never signalled by a write as root into Kea's own directory.
	if b.index("systemctl start --no-block andaru-leases.service") < 0 || b.exists("run/kea/andaru-leases-changed") || !b.exists("run/andaru-leases") {
		t.Fatalf("lease sync not started or its directory missing: %q", b.net.argv)
	}
}

// unbound-anchor.service may fail, or exit non-zero after an update; an existing root.key is what Unbound needs.
func TestAnchorUnitFailureWithAnAnchorLeavesTheCheckToUnbound(t *testing.T) {
	b := newBench(t)
	b.net.fail = "systemctl start unbound-anchor.service"
	if err := b.r.Activate(t.Context(), b.gen(served(`{"Dhcp4":{}}`))); err != nil || !slices.Contains(b.net.argv, "unbound-checkconf ") {
		t.Fatalf("%v; the check did not run after the anchor unit failed: %q", err, b.net.argv)
	}
}

// Without root.key, unbound-checkconf and Unbound refuse to start, so the apply fails before the check and restores.
func TestMissingAnchorFailsTheApply(t *testing.T) {
	b := newBench(t)
	if err := os.Remove(filepath.Join(b.r.Root, unboundAnchor)); err != nil {
		t.Fatal(err)
	}
	id := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), id); err == nil || !strings.Contains(err.Error(), "root trust anchor") {
		t.Fatalf("activated without a root trust anchor: %v", err)
	}
	if slices.Contains(b.net.argv, "unbound-checkconf ") || b.read(id).State.State != Failed {
		t.Fatalf("Unbound was checked or the generation stayed: %q %+v", b.net.argv, b.read(id).State)
	}
}

func TestInvalidServiceConfigRestoresThePrevious(t *testing.T) {
	b := newBench(t)
	b.net.fail = "kea-dhcp4 -t " + keaFile // settle's check, after the preflight one passed
	id := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), id); err == nil {
		t.Fatal("activated a configuration Kea refuses")
	}
	if b.exists(keaFile[1:]) || b.index("systemctl restart kea-dhcp4.service") >= 0 || b.read(id).State.State != Failed {
		t.Fatalf("Kea started or its file stayed: %q %+v", b.net.argv, b.read(id).State)
	}
}

func TestKeaCheckWaitsForLateInterfaces(t *testing.T) {
	b := newBench(t)
	// networkctl reload returns before networkd has created every VLAN and bridge: Kea refuses an absent interface.
	checks := 0
	b.net.fail, b.net.failWith = "kea-dhcp4 -t", "interface 'vlan99' doesn't exist in the system"
	b.net.onRun = func(command string) {
		if command == "kea-dhcp4 -t "+keaFile {
			if checks++; checks == 3 {
				b.net.fail = ""
			}
		}
	}
	id := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatalf("activation failed while the served interface was still being created: %v", err)
	}
	// Any other refusal is final at once: retrying a bad configuration only delays the rollback.
	if checks != 3 {
		t.Fatalf("checked %d times", checks)
	}
	if b.index("systemctl restart kea-dhcp4.service") < 0 {
		t.Fatalf("Kea not started: %q", b.net.argv)
	}
}

func TestKeaNotRunningFailsActivation(t *testing.T) {
	b := newBench(t)
	// systemd reports a Type=simple unit active at fork; only Kea's own answer says it serves.
	b.net.keaDead = true
	id := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), id); err == nil || b.read(id).State.State != Failed {
		t.Fatalf("activation survived a DHCP server that does not run: %v", err)
	}
	if b.index("systemctl stop kea-dhcp4.service") < 0 {
		t.Fatalf("Kea left running after the restore: %q", b.net.argv)
	}
}

func TestRollbackOfFirstApplyStopsServices(t *testing.T) {
	b := newBench(t)
	id := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{keaFile, unboundFile, resolvedFile} {
		if b.exists(path[1:]) {
			t.Fatalf("%s left with no generation", path)
		}
	}
	for _, c := range []string{"systemctl stop kea-dhcp4.service", "systemctl restart unbound.service", "systemctl try-reload-or-restart systemd-resolved.service"} {
		if b.index(c) < 0 {
			t.Fatalf("%q not run: %q", c, b.net.argv)
		}
	}
}

func TestGenerationWithoutServicesTouchesNoDaemon(t *testing.T) {
	b := newBench(t)
	id := b.gen(one)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"kea", "unbound", "systemctl restart", "systemctl stop", "systemctl try-reload"} {
		for _, a := range b.net.argv {
			if len(a) >= len(c) && (a[:len(c)] == c || filepath.Base(a) == c) {
				t.Fatalf("ran %q without any service", a)
			}
		}
	}
}

func TestBootCreatesServiceDirectories(t *testing.T) {
	b := newBench(t)
	id := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{keaFile[1:], "run/andaru-unbound", "run/andaru-leases"} {
		if !b.exists(path) {
			t.Fatalf("%s missing after boot", path)
		}
	}
}

func TestUnboundRefusalRestoresThePrevious(t *testing.T) {
	b := newBench(t)
	// Settle's check, after the preflight one passed: the anchor's start comes just before it.
	b.net.onRun = func(command string) {
		if command == "systemctl start unbound-anchor.service" {
			b.net.fail = "unbound-checkconf "
		}
	}
	id := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), id); err == nil || b.read(id).State.State != Failed || b.exists(unboundFile[1:]) {
		t.Fatalf("activated a configuration Unbound refuses: %v", err)
	}
}

// Kea answers its socket while it is still failing to bind; only "ready" sockets serve.
func TestKeaSocketsNotReadyFailsActivation(t *testing.T) {
	b := newBench(t)
	b.net.keaSockets = "retrying"
	id := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), id); err == nil || b.read(id).State.State != Failed {
		t.Fatalf("activation passed with sockets retrying: %v", err)
	}
}

// A Kea past its retries on a port without carrier reloads, and so binds it, once the port has carrier; Kea is asked
// only when a link starts running, one still retrying binds the port itself, and a gain Kea missed is asked again.
func TestPrefixSyncReloadsKeaOnLateCarrier(t *testing.T) {
	for _, kea := range []struct{ file, unit, socket, unbound string }{
		{keaFile, "kea-dhcp4.service", "kea4-ctrl-socket", "the interface eth1 is not running"},
		{kea6File, "kea-dhcp6.service", "kea6-ctrl-socket", "Failed to open multicast socket on interface eth1, reason: down"},
	} {
		t.Run(kea.unit, func(t *testing.T) {
			b := newBench(t)
			b.net.devices["eth1"] = true
			writeFile(t, filepath.Join(b.net.root, kea.file), `{}`)
			if _, err := b.net.run(t.Context(), "/usr/bin/systemctl", "restart", kea.unit); err != nil {
				t.Fatal(err)
			}
			b.net.keaErrors = []string{kea.unbound}
			for _, step := range []struct {
				sockets, refuse string
				carrier         bool
				sent            []string
			}{
				{"failed", "", false, []string{"status-get"}}, // eth0 starts running: no reload while eth1 has none
				{"failed", "config-reload", true, []string{"status-get", "config-reload"}},
				{"failed", "", true, []string{"status-get", "config-reload"}}, // the refused gain is asked again
				{"failed", "", true, nil},                                     // no link started running
				{"retrying", "", false, nil},
				{"retrying", "status-get", true, []string{"status-get"}},
				{"retrying", "", true, []string{"status-get"}}, // asked again: it refused status-get
			} {
				b.net.mu.Lock()
				b.net.keaSockets, b.net.keaRefuse, b.net.noCarrier, b.net.keaCommands = step.sockets, step.refuse, map[string]bool{"eth1": !step.carrier}, nil
				b.net.mu.Unlock()
				if err := b.r.SyncPrefixes(t.Context()); (err != nil) != (step.refuse != "") {
					t.Fatalf("%+v: %v", step, err)
				}
				b.net.mu.Lock()
				var sent []string
				for _, c := range b.net.keaCommands {
					if c == kea.socket+" status-get" || c == kea.socket+" config-reload" { // the DHCPv6 sync also reads leases
						sent = append(sent, strings.TrimPrefix(c, kea.socket+" "))
					}
				}
				b.net.mu.Unlock()
				if !slices.Equal(sent, step.sent) {
					t.Fatalf("%+v: Kea was sent %q", step, sent)
				}
			}
		})
	}
}

// A port removed and added again under its name runs on a new ifindex, and Kea keeps its socket on the old one while
// it reports it ready: Kea reloads, also when the port was gone at a sync in between, and again when it refused
// (#619). A port on the same ifindex does not reload it, nor one a carrier file from before ifindexes names only, nor
// one Kea does not serve. A port without the addresses Kea binds to, or while a port Kea serves is missing, reloads it
// later: the port keeps its old ifindex, and a gain is kept too.
func TestPrefixSyncReloadsKeaOnRecreatedPort(t *testing.T) {
	v4 := map[string]any{"family": "inet", "local": "192.0.2.1", "scope": "global"}
	linkLocal := map[string]any{"family": "inet6", "local": "fe80::1", "scope": "link"}
	tentative := map[string]any{"family": "inet6", "local": "fe80::1", "scope": "link", "tentative": true}
	tentativeGlobal := map[string]any{"family": "inet6", "local": "2001:db8::1", "scope": "global", "tentative": true}
	for _, kea := range []struct {
		file, key, unit, socket string
		other                   []any // only the address the other family binds to
		tentative               []any // the address this family binds to still tentative, or missing
		otherTentative          []any // the address this family binds to, and another one still tentative
	}{
		{keaFile, "Dhcp4", "kea-dhcp4.service", "kea4-ctrl-socket", []any{linkLocal}, []any{tentative}, []any{v4, tentative}},
		{kea6File, "Dhcp6", "kea-dhcp6.service", "kea6-ctrl-socket", []any{v4}, []any{v4, tentative}, []any{v4, linkLocal, tentativeGlobal}},
	} {
		t.Run(kea.unit, func(t *testing.T) {
			b := newBench(t)
			b.net.devices["eth1"] = true
			writeFile(t, filepath.Join(b.net.root, kea.file), `{}`)
			if _, err := b.net.run(t.Context(), "/usr/bin/systemctl", "restart", kea.unit); err != nil {
				t.Fatal(err)
			}
			for _, step := range []struct {
				name    string
				old     string // the carrier file before the sync, when set
				served  string // the interfaces Kea's file serves
				addr    []any  // eth1's addresses, when set
				index   int
				carrier bool
				refuse  string
				sent    []string
				saved   string
			}{
				{"first sync", "", `"eth1"`, nil, 2, true, "", []string{"status-get"}, "eth0 2\neth1 2\n"},
				{"same ifindex", "", `"eth1"`, nil, 2, true, "", nil, "eth0 2\neth1 2\n"},
				{"re-created", "", `"eth1"`, nil, 6, true, "", []string{"status-get", "config-reload"}, "eth0 2\neth1 6\n"},
				{"gone", "", `"eth1"`, nil, 6, false, "", nil, "eth0 2\neth1 6 stopped\n"},
				{"back, refused", "", `"eth1"`, nil, 7, true, "config-reload", []string{"status-get", "config-reload"}, "eth0 2\neth1 6 stopped\n"},
				{"asked again", "", `"eth1"`, nil, 7, true, "", []string{"status-get", "config-reload"}, "eth0 2\neth1 7\n"},
				{"names only", "eth0\neth1\n", `"eth1"`, nil, 9, true, "", nil, "eth0 2\neth1 9\n"},
				{"not served", "", `"eth0"`, nil, 10, true, "", nil, "eth0 2\neth1 10\n"},
				{"served by address", "", `"eth1/192.0.2.1"`, nil, 11, true, "", []string{"status-get", "config-reload"}, "eth0 2\neth1 11\n"},
				{"no address", "", `"eth1"`, []any{}, 12, true, "", nil, "eth0 2\neth1 11\n"},
				{"tentative", "", `"eth1"`, kea.tentative, 12, true, "", nil, "eth0 2\neth1 11\n"},
				{"other family only", "", `"eth1"`, kea.other, 12, true, "", nil, "eth0 2\neth1 11\n"},
				{"ready", "", `"eth1"`, nil, 12, true, "", []string{"status-get", "config-reload"}, "eth0 2\neth1 12\n"},
				{"another port missing", "", `"eth1", "eth2"`, nil, 13, true, "", nil, "eth0 2\neth1 12\n"},
				{"none missing", "", `"eth1"`, nil, 13, true, "", []string{"status-get", "config-reload"}, "eth0 2\neth1 13\n"},
				{"gone again", "", `"eth1", "eth2"`, nil, 13, false, "", nil, "eth0 2\neth1 13 stopped\n"},
				{"gained, another missing", "", `"eth1", "eth2"`, nil, 13, true, "", nil, "eth0 2\neth1 13 stopped\n"},
				{"gained", "", `"eth1"`, nil, 13, true, "", []string{"status-get"}, "eth0 2\neth1 13\n"},
				{"another address tentative", "", `"eth1"`, kea.otherTentative, 14, true, "", []string{"status-get", "config-reload"}, "eth0 2\neth1 14\n"},
			} {
				if step.old != "" {
					writeFile(t, filepath.Join(b.net.root, keaCarrier), step.old)
				}
				writeFile(t, filepath.Join(b.net.root, kea.file), `{"`+kea.key+`":{"interfaces-config":{"interfaces":[`+step.served+`]}}}`)
				b.net.mu.Lock()
				b.net.keaRefuse, b.net.noCarrier, b.net.ifindex, b.net.keaCommands = step.refuse, map[string]bool{"eth1": !step.carrier}, map[string]int{"eth1": step.index}, nil
				b.net.addrInfo = map[string][]any{}
				if step.addr != nil {
					b.net.addrInfo["eth1"] = step.addr
				}
				b.net.mu.Unlock()
				if err := b.r.SyncPrefixes(t.Context()); (err != nil) != (step.refuse != "") {
					t.Fatalf("%s: %v", step.name, err)
				}
				b.net.mu.Lock()
				var sent []string
				for _, c := range b.net.keaCommands {
					if c == kea.socket+" status-get" || c == kea.socket+" config-reload" { // the DHCPv6 sync also reads leases
						sent = append(sent, strings.TrimPrefix(c, kea.socket+" "))
					}
				}
				b.net.mu.Unlock()
				if !slices.Equal(sent, step.sent) {
					t.Fatalf("%s: Kea was sent %q", step.name, sent)
				}
				if saved, err := os.ReadFile(filepath.Join(b.net.root, keaCarrier)); err != nil || string(saved) != step.saved {
					t.Fatalf("%s: saved %q: %v", step.name, saved, err)
				}
			}
		})
	}
}

// The carrier check waits for the generations' lock: a reload would read Kea's file while an apply holds a candidate
// its checker has not judged, or while a prefix sync has handed Kea a new prefix but not yet written it.
func TestKeaRebindTakesTheLock(t *testing.T) {
	b := newBench(t)
	b.net.devices["eth1"] = true
	writeFile(t, filepath.Join(b.net.root, keaFile), `{}`)
	if _, err := b.net.run(t.Context(), "/usr/bin/systemctl", "restart", "kea-dhcp4.service"); err != nil {
		t.Fatal(err)
	}
	b.net.mu.Lock()
	b.net.keaErrors, b.net.keaSockets, b.net.noCarrier = []string{"the interface eth1 is not running"}, "failed", map[string]bool{}
	b.net.mu.Unlock()
	unlock, err := b.r.lock()
	if err != nil {
		t.Fatal(err)
	}
	b.r.LockWait = 0
	err = b.r.SyncPrefixes(t.Context())
	unlock()
	b.net.mu.Lock()
	sent := slices.Clone(b.net.keaCommands)
	b.net.mu.Unlock()
	if err == nil || len(sent) != 0 {
		t.Fatalf("Kea was sent %q while an apply held the lock: %v", sent, err)
	}
	err = b.r.SyncPrefixes(t.Context())
	b.net.mu.Lock()
	defer b.net.mu.Unlock()
	if err != nil || !slices.Contains(b.net.keaCommands, "kea4-ctrl-socket config-reload") {
		t.Fatalf("not reloaded once the lock was free: %v %q", err, b.net.keaCommands)
	}
}

// A gain Kea did not answer still saves the links that stopped running: one of them is a gain when it runs again.
func TestKeaRebindKeepsLossesOnError(t *testing.T) {
	b := newBench(t)
	b.net.devices["eth1"], b.net.devices["eth2"] = true, true
	writeFile(t, filepath.Join(b.net.root, keaFile), `{}`)
	if _, err := b.net.run(t.Context(), "/usr/bin/systemctl", "restart", "kea-dhcp4.service"); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		noCarrier, refuse string
		reload            bool
	}{
		{"eth2", "", true},            // the first sync: every running link is a gain
		{"eth1", "status-get", false}, // eth2 starts running as eth1 stops; Kea refuses to answer
		{"", "", true},                // eth1 runs again, and Kea gave up on it meanwhile
	} {
		b.net.mu.Lock()
		b.net.noCarrier, b.net.keaRefuse, b.net.keaCommands = map[string]bool{step.noCarrier: true}, step.refuse, nil
		b.net.keaSockets, b.net.keaErrors = "failed", []string{"the interface eth1 is not running"}
		b.net.mu.Unlock()
		if err := b.r.SyncPrefixes(t.Context()); (err != nil) != (step.refuse != "") {
			t.Fatalf("%+v: %v", step, err)
		}
		b.net.mu.Lock()
		reloaded := slices.Contains(b.net.keaCommands, "kea4-ctrl-socket config-reload")
		b.net.mu.Unlock()
		if reloaded != step.reload {
			t.Fatalf("%+v: reloaded %v", step, reloaded)
		}
	}
}

// Without DHCP the old clients' names go before Unbound starts again.
func TestRemovingDHCPClearsLeaseNames(t *testing.T) {
	b := newBench(t)
	first := b.gen(served(`{"Dhcp4":{}}`))
	if err := b.r.Activate(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(b.net.root, leasesDir, "leases.conf"), "server:\n\tlocal-data: \"old.home.arpa. 60 IN A 192.168.40.9\"\n")
	noKea := served("")
	delete(noKea, keaFile)
	if err := b.r.Activate(t.Context(), b.gen(noKea)); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(b.net.root, leasesDir, "leases.conf")); string(data) != "server:\n" {
		t.Fatalf("old names kept: %q", data)
	}
	if b.net.ran("systemctl restart unbound.service") != 2 {
		t.Fatalf("Unbound kept the old names: %q", b.net.argv)
	}
}

func TestBadKeaConfigFailsWithoutWaiting(t *testing.T) {
	b := newBench(t)
	b.net.fail = "kea-dhcp4 -t " + keaFile // settle's check, after the preflight one passed
	checks := 0
	b.net.onRun = func(command string) {
		if command == "kea-dhcp4 -t "+keaFile {
			checks++
		}
	}
	if err := b.r.Activate(t.Context(), b.gen(served(`{"Dhcp4":{}}`))); err == nil || checks != 1 {
		t.Fatalf("a refused configuration was retried %d times (%v)", checks, err)
	}
}

func TestActivateStartsDHCPv6(t *testing.T) {
	b := newBench(t)
	id := b.gen(map[string]string{kea6File: `{"Dhcp6":{}}`})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, c := range []string{"networkctl reload", "kea-dhcp6 -t " + kea6File, "systemctl restart kea-dhcp6.service", "systemctl start --no-block andaru-leases.service"} {
		i := b.index(c)
		if i <= last {
			t.Fatalf("%q out of order in %q", c, b.net.argv)
		}
		last = i
	}
}

func TestDHCPv6CheckWaitsForLateInterfaces(t *testing.T) {
	b := newBench(t)
	checks := 0
	b.net.fail, b.net.failWith = "kea-dhcp6 -t", "Specified network interface name vlan99 for subnet fd00:1::/64 is not present in the system"
	b.net.onRun = func(command string) {
		if command == "kea-dhcp6 -t "+kea6File {
			if checks++; checks == 3 {
				b.net.fail = ""
			}
		}
	}
	if err := b.r.Activate(t.Context(), b.gen(map[string]string{kea6File: `{"Dhcp6":{}}`})); err != nil || checks != 3 {
		t.Fatalf("checked %d times: %v", checks, err)
	}
}

func TestBadDHCPv6ConfigFailsWithoutWaiting(t *testing.T) {
	b := newBench(t)
	b.net.fail = "kea-dhcp6 -t " + kea6File
	checks := 0
	b.net.onRun = func(command string) {
		if command == "kea-dhcp6 -t "+kea6File {
			checks++
		}
	}
	if err := b.r.Activate(t.Context(), b.gen(map[string]string{kea6File: `{"Dhcp6":{}}`})); err == nil || checks != 1 {
		t.Fatalf("a refused configuration was retried %d times (%v)", checks, err)
	}
}

func TestGenerationWithoutDHCPv6StopsIt(t *testing.T) {
	b := newBench(t)
	first := b.gen(map[string]string{kea6File: `{"Dhcp6":{}}`})
	if err := b.r.Activate(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Activate(t.Context(), b.gen(served(""))); err != nil {
		t.Fatal(err)
	}
	if b.index("systemctl stop kea-dhcp6.service") < 0 {
		t.Fatalf("DHCPv6 server left running: %q", b.net.argv)
	}
}

// Dropping DHCPv6 alone starts the sync, which removes its routes: networkd no longer does.
func TestDroppingDHCPv6StartsTheSync(t *testing.T) {
	b := newBench(t)
	first := b.gen(map[string]string{kea6File: `{"Dhcp6":{}}`})
	if err := b.r.Activate(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	if err := b.r.Activate(t.Context(), b.gen(map[string]string{})); err != nil {
		t.Fatal(err)
	}
	if b.index("systemctl start --no-block andaru-leases.service") < 0 {
		t.Fatalf("no sync after dropping DHCPv6: %q", b.net.argv)
	}
}

const (
	vipNetdev  = "[NetDev]\nName=andaru-vip\nKind=dummy\n"
	vipNetwork = "[Match]\nName=andaru-vip\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nLLDP=no\nAddress=172.16.53.53/32\nAddress=fd00:53:53:53:53:53:53:53/128\n"
)

// The dummy device comes up with the generation, and goes with the last virtual address: networkd alone would
// leave it holding its IPv6 address.
func TestVirtualAddressDevice(t *testing.T) {
	b := newBench(t)
	b.live(map[string]string{"50-andaru-eth0.network": uplinkDHCP})
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, "50-andaru-andaru-vip.netdev": vipNetdev, "50-andaru-andaru-vip.network": vipNetwork})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if !b.net.devices["andaru-vip"] {
		t.Fatal("the dummy device was not created")
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	if err := b.r.Activate(t.Context(), b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP})); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("networkctl delete andaru-vip") != 1 {
		t.Fatalf("the dummy device was not deleted: %q", b.net.argv)
	}
}

// Kea's DHCPv6 file is filled from the WAN's prefix once placed: an apply restarts Kea only when the filled file
// differs from the one it runs, so on a new prefix but not on a change elsewhere.
func TestDHCPv6RestartsOnlyOnAChangedFilledFile(t *testing.T) {
	b := newBench(t)
	b.prefix("2001:db8:aa00::/48", 3600, 7200)
	b.net.devices["ens18"], b.net.devices["ens19"] = true, true
	files := map[string]string{"50-andaru-ens18.network": "[Match]\nName=ens18\n\n" + wanNetwork, "50-andaru-ens19.network": "[Match]\nName=ens19\n\n" + lanNetwork, kea6File: kea6Base, kea6Template: templateBody}
	if err := b.applyConfirmed(files); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		prefix  string
		restart bool
	}{{"2001:db8:aa00::/48", false}, {"2001:db8:bb00::/48", true}} {
		b.prefix(step.prefix, 3600, 7200)
		files[journaldDropIn] = "[Journal]\n# " + step.prefix + "\n" // something else changes
		b.net.argv = nil
		if err := b.applyConfirmed(files); err != nil {
			t.Fatal(err)
		}
		if restarts := b.net.ran("systemctl restart kea-dhcp6.service"); restarts != map[bool]int{true: 1}[step.restart] {
			t.Fatalf("%s: restarted %d times: %q", step.prefix, restarts, b.net.argv)
		}
		if b.net.ran("systemctl stop kea-dhcp6.service") != 0 {
			t.Fatalf("%s: a served Kea was stopped: %q", step.prefix, b.net.argv)
		}
	}
}

// An apply that leaves the files alone still restarts Kea and Unbound when they do not answer.
func TestUnchangedServicesRestartWhenNotRunning(t *testing.T) {
	b := newBench(t)
	files := served(`{"Dhcp4":{}}`)
	if err := b.applyConfirmed(files); err != nil {
		t.Fatal(err)
	}
	b.net.keaBy["kea4-ctrl-socket"].Close()
	b.net.argv, b.net.unboundMute = nil, true // Unbound's unit may run while Unbound does not answer
	b.net.onRun = func(command string) {
		if command == "systemctl restart unbound.service" {
			b.net.unboundMute = false
		}
	}
	files[journaldDropIn] = "[Journal]\n" // something else changes
	if err := b.applyConfirmed(files); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"systemctl restart kea-dhcp4.service", "systemctl restart unbound.service"} {
		if b.net.ran(c) != 1 {
			t.Fatalf("%q not run: %q", c, b.net.argv)
		}
	}
	if b.net.ran("systemctl try-reload-or-restart systemd-resolved.service") != 0 {
		t.Fatalf("the host resolver reloaded on an unchanged file: %q", b.net.argv)
	}
}

// Kea learns its interfaces' addresses only when it starts: a changed network file restarts it under an unchanged
// configuration, which names an address only through its subnet when the segment has its own gateway and servers.
func TestChangedNetworkRestartsKea(t *testing.T) {
	b := newBench(t)
	files := served(`{"Dhcp4":{}}`)
	files[kea6File] = `{"Dhcp6":{}}`
	if err := b.applyConfirmed(files); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	files["50-andaru-eth0.network"] = uplinkStatic
	if err := b.applyConfirmed(files); err != nil {
		t.Fatal(err)
	}
	for c, want := range map[string]int{"systemctl restart kea-dhcp4.service": 1, "systemctl restart kea-dhcp6.service": 1, "systemctl restart unbound.service": 0} {
		if b.net.ran(c) != want {
			t.Fatalf("%q not run %d times: %q", c, want, b.net.argv)
		}
	}
}

// A Kea past its retries on an unplugged port serves the others: an apply that leaves its files alone keeps it
// (rebindKea binds the port once it runs: TestPrefixSyncReloadsKeaOnLateCarrier).
func TestUnchangedKeaPastItsRetriesOnAnUnpluggedPortStays(t *testing.T) {
	b := newBench(t)
	files := served(`{"Dhcp4":{}}`)
	if err := b.applyConfirmed(files); err != nil {
		t.Fatal(err)
	}
	b.net.mu.Lock()
	b.net.argv, b.net.keaSockets, b.net.keaErrors = nil, "failed", []string{"the interface eth1 is not running"}
	b.net.mu.Unlock()
	files[journaldDropIn] = "[Journal]\n" // something else changes
	if err := b.applyConfirmed(files); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl restart kea-dhcp4.service") != 0 {
		t.Fatalf("Kea restarted for an unplugged port: %q", b.net.argv)
	}
	// The port runs again, and rebindKea missed it between two samples: only a restart binds it.
	b.net.mu.Lock()
	b.net.argv, b.net.devices["eth1"] = nil, true
	b.net.mu.Unlock()
	b.net.onRun = func(command string) {
		if command == "systemctl restart kea-dhcp4.service" {
			b.net.keaSockets, b.net.keaErrors = "", nil
		}
	}
	files[journaldDropIn] = "[Journal]\n#\n"
	if err := b.applyConfirmed(files); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl restart kea-dhcp4.service") != 1 {
		t.Fatalf("Kea kept a running port unbound: %q", b.net.argv)
	}
}

// Only networkd's files say where Kea serves: an add-on's settings file of that name does not restart it.
func TestAddonNetworkNamedFileKeepsKea(t *testing.T) {
	b := newBench(t)
	if _, err := b.r.Run(t.Context(), "/usr/bin/systemctl", "restart", "kea-dhcp4.service"); err != nil { // Kea serves
		t.Fatal(err)
	}
	for _, c := range []struct {
		path    string
		restart int
	}{{"/run/andaru-addons/x/settings/site.network", 0}, {netDir + "50-andaru-eth0.network", 1}} {
		b.net.argv = nil
		from := []placed{{path: keaFile, sha256: "aa"}, {path: c.path, sha256: "aa"}}
		to := []placed{{path: keaFile, sha256: "aa"}, {path: c.path, sha256: "bb"}}
		if err := b.r.services(t.Context(), from, to); err != nil {
			t.Fatal(err)
		}
		if b.net.ran("systemctl restart kea-dhcp4.service") != c.restart {
			t.Fatalf("%s: %q", c.path, b.net.argv)
		}
	}
}
