//go:build integration

package render

import (
	"bufio"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/firewalllog"
)

// TestFirewallLogReader is andaru-firewall-log in a lab's namespace: it prints the messages the journal would get.
func TestFirewallLogReader(t *testing.T) {
	if os.Getenv("ANDARU_TEST_FIREWALL_LOG") == "" {
		t.Skip("run by TestRulesLogInNamespace")
	}
	if err := os.MkdirAll(filepath.Dir(firewalllog.Journal), 0o755); err != nil {
		t.Fatal(err)
	}
	journal, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: firewalllog.Journal, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		fmt.Println("ended:", firewalllog.Run(t.Context(), slog.Default()))
		os.Exit(1)
	}()
	// The kernel lists the groups that a program reads.
	for held := []byte{}; len(held) == 0; time.Sleep(10 * time.Millisecond) {
		if held, err = os.ReadFile("/proc/self/net/netfilter/nfnetlink_log"); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("ready")
	for b := make([]byte, 1<<16); ; {
		n, err := journal.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		message, _, _ := strings.Cut(string(b[:n]), "\n")
		fmt.Println(message)
	}
}

// firewallLog starts the reader in the firewall's namespace, and returns what gives the next line it logs.
func (l *lab) firewallLog() func() string {
	t := l.t
	t.Helper()
	// A /run of its own, as the journal's socket has a fixed path.
	reader := exec.Command("ip", "netns", "exec", l.fw, "sh", "-c", `mount -t tmpfs tmpfs /run && exec "$0" -test.run='^TestFirewallLogReader$'`, os.Args[0])
	reader.Env = append(os.Environ(), "ANDARU_TEST_FIREWALL_LOG=1")
	out, err := reader.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Process.Kill(); _ = reader.Wait() })
	lines := make(chan string)
	go func() {
		defer close(lines)
		for s := bufio.NewScanner(out); s.Scan(); {
			lines <- s.Text()
		}
	}()
	next := func() string {
		t.Helper()
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("the reader ended")
			}
			return line
		case <-time.After(30 * time.Second): // a hang guard
			t.Fatal("nothing was logged")
		}
		return ""
	}
	if line := next(); line != "ready" {
		t.Fatalf("the reader did not start: %s", line)
	}
	return next
}

// What the rendered rules and port forwards log reaches the firewall log, with what was done and by what.
func TestRulesLogInNamespace(t *testing.T) {
	l := newLab(t)
	const lanZone = "zon_00000002-0000-4000-8000-000000000002"
	id := func(prefix string, n int) string { return fmt.Sprintf("%s_%08d-0000-4000-8000-%012d", prefix, n, n) }
	l.load(change(t, fixture(t, "nat-port-forwards"), func(d map[string]any) {
		// The first forward, which logs, leads to the lab's LAN host.
		d["nat"].(map[string]any)["portForwards"].([]any)[0].(map[string]any)["target"].(map[string]any)["address"] = "10.2.0.2"
		ports := d["aliases"].(map[string]any)["ports"].([]any)
		var rules []any
		for i, action := range []string{"accept", "drop", "reject"} {
			n := 11 + i
			ports = append(ports, map[string]any{"id": id("svc", n), "name": "log-" + action, "protocol": "tcp", "ports": []any{fmt.Sprint(8000 + n)}})
			to := []any{}
			if action == "reject" {
				to = []any{"zon_firewall"} // in the input chain, where a packet has one device
			}
			rules = append(rules, map[string]any{"id": id("rul", n), "name": "log " + action, "enabled": true, "action": action, "log": true,
				"from": map[string]any{"zones": []any{lanZone}, "addresses": []any{}}, "to": map[string]any{"zones": to, "addresses": []any{}}, "ports": []any{id("svc", n)}})
		}
		d["aliases"].(map[string]any)["ports"] = ports
		d["rules"] = append(rules, d["rules"].([]any)...)
	}))

	next := l.firewallLog()
	const packet = ` PROTO=TCP SPT=\d+ DPT=`
	for _, c := range []struct {
		ns, addr string
		port     int
		want     string
	}{
		{l.lan, "10.1.0.2", 8011, "accept " + id("rul", 11) + ` IN=ens19 OUT=ens18 SRC=10\.2\.0\.2 DST=10\.1\.0\.2` + packet + "8011"},
		{l.lan, "10.1.0.2", 8012, "drop " + id("rul", 12) + ` IN=ens19 OUT=ens18 SRC=10\.2\.0\.2 DST=10\.1\.0\.2` + packet + "8012"},
		{l.lan, "10.2.0.1", 8013, "reject " + id("rul", 13) + ` IN=ens19 OUT= SRC=10\.2\.0\.2 DST=10\.2\.0\.1` + packet + "8013"},
		{l.wan, "10.1.0.1", 8080, "translate " + id("pfw", 1) + ` IN=ens18 OUT= SRC=10\.1\.0\.2 DST=10\.1\.0\.1` + packet + "8080"},
	} {
		l.connects(c.ns, c.addr, c.port) // nothing listens: what counts is that its packet passes the rules
		line := next()
		// A dropped SYN may be sent again.
		for strings.HasSuffix(line, "DPT=8012") && c.port != 8012 {
			line = next()
		}
		if !regexp.MustCompile("^MESSAGE=andaru " + c.want + "$").MatchString(line) {
			t.Errorf("port %d: logged %q, want %s", c.port, line, c.want)
		}
	}
}

// With the default policy's log on, a packet no rule decides on is logged once, in either family and either chain. One
// that a rule drops, logged or not, is none of the policy's.
func TestDefaultPolicyLogsInNamespace(t *testing.T) {
	l := newLab(t)
	l.must(l.fw, "ip", "addr", "add", "fd00:1::1/64", "dev", "ens18", "nodad")
	l.must(l.wan, "ip", "addr", "add", "fd00:1::2/64", "dev", "w0", "nodad")
	const logging = "rul_00000012-0000-4000-8000-000000000012"
	l.load(change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
		d["logs"] = map[string]any{"firewall": map[string]any{"defaultPolicy": true}}
		var rules, ports []any
		for i, log := range []bool{false, true} {
			port := fmt.Sprintf("svc_%08d-0000-4000-8000-%012d", 11+i, 11+i)
			ports = append(ports, map[string]any{"id": port, "name": fmt.Sprintf("port-%d", i), "protocol": "udp", "ports": []any{fmt.Sprint(8011 + i)}})
			rules = append(rules, map[string]any{"id": fmt.Sprintf("rul_%08d-0000-4000-8000-%012d", 11+i, 11+i), "name": fmt.Sprintf("drop %d", i), "enabled": true, "action": "drop", "log": log,
				"from": map[string]any{"zones": []any{"zon_00000001-0000-4000-8000-000000000001"}, "addresses": []any{}}, "to": map[string]any{"zones": []any{firewallZone}, "addresses": []any{}}, "ports": []any{port}})
		}
		aliases, _ := d["aliases"].(map[string]any)
		if aliases == nil {
			aliases = map[string]any{}
			d["aliases"] = aliases
		}
		had, _ := aliases["ports"].([]any)
		aliases["ports"] = append(had, ports...)
		d["rules"] = append(rules, d["rules"].([]any)...)
	}))
	next := l.firewallLog()
	// One packet to each, from one port: what is logged of them comes in their order.
	l.sendUDP("10.1.0.1", 8011, 1)
	l.sendUDP("10.1.0.1", 8012, 1)
	l.sendUDP("10.1.0.1", 8013, 1)
	l.sendUDP("fd00:1::1", 8014, 1)
	l.sendUDP("10.2.0.2", 8015, 1)
	l.sendUDP("10.2.0.2", 8016, 1) // the last shows that the one before it was logged once
	const packet = " PROTO=UDP SPT=40000 DPT="
	for _, want := range []string{
		"drop " + logging + " IN=ens18 OUT= SRC=10.1.0.2 DST=10.1.0.1" + packet + "8012",
		"drop policy:input IN=ens18 OUT= SRC=10.1.0.2 DST=10.1.0.1" + packet + "8013",
		"drop policy:input IN=ens18 OUT= SRC=fd00:1::2 DST=fd00:1::1" + packet + "8014",
		"drop policy:forward IN=ens18 OUT=ens19 SRC=10.1.0.2 DST=10.2.0.2" + packet + "8015",
		"drop policy:forward IN=ens18 OUT=ens19 SRC=10.1.0.2 DST=10.2.0.2" + packet + "8016",
	} {
		line := next()
		for !strings.Contains(line, packet) { // the namespaces' own IPv6 packets
			line = next()
		}
		if line != "MESSAGE=andaru "+want {
			t.Errorf("logged %q, want %s", line, want)
		}
	}
}

// Past its limit the default policy's log leaves packets out, each chain's on its own, and the counter counts them all.
func TestDefaultPolicyLogLimitInNamespace(t *testing.T) {
	l := newLab(t)
	for _, ns := range []string{l.fw, l.wan} {
		l.must(ns, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1") // its own packets would take some of the limit
	}
	l.load(change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
		d["logs"] = map[string]any{"firewall": map[string]any{"defaultPolicy": true}}
	}))
	// The limit, refilled once a day: how many packets pass does not depend on how fast they come.
	out, err := l.run(l.fw, "nft", "-s", "list", "table", "inet", "andaru")
	if err != nil {
		t.Fatalf("list table: %v %s", err, out)
	}
	slow := strings.ReplaceAll(out, "limit rate 100/second burst 500 packets", "limit rate 1/day burst 500 packets")
	if strings.Count(slow, "1/day") != 2 {
		t.Fatalf("no limit in both chains:\n%s", out)
	}
	script := filepath.Join(t.TempDir(), "slow.nft")
	if err := os.WriteFile(script, []byte("delete table inet andaru\n"+slow), 0o600); err != nil {
		t.Fatal(err)
	}
	l.must(l.fw, "nft", "-f", script)
	next := l.firewallLog()
	l.sendUDP("10.1.0.1", 8013, 600)
	l.sendUDP("10.2.0.2", 8014, 1)
	logged := 0
	for line := next(); !strings.HasSuffix(line, " DPT=8014"); line = next() {
		if !strings.HasPrefix(line, "MESSAGE=andaru drop policy:input ") {
			t.Fatalf("logged %q", line)
		}
		logged++
	}
	if logged != 500 {
		t.Errorf("%d of 600 packets logged, want the limit's 500", logged)
	}
	if got := l.namedCounters()["rule "+policyCounter+"input"]; got != 600 {
		t.Errorf("the input policy counted %d packets, want 600", got)
	}
}

// sendUDP sends n packets from port 40000 of the WAN to addr, on one processor and to a neighbor that is already known, so
// that they arrive in their order and none is lost on the way.
func (l *lab) sendUDP(addr string, port, n int) {
	l.t.Helper()
	family, router := "AF_INET", "10.1.0.1"
	if strings.Contains(addr, ":") {
		family, router = "AF_INET6", "fd00:1::1"
	}
	mac, err := l.run(l.fw, "cat", "/sys/class/net/ens18/address")
	if err != nil {
		l.t.Fatal(mac)
	}
	l.must(l.wan, "ip", "neigh", "replace", router, "lladdr", strings.TrimSpace(mac), "dev", "w0", "nud", "permanent")
	l.must(l.wan, "python3", "-c", fmt.Sprintf(`
import os, socket
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
s = socket.socket(socket.%s, socket.SOCK_DGRAM)
s.bind(("", 40000))
for _ in range(%d): s.sendto(b"x", (%q, %d))`, family, n, addr, port))
}
