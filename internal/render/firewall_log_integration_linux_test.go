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
