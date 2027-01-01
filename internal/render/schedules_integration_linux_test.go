//go:build integration

package render

import (
	"bufio"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
)

// echo starts a TCP server in ns that sends back what it gets on each connection.
func (l *lab) echo(ns string, port int) {
	l.t.Helper()
	startReady(l.t, exec.Command("ip", "netns", "exec", ns, "python3", "-c", fmt.Sprintf(`
import socket, threading
s = socket.create_server(("", %d))
print("ready", flush=True)
def answer(c):
    try:
        while data := c.recv(99): c.sendall(data)
    except OSError: pass
while True: threading.Thread(target=answer, args=(s.accept()[0],), daemon=True).start()
`, port)))
}

// open opens a TCP connection from ns to addr:port and returns what sends a byte over it: "ok" once it came back,
// "silent" when nothing did in a second, "reset" when the connection was reset.
func (l *lab) open(ns, addr string, port int) func() string {
	l.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", ns, "python3", "-c", fmt.Sprintf(`
import socket, sys
s = socket.create_connection((%q, %d), timeout=5)
s.settimeout(1)
print("open", flush=True)
for _ in sys.stdin:
    try: s.sendall(b"x"); print("ok" if s.recv(9) else "closed", flush=True)
    except TimeoutError: print("silent", flush=True)
    except ConnectionError: print("reset", flush=True)
`, addr, port))
	in, err := cmd.StdinPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	lines := bufio.NewReader(out)
	read := func() string { line, _ := lines.ReadString('\n'); return strings.TrimSpace(line) }
	if got := read(); got != "open" {
		l.t.Fatalf("no connection to %s:%d", addr, port)
	}
	return func() string { _, _ = io.WriteString(in, "\n"); return read() }
}

// A Schedule lets connections in while it is active, and ends the open ones when that changes, unless its rule keeps them.
func TestSchedulesInNamespace(t *testing.T) {
	l := newLab(t)
	const workID, workSet = "sch_00000003-0000-4000-8000-000000000003", "sch_00000003_0000_4000_8000_000000000003"
	l.load(change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
		lan := map[string]any{"zones": []any{"zon_00000002-0000-4000-8000-000000000002"}, "addresses": []any{}}
		rule := func(n int, action, port, schedule string, cut bool, to ...any) map[string]any {
			id := fmt.Sprintf("rul_000000a%d-0000-4000-8000-0000000000a%d", n, n)
			return map[string]any{"id": id, "name": id, "enabled": true, "action": action, "from": lan, "to": map[string]any{"zones": append([]any{}, to...), "addresses": []any{}},
				"ports": []any{"tcp/" + port}, "log": false, "schedule": schedule, "cutConnections": cut}
		}
		// The LAN's own rule, which lets everything out, stays below for port 5003 only.
		d["rules"] = []any{
			rule(1, "accept", "5001", nightID, true), rule(2, "accept", "5002", nightID, false), rule(3, "reject", "5003", sundayID, true),
			rule(4, "accept", "5003", workID, true), rule(5, "accept", "5004", nightID, true, "zon_firewall"),
		}
		hours := []any{map[string]any{"weekdays": []any{1}, "start": "00:00", "end": "00:00"}}
		for id, name := range map[string]string{nightID: "Night", sundayID: "Sunday", workID: "Work"} {
			list, _ := d["schedules"].([]any)
			d["schedules"] = append(list, map[string]any{"id": id, "name": name, "ranges": hours})
		}
	}))
	set := func(name string, active bool) {
		t.Helper()
		l.must(l.fw, "nft", "flush", "set", "inet", "andaru", name)
		if active {
			l.must(l.fw, "nft", "add", "element", "inet", "andaru", name, "{ ipv4, ipv6 }")
		}
	}
	const server = "10.1.0.2"
	for _, port := range []int{5001, 5002, 5003} {
		l.echo(l.wan, port)
	}
	l.echo(l.fw, 5004)
	if l.connects(l.lan, server, 5001) {
		t.Error("a rule whose Schedule is not active lets a connection in")
	}
	set(nightSet, true)
	set(workSet, true)
	cut, kept, refused, own := l.open(l.lan, server, 5001), l.open(l.lan, server, 5002), l.open(l.lan, server, 5003), l.open(l.lan, "10.2.0.1", 5004)
	for name, send := range map[string]func() string{"cut": cut, "kept": kept, "refused": refused, "own": own} {
		if got := send(); got != "ok" {
			t.Errorf("%s, while its Schedule is active: %s", name, got)
		}
	}
	set(nightSet, false)
	if got := cut(); got != "silent" {
		t.Errorf("a connection whose Schedule is over: %s", got)
	}
	if got := own(); got != "silent" {
		t.Errorf("a connection to the firewall whose Schedule is over: %s", got)
	}
	if got := kept(); got != "ok" {
		t.Errorf("a connection its rule keeps: %s", got)
	}
	if l.connects(l.lan, server, 5002) {
		t.Error("a new connection is let in after the Schedule is over")
	}
	set(sundaySet, true)
	if got := refused(); got != "reset" {
		t.Errorf("a connection that a rule now refuses: %s", got)
	}
}
