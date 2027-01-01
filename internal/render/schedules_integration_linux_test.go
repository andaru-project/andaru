//go:build integration

package render

import (
	"bufio"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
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

// client opens a TCP connection, or with "udp" a stream of datagrams, from ns to addr:port, and returns what has it do
// one thing and says how that went: "send" a byte; "read" what comes next, "ok" or "reset"; "drain" what came already, "some"
// or "none".
func (l *lab) client(ns, network, addr string, port int) func(do string) string {
	l.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", ns, "python3", "-c", fmt.Sprintf(`
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if %q == "udp" else socket.SOCK_STREAM)
s.settimeout(10) # fails a wait that never ends
s.connect((%q, %d))
print("open", flush=True)
for line in sys.stdin:
    did = "sent"
    try:
        if line == "send\n": s.sendall(b"x")
        elif line == "read\n": did = "ok" if s.recv(9) else "closed"
        else:
            did = "none"
            s.setblocking(False)
            try:
                while s.recv(9): did = "some"
            except BlockingIOError: pass
            s.settimeout(10)
    except ConnectionError: did = "reset"
    except TimeoutError: did = "nothing in 10 s"
    print(did, flush=True)
`, network, addr, port))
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
	return func(do string) string { _, _ = io.WriteString(in, do+"\n"); return read() }
}

// passes sends a byte and fails unless the next answer is want.
func passes(t *testing.T, what, want string, client func(string) string) {
	t.Helper()
	if sent, got := client("send"), client("read"); sent != "sent" || got != want {
		t.Errorf("%s: %s, then %s, want %s", what, sent, got, want)
	}
}

// refuses sends a byte and fails unless the lines with that comment count a packet more, and nothing is answered.
func (l *lab) refuses(what, comment string, client func(string) string) {
	l.t.Helper()
	before := l.namedCounters()["rule "+comment]
	client("send")
	l.counts(what, comment, before)
	if got := client("drain"); got != "none" {
		l.t.Errorf("%s: answered", what)
	}
}

// counts waits until the lines with that comment counted more than before.
func (l *lab) counts(what, comment string, before uint64) {
	l.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if l.namedCounters()["rule "+comment] > before {
			return
		}
	}
	l.t.Errorf("%s: %s counted nothing", what, comment)
}

// scheduleLab is a lab whose filter holds rules, each built by rule, and the Schedules night, sunday and work, none active.
func scheduleLab(t *testing.T, lists *Lists, rules ...map[string]any) (*lab, func(set string, active bool)) {
	t.Helper()
	l := newLab(t)
	l.load(scheduleInput(t, lists, rules...))
	return l, func(set string, active bool) {
		t.Helper()
		l.must(l.fw, "nft", "flush", "set", "inet", "andaru", set)
		if active {
			l.must(l.fw, "nft", "add", "element", "inet", "andaru", set, "{ ipv4, ipv6 }")
		}
	}
}

func scheduleInput(t *testing.T, lists *Lists, rules ...map[string]any) Input {
	t.Helper()
	in := change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
		var list, schedules []any
		for _, r := range rules {
			list = append(list, r)
		}
		hours := []any{map[string]any{"weekdays": []any{1}, "start": "00:00", "end": "00:00"}}
		for _, id := range []string{nightID, sundayID, workID} {
			schedules = append(schedules, map[string]any{"id": id, "name": id, "ranges": hours})
		}
		d["rules"], d["schedules"] = list, schedules
	})
	in.Lists = lists
	return in
}

const (
	workID, workSet = "sch_00000003-0000-4000-8000-000000000003", "sch_00000003_0000_4000_8000_000000000003"
	labServer       = "10.1.0.2"
)

// lanRule is a rule for what the LAN sends to TCP port, and UDP port, of anywhere but the firewall, or of the zones in to.
func lanRule(n int, action, port, schedule string, cut bool, to ...any) map[string]any {
	id := fmt.Sprintf("rul_000000a%d-0000-4000-8000-0000000000a%d", n, n)
	r := map[string]any{"id": id, "name": id, "enabled": true, "action": action, "from": map[string]any{"zones": []any{"zon_00000002-0000-4000-8000-000000000002"}, "addresses": []any{}},
		"to": map[string]any{"zones": append([]any{}, to...), "addresses": []any{}}, "ports": []any{"tcp/" + port, "udp/" + port}, "log": false}
	if schedule != "" {
		r["schedule"], r["cutConnections"] = schedule, cut
	}
	return r
}

// A Schedule lets connections in while it is active, and ends the open ones when that changes, unless its rule keeps them.
func TestSchedulesInNamespace(t *testing.T) {
	l, set := scheduleLab(t, nil,
		lanRule(1, "accept", "5001", nightID, true), lanRule(2, "accept", "5002", nightID, false), lanRule(3, "reject", "5003", sundayID, true),
		lanRule(4, "accept", "5003", workID, true), lanRule(5, "accept", "5004", nightID, true, "zon_firewall"))
	for _, port := range []int{5001, 5002, 5003} {
		l.echo(l.wan, port)
	}
	l.echo(l.fw, 5004)
	if l.connects(l.lan, labServer, 5001) {
		t.Error("a rule whose Schedule is not active lets a connection in")
	}
	set(nightSet, true)
	set(workSet, true)
	cut, kept, refused, own := l.client(l.lan, "tcp", labServer, 5001), l.client(l.lan, "tcp", labServer, 5002), l.client(l.lan, "tcp", labServer, 5003), l.client(l.lan, "tcp", "10.2.0.1", 5004)
	for name, client := range map[string]func(string) string{"cut": cut, "kept": kept, "refused": refused, "own": own} {
		passes(t, name+", while its Schedule is active", "ok", client)
	}
	set(nightSet, false)
	l.refuses("a connection whose Schedule is over", "policy:forward", cut)
	l.refuses("a connection to the firewall whose Schedule is over", "policy:input", own)
	passes(t, "a connection its rule keeps", "ok", kept)
	if l.connects(l.lan, labServer, 5002) {
		t.Error("a new connection is let in after the Schedule is over")
	}
	set(sundaySet, true)
	passes(t, "a connection that a rule now refuses", "reset", refused)
}

// What another rule, or a list, still lets through goes on when a Schedule is over, and a rule keeps its place above one
// that starts to refuse.
func TestSchedulesKeepOrderInNamespace(t *testing.T) {
	l, set := scheduleLab(t, &Lists{Place: ListsOwnFirst, Sets: []List{{Name: "pfB_Office_v4", Family: 4, Action: ListPermit, Outbound: &pfblockerng.ListRule{}, ID: "ipl_office"}}},
		lanRule(1, "accept", "5001", nightID, true), lanRule(2, "accept", "5002", nightID, true), lanRule(3, "accept", "5002", "", false),
		lanRule(4, "accept", "5003", sundayID, true), lanRule(5, "drop", "5003", sundayID, true), lanRule(6, "accept", "5003", "", false),
		lanRule(7, "drop", "5004", sundayID, true), lanRule(8, "accept", "5004", "", false))
	for _, port := range []int{5001, 5002, 5003, 5004} {
		l.echo(l.wan, port)
	}
	set(nightSet, true)
	listed, next, above, dropped := l.client(l.lan, "tcp", labServer, 5001), l.client(l.lan, "tcp", labServer, 5002), l.client(l.lan, "tcp", labServer, 5003), l.client(l.lan, "tcp", labServer, 5004)
	l.must(l.fw, "nft", "add", "element", "inet", "andaru", "pfB_Office_v4", "{ "+labServer+" }")
	for name, client := range map[string]func(string) string{"listed": listed, "next": next, "above": above, "dropped": dropped} {
		passes(t, name+", at first", "ok", client)
	}
	set(nightSet, false)
	passes(t, "a connection that a list allows", "ok", listed)
	passes(t, "a connection that the next rule accepts", "ok", next)
	l.must(l.fw, "nft", "flush", "set", "inet", "andaru", "pfB_Office_v4")
	set(sundaySet, true)
	passes(t, "a connection that a rule above the one that refuses accepts", "ok", above)
	l.refuses("a connection that is refused", "rul_000000a7-0000-4000-8000-0000000000a7", dropped)
	set(sundaySet, false)
	if got := dropped("read"); got != "ok" { // the byte, sent again
		t.Errorf("a connection that is refused no longer: %s", got)
	}
}

// A connection outlives the rule that accepted it, and a rule that starts to refuse ends it all the same.
func TestSchedulesEndConnectionsOfDeletedRulesInNamespace(t *testing.T) {
	first, second := lanRule(1, "accept", "5001", "", false), lanRule(2, "accept", "5002", "", false)
	drop, after := lanRule(3, "drop", "5001", sundayID, true), lanRule(4, "accept", "5001", "", false)
	drop["ports"], after["ports"] = []any{"tcp/5001", "tcp/5002"}, []any{"tcp/5001", "tcp/5002"}
	l, set := scheduleLab(t, nil, first, second, drop, after)
	l.echo(l.wan, 5001)
	l.echo(l.wan, 5002)
	deleted, off := l.client(l.lan, "tcp", labServer, 5001), l.client(l.lan, "tcp", labServer, 5002)
	second["enabled"] = false
	l.load(scheduleInput(t, nil, second, drop, after))
	passes(t, "a connection of a rule that was deleted", "ok", deleted)
	passes(t, "a connection of a rule that was turned off", "ok", off)
	set(sundaySet, true)
	l.refuses("a connection of a rule that was deleted", "rul_000000a3-0000-4000-8000-0000000000a3", deleted)
	l.refuses("a connection of a rule that was turned off", "rul_000000a3-0000-4000-8000-0000000000a3", off)
}

// Once a connection is refused, what the other side still sends is dropped too.
func TestSchedulesEndBothSidesInNamespace(t *testing.T) {
	l, set := scheduleLab(t, nil, lanRule(1, "drop", "5001", sundayID, true), lanRule(2, "accept", "5001", "", false))
	// Once it got a datagram, the server sends one every 50 ms.
	startReady(t, exec.Command("ip", "netns", "exec", l.wan, "python3", "-c", `
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", 5001))
print("ready", flush=True)
_, peer = s.recvfrom(9)
while True: s.sendto(b"more", peer); time.sleep(0.05)
`))
	stream := l.client(l.lan, "udp", labServer, 5001)
	passes(t, "the stream, at first", "ok", stream)
	set(sundaySet, true)
	const refused, late = "rul_000000a1-0000-4000-8000-0000000000a1", "late"
	before := l.namedCounters()["rule "+refused]
	stream("send")
	l.counts("the stream", refused, before)
	l.must(l.fw, "nft", "insert", "rule", "inet", "andaru", "forward", "iifname", "ens18", "counter", "comment", late)
	l.counts("the server", late, 0)
	stream("drain")                                                 // what was under way
	l.counts("the server", late, l.namedCounters()["rule "+late]+1) // so one at least came and went since
	if got := stream("drain"); got != "none" {
		t.Error("the other side's packets still pass")
	}
}

// An ICMP error belongs to the connection it is about: a rule that accepts it does not bring back one that is over.
func TestSchedulesHoldAgainstICMPErrorsInNamespace(t *testing.T) {
	icmp := lanRule(2, "accept", "1", "", false)
	icmp["ports"] = []any{"icmp"}
	l, set := scheduleLab(t, nil, lanRule(1, "accept", "5001", nightID, true), icmp)
	set(nightSet, true)
	startReady(t, exec.Command("ip", "netns", "exec", l.wan, "python3", "-c", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", 5001))
print("ready", flush=True)
while True: s.sendto(*s.recvfrom(9))
`))
	stream := l.client(l.lan, "udp", labServer, 5001)
	passes(t, "the stream, at first", "ok", stream)
	set(nightSet, false)
	l.refuses("the stream, once over", "policy:forward", stream)
	l.must(l.fw, "nft", "insert", "rule", "inet", "andaru", "forward", "icmp", "type", "destination-unreachable", "counter", "comment", "errors")
	// The client says that its port is closed, about an answer of the server.
	l.must(l.lan, "python3", "-c", fmt.Sprintf(`
import socket, struct
def sum16(b):
    n = sum(struct.unpack("!%%dH" %% (len(b) // 2), b)); n = (n >> 16) + (n & 0xffff); return ~(n + (n >> 16)) & 0xffff
port = next(int(f[1].split(":")[1], 16) for f in map(str.split, open("/proc/net/udp")) if f[2].endswith(":1389"))
ip = lambda c: struct.pack("!BBHHHBBH4s4s", 69, 0, 29, 1, 0, 64, 17, c, socket.inet_aton(%[1]q), socket.inet_aton("10.2.0.2"))
quoted = ip(sum16(ip(0))) + struct.pack("!HHHH", 5001, port, 9, 0)
error = lambda c: struct.pack("!BBHI", 3, 3, c, 0) + quoted
socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).sendto(error(sum16(error(0))), (%[1]q, 0))
`, labServer))
	l.counts("the ICMP error", "errors", 0)
	l.refuses("the stream, after an ICMP error about it", "policy:forward", stream)
}
