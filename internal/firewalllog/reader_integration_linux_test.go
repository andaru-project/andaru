//go:build integration

package firewalllog

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// inNamespace runs the calling test again in a network namespace of its own, and says whether this is that run.
func inNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv("ANDARU_TEST_NAMESPACE") != "" {
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	cmd := exec.Command("unshare", "--net", os.Args[0], "-test.v", "-test.run=^"+t.Name()+"$", "-test.timeout=60s")
	cmd.Env = append(os.Environ(), "ANDARU_TEST_NAMESPACE=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return false
}

func load(t *testing.T, rules string) {
	t.Helper()
	cmd := exec.Command("sh", "-c", "ip link set lo up && nft -f -")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// start reads group into a journal of the test's, and returns a function that takes its next entry.
func start(t *testing.T, group uint16, buffer int) func() map[string]string {
	t.Helper()
	to := journal{path: filepath.Join(t.TempDir(), "socket"), log: slog.New(slog.DiscardHandler), wait: wait}
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: to.path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	socket, err := open(group, buffer)
	if err != nil {
		t.Fatal(err)
	}
	go func() { t.Error(read(socket, group, &to)) }() // it ends with the process
	b := make([]byte, 1<<16)
	return func() map[string]string {
		n, err := listener.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		fields := map[string]string{}
		for line := range strings.Lines(string(b[:n])) {
			name, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
			fields[name] = value
		}
		return fields
	}
}

// send sends one UDP packet from port 40000.
func send(t *testing.T, to string) error {
	t.Helper()
	c, err := net.DialUDP("udp", &net.UDPAddr{Port: 40000}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(to)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Write([]byte("x"))
	return err
}

func TestReadInNamespace(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	load(t, `table inet t {
		chain prerouting { type filter hook prerouting priority 0
			udp dport 7 log prefix "andaru translate pfw_1" group 1
		}
		chain input { type filter hook input priority 0
			udp dport 8 log prefix "another table's" group 1 drop
			udp dport 9 log prefix "andaru drop policy:input" group 1 drop
		}
	}`)
	next := start(t, Group, buffer)
	for _, to := range []string{"127.0.0.1:7", "127.0.0.1:8", "127.0.0.1:9", "[::1]:9"} {
		if err := send(t, to); err != nil {
			t.Fatal(err)
		}
	}
	// The packet to port 8 is not Andaru's, so it gives no entry. It is not counted as lost either.
	for _, want := range []string{
		"MESSAGE=andaru translate pfw_1 IN=lo OUT= SRC=127.0.0.1 DST=127.0.0.1 PROTO=UDP SPT=40000 DPT=7|ANDARU_DIRECTION=prerouting|ANDARU_DEVICE=lo",
		"MESSAGE=andaru drop policy:input IN=lo OUT= SRC=127.0.0.1 DST=127.0.0.1 PROTO=UDP SPT=40000 DPT=9|ANDARU_DIRECTION=input|ANDARU_RULE=policy:input",
		"MESSAGE=andaru drop policy:input IN=lo OUT= SRC=::1 DST=::1 PROTO=UDP SPT=40000 DPT=9|ANDARU_SOURCE=::1|ANDARU_DESTINATION_PORT=9",
	} {
		got := next()
		for _, field := range strings.Split(want, "|") {
			name, value, _ := strings.Cut(field, "=")
			if got[name] != value {
				t.Errorf("%s: got %q, want %q", name, got[name], value)
			}
		}
	}

	// A second reader is refused: one program holds a group.
	socket, err := open(Group, buffer)
	if err != nil {
		t.Fatal(err)
	}
	if err := read(socket, Group, nil); !errors.Is(err, unix.EPERM) {
		t.Errorf("second reader: %v", err)
	}
}

// Run ends without an error when it is told to, even while it waits for a journal that is missing.
func TestRunStopsInNamespace(t *testing.T) {
	if _, err := os.Stat(Journal); err == nil { // before the namespace, whose skip would count as a pass
		t.Skip("the journal namespace is there")
	}
	if !inNamespace(t) {
		return
	}
	load(t, `table inet t {
		chain input { type filter hook input priority 0
			udp dport 9 log prefix "andaru drop rul_1" group 1 drop
		}
	}`)
	ctx, stop := context.WithCancel(t.Context())
	warned, ended := make(warnings, 10), make(chan error, 1)
	go func() { ended <- Run(ctx, slog.New(warned)) }()
	// Run does not say when it has the group, so packets are sent until it waits with one.
	for waiting := false; !waiting; {
		select {
		case <-warned:
			waiting = true
		case err := <-ended:
			t.Fatalf("it ended by itself: %v", err)
		default:
			if err := send(t, "127.0.0.1:9"); err != nil {
				t.Fatal(err)
			}
		}
	}
	stop()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

// Packets that come while the journal stands still fill the kernel's buffer, and the log says exactly how many it lost.
func TestLossInNamespace(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	// In the output chain a packet passes the rule before its send returns, with EPERM as it is dropped.
	load(t, `table inet t {
		chain output { type filter hook output priority 0
			udp dport 9-60000 log prefix "andaru drop rul_1" group 1 drop
		}
	}`)
	next := start(t, Group, 1<<18)
	sent := 0
	drop := func(port int) {
		if err := send(t, "127.0.0.1:"+strconv.Itoa(port)); !errors.Is(err, unix.EPERM) {
			t.Fatalf("a packet passed the rule: %v", err)
		}
		sent++
	}
	const flood, marker = 20000, 10000
	for range flood {
		drop(9) // nothing takes the entries yet
	}
	// A loss shows with the next packet. Each entry taken makes room, so one more packet is sent for each, to a port of its
	// own, until the first of them is logged: it and all before it are then either logged or counted.
	logged, lost := 0, 0
	for {
		e := next()
		if n := e["ANDARU_LOST"]; n != "" {
			count, err := strconv.Atoi(n)
			if err != nil {
				t.Fatal(err)
			}
			lost += count
		} else {
			logged++
		}
		if port, _ := strconv.Atoi(e["ANDARU_DESTINATION_PORT"]); port >= marker {
			want := flood + port - marker + 1
			t.Logf("%d logged and %d lost of %d", logged, lost, want)
			if logged+lost != want || lost == 0 || logged < 2 {
				t.Error("the counts do not add up to a partial loss")
			}
			return
		}
		drop(marker + sent - flood)
	}
}
