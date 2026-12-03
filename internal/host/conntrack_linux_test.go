package host

import (
	"reflect"
	"strings"
	"testing"
)

func TestReadConnections(t *testing.T) {
	lines := []string{
		// Accounting off, as the lab box had it.
		"ipv4     2 tcp      6 431983 ESTABLISHED src=192.168.1.100 dst=192.200.0.107 sport=46592 dport=443 src=192.200.0.107 dst=100.128.31.10 sport=443 dport=46592 [ASSURED] mark=0 secctx=system_u:object_r:unlabeled_t:s0 zone=0 use=2",
		"ipv4     2 udp      17 25 src=192.168.1.100 dst=1.1.1.1 sport=5353 dport=53 packets=1 bytes=60 [UNREPLIED] src=1.1.1.1 dst=192.168.1.100 sport=53 dport=5353 packets=0 bytes=0 mark=0 zone=0 use=2",
		"ipv4     2 icmp     1 29 src=192.168.1.100 dst=192.168.1.1 type=8 code=0 id=7 packets=2 bytes=168 src=192.168.1.1 dst=192.168.1.100 type=0 code=0 id=7 packets=2 bytes=168 mark=0 zone=0 use=2",
		// The kernel prints IPv6 addresses whole; they are shown short.
		"ipv6     10 tcp      6 60 SYN_SENT src=fd00:0000:0000:0000:0000:0000:0000:0001 dst=2001:0db8:0000:0000:0000:0000:0000:0002 sport=40000 dport=80 packets=1 bytes=80 [UNREPLIED] src=2001:0db8:0000:0000:0000:0000:0000:0002 dst=fd00:0000:0000:0000:0000:0000:0000:0001 sport=80 dport=40000 packets=0 bytes=0 mark=0 zone=0 use=2",
		"ipv4     2 unknown  47 599 src=10.0.0.1 dst=10.0.0.2 packets=3 bytes=300 src=10.0.0.2 dst=10.0.0.1 packets=4 bytes=400 mark=0 zone=0 use=2",
		// Offloaded to a flowtable: no timeout.
		"ipv4     2 udp      17 src=192.168.1.101 dst=192.0.2.9 sport=4000 dport=4001 packets=5 bytes=500 src=192.0.2.9 dst=192.168.1.101 sport=4001 dport=4000 packets=6 bytes=600 [OFFLOAD] mark=0 zone=0 use=2",
		"garbage",
	}
	root := systemTree(t, map[string]string{"/proc/net/nf_conntrack": strings.Join(lines, "\n") + "\n"})
	n := func(v uint64) *uint64 { return &v }

	got, err := ReadConnections(root, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []Connection{
		{Family: "ipv4", Protocol: "tcp", State: "ESTABLISHED", Source: "192.168.1.100", SourcePort: 46592, Destination: "192.200.0.107", DestinationPort: 443},
		{Family: "ipv4", Protocol: "udp", Source: "192.168.1.100", SourcePort: 5353, Destination: "1.1.1.1", DestinationPort: 53, SentBytes: n(60), ReceivedBytes: n(0)},
		{Family: "ipv4", Protocol: "icmp", Source: "192.168.1.100", Destination: "192.168.1.1", SentBytes: n(168), ReceivedBytes: n(168)},
		{Family: "ipv6", Protocol: "tcp", State: "SYN_SENT", Source: "fd00::1", SourcePort: 40000, Destination: "2001:db8::2", DestinationPort: 80, SentBytes: n(80), ReceivedBytes: n(0)},
		{Family: "ipv4", Protocol: "47", Source: "10.0.0.1", Destination: "10.0.0.2", SentBytes: n(300), ReceivedBytes: n(400)},
		{Family: "ipv4", Protocol: "udp", Source: "192.168.1.101", SourcePort: 4000, Destination: "192.0.2.9", DestinationPort: 4001, SentBytes: n(500), ReceivedBytes: n(600)},
	}
	if got.Matched != len(want) || !reflect.DeepEqual(got.Items, want) {
		t.Fatalf("ReadConnections = %+v, want %+v", got, want)
	}

	for filter, matched := range map[string]int{
		"established":   1,
		"TCP":           2,
		"[2001:db8::2]": 1,
		":53 udp":       1,
		"192.168.1.100": 3,
		"udp":           2,
		"tcp :443":      1,
		"nothing":       0,
	} {
		if got, err := ReadConnections(root, filter); err != nil || got.Matched != matched || len(got.Items) != matched {
			t.Errorf("filter %q: %d matched, %d items, %v; want %d", filter, got.Matched, len(got.Items), err, matched)
		}
	}
}

func TestReadConnectionsBoundsTheList(t *testing.T) {
	line := "ipv4 2 udp 17 25 src=10.0.0.1 dst=10.0.0.2 sport=1 dport=2 src=10.0.0.2 dst=10.0.0.1 sport=2 dport=1 mark=0 use=1\n"
	root := systemTree(t, map[string]string{"/proc/net/nf_conntrack": strings.Repeat(line, connectionsShown+5)})
	got, err := ReadConnections(root, "")
	if err != nil || got.Matched != connectionsShown+5 || len(got.Items) != connectionsShown {
		t.Fatalf("got %d matched, %d items, %v", got.Matched, len(got.Items), err)
	}
}

func TestReadConnectionsWithoutTheTable(t *testing.T) {
	got, err := ReadConnections(t.TempDir(), "")
	if err != nil || got.Matched != 0 || got.Items == nil {
		t.Fatalf("got %+v, %v", got, err)
	}
}
