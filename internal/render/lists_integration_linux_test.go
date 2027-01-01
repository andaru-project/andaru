//go:build integration

package render

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// Each action of a list in a real kernel, in both directions and in the three places. The fixture's management is on the
// uplink, so the administrator's own address is one a list may hold.
func TestListsInNamespace(t *testing.T) {
	l := newLab(t)
	const (
		admin, clean, office, seen = "10.1.0.2", "10.1.0.3", "10.1.0.4", "10.1.0.5"
		fw, host                   = "10.1.0.1", "10.2.0.2"
		dropIn, dropOut            = "rul_0000000a-0000-4000-8000-00000000000a", "rul_0000000b-0000-4000-8000-00000000000b"
	)
	for _, a := range []string{clean, office, seen} {
		l.must(l.wan, "ip", "addr", "add", a+"/24", "dev", "w0")
	}
	// A list holds link-local and multicast addresses, as one of reserved networks does: the uplink's neighbours still answer.
	l.must(l.fw, "ip", "addr", "add", "fd00:1::1/64", "dev", "ens18", "nodad")
	l.must(l.wan, "ip", "addr", "add", "fd00:1::2/64", "dev", "w0", "nodad")
	l.must(l.wan, "ip", "addr", "add", "fd00:1::3/64", "dev", "w0", "nodad")
	for _, port := range []int{22, 8080, 8081} {
		l.listen(l.fw, port)
		l.listen(l.wan, port)
		l.listen(l.lan, port)
	}

	in := change(t, fixture(t, "filter-management-sources"), func(d map[string]any) {
		d["management"].(map[string]any)["allowedSources"] = []any{admin}
		aliases := d["aliases"].(map[string]any)
		ports, _ := aliases["ports"].([]any)
		open := map[string]any{"id": "svc_00000008-0000-4000-8000-000000000008", "name": "open", "protocol": "tcp", "ports": []any{"8080"}}
		shut := map[string]any{"id": "svc_00000009-0000-4000-8000-000000000009", "name": "shut", "protocol": "tcp", "ports": []any{"8081"}}
		aliases["ports"] = append(ports, open, shut)
		rule := func(id, action string, to []any, port map[string]any) any {
			return map[string]any{"id": id, "name": id[4:12], "enabled": true, "action": action, "from": map[string]any{"zones": []any{}, "addresses": []any{}},
				"to": map[string]any{"zones": to, "addresses": []any{}}, "ports": []any{port["id"]}, "log": false}
		}
		// What opens a service of the firewall to a list: a rule of the administrator's own that names it.
		fromList := rule("rul_0000000c-0000-4000-8000-00000000000c", "accept", []any{"zon_firewall"}, shut).(map[string]any)
		fromList["from"] = map[string]any{"zones": []any{}, "addresses": []any{"ipl_mine"}}
		d["rules"] = append([]any{
			rule("rul_00000008-0000-4000-8000-000000000008", "accept", []any{"zon_firewall"}, open),
			rule("rul_00000009-0000-4000-8000-000000000009", "accept", []any{}, open),
			fromList,
			rule(dropIn, "drop", []any{"zon_firewall"}, shut),
			rule(dropOut, "drop", []any{}, shut),
		}, d["rules"].([]any)...)
	})
	load := func(place ListPlace) {
		t.Helper()
		both := &pfblockerng.ListRule{}
		in.Lists = &Lists{Place: place, Sets: []List{
			{Name: "pfB_Abuse_v4", Family: 4, Action: ListDeny, Inbound: both, Outbound: both, ID: "ipl_abuse4"},
			{Name: "pfB_Abuse_v6", Family: 6, Action: ListDeny, Inbound: both, Outbound: both, ID: "ipl_abuse6"},
			{Name: "pfB_Office_v4", Family: 4, Action: ListPermit, Inbound: both, Outbound: both, ID: "ipl_office"},
			{Name: "pfB_Seen_v4", Family: 4, Action: ListMatch, Inbound: both, Outbound: both, ID: "ipl_seen"},
			{Name: "pfB_Mine_v4", Family: 4, Action: ListAlias, ID: "ipl_mine"},
		}}
		l.load(in)
		for set, members := range map[string]string{"pfB_Abuse_v4": admin, "pfB_Abuse_v6": "fd00:1::3, fe80::/10, ff00::/8", "pfB_Office_v4": office,
			"pfB_Seen_v4": seen, "pfB_Mine_v4": clean} {
			l.must(l.fw, "nft", "add", "element", "inet", "andaru", set, "{ "+members+" }")
		}
	}
	// connect is how a connection from src ends: "open", "refused", or what else went wrong.
	connect := func(ns, src, addr string, port int) string {
		out, _ := l.run(ns, "python3", "-c", fmt.Sprintf(`
import socket
try: socket.create_connection((%q, %d), timeout=10, source_address=(%q, 0)).close(); print("open")
except ConnectionRefusedError: print("refused")
except Exception as e: print(repr(e))`, addr, port, src))
		return strings.TrimSpace(out)
	}
	want := func(end, ns, src, addr string, port int) {
		t.Helper()
		if got := connect(ns, src, addr, port); got != end {
			t.Errorf("%s: from %s to %s:%d is %s, want %s", in.Lists.Place, src, addr, port, got, end)
		}
	}
	// dropped sends one SYN and waits for the rule with that ID to count it.
	dropped := func(id, ns, src, addr string, port int) {
		t.Helper()
		before := l.namedCounters()["rule "+id]
		l.must(ns, "python3", "-c", fmt.Sprintf(`import socket; s = socket.socket(); s.bind((%q, 0)); s.setblocking(False); s.connect_ex((%q, %d))`, src, addr, port))
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if l.namedCounters()["rule "+id] > before {
				return
			}
		}
		t.Errorf("%s: %s did not count the SYN from %s to %s:%d", in.Lists.Place, id, src, addr, port)
	}
	packets := func(name string) int {
		t.Helper()
		out, err := l.run(l.fw, "nft", "list", "counter", "inet", "andaru", name)
		m := regexp.MustCompile(`packets (\d+)`).FindStringSubmatch(out)
		if err != nil || m == nil {
			t.Fatalf("counter %s: %v %s", name, err, out)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}

	for _, place := range []ListPlace{ListsFirst, ListsOwnBeforeDeny, ListsOwnFirst} {
		load(place)
		// Management stays open to the administrator on a Deny list, and the replies leave, though a connection of the
		// firewall's own to the same address is refused at once, as is one of the LAN.
		want("open", l.wan, admin, fw, 22)
		want("refused", l.fw, fw, admin, 8080)
		// An alias list decides nothing.
		want("open", l.wan, clean, fw, 8080)
		want("open", l.wan, clean, host, 8080)
		want("open", l.fw, fw, clean, 8080)
		// A match list counts in each place, and decides nothing.
		before := packets("pfB_Seen_v4")
		want("open", l.wan, seen, fw, 8080)
		want("open", l.wan, seen, host, 8080)
		want("open", l.lan, host, seen, 8080)
		want("open", l.fw, fw, seen, 8080)
		if got := packets("pfB_Seen_v4") - before; got != 4 {
			t.Errorf("%s: the match list counted %d connections, want 4", place, got)
		}
		// The uplink's IPv6 neighbours are found though a list holds their addresses' networks: conntrack does not track
		// neighbour discovery, so no line for new connections sees it.
		if out, err := l.run(l.fw, "ping", "-6", "-c1", "-W10", "fd00:1::2"); err != nil {
			t.Errorf("%s: the uplink's neighbour does not answer: %s", place, out)
		}

		if place == ListsFirst {
			dropped("list:ipl_abuse4", l.wan, admin, fw, 8080)
			dropped("list:ipl_abuse4", l.wan, admin, host, 8080)
			want("refused", l.lan, host, admin, 8080)
		} else {
			// The administrator's own accept comes first; what it leaves is the list's.
			want("open", l.wan, admin, fw, 8080)
			want("open", l.wan, admin, host, 8080)
			want("open", l.lan, host, admin, 8080)
			dropped("list:ipl_abuse4", l.wan, admin, fw, 8082)
		}
		// A Permit list opens the hosts behind the firewall, not the firewall's own services.
		dropped(dropIn, l.wan, office, fw, 8081)
		want("open", l.wan, clean, fw, 8081)
		if place == ListsOwnFirst {
			dropped(dropOut, l.wan, office, host, 8081)
			dropped(dropOut, l.lan, host, office, 8081)
		} else {
			want("open", l.wan, office, host, 8081)
			want("open", l.lan, host, office, 8081)
		}
		if counted := l.namedCounters()["rule list:ipl_abuse4"]; uint64(packets("pfB_Abuse_v4")) != counted {
			t.Errorf("%s: the Deny list's counter has %d packets, its rules %d", place, packets("pfB_Abuse_v4"), counted)
		}
	}

	// What is not TCP is told by an ICMP error. The firewall's own DHCP and IGMP leave whatever a list holds.
	load(ListsFirst)
	for _, c := range []struct{ ns, src string }{
		{l.lan, host}, {l.fw, fw},
	} {
		out, _ := l.run(c.ns, "python3", "-c", fmt.Sprintf(`
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((%q, 0)); s.settimeout(10); s.connect((%q, 9))
try: s.send(b"x"); s.recv(1)
except (ConnectionRefusedError, PermissionError, OSError) as e: print(type(e).__name__)`, c.src, admin))
		if got := strings.TrimSpace(out); got != "ConnectionRefusedError" && got != "PermissionError" {
			t.Errorf("UDP from %s to a denied address: %s", c.src, got)
		}
	}
	l.must(l.fw, "python3", "-c", fmt.Sprintf(`import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 68)); s.sendto(b"x", (%q, 67))`, admin))
	l.must(l.fw, "python3", "-c", fmt.Sprintf(`import socket; s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IGMP); s.sendto(b"\x16\x00\x09\x04\xe0\x00\x00\xfb", (%q, 0))`, admin))
	if out, err := l.run(l.fw, "ping", "-6", "-c1", "-W10", "fd00:1::3"); err == nil {
		t.Errorf("a denied IPv6 address answered: %s", out)
	}
}

// Every golden with lists is a script nft takes, with the lists' logs too, as are the fixtures without them.
func TestListsFilterLoads(t *testing.T) {
	l := newLab(t)
	for _, name := range []string{"nat-port-forwards", "ipsec", "filter-acme-http01"} {
		for _, place := range []ListPlace{ListsFirst, ListsOwnBeforeDeny, ListsOwnFirst} {
			in := fixture(t, name)
			in.Lists = testLists(place)
			l.load(in)
			for i := range in.Lists.Sets {
				in.Lists.Sets[i].Log = true
			}
			l.load(in)
		}
	}
}
