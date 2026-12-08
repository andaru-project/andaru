package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/config"
)

const (
	mgmtLink = "lnk_00000001-0000-4000-8000-000000000001"
	wanLink  = "lnk_00000002-0000-4000-8000-000000000002"
	mgmtSeg  = "seg_00000001-0000-4000-8000-000000000001"
	mgmtDHCP = "dhc_00000001-0000-4000-8000-000000000001"
)

func view(version, value string) config.ObjectView {
	return config.ObjectView{Value: json.RawMessage(value), Version: config.Version(version)}
}

func testManagementState() managementState {
	link := view("3", `{"id":"`+mgmtLink+`","name":"lan0","kind":"ethernet","permanentMac":"52:54:00:aa:bb:01","mtu":1500,"enabled":true}`)
	dhcp := view("5", `{"id":"`+mgmtDHCP+`","name":"Management LAN","segment":"`+mgmtSeg+`","ranges":[{"first":"192.168.1.100","last":"192.168.1.199"}]}`)
	return managementState{
		Segment: view("4", `{"id":"`+mgmtSeg+`","name":"Management LAN","link":"`+mgmtLink+`","zone":"zon_x",
			"addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24","192.168.1.2/24"]},"ipv6":{"mode":"none"}}}`),
		Link:  &link,
		Links: []config.ObjectView{view("2", `{"id":"`+wanLink+`","name":"wan0","kind":"ethernet","permanentMac":"52:54:00:aa:bb:02","mtu":1500,"enabled":true}`)},
		DHCP:  &dhcp,
	}
}

func TestManagementChanges(t *testing.T) {
	s := testManagementState()
	if s.mac() != "52:54:00:aa:bb:01" || s.address() != netip.MustParsePrefix("192.168.1.1/24") {
		t.Fatalf("read %s %s", s.mac(), s.address())
	}
	same, err := managementChanges(s, s.mac(), s.address(), nil)
	if err != nil || len(same.Operations) != 0 {
		t.Fatalf("unchanged: %+v, %v", same, err)
	}

	off := config.ManagementDHCP{}
	changes, err := managementChanges(s, "52:54:00:aa:bb:03", netip.MustParsePrefix("10.0.0.1/24"), &off)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, op := range changes.Operations {
		got[op.Op+" "+op.Collection+" "+op.ID+" @"+string(*op.ExpectedVersion)] = string(op.Value)
	}
	want := map[string]string{
		"replace links " + mgmtLink + " @3":   `{"enabled":true,"id":"` + mgmtLink + `","kind":"ethernet","mtu":1500,"name":"lan0","permanentMac":"52:54:00:aa:bb:03"}`,
		"replace segments " + mgmtSeg + " @4": `{"addressing":{"ipv4":{"addresses":["10.0.0.1/24","192.168.1.2/24"],"mode":"static"},"ipv6":{"mode":"none"}},"id":"` + mgmtSeg + `","link":"` + mgmtLink + `","name":"Management LAN","zone":"zon_x"}`,
		"delete dhcp " + mgmtDHCP + " @5":     ``,
	}
	if len(got) != len(want) {
		t.Fatalf("operations %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}

	on := config.ManagementDHCP{Enabled: true, First: "10.0.0.100", Last: "10.0.0.199"}
	changes, err = managementChanges(s, s.mac(), netip.MustParsePrefix("10.0.0.1/24"), &on)
	if err != nil || len(changes.Operations) != 2 || !strings.Contains(string(changes.Operations[1].Value), `"ranges":[{"first":"10.0.0.100","last":"10.0.0.199"}]`) {
		t.Fatalf("range: %+v, %v", changes, err)
	}

	// Another link's port, or a management segment on a link of another kind, is the web interface's to change.
	if _, err := managementChanges(s, "52:54:00:aa:bb:02", s.address(), nil); err == nil || !strings.Contains(err.Error(), "wan0") {
		t.Errorf("taken port: %v", err)
	}
	vlan := view("3", `{"id":"`+mgmtLink+`","name":"lan0.10","kind":"vlan","parent":"`+wanLink+`","vlanId":10,"mtu":1500,"enabled":true}`)
	s.Link = &vlan
	if _, err := managementChanges(s, "52:54:00:aa:bb:03", s.address(), nil); err == nil || !strings.Contains(err.Error(), "vlan") {
		t.Errorf("vlan: %v", err)
	}
}

func TestManagementAnswers(t *testing.T) {
	ports := []hostPort{{Name: "lan0", PermanentAddress: "52:54:00:aa:bb:01"}, {Name: "eth1", PermanentAddress: "52:54:00:aa:bb:03"}}
	for answer, want := range map[string]string{"": "lan0", " 2 ": "eth1", "eth1": "eth1", "1": "lan0"} {
		if p, err := choosePort(ports, "52:54:00:aa:bb:01", answer); err != nil || p.Name != want {
			t.Errorf("port %q: %v, %v", answer, p, err)
		}
	}
	for _, answer := range []string{"3", "eth9", "0"} {
		if _, err := choosePort(ports, "52:54:00:aa:bb:01", answer); err == nil {
			t.Errorf("port %q accepted", answer)
		}
	}
	current := netip.MustParsePrefix("192.168.1.1/24")
	for answer, want := range map[string]string{"": "192.168.1.1/24", " 10.0.0.1/16 ": "10.0.0.1/16"} {
		if p, err := chooseAddress(current, answer); err != nil || p.String() != want {
			t.Errorf("address %q: %v, %v", answer, p, err)
		}
	}
	for _, answer := range []string{"10.0.0.1", "fd00::1/64", "10.0.0.1/0", "10.0.0.1/31", "lan"} {
		if _, err := chooseAddress(current, answer); err == nil {
			t.Errorf("address %q accepted", answer)
		}
	}
	if _, err := chooseAddress(netip.Prefix{}, ""); err == nil {
		t.Error("empty accepted with no current address")
	}
}
