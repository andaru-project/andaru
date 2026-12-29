package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/host"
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
		Saved: "9",
		Segment: view("4", `{"id":"`+mgmtSeg+`","name":"Management LAN","link":"`+mgmtLink+`","zone":"zon_x",
			"addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24"],"gateway":"192.168.1.254"},"ipv6":{"mode":"none"}}}`),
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
	same, err := managementChanges(s, "52:54:00:AA:BB:01", s.address(), nil)
	if err != nil || len(same.Operations) != 0 || same.ExpectedSavedVersion != nil {
		t.Fatalf("unchanged: %+v, %v", same, err)
	}

	off := config.ManagementDHCP{}
	changes, err := managementChanges(s, "52:54:00:aa:bb:03", netip.MustParsePrefix("10.0.0.1/24"), &off)
	if err != nil {
		t.Fatal(err)
	}
	if v := changes.ExpectedSavedVersion; v == nil || *v != "9" {
		t.Errorf("not guarded by the saved version read: %v", v)
	}
	got := map[string]string{}
	for _, op := range changes.Operations {
		got[string(op.Op)+" "+string(op.Collection)+" "+op.ID+" @"+string(*op.ExpectedVersion)] = string(op.Value)
	}
	want := map[string]string{
		"replace links " + mgmtLink + " @3":   `{"enabled":true,"id":"` + mgmtLink + `","kind":"ethernet","mtu":1500,"name":"lan0","permanentMac":"52:54:00:aa:bb:03"}`,
		"replace segments " + mgmtSeg + " @4": `{"addressing":{"ipv4":{"addresses":["10.0.0.1/24"],"gateway":"192.168.1.254","mode":"static"},"ipv6":{"mode":"none"}},"id":"` + mgmtSeg + `","link":"` + mgmtLink + `","name":"Management LAN","zone":"zon_x"}`,
		"delete dhcp " + mgmtDHCP + " @5":     ``,
	}
	if len(got) != len(want) {
		t.Fatalf("operations %v", got)
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s: %q (present %v), want %s", k, g, ok, v)
		}
	}

	on := config.ManagementDHCP{Enabled: true, First: "10.0.0.100", Last: "10.0.0.199"}
	changes, err = managementChanges(s, s.mac(), netip.MustParsePrefix("10.0.0.1/24"), &on)
	if err != nil || len(changes.Operations) != 2 || !strings.Contains(string(changes.Operations[1].Value), `"ranges":[{"first":"10.0.0.100","last":"10.0.0.199"}]`) {
		t.Fatalf("range: %+v, %v", changes, err)
	}

	// Another link's port, or a management segment on a link of another kind or with several addresses, is the web
	// interface's to change.
	if _, err := managementChanges(s, "52:54:00:AA:BB:02", s.address(), nil); err == nil || !strings.Contains(err.Error(), "wan0") {
		t.Errorf("taken port: %v", err)
	}
	vlan := view("3", `{"id":"`+mgmtLink+`","name":"lan0.10","kind":"vlan","parent":"`+wanLink+`","vlanId":10,"mtu":1500,"enabled":true}`)
	s.Link = &vlan
	if _, err := managementChanges(s, "52:54:00:aa:bb:03", s.address(), nil); err == nil || !strings.Contains(err.Error(), "vlan") {
		t.Errorf("vlan: %v", err)
	}
	if changes, err := managementChanges(s, s.mac(), netip.MustParsePrefix("10.0.0.1/24"), nil); err != nil || len(changes.Operations) != 1 {
		t.Errorf("vlan, address only: %+v, %v", changes, err)
	}
	s = testManagementState()
	s.Segment = view("4", `{"id":"`+mgmtSeg+`","link":"`+mgmtLink+`","addressing":{"ipv4":{"mode":"static","addresses":["10.0.0.2/24","192.168.1.1/24"]}}}`)
	if s.address().IsValid() {
		t.Errorf("several addresses read as %s", s.address())
	}
	if _, err := managementChanges(s, s.mac(), netip.MustParsePrefix("192.168.5.1/24"), nil); err == nil || !strings.Contains(err.Error(), "several") {
		t.Errorf("several addresses: %v", err)
	}
	if changes, err := managementChanges(s, "52:54:00:aa:bb:03", s.address(), nil); err != nil || len(changes.Operations) != 1 {
		t.Errorf("several addresses, port only: %+v, %v", changes, err)
	}
}

func TestManagementDHCP(t *testing.T) {
	s := testManagementState() // 192.168.1.1/24, range .100-.199
	for address, want := range map[string]bool{
		"192.168.1.1/24": false, "192.168.1.2/24": false, "192.168.1.150/24": true, "192.168.1.199/24": true,
		"192.168.2.1/24": true, "192.168.1.1/16": true,
	} {
		if got := asksDHCP(s, netip.MustParsePrefix(address)); got != want {
			t.Errorf("asks for %s: %v", address, got)
		}
	}
	s.DHCP = nil
	if asksDHCP(s, netip.MustParsePrefix("10.0.0.1/24")) {
		t.Error("asks with no DHCP entry")
	}

	address := netip.MustParsePrefix("10.0.0.1/24")
	for _, ok := range []config.ManagementDHCP{{}, {Enabled: true, First: "10.0.0.100", Last: "10.0.0.199"}, {Enabled: true, First: "10.0.0.2", Last: "10.0.0.254"}} {
		if err := checkDHCP(address, ok); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	for _, bad := range []config.ManagementDHCP{
		{Enabled: true, First: "10.0.1.100", Last: "10.0.1.199"}, {Enabled: true, First: "10.0.0.100", Last: "10.0.1.1"},
		{Enabled: true, First: "10.0.0.199", Last: "10.0.0.100"}, {Enabled: true, First: "10.0.0.1", Last: "10.0.0.9"},
		{Enabled: true, First: "10.0.0.010", Last: "10.0.0.20"}, {Enabled: false, First: "10.0.0.2"},
		{Enabled: true, First: "10.0.0.0", Last: "10.0.0.0"}, {Enabled: true, First: "10.0.0.200", Last: "10.0.0.255"},
	} {
		if err := checkDHCP(address, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestManagementAnswers(t *testing.T) {
	ports := []host.LinkStatus{{Name: "lan0", PermanentAddress: "52:54:00:aa:bb:01"}, {Name: "eth1", PermanentAddress: "52:54:00:aa:bb:03"}}
	for answer, want := range map[string]string{"": "lan0", " 2 ": "eth1", "eth1": "eth1", "1": "lan0"} {
		if p, err := choosePort(ports, "52:54:00:AA:BB:01", answer); err != nil || p.Name != want {
			t.Errorf("port %q: %v, %v", answer, p, err)
		}
	}
	// A management segment off the listed ports keeps its link on an empty answer.
	for _, current := range []string{"", "52:54:00:aa:bb:09"} {
		if p, err := choosePort(ports, current, ""); err != nil || p.Name != "" || p.PermanentAddress != current {
			t.Errorf("kept %q: %v, %v", current, p, err)
		}
	}
	for _, answer := range []string{"3", "eth9", "0"} {
		if _, err := choosePort(ports, "52:54:00:aa:bb:01", answer); err == nil {
			t.Errorf("port %q accepted", answer)
		}
	}
	current := netip.MustParsePrefix("192.168.1.1/24")
	for answer, want := range map[string]string{"": "192.168.1.1/24", " 10.0.0.1/16 ": "10.0.0.1/16", "10.0.0.0/31": "10.0.0.0/31", "10.0.0.1/32": "10.0.0.1/32"} {
		if p, err := chooseAddress(current, answer); err != nil || p.String() != want {
			t.Errorf("address %q: %v, %v", answer, p, err)
		}
	}
	for _, answer := range []string{"10.0.0.1", "fd00::1/64", "10.0.0.1/0", "lan"} {
		if _, err := chooseAddress(current, answer); err == nil {
			t.Errorf("address %q accepted", answer)
		}
	}
	if _, err := chooseAddress(netip.Prefix{}, ""); err == nil {
		t.Error("empty accepted with no current address")
	}
}

func TestManagementRequiresRoot(t *testing.T) {
	old := resetEUID
	resetEUID = func() int { return 1000 }
	t.Cleanup(func() { resetEUID = old })
	var stdout, stderr strings.Builder
	if code := runManagement(t.Context(), "/nonexistent.sock", nil, &stdout, &stderr); code != 1 || stderr.String() != "andaru ctl management requires root\n" {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
}
