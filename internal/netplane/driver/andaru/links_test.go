// SPDX-License-Identifier: AGPL-3.0-or-later
package andaru

import (
	"maps"
	"testing"

	"github.com/andaru-project/andaru/internal/netplane/model"
	"github.com/andaru-project/andaru/internal/render"
)

// A port carries a saved link's name only where the renderer would put that link.
func TestLabelFollowsTheRenderer(t *testing.T) {
	const vlan = "lnk_00000000-0000-4000-8000-000000000009"
	nics := map[string]string{}
	AddNIC(nics, "eth0", "ether", "", "00:00:00:00:00:01")
	AddNIC(nics, "eth1", "ether", "", "00:00:00:00:00:02") // a clone: two NICs, one permanent MAC
	AddNIC(nics, "eth2", "ether", "", "00:00:00:00:00:02")
	AddNIC(nics, "eth3", "ether", "", "")                     // no permanent MAC: never matched
	AddNIC(nics, "vl1", "ether", "vlan", "00:00:00:00:00:01") // inherits its parent's MAC
	links := []model.Link{{IfName: "eth0"}, {IfName: "eth1"}, {IfName: "eth2"}, {IfName: "eth3"}, {IfName: render.KernelName("vlan", vlan)}, {IfName: "vl1"}}
	Label(links, []SavedLink{
		{ID: "lnk_a", Name: "office", Kind: "ethernet", PermanentMAC: "00:00:00:00:00:01"},
		{ID: "lnk_b", Name: "cloned", Kind: "ethernet", PermanentMAC: "00:00:00:00:00:02"},
		{ID: "lnk_c", Name: "spare", Kind: "ethernet"},
		{ID: vlan, Name: "guests", Kind: "vlan"},
		{ID: vlan, Name: "guests again", Kind: "vlan"}, // two links, one kernel name: the renderer names neither
	}, nics)
	got := map[string]string{}
	for _, l := range links {
		got[l.IfName] = l.Label
	}
	want := map[string]string{"eth0": "office", "eth1": "", "eth2": "", "eth3": "", render.KernelName("vlan", vlan): "", "vl1": ""}
	if !maps.Equal(got, want) {
		t.Fatalf("labels = %v, want %v", got, want)
	}
}
