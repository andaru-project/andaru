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
	const (
		vlan   = "lnk_00000000-0000-4000-8000-000000000009"
		bridge = "lnk_00000000-0000-4000-8000-00000000000a"
		bond   = "lnk_00000000-0000-4000-8000-00000000000b"
	)
	bridgeName, bondName := "br000000000000", "bo000000000000"
	vlanName := render.KernelNames([]render.NamedLink{{ID: "lnk_a", Kind: "ethernet", PermanentMAC: "00:00:00:00:00:01"}, {ID: vlan, Kind: "vlan", Parent: "lnk_a", VLANID: new(20)}})[vlan]
	nics := NewObserved()
	nics.Add(bondName, "ether", "bond", "00:00:00:00:00:01") // Andaru's own, from an earlier apply
	nics.Add("eth0", "ether", "", "00:00:00:00:00:01")
	nics.Add("eth1", "ether", "", "00:00:00:00:00:02") // a clone: two NICs, one permanent MAC
	nics.Add("eth2", "ether", "", "00:00:00:00:00:02")
	nics.Add("eth3", "ether", "", "")                     // no permanent MAC: never matched
	nics.Add("vl1", "ether", "vlan", "00:00:00:00:00:01") // inherits its parent's MAC
	nics.Add(bridgeName, "ether", "dummy", "")            // not Andaru's: the renderer will not take its name
	links := []model.Link{{IfName: "eth0"}, {IfName: "eth1"}, {IfName: "eth2"}, {IfName: "eth3"}, {IfName: vlanName}, {IfName: "vl1"}, {IfName: bridgeName}, {IfName: bondName}}
	Label(links, []SavedLink{
		{ID: "lnk_a", Name: "office", Kind: "ethernet", PermanentMAC: "00:00:00:00:00:01"},
		{ID: "lnk_b", Name: "cloned", Kind: "ethernet", PermanentMAC: "00:00:00:00:00:02"},
		{ID: "lnk_c", Name: "spare", Kind: "ethernet"},
		{ID: vlan, Name: "guests", Kind: "vlan", Parent: "lnk_a", VLANID: new(20)},
		{ID: vlan, Name: "guests again", Kind: "vlan", Parent: "lnk_a", VLANID: new(20)}, // two links, one kernel name: the renderer names neither
		{ID: bridge, Name: "lab", Kind: "bridge"},
		{ID: bond, Name: "core", Kind: "bond"},
	}, nics)
	got := map[string]string{}
	for _, l := range links {
		got[l.IfName] = l.Label
	}
	want := map[string]string{"eth0": "office", "eth1": "", "eth2": "", "eth3": "", vlanName: "", "vl1": "", bridgeName: "", bondName: "core"}
	if !maps.Equal(got, want) {
		t.Fatalf("labels = %v, want %v", got, want)
	}
}
