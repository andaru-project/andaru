// SPDX-License-Identifier: AGPL-3.0-or-later
package andaru

import (
	"strings"

	"github.com/andaru-project/andaru/internal/netplane/model"
	"github.com/andaru-project/andaru/internal/render"
)

// SavedLink is a link as Andaru's saved configuration declares it.
type SavedLink struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	PermanentMAC string `json:"permanentMac"`
}

// IfName returns the interface the renderer gives the link, or "" when it gives none: a physical
// Ethernet link is the one NIC with its permanent MAC (nics, from AddNIC), a virtual link its kernel name.
func (l SavedLink) IfName(nics map[string]string) string {
	if l.Kind == "ethernet" {
		return nics[strings.ToLower(strings.TrimSpace(l.PermanentMAC))]
	}
	return render.KernelName(l.Kind, l.ID)
}

// AddNIC records an observed interface under its permanent MAC when it is a physical NIC, as the
// renderer matches them: only kindless Ethernet interfaces are (VLANs, bridges and bonds inherit their
// parent's MAC), and a MAC two NICs claim names neither.
func AddNIC(nics map[string]string, name, linkType, kind, permanent string) {
	m := strings.ToLower(strings.TrimSpace(permanent))
	if linkType != "ether" || kind != "" || m == "" {
		return
	}
	if _, taken := nics[m]; taken {
		name = ""
	}
	nics[m] = name
}

// Label names each observed link after the saved link the renderer gives that interface; an interface
// two saved links claim is one the renderer gives neither.
func Label(links []model.Link, saved []SavedLink, nics map[string]string) {
	names := make(map[string]string, len(saved))
	claims := make(map[string]int, len(saved))
	for _, l := range saved {
		if n := l.IfName(nics); n != "" {
			names[n] = l.Name
			claims[n]++
		}
	}
	for i := range links {
		if n := links[i].IfName; claims[n] == 1 {
			links[i].Label = names[n]
		}
	}
}
