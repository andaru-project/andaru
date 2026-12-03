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

// IfName returns the interface the renderer gives the link, or "" when none can be told: a physical
// Ethernet link is the NIC with its permanent MAC (nics, from AddNIC), a virtual link its kernel name.
func (l SavedLink) IfName(nics map[string]string) string {
	if l.Kind == "ethernet" {
		return nics[strings.ToLower(strings.TrimSpace(l.PermanentMAC))]
	}
	return render.KernelName(l.Kind, l.ID)
}

// AddNIC records an observed interface under its hardware MAC when it is a physical NIC. Only
// kindless Ethernet interfaces are: VLANs, bridges and bonds inherit their parent's MAC and must not
// shadow it.
func AddNIC(nics map[string]string, name, linkType, kind, permanent, current string) {
	if linkType != "ether" || kind != "" {
		return
	}
	if m := strings.ToLower(strings.TrimSpace(permanent)); m != "" {
		nics[m] = name
	} else if m := strings.ToLower(strings.TrimSpace(current)); m != "" {
		if _, ok := nics[m]; !ok {
			nics[m] = name
		}
	}
}

// Label names each observed link after the saved link the renderer gives that interface.
func Label(links []model.Link, saved []SavedLink, nics map[string]string) {
	names := make(map[string]string, len(saved))
	for _, l := range saved {
		if n := l.IfName(nics); n != "" {
			names[n] = l.Name
		}
	}
	for i := range links {
		if n, ok := names[links[i].IfName]; ok {
			links[i].Label = n
		}
	}
}
