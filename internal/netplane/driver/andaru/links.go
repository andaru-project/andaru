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

// Observed is a box's interfaces as the renderer binds saved links to them.
type Observed struct {
	nics  map[string]string // permanent MAC to the one physical NIC with it, "" when two have it
	kinds map[string]string // interface name to its kernel link kind
}

// NewObserved returns an empty Observed.
func NewObserved() Observed {
	return Observed{nics: map[string]string{}, kinds: map[string]string{}}
}

// Add records an observed interface. Only kindless Ethernet interfaces are physical NICs (VLANs, bridges
// and bonds inherit their parent's MAC), and a permanent MAC two NICs claim names neither.
func (o Observed) Add(name, linkType, kind, permanent string) {
	o.kinds[name] = kind
	m := strings.ToLower(strings.TrimSpace(permanent))
	if linkType != "ether" || kind != "" || m == "" {
		return
	}
	if _, taken := o.nics[m]; taken {
		name = ""
	}
	o.nics[m] = name
}

// IfName returns the interface the renderer gives the link, or "" when it gives none: a physical
// Ethernet link is the one NIC with its permanent MAC, a virtual link its kernel name unless an
// interface of another kind holds that name.
func (l SavedLink) IfName(o Observed) string {
	if l.Kind == "ethernet" {
		return o.nics[strings.ToLower(strings.TrimSpace(l.PermanentMAC))]
	}
	name := render.KernelName(l.Kind, l.ID)
	if kind, ok := o.kinds[name]; ok && kind != render.KernelKind(l.Kind) {
		return ""
	}
	return name
}

// Label names each observed link after the saved link the renderer gives that interface; an interface
// two saved links claim is one the renderer gives neither.
func Label(links []model.Link, saved []SavedLink, o Observed) {
	names := make(map[string]string, len(saved))
	claims := make(map[string]int, len(saved))
	for _, l := range saved {
		if n := l.IfName(o); n != "" {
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
