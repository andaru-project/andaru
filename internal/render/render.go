package render

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the renderer's findings.
const (
	filesForeignConfiguration msg.Key = "render.files.foreignConfiguration"
	pppoeDevPppMissing        msg.Key = "render.pppoe.devPppMissing"
	pppoePppdMissing          msg.Key = "render.pppoe.pppdMissing"
	segmentsLinkUnavailable   msg.Key = "render.segments.linkUnavailable"
)

// Network renders the declaration for this host. It fails only when the
// declaration cannot be decoded; everything else is reported as a finding.
func Network(in Input) (Result, error) {
	r := &renderer{in: in, index: map[string]int{}, segment: map[string]int{}, master: map[string]string{},
		name: map[string]string{}, rendered: map[string]bool{}, usable: map[string]bool{}, visited: map[string]bool{},
		result: Result{Resolved: []Resolution{}, Files: []File{}, Findings: []Finding{}}}
	if err := json.Unmarshal(in.Declaration, &r.d); err != nil {
		return Result{}, fmt.Errorf("decode saved declaration: %w", err)
	}
	for i, l := range r.d.Links {
		r.index[l.ID] = i
		for _, member := range l.Members {
			r.master[member] = l.ID
		}
	}
	for i, s := range r.d.Segments {
		r.segment[s.Link] = i
	}
	r.assignNames()
	for _, l := range r.d.Links {
		r.visit(l.ID)
	}
	for i, s := range r.d.Segments {
		if !r.usable[s.Link] {
			r.find("warning", "DEPENDENCY_UNAVAILABLE", fmt.Sprintf("/segments/%d/link", i), msg.New(segmentsLinkUnavailable, "Not rendered: the segment's link is unavailable."))
		}
	}
	sessions := 0
	for i, l := range r.d.Links {
		if !r.rendered[l.ID] {
			continue
		}
		if l.Kind == "pppoe" {
			sessions++
			r.pppoe(i)
		} else {
			r.networkd(i)
		}
	}
	if sessions > 0 && (!in.Facts.PPPDaemon || !in.Facts.PPPoEPlugin) {
		r.find("error", "TOOL_MISSING", "", msg.New(pppoePppdMissing, "pppd or its pppoe.so plugin is not installed; install the ppp package."))
	}
	if sessions > 0 && !in.Facts.PPPDevice {
		r.find("error", "KERNEL_SUPPORT_MISSING", "", msg.New(pppoeDevPppMissing, "/dev/ppp is absent, so pppd cannot start. Try `modprobe ppp_generic`; if the module does not exist (Debian cloud kernels omit it), install the standard linux-image package."))
	}
	r.wireguard()
	r.ipsec()
	r.upnp()
	r.openvpn()
	r.virtualAddresses()
	r.filterChains()
	r.services()
	r.addons()
	r.file(UnclassifiedPath, "0644", Unclassified, []string{})
	for _, path := range in.Facts.ForeignFiles {
		r.find("error", "FOREIGN_CONFIGURATION", "", msg.New(filesForeignConfiguration, "A network configuration file not written by Andaru would override or conflict with it: "+path).With(map[string]any{"path": path}))
	}
	slices.SortFunc(r.result.Files, func(a, b File) int { return cmp.Compare(a.Path, b.Path) })
	slices.SortFunc(r.result.Resolved, func(a, b Resolution) int { return cmp.Compare(a.Link, b.Link) })
	slices.SortFunc(r.result.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Code, b.Code), cmp.Compare(a.Message, b.Message))
	})
	r.result.Realizable = !slices.ContainsFunc(r.result.Findings, func(f Finding) bool { return f.Severity == "error" })
	return r.result, nil
}
