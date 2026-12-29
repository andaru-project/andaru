package render

import (
	"cmp"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of link resolution findings.
const (
	linksHardwareAmbiguous msg.Key = "render.links.hardwareAmbiguous"
	linksHardwareMissing   msg.Key = "render.links.hardwareMissing"
	linksMemberUnavailable msg.Key = "render.links.memberUnavailable"
	linksNameTaken         msg.Key = "render.links.nameTaken"
)

type renderer struct {
	In       Input // exported: it holds secret values, which internal/secretcheck keeps out of unexported fields
	d        declaration
	index    map[string]int    // link ID -> position in d.Links
	segment  map[string]int    // link ID -> position in d.Segments
	master   map[string]string // member link ID -> bridge or bond ID
	name     map[string]string // link ID -> kernel or derived name, when known
	rendered map[string]bool   // link gets files
	usable   map[string]bool   // other objects may build on the link
	visited  map[string]bool
	result   Result
}

// find adds a finding with the message m, whose key names engine.<key> in the web UI's catalog.
func (r *renderer) find(severity, code, path string, m *msg.Error) {
	r.result.Findings = append(r.result.Findings, finding(severity, code, path, m))
}

// finding is a finding with the message m: its key and params for the catalog, its English as the message.
func finding(severity, code, path string, m *msg.Error) Finding {
	return Finding{Severity: severity, Code: code, Path: path, Message: m.Error(), Key: string(m.Key), Params: m.Params}
}

func linkPath(i int, field string) string {
	if field == "" {
		return fmt.Sprintf("/links/%d", i)
	}
	return fmt.Sprintf("/links/%d/%s", i, field)
}

// BindingFindings applies the renderer's existing link-identity policy without rendering files.
func BindingFindings(declaration json.RawMessage, links []host.LinkStatus) ([]Finding, error) {
	r := renderer{
		In:     Input{Links: links},
		name:   map[string]string{},
		result: Result{Resolved: []Resolution{}, Findings: []Finding{}},
	}
	if err := json.Unmarshal(declaration, &r.d); err != nil {
		return nil, fmt.Errorf("decode saved declaration: %w", err)
	}
	r.assignNames()
	slices.SortFunc(r.result.Findings, func(a, b Finding) int {
		if byPath := strings.Compare(a.Path, b.Path); byPath != 0 {
			return byPath
		}
		if byCode := strings.Compare(a.Code, b.Code); byCode != 0 {
			return byCode
		}
		return strings.Compare(a.Message, b.Message)
	})
	return r.result.Findings, nil
}

var kernelKind = map[LinkKind]string{LinkVLAN: "vlan", LinkBridge: "bridge", LinkBond: "bond", LinkPPPoE: "ppp"}
var namePrefix = map[LinkKind]string{LinkVLAN: "vl", LinkBridge: "br", LinkBond: "bo", LinkPPPoE: "pp"}

// KernelKind returns the kernel link kind Andaru creates for a virtual link kind, or "".
func KernelKind(kind LinkKind) string { return kernelKind[kind] }

// NamedLink is what of a declared link decides its kernel name.
type NamedLink struct {
	ID, PermanentMAC, Parent string
	Kind                     LinkKind
	VLANID                   *int
}

// KernelNames returns the kernel interface name Andaru gives each virtual link (vlan, bridge, bond, pppoe), by link
// ID. A name is 14 bytes: user names may be 128 code points, kernel names 15 bytes. It is the link ID's first 12 hex
// digits, except a VLAN's: neither networkd nor the kernel changes an existing device's tag or parent, so its 12 hex
// digits are a hash of both and the ID, and a changed VLAN is a new device (#614). The parent counts by its own name,
// a physical port by its permanent MAC. web/src/zones.ts mirrors this.
func KernelNames(links []NamedLink) map[string]string {
	byID := make(map[string]NamedLink, len(links))
	for _, l := range links {
		byID[l.ID] = l
	}
	names := make(map[string]string, len(links))
	var name func(l NamedLink) string
	name = func(l NamedLink) string {
		prefix, ok := namePrefix[l.Kind]
		if n, seen := names[l.ID]; seen || !ok {
			return n
		}
		names[l.ID] = "" // a cycle of parents ends here: no saved configuration has one, but a fleet device may send one
		hex := strings.ReplaceAll(l.ID[strings.IndexByte(l.ID, '_')+1:], "-", "")
		if l.Kind == LinkVLAN {
			parent := byID[l.Parent]
			h := fnv.New64a()
			fmt.Fprintf(h, "%d/%s/%s", deref(l.VLANID, 0), cmp.Or(name(parent), strings.ToLower(parent.PermanentMAC)), hex)
			hex = fmt.Sprintf("%016x", h.Sum64())
		}
		names[l.ID] = prefix + hex[:min(12, len(hex))]
		return names[l.ID]
	}
	for _, l := range links {
		name(l)
	}
	return names
}

func (r *renderer) assignNames() {
	declared := make([]NamedLink, len(r.d.Links))
	for i, l := range r.d.Links {
		declared[i] = NamedLink{ID: l.ID, Kind: l.Kind, PermanentMAC: l.PermanentMac, Parent: l.Parent, VLANID: l.VLANID}
	}
	names := KernelNames(declared)
	derived := map[string][]int{}
	for i, l := range r.d.Links {
		if l.Kind != LinkEthernet {
			name := names[l.ID]
			derived[name] = append(derived[name], i)
			continue
		}
		var matches []string
		for _, observed := range r.In.Links {
			// A VLAN or bridge on a NIC reports the NIC's own MAC; only kindless Ethernet devices are hardware.
			if observed.LinkType == "ether" && observed.Kind == "" && strings.EqualFold(observed.PermanentAddress, l.PermanentMac) {
				matches = append(matches, observed.Name)
			}
		}
		switch len(matches) {
		case 0:
			r.find("error", "HARDWARE_MISSING", linkPath(i, "permanentMac"), msg.New(linksHardwareMissing))
		case 1:
			r.name[l.ID] = matches[0]
			r.result.Resolved = append(r.result.Resolved, Resolution{l.ID, matches[0]})
		default:
			slices.Sort(matches)
			r.find("error", "HARDWARE_AMBIGUOUS", linkPath(i, "permanentMac"), msg.New(linksHardwareAmbiguous).With(map[string]any{"interfaces": strings.Join(matches, ", ")}))
		}
	}
	for name, owners := range derived {
		collision := len(owners) > 1
		for _, observed := range r.In.Links {
			// An observed link of the same kind is Andaru's own from an earlier apply.
			if observed.Name == name && observed.Kind != kernelKind[r.d.Links[owners[0]].Kind] {
				collision = true
			}
		}
		for _, i := range owners {
			if collision {
				r.find("error", "NAME_COLLISION", linkPath(i, ""), msg.New(linksNameTaken).With(map[string]any{"name": name}))
			} else {
				r.name[r.d.Links[i].ID] = name
			}
		}
	}
}

// visit decides, parents first, whether a link is rendered and whether others may build on it.
func (r *renderer) visit(id string) bool {
	if r.visited[id] {
		return r.usable[id]
	}
	r.visited[id] = true
	i := r.index[id]
	l := r.d.Links[i]
	named := r.name[id] != ""
	switch l.Kind {
	case LinkEthernet:
		r.rendered[id] = named
		r.usable[id] = named && l.Enabled
	case LinkVLAN:
		parent := r.visit(l.Parent)
		if l.Enabled && named && !parent {
			r.find("warning", "DEPENDENCY_UNAVAILABLE", linkPath(i, "parent"), msg.New(linksParentUnavailable))
		}
		r.rendered[id] = l.Enabled && named && parent
		r.usable[id] = r.rendered[id]
	case LinkBridge, LinkBond:
		r.rendered[id] = l.Enabled && named
		r.usable[id] = r.rendered[id]
		for m, member := range l.Members {
			// One dead port must not take the rest of a bridge or bond down.
			if !r.visit(member) && r.rendered[id] {
				r.find("warning", "DEPENDENCY_UNAVAILABLE", fmt.Sprintf("/links/%d/members/%d", i, m), msg.New(linksMemberUnavailable))
			}
		}
	case LinkPPPoE:
		r.visitPPPoE(i, named)
	}
	return r.usable[id]
}
