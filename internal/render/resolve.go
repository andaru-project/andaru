package render

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/host"
)

type renderer struct {
	in       Input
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

// find adds a finding whose English message is engine.<key> in the web UI's catalog, with params for its placeholders.
func (r *renderer) find(severity, code, path, key, message string, params map[string]any) {
	r.result.Findings = append(r.result.Findings, Finding{Severity: severity, Code: code, Path: path, Message: message, Key: key, Params: params})
}

// findText adds a finding whose English comes from an add-on, which the catalog does not hold.
func (r *renderer) findText(severity, code, path, message string) {
	r.result.Findings = append(r.result.Findings, Finding{Severity: severity, Code: code, Path: path, Message: message})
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
		in:     Input{Links: links},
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

var kernelKind = map[string]string{"vlan": "vlan", "bridge": "bridge", "bond": "bond", "pppoe": "ppp"}
var namePrefix = map[string]string{"vlan": "vl", "bridge": "br", "bond": "bo", "pppoe": "pp"}

// KernelName returns the deterministic kernel interface name Andaru assigns to a virtual link
// (vlan, bridge, bond, pppoe), or "" for physical/unknown kinds.
func KernelName(kind, id string) string {
	prefix, ok := namePrefix[kind]
	if !ok {
		return ""
	}
	hex := strings.ReplaceAll(id[strings.IndexByte(id, '_')+1:], "-", "")
	return prefix + hex[:min(12, len(hex))]
}

// derivedName is at most 14 bytes: user names may be 128 code points, kernel names 15 bytes.
func derivedName(l link) string {
	return KernelName(l.Kind, l.ID)
}

func (r *renderer) assignNames() {
	derived := map[string][]int{}
	for i, l := range r.d.Links {
		if l.Kind != "ethernet" {
			name := derivedName(l)
			derived[name] = append(derived[name], i)
			continue
		}
		var matches []string
		for _, observed := range r.in.Links {
			// A VLAN or bridge on a NIC reports the NIC's own MAC; only kindless Ethernet devices are hardware.
			if observed.LinkType == "ether" && observed.Kind == "" && strings.EqualFold(observed.PermanentAddress, l.PermanentMac) {
				matches = append(matches, observed.Name)
			}
		}
		switch len(matches) {
		case 0:
			r.find("error", "HARDWARE_MISSING", linkPath(i, "permanentMac"), "render.links.hardwareMissing", "No interface with this permanent MAC is present.", nil)
		case 1:
			r.name[l.ID] = matches[0]
			r.result.Resolved = append(r.result.Resolved, Resolution{l.ID, matches[0]})
		default:
			slices.Sort(matches)
			r.find("error", "HARDWARE_AMBIGUOUS", linkPath(i, "permanentMac"), "render.links.hardwareAmbiguous", "Several interfaces share this permanent MAC: "+strings.Join(matches, ", ")+".", map[string]any{"interfaces": strings.Join(matches, ", ")})
		}
	}
	for name, owners := range derived {
		collision := len(owners) > 1
		for _, observed := range r.in.Links {
			// An observed link of the same kind is Andaru's own from an earlier apply.
			if observed.Name == name && observed.Kind != kernelKind[r.d.Links[owners[0]].Kind] {
				collision = true
			}
		}
		for _, i := range owners {
			if collision {
				r.find("error", "NAME_COLLISION", linkPath(i, ""), "render.links.nameTaken", "The interface name "+name+" derived for this link is already taken.", map[string]any{"name": name})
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
	case "ethernet":
		r.rendered[id] = named
		r.usable[id] = named && l.Enabled
	case "vlan":
		parent := r.visit(l.Parent)
		if l.Enabled && named && !parent {
			r.find("warning", "DEPENDENCY_UNAVAILABLE", linkPath(i, "parent"), "render.links.parentUnavailable", "Not rendered: the parent link is unavailable.", nil)
		}
		r.rendered[id] = l.Enabled && named && parent
		r.usable[id] = r.rendered[id]
	case "bridge", "bond":
		r.rendered[id] = l.Enabled && named
		r.usable[id] = r.rendered[id]
		for m, member := range l.Members {
			// One dead port must not take the rest of a bridge or bond down.
			if !r.visit(member) && r.rendered[id] {
				r.find("warning", "DEPENDENCY_UNAVAILABLE", fmt.Sprintf("/links/%d/members/%d", i, m), "render.links.memberUnavailable", "Left out: this member link is unavailable.", nil)
			}
		}
	case "pppoe":
		r.visitPPPoE(i, named)
	}
	return r.usable[id]
}
