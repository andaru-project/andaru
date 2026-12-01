package config

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
)

// AddonBusGrant holds one configured add-on's identity, enabled state, and declared bus grant decisions
// at a saved configuration version.
type AddonBusGrant struct {
	ID        string
	Enabled   bool
	Publish   map[string]string
	Subscribe map[string]string
}

// AddonBusGrantsAt returns the add-on bus grants of a saved version; an empty version is the saved head.
func (s *Store) AddonBusGrantsAt(ctx context.Context, version Version) (result []AddonBusGrant, err error) {
	err = s.read(ctx, version, nil, func(state savedState, _ VersionInfo) error {
		for _, a := range state.Config.Addons {
			result = append(result, AddonBusGrant{
				ID:        a.ID,
				Enabled:   a.Enabled,
				Publish:   maps.Clone(a.BusGrants.Publish),
				Subscribe: maps.Clone(a.BusGrants.Subscribe),
			})
		}
		return nil
	})
	return
}

var (
	zoneIDPattern     = regexp.MustCompile(`^zon_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	secretNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

func addonSecretScope(id string) string { return "addon:" + id }

func validSecretScope(scope string) bool {
	if scope == "core" {
		return true
	}
	id, ok := strings.CutPrefix(scope, "addon:")
	return ok && addon.ValidID(id)
}

func escapeJSONPointer(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
}

// addonSecretRef extracts a secretReference if v is an object containing a string "secret" key.
func addonSecretRef(v any) (*secretReference, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	name, ok := m["secret"].(string)
	if !ok {
		return nil, false
	}
	ref := &secretReference{Secret: name}
	if u, ok := m["unresolved"].(bool); ok {
		ref.Unresolved = u
	}
	return ref, true
}

// validateAddonSecretWrite validates an add-on setting secretWrite/secretRef object against the
// strict secretWrite contract before secret preconditions or secret-store writes execute.
func validateAddonSecretWrite(pw map[string]any, path string) *Fault {
	for k := range pw {
		switch k {
		case "secret", "set", "expectedVersion", "unresolved":
		default:
			return fault("VALIDATION_FAILED", path+"/"+escapeJSONPointer(k), "config.secrets.referenceFieldUnknown", "Unknown field in secret reference.", nil)
		}
	}
	name, ok := pw["secret"].(string)
	if !ok || !secretNamePattern.MatchString(name) {
		return fault("VALIDATION_FAILED", path+"/secret", "config.secrets.nameInvalid", "Invalid secret name.", nil)
	}
	rawSet, hasSet := pw["set"]
	if hasSet {
		s, ok := rawSet.(string)
		if !ok || len(s) > maxSecretBytes || strings.ContainsRune(s, 0) {
			return fault("VALIDATION_FAILED", path+"/set", "config.secrets.valueInvalid", "Secret value must be a valid string within size limits.", nil)
		}
	}
	if rawExp, hasExp := pw["expectedVersion"]; hasExp {
		if !hasSet {
			return fault("VALIDATION_FAILED", path+"/expectedVersion", "config.secrets.expectedVersionNeedsSet", "expectedVersion requires set.", nil)
		}
		if text, ok := rawExp.(string); !ok {
			return fault("INVALID_REQUEST", path+"/expectedVersion", "config.secrets.versionInvalid", "Invalid secret version.", nil)
		} else if _, err := ParseVersion(text); err != nil {
			return fault("INVALID_REQUEST", path+"/expectedVersion", "config.secrets.versionInvalid", "Invalid secret version.", nil)
		}
	}
	if rawUnresolved, hasUnresolved := pw["unresolved"]; hasUnresolved {
		if hasSet {
			return fault("VALIDATION_FAILED", path+"/unresolved", "config.secrets.unresolvedWithSet", "unresolved cannot be combined with set.", nil)
		}
		if _, ok := rawUnresolved.(bool); !ok {
			return fault("VALIDATION_FAILED", path+"/unresolved", "config.secrets.unresolvedNotBoolean", "unresolved must be a boolean.", nil)
		}
	}
	return nil
}

func addonPropIsSecretRef(cat *addon.Catalog, addonID, propName string) (knownAddon, isSecret bool) {
	if cat == nil {
		return false, true
	}
	m, ok := cat.ByID(addonID)
	if !ok {
		return false, true
	}
	for i := range m.Properties {
		if m.Properties[i].Name == propName {
			return true, m.Properties[i].Type == "secret-reference"
		}
	}
	return true, false
}

func validateAddons(d *declaration) []FieldError {
	if len(d.Addons) == 0 {
		return nil
	}
	zones := make(map[string]bool, len(d.Zones))
	for _, z := range d.Zones {
		zones[z.ID] = true
	}
	var out []FieldError
	keep := func(fe FieldError) {
		if len(out) < 100 {
			out = append(out, fe)
		}
	}
	bad := func(path, key, msg string, params map[string]any) {
		keep(FieldError{Path: path, Message: msg, Key: key, Params: params})
	}
	// unkeyed takes the port checks' messages, which carry no catalog key yet.
	unkeyed := func(path, msg string) { keep(FieldError{Path: path, Message: msg}) }
	seenIDs := map[string]bool{}
	seenIfaces := map[string]bool{}
	for i := range d.Addons {
		a := &d.Addons[i]
		p := fmt.Sprintf("/addons/%d", i)
		if !addon.ValidID(a.ID) {
			bad(p+"/id", "config.addons.idInvalid", "Invalid add-on identity.", nil)
		} else if seenIDs[a.ID] {
			bad(p+"/id", "config.addons.idDuplicate", "Duplicate add-on identity.", nil)
		}
		seenIDs[a.ID] = true
		if !a.installed() {
			// Kept settings refer to nothing until an install validates them again against its manifest.
			if a.Enabled {
				bad(p+"/enabled", "config.addons.enabledNotInstalled", "An add-on that is not installed cannot be enabled.", nil)
			}
			continue
		}
		for j, ifc := range a.Interfaces {
			ip := fmt.Sprintf("%s/interfaces/%d", p, j)
			if !addon.ValidInterfaceName(ifc.Name) {
				bad(ip+"/name", "config.addons.interfaceNameInvalid", "Invalid or reserved add-on interface name.", nil)
			} else if seenIfaces[ifc.Name] {
				bad(ip+"/name", "config.addons.interfaceDuplicate", "Add-on interface is already declared.", nil)
			}
			seenIfaces[ifc.Name] = true
			if ifc.Zone != "" && !zones[ifc.Zone] {
				bad(ip+"/zone", "config.field.zoneUnknown", "Unknown zone.", nil)
			}
		}
		// Reject dangling zone references and null values in settings for both enabled and disabled add-ons.
		for _, k := range slices.Sorted(maps.Keys(a.Settings)) {
			v := a.Settings[k]
			sp := p + "/settings/" + escapeJSONPointer(k)
			addonSettingStrings(v, sp, func(path, s string) {
				if zoneIDPattern.MatchString(s) && !zones[s] {
					bad(path, "config.field.zoneUnknown", "Unknown zone.", nil)
				}
			})
			if v == nil {
				bad(sp, "config.addons.settingNull", "Null setting values are not allowed.", nil)
			}
			if obj, ok := v.(map[string]any); ok {
				for _, fk := range slices.Sorted(maps.Keys(obj)) {
					fv := obj[fk]
					switch fk {
					case "secret":
						if name, ok := fv.(string); !ok || !secretNamePattern.MatchString(name) {
							bad(sp+"/secret", "config.secrets.nameInvalid", "Invalid secret name.", nil)
						}
					case "unresolved":
						if _, ok := fv.(bool); !ok {
							bad(sp+"/unresolved", "config.secrets.unresolvedNotBoolean", "unresolved must be a boolean.", nil)
						}
					default:
						bad(sp+"/"+escapeJSONPointer(fk), "config.addons.storedReferenceFieldUnknown", "Unknown field in stored secret reference.", nil)
					}
				}
				if _, hasSecret := obj["secret"]; !hasSecret {
					bad(sp+"/secret", "config.addons.storedReferenceNeedsSecret", "Stored secret reference requires secret.", nil)
				}
			}
		}
		validateAddonPortShapes(d, i, unkeyed)
		for _, dir := range []struct {
			name   string
			grants map[string]string
		}{{"publish", a.BusGrants.Publish}, {"subscribe", a.BusGrants.Subscribe}} {
			for _, topic := range slices.Sorted(maps.Keys(dir.grants)) {
				state := dir.grants[topic]
				if state != "granted" && state != "denied" {
					bad(p+"/busGrants/"+dir.name+"/"+escapeJSONPointer(topic), "config.addons.busGrantInvalid", "Invalid bus grant state.", nil)
				}
			}
		}
	}
	validateAddonPortConflicts(d, unkeyed)
	return out
}

// validateAddonsAgainstCatalog validates every written add-on entry against its catalog manifest,
// materializes declared setting defaults onto d.Addons, and checks WebUI origin separation across all
// configured add-ons so later management/DNS changes cannot expose Andaru's session cookie.
// checkUnavailablePins refuses every write of an add-on whose pin does not load except the one that disables it and
// changes nothing else; deleting it is no write. A disabling write may leave out settings the saved entry holds (its
// defaults, which a manifest that does not load cannot supply again); the saved entry, disabled, is what it saves. An
// update pins the catalog's entry again (Changes.UpdateAddon).
func checkUnavailablePins(cat *addon.Catalog, before, after *declaration, written map[objectKey][]byte) []FieldError {
	var out []FieldError
	for i, a := range after.Addons {
		if _, ok := written[objectKey{"addons", a.ID}]; !ok || !a.installed() || !cat.PinUnavailable(a.ID) {
			continue
		}
		j := slices.IndexFunc(before.Addons, func(b addonConfig) bool { return b.ID == a.ID })
		if j >= 0 && !a.Enabled && onlyDisables(before.Addons[j], a) {
			after.Addons[i] = before.Addons[j]
			after.Addons[i].Enabled = false
			continue
		}
		out = append(out, FieldError{Path: fmt.Sprintf("/addons/%d/id", i), Message: fmt.Sprintf("The pinned manifest of add-on %q does not load; review its update on System, Add-ons, and save it, or disable the add-on.", a.ID), Key: "config.addons.pinnedManifestBroken", Params: map[string]any{"addon": a.ID}})
	}
	return out
}

// onlyDisables reports whether entry, a disabling write, keeps saved's interfaces, bus grants, ports and every setting
// it names.
func onlyDisables(saved, entry addonConfig) bool {
	same := func(x, y any) bool {
		a, errA := canonical(x)
		b, errB := canonical(y)
		return errA == nil && errB == nil && string(a) == string(b)
	}
	if !same(saved.Interfaces, entry.Interfaces) || !same(saved.BusGrants, entry.BusGrants) || !same(saved.Ports, entry.Ports) {
		return false
	}
	for k, v := range entry.Settings {
		if was, ok := saved.Settings[k]; !ok || !same(was, v) {
			return false
		}
	}
	return true
}

func validateAddonsAgainstCatalog(cat *addon.Catalog, d *declaration, written map[objectKey][]byte, managementHosts []string) []FieldError {
	if cat == nil || len(d.Addons) == 0 {
		return nil
	}
	zones := make(map[string]bool, len(d.Zones))
	for _, z := range d.Zones {
		zones[z.ID] = true
	}
	certs := make(map[string]bool, len(d.PKI.Certificates))
	for _, c := range d.PKI.Certificates {
		certs[c.ID] = true
	}
	var out []FieldError
	keep := func(fe FieldError) {
		if len(out) < 100 {
			out = append(out, fe)
		}
	}
	bad := func(path, key, msg string, params map[string]any) {
		keep(FieldError{Path: path, Message: msg, Key: key, Params: params})
	}
	// unkeyed takes the port checks' messages, which carry no catalog key yet.
	unkeyed := func(path, msg string) { keep(FieldError{Path: path, Message: msg}) }
	for i := range d.Addons {
		a := &d.Addons[i]
		p := fmt.Sprintf("/addons/%d", i)
		m, ok := cat.ByID(a.ID)
		_, wasWritten := written[objectKey{"addons", a.ID}]
		if a.installed() && (written == nil || wasWritten) {
			// Its settings cannot be checked against a manifest that does not load: checkUnavailablePins allows only
			// disabling it, even when the live catalog no longer lists the add-on.
			if wasWritten && cat.PinUnavailable(a.ID) {
				continue
			}
			if !ok {
				bad(p+"/id", "config.addons.notInCatalog", fmt.Sprintf("Add-on %q is not in the catalog.", a.ID), map[string]any{"addon": a.ID})
				continue
			}
			// Validate settings and materialize defaults.
			materialized, sErrs := addon.ValidateSettings(m, a.Settings, zones, certs)
			for _, fe := range sErrs {
				keep(FieldError{Path: p + "/settings" + fe.Path, Message: fe.Message}) // the add-on package's English
			}
			if len(sErrs) == 0 {
				if len(materialized) == 0 {
					a.Settings = nil
				} else {
					a.Settings = materialized
				}
			}
			// Validate interface attachments against manifest.Interfaces.
			allowedIfaces := make(map[string]addon.InterfaceSpec, len(m.Interfaces))
			for _, spec := range m.Interfaces {
				allowedIfaces[spec.Name] = spec
			}
			bound := map[string]string{}
			for j, ifc := range a.Interfaces {
				ip := fmt.Sprintf("%s/interfaces/%d", p, j)
				if _, ok := allowedIfaces[ifc.Name]; !ok {
					bad(ip+"/name", "config.addons.interfaceUndeclared", fmt.Sprintf("Interface %q is not declared by %s.", ifc.Name, m.ID), map[string]any{"interface": ifc.Name, "addon": m.ID})
					continue
				}
				bound[ifc.Name] = ifc.Zone
			}
			if a.Enabled {
				for _, spec := range m.Interfaces {
					if spec.ZoneRequired && bound[spec.Name] == "" {
						bad(p+"/interfaces", "config.addons.interfaceNeedsZone", fmt.Sprintf("Interface %q requires a zone when enabled.", spec.Name), map[string]any{"interface": spec.Name})
					}
				}
			}
			// Validate busGrants keys against manifest.Bus.
			pubAllowed := map[string]bool{}
			subAllowed := map[string]bool{}
			if m.Bus != nil {
				for _, t := range m.Bus.Publish {
					pubAllowed[t.Topic] = true
				}
				for _, t := range m.Bus.Subscribe {
					subAllowed[t.Topic] = true
				}
			}
			for _, dir := range []struct {
				name    string
				grants  map[string]string
				allowed map[string]bool
			}{
				{"publish", a.BusGrants.Publish, pubAllowed},
				{"subscribe", a.BusGrants.Subscribe, subAllowed},
			} {
				for _, topic := range slices.Sorted(maps.Keys(dir.grants)) {
					if !dir.allowed[topic] {
						path, params := p+"/busGrants/"+dir.name+"/"+escapeJSONPointer(topic), map[string]any{"topic": topic, "addon": m.ID}
						if dir.name == "publish" {
							bad(path, "config.addons.publishTopicNotRequested", fmt.Sprintf("Publish topic %q is not requested by %s.", topic, m.ID), params)
						} else {
							bad(path, "config.addons.subscribeTopicNotRequested", fmt.Sprintf("Subscribe topic %q is not requested by %s.", topic, m.ID), params)
						}
					}
				}
			}
			validateAddonPortsAgainstManifest(m, a, p, unkeyed)
		}
	}
	for _, fe := range validateAddonsWebUISeparation(cat, d, managementHosts) {
		keep(fe)
	}
	return out
}

// validateRestoredAddonsAgainstCatalog validates every cataloged enabled add-on during backup restore
// (plus WebUI origin separation across all cataloged add-ons) while letting cross-version backups with
// retired or disabled add-ons restore cleanly; apply still gates every enabled add-on fail-closed.
func validateRestoredAddonsAgainstCatalog(cat *addon.Catalog, d *declaration, managementHosts []string) []FieldError {
	if cat == nil || len(d.Addons) == 0 {
		return nil
	}
	toCheck := make(map[objectKey][]byte)
	for _, a := range d.Addons {
		if !a.Enabled {
			continue
		}
		if _, ok := cat.ByID(a.ID); ok {
			toCheck[objectKey{"addons", a.ID}] = nil
		}
	}
	return validateAddonsAgainstCatalog(cat, d, toCheck, managementHosts)
}

// validateAddonsWebUISeparation verifies every cataloged add-on's WebUI hostnameSetting does not match
// Andaru's configured management origins (regardless of port), appliance hostname, local management FQDN,
// or management segment IP addresses.
func validateAddonsWebUISeparation(cat *addon.Catalog, d *declaration, managementHosts []string) []FieldError {
	if cat == nil || len(d.Addons) == 0 {
		return nil
	}
	var out []FieldError
	for i := range d.Addons {
		a := &d.Addons[i]
		m, ok := cat.ByID(a.ID)
		if !ok || !a.installed() || m.WebUI == nil || m.WebUI.HostnameSetting == "" {
			continue
		}
		propName := strings.TrimPrefix(m.WebUI.HostnameSetting, "/")
		if rawHost, exists := a.Settings[propName].(string); exists && rawHost != "" {
			if matchesManagementHost(d, managementHosts, rawHost) {
				if len(out) < 100 {
					out = append(out, FieldError{
						Path:    fmt.Sprintf("/addons/%d/settings/%s", i, escapeJSONPointer(propName)),
						Message: "Add-on WebUI hostname must not match Andaru's management hostname or IP address.", Key: "config.addons.webUiHostnameIsManagement",
					})
				}
			}
		}
	}
	return out
}

func addonSettingSecretKeys(settings map[string]any) []string {
	var keys []string
	for k, v := range settings {
		if _, ok := addonSecretRef(v); ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

func extractOriginHosts(origins []string) []string {
	var hosts []string
	for _, raw := range origins {
		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}
		h := normalizeHostCandidate(parsed.Hostname())
		if h != "" && !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func normalizeHostCandidate(candidate string) string {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
	norm = strings.TrimPrefix(strings.TrimSuffix(norm, "]"), "[")
	if addr, err := netip.ParseAddr(norm); err == nil {
		return addr.Unmap().String()
	}
	return norm
}

// MatchesManagementOrigin reports whether candidate matches any configured management origin hostname
// (regardless of port), the appliance's local hostname, or (if snapshot is provided) local management FQDN / IPs.
func MatchesManagementOrigin(origins []string, snapshot []byte, candidate string) bool {
	var d declaration
	if len(snapshot) > 0 {
		_ = json.Unmarshal(snapshot, &d)
	}
	return matchesManagementHost(&d, extractOriginHosts(origins), candidate)
}

func matchesManagementHost(d *declaration, managementHosts []string, candidate string) bool {
	norm := normalizeHostCandidate(candidate)
	if norm == "" {
		return false
	}
	if slices.Contains(managementHosts, norm) {
		return true
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		short, _, _ := strings.Cut(host, ".")
		if norm == host || norm == short {
			return true
		}
		if d != nil && d.DNS != nil && d.DNS.LocalDomain != "" {
			dom := strings.Trim(strings.ToLower(strings.TrimSpace(d.DNS.LocalDomain)), ".")
			if dom != "" && (norm == host+"."+dom || norm == short+"."+dom) {
				return true
			}
		}
	}
	candAddr, err := netip.ParseAddr(norm)
	if err != nil || d == nil || d.Management == nil || d.Management.Segment == "" {
		return false
	}
	for _, seg := range d.Segments {
		if seg.ID != d.Management.Segment {
			continue
		}
		for _, cidr := range slices.Concat(seg.Addressing.IPv4.Addresses, seg.Addressing.IPv6.Addresses) {
			if pfx, err := netip.ParsePrefix(cidr); err == nil && pfx.Addr() == candAddr {
				return true
			}
		}
	}
	return false
}
