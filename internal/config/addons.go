package config

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of add-ons.
const (
	addonsBusGrantInvalid             msg.Key = "config.addons.busGrantInvalid"
	addonsEnabledNotInstalled         msg.Key = "config.addons.enabledNotInstalled"
	addonsIDDuplicate                 msg.Key = "config.addons.idDuplicate"
	addonsIDInvalid                   msg.Key = "config.addons.idInvalid"
	addonsSecretShared                msg.Key = "config.addons.secretShared"
	addonsInterfaceDuplicate          msg.Key = "config.addons.interfaceDuplicate"
	addonsInterfaceNameInvalid        msg.Key = "config.addons.interfaceNameInvalid"
	addonsInterfaceNeedsZone          msg.Key = "config.addons.interfaceNeedsZone"
	addonsInterfaceUndeclared         msg.Key = "config.addons.interfaceUndeclared"
	addonsNotInCatalog                msg.Key = "config.addons.notInCatalog"
	addonsPinnedManifestBroken        msg.Key = "config.addons.pinnedManifestBroken"
	addonsPublishTopicNotRequested    msg.Key = "config.addons.publishTopicNotRequested"
	addonsSettingNull                 msg.Key = "config.addons.settingNull"
	addonsStoredReferenceFieldUnknown msg.Key = "config.addons.storedReferenceFieldUnknown"
	addonsStoredReferenceNeedsSecret  msg.Key = "config.addons.storedReferenceNeedsSecret"
	addonsSubscribeTopicNotRequested  msg.Key = "config.addons.subscribeTopicNotRequested"
	addonsWebUiHostnameIsManagement   msg.Key = "config.addons.webUiHostnameIsManagement"
	fieldZoneUnknown                  msg.Key = "config.field.zoneUnknown"
	secretsExpectedVersionNeedsSet    msg.Key = "config.secrets.expectedVersionNeedsSet"
	secretsNameInvalid                msg.Key = "config.secrets.nameInvalid"
	secretsReferenceFieldUnknown      msg.Key = "config.secrets.referenceFieldUnknown"
	secretsUnresolvedNotBoolean       msg.Key = "config.secrets.unresolvedNotBoolean"
	secretsUnresolvedWithSet          msg.Key = "config.secrets.unresolvedWithSet"
	secretsValueInvalid               msg.Key = "config.secrets.valueInvalid"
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

// AddonSettingsAt returns the settings of add-on id at a saved version; none when it does not configure it.
func (s *Store) AddonSettingsAt(ctx context.Context, version Version, id string) (settings map[string]any, err error) {
	err = s.read(ctx, version, nil, func(state savedState, _ VersionInfo) error {
		if i := slices.IndexFunc(state.Config.Addons, func(a addonConfig) bool { return a.ID == id }); i >= 0 {
			settings = maps.Clone(state.Config.Addons[i].Settings)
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
			return fault("VALIDATION_FAILED", path+"/"+escapeJSONPointer(k), msg.New(secretsReferenceFieldUnknown))
		}
	}
	name, ok := pw["secret"].(string)
	if !ok || !secretNamePattern.MatchString(name) {
		return fault("VALIDATION_FAILED", path+"/secret", msg.New(secretsNameInvalid))
	}
	rawSet, hasSet := pw["set"]
	if hasSet {
		s, ok := rawSet.(string)
		if !ok || len(s) > maxSecretBytes || strings.ContainsRune(s, 0) {
			return fault("VALIDATION_FAILED", path+"/set", msg.New(secretsValueInvalid))
		}
	}
	if rawExp, hasExp := pw["expectedVersion"]; hasExp {
		if !hasSet {
			return fault("VALIDATION_FAILED", path+"/expectedVersion", msg.New(secretsExpectedVersionNeedsSet))
		}
		if text, ok := rawExp.(string); !ok {
			return fault("INVALID_REQUEST", path+"/expectedVersion", msg.New(secretsVersionInvalid))
		} else if _, err := ParseVersion(text); err != nil {
			return fault("INVALID_REQUEST", path+"/expectedVersion", msg.New(secretsVersionInvalid))
		}
	}
	if rawUnresolved, hasUnresolved := pw["unresolved"]; hasUnresolved {
		if hasSet {
			return fault("VALIDATION_FAILED", path+"/unresolved", msg.New(secretsUnresolvedWithSet))
		}
		if _, ok := rawUnresolved.(bool); !ok {
			return fault("VALIDATION_FAILED", path+"/unresolved", msg.New(secretsUnresolvedNotBoolean))
		}
	}
	return nil
}

// addonPropIsSecretRef says whether the setting at path, a JSON Pointer under the settings that may pass through a
// settings list's rows, is a secret-reference.
func addonPropIsSecretRef(cat *addon.Catalog, addonID, path string) (knownAddon, isSecret bool) {
	if cat == nil {
		return false, true
	}
	m, ok := cat.ByID(addonID)
	if !ok {
		return false, true
	}
	props := m.Properties
	var prop *addon.Property
	for _, token := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if _, err := strconv.Atoi(token); err == nil && prop != nil && prop.Type == "object-list" {
			props = prop.Items // a row of the list
			continue
		}
		name := strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		i := slices.IndexFunc(props, func(p addon.Property) bool { return p.Name == name })
		if i < 0 {
			return true, false
		}
		prop, props = &props[i], nil
	}
	return true, prop != nil && prop.Type == "secret-reference"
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
	bad := func(path string, m *msg.Error) { keep(fieldError(path, m)) }
	seenIDs := map[string]bool{}
	seenIfaces := map[string]bool{}
	for i := range d.Addons {
		a := &d.Addons[i]
		p := fmt.Sprintf("/addons/%d", i)
		if !addon.ValidID(a.ID) {
			bad(p+"/id", msg.New(addonsIDInvalid))
		} else if seenIDs[a.ID] {
			bad(p+"/id", msg.New(addonsIDDuplicate))
		}
		seenIDs[a.ID] = true
		if !a.installed() {
			// Kept settings refer to nothing until an install validates them again against its manifest.
			if a.Enabled {
				bad(p+"/enabled", msg.New(addonsEnabledNotInstalled))
			}
			continue
		}
		for j, ifc := range a.Interfaces {
			ip := fmt.Sprintf("%s/interfaces/%d", p, j)
			if !addon.ValidInterfaceName(ifc.Name) {
				bad(ip+"/name", msg.New(addonsInterfaceNameInvalid))
			} else if seenIfaces[ifc.Name] {
				bad(ip+"/name", msg.New(addonsInterfaceDuplicate))
			}
			seenIfaces[ifc.Name] = true
			if ifc.Zone != "" && !zones[ifc.Zone] {
				bad(ip+"/zone", msg.New(fieldZoneUnknown))
			}
		}
		// Reject dangling zone references and null values in settings for both enabled and disabled add-ons.
		for _, k := range slices.Sorted(maps.Keys(a.Settings)) {
			v := a.Settings[k]
			sp := p + "/settings/" + escapeJSONPointer(k)
			addonSettingStrings(v, sp, func(path, s string) {
				if zoneIDPattern.MatchString(s) && !zones[s] {
					bad(path, msg.New(fieldZoneUnknown))
				}
			})
			if v == nil {
				bad(sp, msg.New(addonsSettingNull))
			}
		}
		// Each secret is held by one setting: a copied row must not share, nor a removed one take, another's.
		held := map[string]bool{}
		for _, o := range addonSettingObjects(a.Settings) {
			sp := p + "/settings" + o.path
			obj := o.parent[o.name].(map[string]any)
			if name, ok := obj["secret"].(string); ok {
				if held[name] {
					bad(sp+"/secret", msg.New(addonsSecretShared))
				}
				held[name] = true
			}
			for _, fk := range slices.Sorted(maps.Keys(obj)) {
				fv := obj[fk]
				switch fk {
				case "secret":
					if name, ok := fv.(string); !ok || !secretNamePattern.MatchString(name) {
						bad(sp+"/secret", msg.New(secretsNameInvalid))
					}
				case "unresolved":
					if _, ok := fv.(bool); !ok {
						bad(sp+"/unresolved", msg.New(secretsUnresolvedNotBoolean))
					}
				default:
					bad(sp+"/"+escapeJSONPointer(fk), msg.New(addonsStoredReferenceFieldUnknown))
				}
			}
			if _, hasSecret := obj["secret"]; !hasSecret {
				bad(sp+"/secret", msg.New(addonsStoredReferenceNeedsSecret))
			}
		}
		validateAddonPortShapes(d, i, bad)
		for _, dir := range []struct {
			name   string
			grants map[string]string
		}{{"publish", a.BusGrants.Publish}, {"subscribe", a.BusGrants.Subscribe}} {
			for _, topic := range slices.Sorted(maps.Keys(dir.grants)) {
				state := dir.grants[topic]
				if state != "granted" && state != "denied" {
					bad(p+"/busGrants/"+dir.name+"/"+escapeJSONPointer(topic), msg.New(addonsBusGrantInvalid))
				}
			}
		}
	}
	validateAddonPortConflicts(d, bad)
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
		out = append(out, fieldError(fmt.Sprintf("/addons/%d/id", i), msg.New(addonsPinnedManifestBroken).With(map[string]any{"addon": a.ID})))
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
	certs := make(map[string]bool, len(d.PKI.Certificates)+len(d.PKI.CAs))
	for _, c := range d.PKI.Certificates {
		certs[c.ID] = true
	}
	cas := make(map[string]bool, len(d.PKI.CAs))
	for _, ca := range d.PKI.CAs { // a trust reference may name one
		certs[ca.ID], cas[ca.ID] = true, true
	}
	var out []FieldError
	keep := func(fe FieldError) {
		if len(out) < 100 {
			out = append(out, fe)
		}
	}
	bad := func(path string, m *msg.Error) { keep(fieldError(path, m)) }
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
				bad(p+"/id", msg.New(addonsNotInCatalog).With(map[string]any{"addon": a.ID}))
				continue
			}
			// Validate settings and materialize defaults.
			validate := addon.ValidateSettings
			if !a.Enabled {
				validate = addon.ValidateDisabledSettings
			}
			materialized, sErrs := validate(m, a.Settings, zones, certs)
			for _, fe := range sErrs {
				keep(FieldError{Path: p + "/settings" + fe.Path, Message: fe.Message, Key: fe.Key, Params: fe.Params})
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
					bad(ip+"/name", msg.New(addonsInterfaceUndeclared).With(map[string]any{"interface": ifc.Name, "addon": m.ID}))
					continue
				}
				bound[ifc.Name] = ifc.Zone
			}
			if a.Enabled {
				for _, spec := range m.Interfaces {
					if spec.ZoneRequired && bound[spec.Name] == "" {
						bad(p+"/interfaces", msg.New(addonsInterfaceNeedsZone).With(map[string]any{"interface": spec.Name}))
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
							bad(path, msg.New(addonsPublishTopicNotRequested).With(params))
						} else {
							bad(path, msg.New(addonsSubscribeTopicNotRequested).With(params))
						}
					}
				}
			}
			validateAddonPortsAgainstManifest(m, a, p, bad)
		}
		// A CA a trust reference names, in any add-on: so a batch cannot delete one an add-on uses.
		if ok && a.installed() && !cat.PinUnavailable(a.ID) {
			addonDeclaredCertificateRefs(m.Properties, a.Settings, p+"/settings", func(path, id string) {
				if caIDPattern.MatchString(id) && !cas[id] {
					bad(path, msg.New(objectCertificateUnknown))
				}
			})
		}
	}
	for _, fe := range validateAddonsWebUISeparation(cat, d, managementHosts) {
		keep(fe)
	}
	return out
}

// addonDeclaredCertificateRefs calls fn with each ID a certificate-reference setting of props holds in values, and its
// JSON Pointer under base: at the top level and in settings lists' rows, at any depth.
func addonDeclaredCertificateRefs(props []addon.Property, values map[string]any, base string, fn func(path, id string)) {
	for _, prop := range props {
		at := base + "/" + escapeJSONPointer(prop.Name)
		switch prop.Type {
		case "certificate-reference":
			if id, ok := values[prop.Name].(string); ok && id != "" {
				fn(at, id)
			}
		case "object-list":
			rows, _ := values[prop.Name].([]any)
			for i, r := range rows {
				if row, ok := r.(map[string]any); ok {
					addonDeclaredCertificateRefs(prop.Items, row, fmt.Sprintf("%s/%d", at, i), fn)
				}
			}
		}
	}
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
					out = append(out, fieldError(fmt.Sprintf("/addons/%d/settings/%s", i, escapeJSONPointer(propName)), msg.New(addonsWebUiHostnameIsManagement)))
				}
			}
		}
	}
	return out
}

// addonSettingObject is an object in an add-on's settings, parent[name]: a top-level setting's value, or an item's
// in a settings list's row at any depth. Every object there is a secret reference. property is the top-level setting
// that holds it, and path its JSON Pointer under the settings.
type addonSettingObject struct {
	property, path string
	parent         map[string]any
	name           string
	// ref is the secret reference it holds, for addonSettingSecrets.
	ref *secretReference
}

// addonSettingObjects are the objects in settings, in a stable order.
func addonSettingObjects(settings map[string]any) []addonSettingObject {
	var out []addonSettingObject
	var walk func(property, base string, values map[string]any)
	walk = func(property, base string, values map[string]any) {
		for _, k := range slices.Sorted(maps.Keys(values)) {
			p := base + "/" + escapeJSONPointer(k)
			prop := cmp.Or(property, k)
			switch v := values[k].(type) {
			case map[string]any:
				out = append(out, addonSettingObject{property: prop, path: p, parent: values, name: k})
			case []any:
				for i, item := range v {
					if row, ok := item.(map[string]any); ok {
						walk(prop, p+"/"+strconv.Itoa(i), row)
					}
				}
			}
		}
	}
	walk("", "", settings)
	return out
}

// addonSettingSecrets are the secret references in settings, at the top level or in settings lists' rows.
func addonSettingSecrets(settings map[string]any) []addonSettingObject {
	var out []addonSettingObject
	for _, o := range addonSettingObjects(settings) {
		if ref, ok := addonSecretRef(o.parent[o.name]); ok {
			o.ref = ref
			out = append(out, o)
		}
	}
	return out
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
		for _, cidr := range seg.Addressing.IPv4.Addresses { // the web interface listens on these only
			if pfx, err := netip.ParsePrefix(cidr); err == nil && pfx.Addr() == candAddr {
				return true
			}
		}
	}
	return false
}
