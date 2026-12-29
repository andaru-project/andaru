package addon

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of add-on settings.
const (
	settingsCertificateUnknown          msg.Key = "addon.settings.certificateUnknown"
	settingsDuplicateEnumSelection      msg.Key = "addon.settings.duplicateEnumSelection"
	settingsDuplicateItem               msg.Key = "addon.settings.duplicateItem"
	settingsDuplicateRowKey             msg.Key = "addon.settings.duplicateRowKey"
	settingsEnumOptionUnknown           msg.Key = "addon.settings.enumOptionUnknown"
	settingsExpectedBoolean             msg.Key = "addon.settings.expectedBoolean"
	settingsExpectedCertificate         msg.Key = "addon.settings.expectedCertificate"
	settingsExpectedEnumArray           msg.Key = "addon.settings.expectedEnumArray"
	settingsExpectedInteger             msg.Key = "addon.settings.expectedInteger"
	settingsExpectedObject              msg.Key = "addon.settings.expectedObject"
	settingsExpectedObjectArray         msg.Key = "addon.settings.expectedObjectArray"
	settingsExpectedRowKey              msg.Key = "addon.settings.expectedRowKey"
	settingsExpectedSecretReference     msg.Key = "addon.settings.expectedSecretReference"
	settingsExpectedTrustCertificate    msg.Key = "addon.settings.expectedTrustCertificate"
	settingsExpectedString              msg.Key = "addon.settings.expectedString"
	settingsExpectedStringArray         msg.Key = "addon.settings.expectedStringArray"
	settingsExpectedZone                msg.Key = "addon.settings.expectedZone"
	settingsItemContainsSeparator       msg.Key = "addon.settings.itemContainsSeparator"
	settingsItemsAboveMax               msg.Key = "addon.settings.itemsAboveMax"
	settingsItemsBelowMin               msg.Key = "addon.settings.itemsBelowMin"
	settingsLengthAboveMax              msg.Key = "addon.settings.lengthAboveMax"
	settingsLengthBelowMin              msg.Key = "addon.settings.lengthBelowMin"
	settingsNewline                     msg.Key = "addon.settings.newline"
	settingsNulByte                     msg.Key = "addon.settings.nulByte"
	settingsNullSetting                 msg.Key = "addon.settings.nullSetting"
	settingsNullValue                   msg.Key = "addon.settings.nullValue"
	settingsOptionsAboveMax             msg.Key = "addon.settings.optionsAboveMax"
	settingsOptionsBelowMin             msg.Key = "addon.settings.optionsBelowMin"
	settingsPatternMismatch             msg.Key = "addon.settings.patternMismatch"
	settingsReferenceNotAllowed         msg.Key = "addon.settings.referenceNotAllowed"
	settingsReferenceUnknown            msg.Key = "addon.settings.referenceUnknown"
	settingsRequired                    msg.Key = "addon.settings.required"
	settingsRowKeyEmpty                 msg.Key = "addon.settings.rowKeyEmpty"
	settingsSecretNameInvalid           msg.Key = "addon.settings.secretNameInvalid"
	settingsSecretReferenceFieldUnknown msg.Key = "addon.settings.secretReferenceFieldUnknown"
	settingsTrustCertificateNotRoot     msg.Key = "addon.settings.trustCertificateNotRoot"
	settingsUnknownSetting              msg.Key = "addon.settings.unknownSetting"
	settingsUnresolvedNotBoolean        msg.Key = "addon.settings.unresolvedNotBoolean"
	settingsValueAboveMax               msg.Key = "addon.settings.valueAboveMax"
	settingsValueBelowMin               msg.Key = "addon.settings.valueBelowMin"
	settingsZoneUnknown                 msg.Key = "addon.settings.zoneUnknown"
)

// ValidateSettings validates raw add-on settings against m.Properties, rejects unknown keys and explicit null
// values, materializes declared defaults onto the returned map, preserves explicit false/0/"", and checks
// zone references against validZones and certificate references against validCerts (each when non-nil): an ID it
// holds is known, and true when a trust reference may name it (a CA, or a self-signed certificate). It does the
// same in each row of an object-list, drops properties whose visibleWhen does not hold without validating them, and
// once everything else checks out, checks each reference against the rows of its list.
func ValidateSettings(m *Manifest, raw map[string]any, validZones, validCerts map[string]bool) (map[string]any, []FieldError) {
	return validateSettings(m, raw, validZones, validCerts, true)
}

// ValidateDisabledSettings validates the settings of a disabled add-on as ValidateSettings does, except that a required
// setting may still be missing: an add-on is installed disabled, then configured, and enabled once it is complete.
func ValidateDisabledSettings(m *Manifest, raw map[string]any, validZones, validCerts map[string]bool) (map[string]any, []FieldError) {
	return validateSettings(m, raw, validZones, validCerts, false)
}

func validateSettings(m *Manifest, raw map[string]any, validZones, validCerts map[string]bool, complete bool) (map[string]any, []FieldError) {
	out, errs := validateObject(m.Properties, raw, "", validZones, validCerts, complete)
	if len(errs) == 0 {
		errs = checkReferences(m.Properties, out, "", m.Properties, out)
	}
	return out, errs
}

// validateObject validates raw, the settings or one row of a list, against props; base is its JSON Pointer. A required
// property may be missing unless complete.
func validateObject(props []Property, raw map[string]any, base string, validZones, validCerts map[string]bool, complete bool) (map[string]any, []FieldError) {
	var errs []FieldError
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		if !slices.ContainsFunc(props, func(p Property) bool { return p.Name == k }) {
			errs = append(errs, fieldError(base+"/"+escapePointer(k), msg.New(settingsUnknownSetting).With(map[string]any{"setting": k})))
		}
	}
	out := make(map[string]any, len(props))
	for i := range props {
		prop := &props[i]
		p := base + "/" + escapePointer(prop.Name)
		if !visible(prop, props, raw) {
			continue // hidden: dropped, neither required nor validated
		}
		val, present := raw[prop.Name]
		if present {
			if val == nil {
				errs = append(errs, fieldError(p, msg.New(settingsNullSetting)))
				continue
			}
		} else if prop.Default != nil {
			val = CloneValue(prop.Default)
		} else {
			if prop.Required && complete {
				errs = append(errs, fieldError(p, msg.New(settingsRequired)))
			}
			continue
		}
		var verrs []FieldError
		if prop.Type == TypeObjectList {
			val, verrs = validateRows(prop, val, p, validZones, validCerts, complete)
		} else {
			verrs = validateValue(prop, val, p, validZones, validCerts)
		}
		if len(verrs) > 0 {
			errs = append(errs, verrs...)
			continue
		}
		out[prop.Name] = val
	}
	return out, errs
}

// visible reports whether every visibleWhen condition of prop holds against its siblings' values in raw, or their
// defaults.
func visible(prop *Property, siblings []Property, raw map[string]any) bool {
	if prop.VisibleWhen == nil {
		return true
	}
	for _, c := range prop.VisibleWhen.All {
		k := slices.IndexFunc(siblings, func(s Property) bool { return s.Name == c.Property })
		if k < 0 {
			return false
		}
		v, ok := raw[c.Property]
		if !ok || v == nil {
			v = siblings[k].Default
		}
		if v == nil && siblings[k].Type == TypeBoolean {
			v = false // an unset boolean shows unchecked
		}
		if !conditionHolds(v, c.In) {
			return false
		}
	}
	return true
}

// conditionHolds reports whether v, a boolean or an enum's selection, has one of the values in.
func conditionHolds(v any, in []string) bool {
	if b, ok := v.(bool); ok {
		return slices.Contains(in, strconv.FormatBool(b))
	}
	items, _ := toStringSlice(v)
	return slices.ContainsFunc(items, func(s string) bool { return slices.Contains(in, s) })
}

// validateRows validates an object-list's rows and returns them with their defaults; keys must be unique.
func validateRows(prop *Property, val any, p string, validZones, validCerts map[string]bool, complete bool) ([]any, []FieldError) {
	items, ok := val.([]any)
	if !ok {
		return nil, []FieldError{fieldError(p, msg.New(settingsExpectedObjectArray))}
	}
	var errs []FieldError
	if prop.MinItems != nil && len(items) < *prop.MinItems {
		errs = append(errs, fieldError(p, msg.New(settingsItemsBelowMin).With(map[string]any{"count": *prop.MinItems})))
	}
	if prop.MaxItems != nil && len(items) > *prop.MaxItems {
		errs = append(errs, fieldError(p, msg.New(settingsItemsAboveMax).With(map[string]any{"count": *prop.MaxItems})))
	}
	out := make([]any, 0, len(items))
	keys := map[string]int{}
	for i, item := range items {
		ip := fmt.Sprintf("%s/%d", p, i)
		row, ok := item.(map[string]any)
		if !ok {
			errs = append(errs, fieldError(ip, msg.New(settingsExpectedObject)))
			continue
		}
		r, rerrs := validateObject(prop.Items, row, ip, validZones, validCerts, complete)
		errs = append(errs, rerrs...)
		if k, ok := r[prop.Key].(string); ok {
			if k == "" {
				errs = append(errs, fieldError(ip+"/"+escapePointer(prop.Key), msg.New(settingsRowKeyEmpty)))
			} else if j, dup := keys[k]; dup {
				errs = append(errs, fieldError(ip+"/"+escapePointer(prop.Key), msg.New(settingsDuplicateRowKey).With(map[string]any{"key": k, "row": j})))
			}
			keys[k] = i
		}
		out = append(out, r)
	}
	return out, errs
}

// checkReferences checks each reference in obj (validated values of props, at base) against the rows of its list in
// top, the validated settings.
func checkReferences(props []Property, obj map[string]any, base string, topProps []Property, top map[string]any) []FieldError {
	var errs []FieldError
	for i := range props {
		prop := &props[i]
		v, ok := obj[prop.Name]
		if !ok {
			continue
		}
		p := base + "/" + escapePointer(prop.Name)
		switch prop.Type {
		case TypeObjectList:
			for j, row := range v.([]any) {
				errs = append(errs, checkReferences(prop.Items, row.(map[string]any), fmt.Sprintf("%s/%d", p, j), topProps, top)...)
			}
		case TypeReference:
			key := v.(string)
			name := strings.TrimPrefix(prop.List, "/")
			list := topProps[slices.IndexFunc(topProps, func(t Property) bool { return t.Name == name })]
			rows, _ := top[name].([]any)
			k := slices.IndexFunc(rows, func(r any) bool { return r.(map[string]any)[list.Key] == key })
			if k < 0 {
				errs = append(errs, fieldError(p, msg.New(settingsReferenceUnknown).With(map[string]any{"key": key, "list": prop.List})))
			} else if prop.Where != nil && !conditionHolds(rows[k].(map[string]any)[prop.Where.Property], prop.Where.In) {
				errs = append(errs, fieldError(p, msg.New(settingsReferenceNotAllowed).With(map[string]any{"key": key, "list": prop.List, "property": prop.Where.Property, "values": strings.Join(prop.Where.In, ", ")})))
			}
		}
	}
	return errs
}

// Deprecation is a setting that uses a deprecated property or enum option, at its JSON Pointer.
type Deprecation struct {
	Path string `json:"path"`
	Deprecated
}

// Deprecations lists the settings that use a deprecated property or enum option, in rows too.
func Deprecations(m *Manifest, settings map[string]any) []Deprecation {
	return deprecations(m.Properties, settings, "")
}

func deprecations(props []Property, obj map[string]any, base string) []Deprecation {
	var out []Deprecation
	for i := range props {
		prop := &props[i]
		v, ok := obj[prop.Name]
		if !ok {
			continue
		}
		p := base + "/" + escapePointer(prop.Name)
		if prop.Deprecated != nil {
			out = append(out, Deprecation{Path: p, Deprecated: *prop.Deprecated})
		}
		switch prop.Type {
		case TypeEnum:
			items, _ := toStringSlice(v)
			for j, item := range items {
				if k := slices.IndexFunc(prop.Options, func(o EnumOption) bool { return o.Value == item }); k >= 0 && prop.Options[k].Deprecated != nil {
					out = append(out, Deprecation{Path: fmt.Sprintf("%s/%d", p, j), Deprecated: *prop.Options[k].Deprecated})
				}
			}
		case TypeObjectList:
			rows, _ := v.([]any)
			for j, r := range rows {
				if row, ok := r.(map[string]any); ok {
					out = append(out, deprecations(prop.Items, row, fmt.Sprintf("%s/%d", p, j))...)
				}
			}
		}
	}
	return out
}

// CloneValue is a deep copy of a settings value: its objects and lists, at any depth, are new.
func CloneValue(v any) any {
	switch x := v.(type) {
	case []any:
		cp := make([]any, len(x))
		for i, item := range x {
			cp[i] = CloneValue(item)
		}
		return cp
	case map[string]any:
		cp := make(map[string]any, len(x))
		for k, val := range x {
			cp[k] = CloneValue(val)
		}
		return cp
	default:
		return v
	}
}

func validateValue(prop *Property, val any, p string, validZones, validCerts map[string]bool) []FieldError {
	if val == nil {
		return []FieldError{fieldError(p, msg.New(settingsNullValue))}
	}
	switch prop.Type {
	case TypeReference:
		if s, ok := val.(string); !ok || s == "" {
			return []FieldError{fieldError(p, msg.New(settingsExpectedRowKey))}
		}
	case TypeString, TypeText:
		s, ok := val.(string)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedString))}
		}
		if strings.ContainsRune(s, 0) {
			return []FieldError{fieldError(p, msg.New(settingsNulByte))}
		}
		if prop.Type == TypeString && strings.ContainsAny(s, "\r\n") {
			return []FieldError{fieldError(p, msg.New(settingsNewline))}
		}
		n := utf8.RuneCountInString(s)
		if prop.MinLength != nil && n < *prop.MinLength {
			return []FieldError{fieldError(p, msg.New(settingsLengthBelowMin).With(map[string]any{"min": *prop.MinLength}))}
		}
		if prop.MaxLength != nil && n > *prop.MaxLength {
			return []FieldError{fieldError(p, msg.New(settingsLengthAboveMax).With(map[string]any{"max": *prop.MaxLength}))}
		}
		if e := validateFormat(prop.Format, s); e != nil {
			return []FieldError{fieldError(p, e)}
		}
		if prop.Pattern != "" {
			if re, err := regexp.Compile(prop.Pattern); err == nil && !re.MatchString(s) {
				return []FieldError{fieldError(p, msg.New(settingsPatternMismatch))}
			}
		}
	case TypeStringList:
		items, ok := toStringSlice(val)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedStringArray))}
		}
		var errs []FieldError
		if prop.MinItems != nil && len(items) < *prop.MinItems {
			errs = append(errs, fieldError(p, msg.New(settingsItemsBelowMin).With(map[string]any{"count": *prop.MinItems})))
		}
		if prop.MaxItems != nil && len(items) > *prop.MaxItems {
			errs = append(errs, fieldError(p, msg.New(settingsItemsAboveMax).With(map[string]any{"count": *prop.MaxItems})))
		}
		seen := map[string]bool{}
		sep := ""
		if prop.Binding != nil && prop.Binding.Encoding != nil && prop.Binding.Encoding.Mode == EncodeJoin {
			sep = prop.Binding.Encoding.Separator
		}
		for i, item := range items {
			ip := fmt.Sprintf("%s/%d", p, i)
			if strings.ContainsRune(item, 0) {
				errs = append(errs, fieldError(ip, msg.New(settingsNulByte)))
			}
			if strings.ContainsAny(item, "\r\n") {
				errs = append(errs, fieldError(ip, msg.New(settingsNewline)))
			}
			if seen[item] {
				errs = append(errs, fieldError(ip, msg.New(settingsDuplicateItem)))
			}
			seen[item] = true
			if e := validateFormat(prop.ItemFormat, item); e != nil {
				errs = append(errs, fieldError(ip, e))
			}
			if sep != "" && strings.Contains(item, sep) {
				errs = append(errs, fieldError(ip, msg.New(settingsItemContainsSeparator).With(map[string]any{"separator": sep})))
			}
		}
		return errs
	case TypeBoolean:
		if _, ok := val.(bool); !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedBoolean))}
		}
	case TypeInteger:
		iv, ok := toExactInt64(val)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedInteger))}
		}
		f := float64(iv)
		if prop.Minimum != nil && f < *prop.Minimum {
			return []FieldError{fieldError(p, msg.New(settingsValueBelowMin).With(map[string]any{"min": *prop.Minimum}))}
		}
		if prop.Maximum != nil && f > *prop.Maximum {
			return []FieldError{fieldError(p, msg.New(settingsValueAboveMax).With(map[string]any{"max": *prop.Maximum}))}
		}
	case TypeEnum:
		items, ok := toStringSlice(val)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedEnumArray))}
		}
		var errs []FieldError
		if prop.MinItems != nil && len(items) < *prop.MinItems {
			errs = append(errs, fieldError(p, msg.New(settingsOptionsBelowMin).With(map[string]any{"count": *prop.MinItems})))
		}
		if prop.MaxItems != nil && len(items) > *prop.MaxItems {
			errs = append(errs, fieldError(p, msg.New(settingsOptionsAboveMax).With(map[string]any{"count": *prop.MaxItems})))
		}
		seen := map[string]bool{}
		for i, item := range items {
			ip := fmt.Sprintf("%s/%d", p, i)
			if !slices.ContainsFunc(prop.Options, func(o EnumOption) bool { return o.Value == item }) {
				errs = append(errs, fieldError(ip, msg.New(settingsEnumOptionUnknown).With(map[string]any{"option": item})))
			} else if seen[item] {
				errs = append(errs, fieldError(ip, msg.New(settingsDuplicateEnumSelection)))
			}
			seen[item] = true
		}
		return errs
	case TypeSecretReference:
		m, ok := val.(map[string]any)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedSecretReference))}
		}
		for k := range m {
			if k != "secret" && k != "unresolved" {
				return []FieldError{fieldError(p+"/"+escapePointer(k), msg.New(settingsSecretReferenceFieldUnknown).With(map[string]any{"field": k}))}
			}
		}
		name, ok := m["secret"].(string)
		if !ok || !secretNamePattern.MatchString(name) {
			return []FieldError{fieldError(p+"/secret", msg.New(settingsSecretNameInvalid))}
		}
		if u, exists := m["unresolved"]; exists {
			if _, ok := u.(bool); !ok {
				return []FieldError{fieldError(p+"/unresolved", msg.New(settingsUnresolvedNotBoolean))}
			}
		}
	case TypeZoneReference:
		id, ok := val.(string)
		if !ok || id == "" {
			return []FieldError{fieldError(p, msg.New(settingsExpectedZone))}
		}
		if validZones != nil && !validZones[id] {
			return []FieldError{fieldError(p, msg.New(settingsZoneUnknown).With(map[string]any{"zone": id}))}
		}
	case TypeCertificateReference:
		id, ok := val.(string)
		// Only trusted, a reference may name a CA too: its key is not placed.
		trust := prop.Format == FormatTrust
		if !ok || !CertificateIDPattern.MatchString(id) && !(trust && CAIDPattern.MatchString(id)) {
			if trust {
				return []FieldError{fieldError(p, msg.New(settingsExpectedTrustCertificate))}
			}
			return []FieldError{fieldError(p, msg.New(settingsExpectedCertificate))}
		}
		if validCerts != nil {
			trustable, known := validCerts[id]
			if !known {
				return []FieldError{fieldError(p, msg.New(settingsCertificateUnknown).With(map[string]any{"certificate": id}))}
			}
			// A chain that does not end at its root gives a TLS client none to stop at: it trusts the issuing CA instead.
			if trust && !trustable {
				return []FieldError{fieldError(p, msg.New(settingsTrustCertificateNotRoot))}
			}
		}
	}
	return nil
}

// CertificateIDPattern and CAIDPattern are the IDs of a certificate and of a CA.
var (
	CertificateIDPattern = regexp.MustCompile(`^crt_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	CAIDPattern          = regexp.MustCompile(`^ca_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// ToStringSlice converts []string or []any of strings into a []string.
func ToStringSlice(v any) ([]string, bool) { return toStringSlice(v) }

func toStringSlice(v any) ([]string, bool) {
	switch x := v.(type) {
	case []string:
		return x, true
	case []any:
		out := make([]string, len(x))
		for i, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out[i] = s
		}
		return out, true
	default:
		return nil, false
	}
}

const maxSafeJSONInt = 1<<53 - 1

// ToExactInt64 converts int, int64, json.Number, or an exact integer float64 into int64.
func ToExactInt64(v any) (int64, bool) { return toExactInt64(v) }

func toExactInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := strconv.ParseInt(x.String(), 10, 64)
		return n, err == nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < -maxSafeJSONInt || x > maxSafeJSONInt {
			return 0, false
		}
		return int64(x), true
	default:
		return 0, false
	}
}

// WalkCertificateRefs calls fn with each ID a certificate-reference setting holds in settings, its JSON Pointer and
// whether the setting only trusts it: at the top level and in settings lists' rows, at any depth.
func (m *Manifest) WalkCertificateRefs(settings map[string]any, fn func(path, id string, trust bool)) {
	var walk func(props []Property, values map[string]any, base string)
	walk = func(props []Property, values map[string]any, base string) {
		for _, prop := range props {
			at := base + "/" + escapePointer(prop.Name)
			switch prop.Type {
			case TypeCertificateReference:
				if id, ok := values[prop.Name].(string); ok && id != "" {
					fn(at, id, prop.Format == FormatTrust)
				}
			case TypeObjectList:
				rows, _ := values[prop.Name].([]any)
				for i, r := range rows {
					if row, ok := r.(map[string]any); ok {
						walk(prop.Items, row, fmt.Sprintf("%s/%d", at, i))
					}
				}
			}
		}
	}
	walk(m.Properties, settings, "")
}

// CertificateRefs are the certificates and CAs settings name, at the top level or in a settings list's rows, each
// with whether a reference to it places its private key: false when only trust references name it.
func (m *Manifest) CertificateRefs(settings map[string]any) map[string]bool {
	out := map[string]bool{}
	m.WalkCertificateRefs(settings, func(_, id string, trust bool) { out[id] = out[id] || !trust })
	return out
}
