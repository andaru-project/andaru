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
	settingsUnknownSetting              msg.Key = "addon.settings.unknownSetting"
	settingsUnresolvedNotBoolean        msg.Key = "addon.settings.unresolvedNotBoolean"
	settingsValueAboveMax               msg.Key = "addon.settings.valueAboveMax"
	settingsValueBelowMin               msg.Key = "addon.settings.valueBelowMin"
	settingsZoneUnknown                 msg.Key = "addon.settings.zoneUnknown"
)

// ValidateSettings validates raw add-on settings against m.Properties, rejects unknown keys and explicit null
// values, materializes declared defaults onto the returned map, preserves explicit false/0/"", and checks
// zone references against validZones and certificate references against validCerts (each when non-nil). It does the
// same in each row of an object-list, drops properties whose visibleWhen does not hold without validating them, and
// once everything else checks out, checks each reference against the rows of its list.
func ValidateSettings(m *Manifest, raw map[string]any, validZones, validCerts map[string]bool) (map[string]any, []FieldError) {
	out, errs := validateObject(m.Properties, raw, "", validZones, validCerts)
	if len(errs) == 0 {
		errs = checkReferences(m.Properties, out, "", m.Properties, out)
	}
	return out, errs
}

// validateObject validates raw, the settings or one row of a list, against props; base is its JSON Pointer.
func validateObject(props []Property, raw map[string]any, base string, validZones, validCerts map[string]bool) (map[string]any, []FieldError) {
	var errs []FieldError
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		if !slices.ContainsFunc(props, func(p Property) bool { return p.Name == k }) {
			errs = append(errs, fieldError(base+"/"+escapePointer(k), msg.New(settingsUnknownSetting, fmt.Sprintf("unknown setting %q", k)).With(map[string]any{"setting": k})))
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
				errs = append(errs, fieldError(p, msg.New(settingsNullSetting, "null setting values are not allowed; omit the key to unset")))
				continue
			}
		} else if prop.Default != nil {
			val = cloneDefault(prop.Default)
		} else {
			if prop.Required {
				errs = append(errs, fieldError(p, msg.New(settingsRequired, "required setting is missing")))
			}
			continue
		}
		var verrs []FieldError
		if prop.Type == "object-list" {
			val, verrs = validateRows(prop, val, p, validZones, validCerts)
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
		if v == nil && siblings[k].Type == "boolean" {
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
func validateRows(prop *Property, val any, p string, validZones, validCerts map[string]bool) ([]any, []FieldError) {
	items, ok := val.([]any)
	if !ok {
		return nil, []FieldError{fieldError(p, msg.New(settingsExpectedObjectArray, "expected array of objects"))}
	}
	var errs []FieldError
	if prop.MinItems != nil && len(items) < *prop.MinItems {
		errs = append(errs, fieldError(p, msg.New(settingsItemsBelowMin, fmt.Sprintf("must contain at least %d items", *prop.MinItems)).With(map[string]any{"count": *prop.MinItems})))
	}
	if prop.MaxItems != nil && len(items) > *prop.MaxItems {
		errs = append(errs, fieldError(p, msg.New(settingsItemsAboveMax, fmt.Sprintf("must contain at most %d items", *prop.MaxItems)).With(map[string]any{"count": *prop.MaxItems})))
	}
	out := make([]any, 0, len(items))
	keys := map[string]int{}
	for i, item := range items {
		ip := fmt.Sprintf("%s/%d", p, i)
		row, ok := item.(map[string]any)
		if !ok {
			errs = append(errs, fieldError(ip, msg.New(settingsExpectedObject, "expected object")))
			continue
		}
		r, rerrs := validateObject(prop.Items, row, ip, validZones, validCerts)
		errs = append(errs, rerrs...)
		if k, ok := r[prop.Key].(string); ok {
			if k == "" {
				errs = append(errs, fieldError(ip+"/"+escapePointer(prop.Key), msg.New(settingsRowKeyEmpty, "key must not be empty")))
			} else if j, dup := keys[k]; dup {
				errs = append(errs, fieldError(ip+"/"+escapePointer(prop.Key), msg.New(settingsDuplicateRowKey, fmt.Sprintf("duplicate key %q, also in row %d", k, j)).With(map[string]any{"key": k, "row": j})))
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
		case "object-list":
			for j, row := range v.([]any) {
				errs = append(errs, checkReferences(prop.Items, row.(map[string]any), fmt.Sprintf("%s/%d", p, j), topProps, top)...)
			}
		case "reference":
			key := v.(string)
			name := strings.TrimPrefix(prop.List, "/")
			list := topProps[slices.IndexFunc(topProps, func(t Property) bool { return t.Name == name })]
			rows, _ := top[name].([]any)
			k := slices.IndexFunc(rows, func(r any) bool { return r.(map[string]any)[list.Key] == key })
			if k < 0 {
				errs = append(errs, fieldError(p, msg.New(settingsReferenceUnknown, fmt.Sprintf("unknown %q in %s", key, prop.List)).With(map[string]any{"key": key, "list": prop.List})))
			} else if prop.Where != nil && !conditionHolds(rows[k].(map[string]any)[prop.Where.Property], prop.Where.In) {
				errs = append(errs, fieldError(p, msg.New(settingsReferenceNotAllowed, fmt.Sprintf("%q in %s is not one of the rows this setting may name (%s: %s)", key, prop.List, prop.Where.Property, strings.Join(prop.Where.In, ", "))).With(map[string]any{"key": key, "list": prop.List, "property": prop.Where.Property, "values": strings.Join(prop.Where.In, ", ")})))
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
		case "enum":
			items, _ := toStringSlice(v)
			for j, item := range items {
				if k := slices.IndexFunc(prop.Options, func(o EnumOption) bool { return o.Value == item }); k >= 0 && prop.Options[k].Deprecated != nil {
					out = append(out, Deprecation{Path: fmt.Sprintf("%s/%d", p, j), Deprecated: *prop.Options[k].Deprecated})
				}
			}
		case "object-list":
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

func cloneDefault(v any) any {
	switch x := v.(type) {
	case []any:
		cp := make([]any, len(x))
		for i, item := range x {
			cp[i] = cloneDefault(item)
		}
		return cp
	case map[string]any:
		cp := make(map[string]any, len(x))
		for k, val := range x {
			cp[k] = cloneDefault(val)
		}
		return cp
	default:
		return v
	}
}

func validateValue(prop *Property, val any, p string, validZones, validCerts map[string]bool) []FieldError {
	if val == nil {
		return []FieldError{fieldError(p, msg.New(settingsNullValue, "null values are not allowed"))}
	}
	switch prop.Type {
	case "reference":
		if s, ok := val.(string); !ok || s == "" {
			return []FieldError{fieldError(p, msg.New(settingsExpectedRowKey, "expected the key of a row"))}
		}
	case "string", "text":
		s, ok := val.(string)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedString, "expected string"))}
		}
		if strings.ContainsRune(s, 0) {
			return []FieldError{fieldError(p, msg.New(settingsNulByte, "NUL bytes are not allowed"))}
		}
		if prop.Type == "string" && strings.ContainsAny(s, "\r\n") {
			return []FieldError{fieldError(p, msg.New(settingsNewline, "newlines are not allowed in add-on settings"))}
		}
		n := utf8.RuneCountInString(s)
		if prop.MinLength != nil && n < *prop.MinLength {
			return []FieldError{fieldError(p, msg.New(settingsLengthBelowMin, fmt.Sprintf("length must be at least %d", *prop.MinLength)).With(map[string]any{"min": *prop.MinLength}))}
		}
		if prop.MaxLength != nil && n > *prop.MaxLength {
			return []FieldError{fieldError(p, msg.New(settingsLengthAboveMax, fmt.Sprintf("length must be at most %d", *prop.MaxLength)).With(map[string]any{"max": *prop.MaxLength}))}
		}
		if e := validateFormat(prop.Format, s); e != nil {
			return []FieldError{fieldError(p, e)}
		}
		if prop.Pattern != "" {
			if re, err := regexp.Compile(prop.Pattern); err == nil && !re.MatchString(s) {
				return []FieldError{fieldError(p, msg.New(settingsPatternMismatch, "value does not match required pattern"))}
			}
		}
	case "string-list":
		items, ok := toStringSlice(val)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedStringArray, "expected array of strings"))}
		}
		var errs []FieldError
		if prop.MinItems != nil && len(items) < *prop.MinItems {
			errs = append(errs, fieldError(p, msg.New(settingsItemsBelowMin, fmt.Sprintf("must contain at least %d items", *prop.MinItems)).With(map[string]any{"count": *prop.MinItems})))
		}
		if prop.MaxItems != nil && len(items) > *prop.MaxItems {
			errs = append(errs, fieldError(p, msg.New(settingsItemsAboveMax, fmt.Sprintf("must contain at most %d items", *prop.MaxItems)).With(map[string]any{"count": *prop.MaxItems})))
		}
		seen := map[string]bool{}
		sep := ""
		if prop.Binding != nil && prop.Binding.Encoding != nil && prop.Binding.Encoding.Mode == "join" {
			sep = prop.Binding.Encoding.Separator
		}
		for i, item := range items {
			ip := fmt.Sprintf("%s/%d", p, i)
			if strings.ContainsRune(item, 0) {
				errs = append(errs, fieldError(ip, msg.New(settingsNulByte, "NUL bytes are not allowed")))
			}
			if strings.ContainsAny(item, "\r\n") {
				errs = append(errs, fieldError(ip, msg.New(settingsNewline, "newlines are not allowed in add-on settings")))
			}
			if seen[item] {
				errs = append(errs, fieldError(ip, msg.New(settingsDuplicateItem, "duplicate item")))
			}
			seen[item] = true
			if e := validateFormat(prop.ItemFormat, item); e != nil {
				errs = append(errs, fieldError(ip, e))
			}
			if sep != "" && strings.Contains(item, sep) {
				errs = append(errs, fieldError(ip, msg.New(settingsItemContainsSeparator, fmt.Sprintf("item must not contain separator %q", sep)).With(map[string]any{"separator": sep})))
			}
		}
		return errs
	case "boolean":
		if _, ok := val.(bool); !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedBoolean, "expected boolean"))}
		}
	case "integer":
		iv, ok := toExactInt64(val)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedInteger, "expected integer"))}
		}
		f := float64(iv)
		if prop.Minimum != nil && f < *prop.Minimum {
			return []FieldError{fieldError(p, msg.New(settingsValueBelowMin, fmt.Sprintf("value must be >= %v", *prop.Minimum)).With(map[string]any{"min": *prop.Minimum}))}
		}
		if prop.Maximum != nil && f > *prop.Maximum {
			return []FieldError{fieldError(p, msg.New(settingsValueAboveMax, fmt.Sprintf("value must be <= %v", *prop.Maximum)).With(map[string]any{"max": *prop.Maximum}))}
		}
	case "enum":
		items, ok := toStringSlice(val)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedEnumArray, "enum setting must be an array of option strings"))}
		}
		var errs []FieldError
		if prop.MinItems != nil && len(items) < *prop.MinItems {
			errs = append(errs, fieldError(p, msg.New(settingsOptionsBelowMin, fmt.Sprintf("must select at least %d option(s)", *prop.MinItems)).With(map[string]any{"count": *prop.MinItems})))
		}
		if prop.MaxItems != nil && len(items) > *prop.MaxItems {
			errs = append(errs, fieldError(p, msg.New(settingsOptionsAboveMax, fmt.Sprintf("must select at most %d option(s)", *prop.MaxItems)).With(map[string]any{"count": *prop.MaxItems})))
		}
		seen := map[string]bool{}
		for i, item := range items {
			ip := fmt.Sprintf("%s/%d", p, i)
			if !slices.ContainsFunc(prop.Options, func(o EnumOption) bool { return o.Value == item }) {
				errs = append(errs, fieldError(ip, msg.New(settingsEnumOptionUnknown, fmt.Sprintf("unknown enum option %q", item)).With(map[string]any{"option": item})))
			} else if seen[item] {
				errs = append(errs, fieldError(ip, msg.New(settingsDuplicateEnumSelection, "duplicate enum selection")))
			}
			seen[item] = true
		}
		return errs
	case "secret-reference":
		m, ok := val.(map[string]any)
		if !ok {
			return []FieldError{fieldError(p, msg.New(settingsExpectedSecretReference, `expected secret reference object {"secret": "..."}`))}
		}
		for k := range m {
			if k != "secret" && k != "unresolved" {
				return []FieldError{fieldError(p+"/"+escapePointer(k), msg.New(settingsSecretReferenceFieldUnknown, fmt.Sprintf("unknown secret reference field %q", k)).With(map[string]any{"field": k}))}
			}
		}
		name, ok := m["secret"].(string)
		if !ok || !secretNamePattern.MatchString(name) {
			return []FieldError{fieldError(p+"/secret", msg.New(settingsSecretNameInvalid, "invalid secret name"))}
		}
		if u, exists := m["unresolved"]; exists {
			if _, ok := u.(bool); !ok {
				return []FieldError{fieldError(p+"/unresolved", msg.New(settingsUnresolvedNotBoolean, "unresolved must be a boolean"))}
			}
		}
	case "zone-reference":
		id, ok := val.(string)
		if !ok || id == "" {
			return []FieldError{fieldError(p, msg.New(settingsExpectedZone, "expected zone id string"))}
		}
		if validZones != nil && !validZones[id] {
			return []FieldError{fieldError(p, msg.New(settingsZoneUnknown, fmt.Sprintf("unknown zone %q", id)).With(map[string]any{"zone": id}))}
		}
	case "certificate-reference":
		id, ok := val.(string)
		if !ok || !certificateIDPattern.MatchString(id) {
			return []FieldError{fieldError(p, msg.New(settingsExpectedCertificate, "expected certificate id string crt_<uuid>"))}
		}
		if validCerts != nil && !validCerts[id] {
			return []FieldError{fieldError(p, msg.New(settingsCertificateUnknown, fmt.Sprintf("unknown certificate %q", id)).With(map[string]any{"certificate": id}))}
		}
	}
	return nil
}

var certificateIDPattern = regexp.MustCompile(`^crt_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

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
