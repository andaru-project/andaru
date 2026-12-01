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
			errs = append(errs, FieldError{Path: base + "/" + escapePointer(k), Message: fmt.Sprintf("unknown setting %q", k), Key: "addon.settings.unknownSetting", Params: map[string]any{"setting": k}})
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
				errs = append(errs, FieldError{Path: p, Message: "null setting values are not allowed; omit the key to unset", Key: "addon.settings.nullSetting"})
				continue
			}
		} else if prop.Default != nil {
			val = cloneDefault(prop.Default)
		} else {
			if prop.Required {
				errs = append(errs, FieldError{Path: p, Message: "required setting is missing", Key: "addon.settings.required"})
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
		return nil, []FieldError{{Path: p, Message: "expected array of objects", Key: "addon.settings.expectedObjectArray"}}
	}
	var errs []FieldError
	if prop.MinItems != nil && len(items) < *prop.MinItems {
		errs = append(errs, FieldError{Path: p, Message: fmt.Sprintf("must contain at least %d items", *prop.MinItems), Key: "addon.settings.itemsBelowMin", Params: map[string]any{"count": *prop.MinItems}})
	}
	if prop.MaxItems != nil && len(items) > *prop.MaxItems {
		errs = append(errs, FieldError{Path: p, Message: fmt.Sprintf("must contain at most %d items", *prop.MaxItems), Key: "addon.settings.itemsAboveMax", Params: map[string]any{"count": *prop.MaxItems}})
	}
	out := make([]any, 0, len(items))
	keys := map[string]int{}
	for i, item := range items {
		ip := fmt.Sprintf("%s/%d", p, i)
		row, ok := item.(map[string]any)
		if !ok {
			errs = append(errs, FieldError{Path: ip, Message: "expected object", Key: "addon.settings.expectedObject"})
			continue
		}
		r, rerrs := validateObject(prop.Items, row, ip, validZones, validCerts)
		errs = append(errs, rerrs...)
		if k, ok := r[prop.Key].(string); ok {
			if k == "" {
				errs = append(errs, FieldError{Path: ip + "/" + escapePointer(prop.Key), Message: "key must not be empty", Key: "addon.settings.rowKeyEmpty"})
			} else if j, dup := keys[k]; dup {
				errs = append(errs, FieldError{Path: ip + "/" + escapePointer(prop.Key), Message: fmt.Sprintf("duplicate key %q, also in row %d", k, j), Key: "addon.settings.duplicateRowKey", Params: map[string]any{"key": k, "row": j}})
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
				errs = append(errs, FieldError{Path: p, Message: fmt.Sprintf("unknown %q in %s", key, prop.List), Key: "addon.settings.referenceUnknown", Params: map[string]any{"key": key, "list": prop.List}})
			} else if prop.Where != nil && !conditionHolds(rows[k].(map[string]any)[prop.Where.Property], prop.Where.In) {
				errs = append(errs, FieldError{Path: p, Message: fmt.Sprintf("%q in %s is not one of the rows this setting may name (%s: %s)", key, prop.List, prop.Where.Property, strings.Join(prop.Where.In, ", ")), Key: "addon.settings.referenceNotAllowed", Params: map[string]any{"key": key, "list": prop.List, "property": prop.Where.Property, "values": strings.Join(prop.Where.In, ", ")}})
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
		return []FieldError{{Path: p, Message: "null values are not allowed", Key: "addon.settings.nullValue"}}
	}
	switch prop.Type {
	case "reference":
		if s, ok := val.(string); !ok || s == "" {
			return []FieldError{{Path: p, Message: "expected the key of a row", Key: "addon.settings.expectedRowKey"}}
		}
	case "string", "text":
		s, ok := val.(string)
		if !ok {
			return []FieldError{{Path: p, Message: "expected string", Key: "addon.settings.expectedString"}}
		}
		if strings.ContainsRune(s, 0) {
			return []FieldError{{Path: p, Message: "NUL bytes are not allowed", Key: "addon.settings.nulByte"}}
		}
		if prop.Type == "string" && strings.ContainsAny(s, "\r\n") {
			return []FieldError{{Path: p, Message: "newlines are not allowed in add-on settings", Key: "addon.settings.newline"}}
		}
		n := utf8.RuneCountInString(s)
		if prop.MinLength != nil && n < *prop.MinLength {
			return []FieldError{{Path: p, Message: fmt.Sprintf("length must be at least %d", *prop.MinLength), Key: "addon.settings.lengthBelowMin", Params: map[string]any{"min": *prop.MinLength}}}
		}
		if prop.MaxLength != nil && n > *prop.MaxLength {
			return []FieldError{{Path: p, Message: fmt.Sprintf("length must be at most %d", *prop.MaxLength), Key: "addon.settings.lengthAboveMax", Params: map[string]any{"max": *prop.MaxLength}}}
		}
		if fe := validateFormat(prop.Format, s); fe.Message != "" {
			fe.Path = p
			return []FieldError{fe}
		}
		if prop.Pattern != "" {
			if re, err := regexp.Compile(prop.Pattern); err == nil && !re.MatchString(s) {
				return []FieldError{{Path: p, Message: "value does not match required pattern", Key: "addon.settings.patternMismatch"}}
			}
		}
	case "string-list":
		items, ok := toStringSlice(val)
		if !ok {
			return []FieldError{{Path: p, Message: "expected array of strings", Key: "addon.settings.expectedStringArray"}}
		}
		var errs []FieldError
		if prop.MinItems != nil && len(items) < *prop.MinItems {
			errs = append(errs, FieldError{Path: p, Message: fmt.Sprintf("must contain at least %d items", *prop.MinItems), Key: "addon.settings.itemsBelowMin", Params: map[string]any{"count": *prop.MinItems}})
		}
		if prop.MaxItems != nil && len(items) > *prop.MaxItems {
			errs = append(errs, FieldError{Path: p, Message: fmt.Sprintf("must contain at most %d items", *prop.MaxItems), Key: "addon.settings.itemsAboveMax", Params: map[string]any{"count": *prop.MaxItems}})
		}
		seen := map[string]bool{}
		sep := ""
		if prop.Binding != nil && prop.Binding.Encoding != nil && prop.Binding.Encoding.Mode == "join" {
			sep = prop.Binding.Encoding.Separator
		}
		for i, item := range items {
			ip := fmt.Sprintf("%s/%d", p, i)
			if strings.ContainsRune(item, 0) {
				errs = append(errs, FieldError{Path: ip, Message: "NUL bytes are not allowed", Key: "addon.settings.nulByte"})
			}
			if strings.ContainsAny(item, "\r\n") {
				errs = append(errs, FieldError{Path: ip, Message: "newlines are not allowed in add-on settings", Key: "addon.settings.newline"})
			}
			if seen[item] {
				errs = append(errs, FieldError{Path: ip, Message: "duplicate item", Key: "addon.settings.duplicateItem"})
			}
			seen[item] = true
			if fe := validateFormat(prop.ItemFormat, item); fe.Message != "" {
				fe.Path = ip
				errs = append(errs, fe)
			}
			if sep != "" && strings.Contains(item, sep) {
				errs = append(errs, FieldError{Path: ip, Message: fmt.Sprintf("item must not contain separator %q", sep), Key: "addon.settings.itemContainsSeparator", Params: map[string]any{"separator": sep}})
			}
		}
		return errs
	case "boolean":
		if _, ok := val.(bool); !ok {
			return []FieldError{{Path: p, Message: "expected boolean", Key: "addon.settings.expectedBoolean"}}
		}
	case "integer":
		iv, ok := toExactInt64(val)
		if !ok {
			return []FieldError{{Path: p, Message: "expected integer", Key: "addon.settings.expectedInteger"}}
		}
		f := float64(iv)
		if prop.Minimum != nil && f < *prop.Minimum {
			return []FieldError{{Path: p, Message: fmt.Sprintf("value must be >= %v", *prop.Minimum), Key: "addon.settings.valueBelowMin", Params: map[string]any{"min": *prop.Minimum}}}
		}
		if prop.Maximum != nil && f > *prop.Maximum {
			return []FieldError{{Path: p, Message: fmt.Sprintf("value must be <= %v", *prop.Maximum), Key: "addon.settings.valueAboveMax", Params: map[string]any{"max": *prop.Maximum}}}
		}
	case "enum":
		items, ok := toStringSlice(val)
		if !ok {
			return []FieldError{{Path: p, Message: "enum setting must be an array of option strings", Key: "addon.settings.expectedEnumArray"}}
		}
		var errs []FieldError
		if prop.MinItems != nil && len(items) < *prop.MinItems {
			errs = append(errs, FieldError{Path: p, Message: fmt.Sprintf("must select at least %d option(s)", *prop.MinItems), Key: "addon.settings.optionsBelowMin", Params: map[string]any{"count": *prop.MinItems}})
		}
		if prop.MaxItems != nil && len(items) > *prop.MaxItems {
			errs = append(errs, FieldError{Path: p, Message: fmt.Sprintf("must select at most %d option(s)", *prop.MaxItems), Key: "addon.settings.optionsAboveMax", Params: map[string]any{"count": *prop.MaxItems}})
		}
		seen := map[string]bool{}
		for i, item := range items {
			ip := fmt.Sprintf("%s/%d", p, i)
			if !slices.ContainsFunc(prop.Options, func(o EnumOption) bool { return o.Value == item }) {
				errs = append(errs, FieldError{Path: ip, Message: fmt.Sprintf("unknown enum option %q", item), Key: "addon.settings.enumOptionUnknown", Params: map[string]any{"option": item}})
			} else if seen[item] {
				errs = append(errs, FieldError{Path: ip, Message: "duplicate enum selection", Key: "addon.settings.duplicateEnumSelection"})
			}
			seen[item] = true
		}
		return errs
	case "secret-reference":
		m, ok := val.(map[string]any)
		if !ok {
			return []FieldError{{Path: p, Message: `expected secret reference object {"secret": "..."}`, Key: "addon.settings.expectedSecretReference"}}
		}
		for k := range m {
			if k != "secret" && k != "unresolved" {
				return []FieldError{{Path: p + "/" + escapePointer(k), Message: fmt.Sprintf("unknown secret reference field %q", k), Key: "addon.settings.secretReferenceFieldUnknown", Params: map[string]any{"field": k}}}
			}
		}
		name, ok := m["secret"].(string)
		if !ok || !secretNamePattern.MatchString(name) {
			return []FieldError{{Path: p + "/secret", Message: "invalid secret name", Key: "addon.settings.secretNameInvalid"}}
		}
		if u, exists := m["unresolved"]; exists {
			if _, ok := u.(bool); !ok {
				return []FieldError{{Path: p + "/unresolved", Message: "unresolved must be a boolean", Key: "addon.settings.unresolvedNotBoolean"}}
			}
		}
	case "zone-reference":
		id, ok := val.(string)
		if !ok || id == "" {
			return []FieldError{{Path: p, Message: "expected zone id string", Key: "addon.settings.expectedZone"}}
		}
		if validZones != nil && !validZones[id] {
			return []FieldError{{Path: p, Message: fmt.Sprintf("unknown zone %q", id), Key: "addon.settings.zoneUnknown", Params: map[string]any{"zone": id}}}
		}
	case "certificate-reference":
		id, ok := val.(string)
		if !ok || !certificateIDPattern.MatchString(id) {
			return []FieldError{{Path: p, Message: "expected certificate id string crt_<uuid>", Key: "addon.settings.expectedCertificate"}}
		}
		if validCerts != nil && !validCerts[id] {
			return []FieldError{{Path: p, Message: fmt.Sprintf("unknown certificate %q", id), Key: "addon.settings.certificateUnknown", Params: map[string]any{"certificate": id}}}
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
