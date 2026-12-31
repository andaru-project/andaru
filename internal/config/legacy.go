package config

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of legacy settings.
const (
	legacyDecisionUnknown msg.Key = "config.legacy.decisionUnknown"
)

// The schema of the forms saved before schema 4, kept as it was so that their versions still load.
//
//go:embed schema-v3.json
var legacySchema []byte

const legacySchemaURI = "https://andaru.invalid/private/config-schema-v3"

// legacyTarget is the schema upgradeLegacy turns schemas 1 to 3 into.
const legacyTarget = 4

// legacyRecords says whether the version is of schema 1 to 3, whose object versions are recorded under the names in
// legacyCollections.
func (s *savedState) legacyRecords() bool { return s.stored < legacyTarget }

// legacyCollections is where the store recorded a collection's object versions before schema 4.
var legacyCollections = map[Collection][]string{CollectionAddressAliases: {"addresses"}, CollectionPortAliases: {"services"}, CollectionRules: {"policy.input", "policy.forward"}}

// currentCollection names a collection as it is called now, whatever the form it was recorded in.
func currentCollection(name Collection) Collection {
	for current, legacy := range legacyCollections {
		for _, old := range legacy {
			if old == string(name) {
				return current
			}
		}
	}
	return name
}

// decodeSaved decodes a saved or backed-up document of any form into the declaration it is now. stored is the
// form it was written in. A document of an earlier form keeps its bytes in the store and is read through
// upgradeLegacy each time; origin then names, for each rule the upgrade had to add, the rule it was split from.
func decodeSaved(raw []byte) (d declaration, stored int, origin map[string]string, err error) {
	d, stored, origin, _, err = decodeSavedWith(raw, nil)
	return
}

// decodeSavedWith is decodeSaved with answers to the decisions an upgrade meets (settings design, rule 3): each
// step from schema n applies the decisions of schema n, with their answers or provisional choices, then the
// migration from n. It returns the questions met. The migrations from schemas 1 to 3 are one step, so the decisions
// of each of those schemas see the document as saved, with the earlier ones applied.
func decodeSavedWith(raw []byte, answers map[string]string) (d declaration, stored int, origin map[string]string, questions []Question, err error) {
	var head struct {
		SchemaVersion int `json:"schemaVersion"`
	}
	if err = json.Unmarshal(raw, &head); err != nil {
		return d, 0, nil, nil, errInvalidJSON
	}
	// An answer must name a decision; one whose question an earlier answer no longer raises is left unused.
	for id := range answers {
		if !slices.ContainsFunc(decisions, func(r decision) bool { return r.id == id }) {
			return d, 0, nil, nil, fault("VALIDATION_FAILED", "/choices/"+id, msg.New(legacyDecisionUnknown).With(map[string]any{"decision": id}))
		}
	}
	if head.SchemaVersion >= schemaVersion {
		d, err = decodeDeclaration(raw)
		return d, head.SchemaVersion, nil, nil, err
	}
	instance, err := decodeStrictLimit(raw, documentLimit)
	if err != nil {
		return d, 0, nil, nil, err
	}
	s, err := schemas()
	if err != nil {
		return d, 0, nil, nil, err
	}
	// A document of schema 4 has no schema of its own here: decodeDeclaration checks it once it is upgraded.
	if head.SchemaVersion != legacyTarget {
		if err = s.legacy.Validate(instance); err != nil {
			return d, 0, nil, nil, schemaErrors(err)
		}
	}
	m, ok := instance.(map[string]any)
	if !ok {
		return d, 0, nil, nil, errInvalidJSON
	}
	step := func(from int) error {
		met, err := decide(m, from, answers)
		questions = append(questions, met...)
		return err
	}
	if head.SchemaVersion < legacyTarget {
		for from := head.SchemaVersion; from < legacyTarget; from++ {
			if err = step(from); err != nil {
				return d, 0, nil, nil, err
			}
		}
		origin = upgradeLegacy(m)
		if len(origin) > 0 {
			if err = dropNeverMatching(m, origin); err != nil {
				return d, 0, nil, nil, err
			}
		}
	}
	if err = step(legacyTarget); err != nil {
		return d, 0, nil, nil, err
	}
	upgradeSortedAddresses(m)
	upgraded, err := json.Marshal(m)
	if err != nil {
		return d, 0, nil, nil, err
	}
	d, err = decodeDeclaration(upgraded)
	return d, head.SchemaVersion, origin, questions, err
}

// dropNeverMatching removes the rules upgradeLegacy added that can never match, and returns the document
// without them. A zone on a legacy side stood for both families, so "from lan or an IPv4 host, to an IPv6
// network" was a valid rule; its host half matches nothing, which a rule of the current form may not, and the
// engine before rendered no line for it. The half that keeps the legacy rule's ID is never such a half: it is
// the one with the zones.
func dropNeverMatching(m map[string]any, origin map[string]string) error {
	upgraded, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var d declaration
	if json.Unmarshal(upgraded, &d) != nil {
		return nil // not a document decodeDeclaration accepts, which says why
	}
	drop := map[string]bool{}
	for _, detail := range validatePolicy(&d, len(d.Rules)*2+100) {
		var n int
		if detail.Key != string(policyNeverAddresses) && detail.Key != string(policyNeverPorts) {
			continue
		}
		if _, e := fmt.Sscanf(detail.Path, "/rules/%d/", &n); e == nil && n < len(d.Rules) && origin[d.Rules[n].ID] != "" {
			drop[d.Rules[n].ID] = true
			delete(origin, d.Rules[n].ID)
		}
	}
	if len(drop) == 0 {
		return nil
	}
	rules, _ := m["rules"].([]any)
	m["rules"] = slices.DeleteFunc(rules, func(r any) bool { id, _ := r.(map[string]any)["id"].(string); return drop[id] })
	return nil
}

// upgradeLegacy turns a document of schema 1 to 3 into schema 4, keeping what it means:
//   - objects.addresses and objects.services become aliases.addresses and aliases.ports, IDs unchanged;
//   - policy.input and policy.forward become one list, the input rules first with the firewall as their
//     destination. A packet only ever met one of the two lists, so their relative order never mattered;
//   - a side that listed zones and addresses together meant "any of these". A side now means "these zones and,
//     within them, these addresses", so such a rule becomes one rule per kind, next to each other.
func upgradeLegacy(m map[string]any) map[string]string {
	origin := map[string]string{}
	if objects, ok := m["objects"].(map[string]any); ok {
		m["aliases"] = map[string]any{"addresses": objects["addresses"], "ports": objects["services"]}
		delete(m, "objects")
	}
	if policy, ok := m["policy"].(map[string]any); ok {
		rules := []any{}
		for _, chain := range []string{"input", "forward"} {
			list, _ := policy[chain].([]any)
			for _, item := range list {
				old := item.(map[string]any)
				id, _ := old["id"].(string)
				tos := []map[string]any{{"zones": []any{firewallZone}, "addresses": []any{}}}
				if chain == "forward" {
					tos = legacySides(old["to"])
				}
				n := 0
				for _, from := range legacySides(old["from"]) {
					for _, to := range tos {
						r := maps.Clone(old)
						delete(r, "services")
						r["from"], r["to"], r["ports"] = from, to, old["services"]
						if n > 0 {
							derived := derivedRuleID(id, n)
							origin[derived] = id
							r["id"] = derived
						}
						n++
						rules = append(rules, r)
					}
				}
			}
		}
		m["rules"] = rules
		delete(m, "policy")
	}
	m["schemaVersion"] = legacyTarget
	return origin
}

// upgradeSortedAddresses turns a document of schema 4 into schema 5, keeping what it means:
//   - a segment's addresses, which schema 4 held in the order of their text whatever order they came in, keep that
//     order. The first is the primary one, and from schema 5 on the user chooses it;
//   - a pfBlockerNG feed in the state flex is enabled, with the two settings flex stood for unless one is given. With
//     credentials flex did nothing.
func upgradeSortedAddresses(m map[string]any) {
	list := func(v any, name string) []any {
		o, _ := v.(map[string]any)
		l, _ := o[name].([]any)
		return l
	}
	for _, s := range list(m, "segments") {
		segment, _ := s.(map[string]any)
		addressing, _ := segment["addressing"].(map[string]any)
		for _, family := range []string{"ipv4", "ipv6"} {
			slices.SortFunc(list(addressing[family], "addresses"), func(a, b any) int {
				x, _ := a.(string)
				y, _ := b.(string)
				return strings.Compare(x, y)
			})
		}
	}
	for _, f := range list(m["pfblockerng"], "ipFeeds") {
		feed, _ := f.(map[string]any)
		if feed["state"] != "flex" {
			continue
		}
		feed["state"] = "enabled"
		for _, setting := range []string{"skipCertificateCheck", "allowOldTls"} {
			if _, given := feed[setting]; !given && feed["credential"] == nil {
				feed[setting] = true
			}
		}
	}
	m["schemaVersion"] = schemaVersion
}

// legacySides splits a legacy side, a list of zones and addresses of which any matched, into sides of one kind.
func legacySides(v any) []map[string]any {
	zones, addresses := []any{}, []any{}
	list, _ := v.([]any)
	for _, ref := range list {
		if s, _ := ref.(string); strings.HasPrefix(s, "zon_") {
			zones = append(zones, ref)
		} else {
			addresses = append(addresses, ref)
		}
	}
	if len(zones) > 0 && len(addresses) > 0 {
		return []map[string]any{{"zones": zones, "addresses": []any{}}, {"zones": []any{}, "addresses": addresses}}
	}
	return []map[string]any{{"zones": zones, "addresses": addresses}}
}

// derivedRuleID is the ID of the nth rule split from a legacy rule: the same on every load, since the legacy
// document is upgraded each time it is read.
func derivedRuleID(id string, n int) string {
	b := sha256.Sum256(fmt.Appendf(nil, "%s#%d", id, n))
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return fmt.Sprintf("rul_%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// carryLegacy makes the first version saved after one of schema 1 to 3 record every alias, every rule and the rule
// list as changed. That version and those after it then find their object versions in firewall_changes alone,
// and only the versions of the form before are read through legacyCollections.
func carryLegacy(next *savedState, after map[objectKey]any, changes map[objectKey]objectChange) {
	recorded := next.legacyRecords()
	next.stored, next.origin = schemaVersion, nil
	if !recorded {
		return
	}
	carry := func(key objectKey) {
		if _, changed := changes[key]; !changed {
			changes[key] = objectChange{Collection: key.Collection, ID: key.ID}
		}
	}
	carry(listKey(CollectionRules))
	for key := range after {
		if legacyCollections[key.Collection] != nil {
			carry(key)
		}
	}
}
