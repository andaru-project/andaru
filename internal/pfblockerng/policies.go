package pfblockerng

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"

	"go4.org/netipx"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
)

// User, UserGroup and Policy are as internal/config says.
type User struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Identifiers []string `json:"identifiers"`
}

type UserGroup struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Users    []string `json:"users"`
	Networks []string `json:"networks"`
	Aliases  []string `json:"aliases"`
}

type Policy struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Enabled            bool     `json:"enabled"`
	UserGroups         []string `json:"userGroups"`
	Schedule           string   `json:"schedule"`
	Bypass             bool     `json:"bypass"`
	DNSLists           []string `json:"dnsLists"`
	Response           string   `json:"response"`
	Wildcard           *bool    `json:"wildcard"`
	WildcardExclusions []string `json:"wildcardExclusions"`
	TLDAllow           *bool    `json:"tldAllow"`
	TLDs               []string `json:"tlds"`
	Top1M              *bool    `json:"top1m"`
	Top1MCount         int      `json:"top1mCount"`
	Top1MTLDs          []string `json:"top1mTlds"`
	IDN                string   `json:"idn"`
	IDNMalicious       *bool    `json:"idnMalicious"`
	IDNSuspicious      *bool    `json:"idnSuspicious"`
	CNAMEValidation    *bool    `json:"cnameValidation"`
	SafeSearch         *bool    `json:"safeSearch"`
	YouTube            string   `json:"youtube"`
	BlockDoH           *bool    `json:"blockDoh"`
	DoHServers         []string `json:"dohServers"`
	NoAAAA             *bool    `json:"noAaaa"`
}

func isOn(b *bool) bool { return b != nil && *b }

// Blocks says whether p blocks or changes a name with no list on.
func (p *Policy) Blocks() bool {
	return p.Enabled && (isOn(p.TLDAllow) || p.IDN != "" && p.IDN != "off" || isOn(p.SafeSearch) || p.YouTube != "" && p.YouTube != "off" || isOn(p.BlockDoH))
}

// BlocksByItself says whether a setting or a policy blocks or changes a name with no list on.
func (s *Settings) BlocksByItself() bool {
	return s.DNSSettings.Blocks() || slices.ContainsFunc(s.Policies, func(p Policy) bool { return p.Blocks() })
}

// PolicyRefs are the address aliases and the Schedules that the policies in use refer to, which Core finds in the platform
// document.
func (s *Settings) PolicyRefs() (aliases, schedules []string) {
	_, groups, policies := s.policiesInUse()
	for _, g := range groups {
		aliases = append(aliases, g.Aliases...)
	}
	for _, p := range policies {
		if p.Schedule != "" {
			schedules = append(schedules, p.Schedule)
		}
	}
	slices.Sort(aliases)
	slices.Sort(schedules)
	return slices.Compact(aliases), slices.Compact(schedules)
}

// policiesInUse are the policies that are on, and the user groups and users that they are for.
func (s *Settings) policiesInUse() (users []User, groups []UserGroup, policies []Policy) {
	refs := map[string]bool{}
	for _, p := range s.Policies {
		if p.Enabled {
			policies = append(policies, p)
			for _, id := range p.UserGroups {
				refs[id] = true
			}
		}
	}
	for _, g := range s.UserGroups {
		if refs[g.ID] {
			groups = append(groups, g)
			for _, id := range g.Users {
				refs[id] = true
			}
		}
	}
	for _, u := range s.Users {
		if refs[u.ID] {
			users = append(users, u)
		}
	}
	return users, groups, policies
}

// clients is Core's projection of whom the policies are for and what they do. Core names an alias and a Schedule in its log
// only when the platform document lacks it, which has all of these, so no label says what the administrator calls it.
func (s *Settings) clients() map[string]any {
	const fallThrough = "fallthrough"
	feature := func(b *bool) string {
		switch {
		case b == nil:
			return fallThrough
		case *b:
			return "on"
		}
		return "off"
	}
	listNames, userNames := map[string]string{}, map[string]string{}
	policyOnly := []any{}
	for _, l := range s.DNSLists {
		listNames[l.ID] = l.Name
		if l.PolicyOnly {
			policyOnly = append(policyOnly, map[string]any{"group": l.Name})
		}
	}
	inUse, groups, policies := s.policiesInUse()
	users, userGroups, out := []any{}, []any{}, []any{}
	for _, u := range inUse {
		userNames[u.ID] = u.Name
		users = append(users, map[string]any{"name": u.Name, "description": "", "identifiers": items("identifier", u.Identifiers)})
	}
	named := func(ids []string, names map[string]string) []string {
		var out []string
		for _, id := range ids {
			out = append(out, names[id])
		}
		return out
	}
	for _, g := range groups {
		aliases := []any{}
		for _, id := range g.Aliases {
			aliases = append(aliases, map[string]any{"alias": id, "label": ""})
		}
		userGroups = append(userGroups, map[string]any{"id": g.ID, "name": g.Name, "description": "", "users": items("user", named(g.Users, userNames)),
			"networks": items("network", g.Networks), "aliases": aliases})
	}
	for _, p := range policies {
		tlds := p.TLDs
		if isOn(p.TLDAllow) {
			tlds = s.passedTLDs(tlds)
		}
		out = append(out, map[string]any{"id": p.ID, "name": p.Name, "description": "", "enabled": true, "userGroups": items("group", p.UserGroups),
			"schedule": p.Schedule, "scheduleLabel": "", "bypassAll": p.Bypass, "dnsblGroups": items("group", named(p.DNSLists, listNames)),
			"blockResponse": cmp.Or(p.Response, s.DNSSettings.Response), "logBlocks": false,
			"tldWildcard": feature(p.Wildcard), "tldExclusions": items("domain", p.WildcardExclusions),
			"tldAllow": feature(p.TLDAllow), "tldAllowList": items("tld", tlds),
			"top1m": feature(p.Top1M), "top1mCount": cmp.Or(p.Top1MCount, 1000), "top1mInclusions": items("tld", p.Top1MTLDs),
			"idnMode": cmp.Or(idnModes[p.IDN], fallThrough), "idnBlockMalicious": p.IDNMalicious == nil || *p.IDNMalicious, "idnEscalateSuspicious": isOn(p.IDNSuspicious),
			"cnameValidation": feature(p.CNAMEValidation), "noAaaa": feature(p.NoAAAA),
			"safeSearch": feature(p.SafeSearch), "safeSearchYoutube": cmp.Or(youtubeModes[p.YouTube], fallThrough),
			"safeSearchDoh": feature(p.BlockDoH), "safeSearchDohList": items("host", dohLines(p.DoHServers)),
			"ztaMode": fallThrough, "ztaExempt": ""})
	}
	return map[string]any{"users": users, "userGroups": userGroups, "policies": out, "policyOnlyGroups": policyOnly}
}

// PlatformRange is a time range of a Schedule, as Core reads it.
type PlatformRange = clientpolicy.PlatformRange

// ScheduleRanges are Core's ranges for the times from start to end on weekdays, 1 for Monday. Core's end on the day they
// start: one that goes past midnight becomes two.
func ScheduleRanges(weekdays []int, start, end string) []PlatformRange {
	var out []PlatformRange
	for _, day := range weekdays {
		if end > start {
			out = append(out, PlatformRange{Position: strconv.Itoa(day), Hour: start + "-" + end})
			continue
		}
		out = append(out, PlatformRange{Position: strconv.Itoa(day), Hour: start + "-24:00"},
			PlatformRange{Position: strconv.Itoa(day%7 + 1), Hour: "0:00-" + end})
	}
	return out
}

// Networks are addresses, networks and ranges as networks, the form that Core takes an alias's members in. One that does not
// read is left out.
func Networks(members []string) []string {
	out := []string{}
	for _, m := range members {
		if p, err := netip.ParsePrefix(m); err == nil {
			out = append(out, p.Masked().String())
		} else if a, err := netip.ParseAddr(m); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()).String())
		} else if r, err := netipx.ParseIPRange(m); err == nil {
			for _, p := range r.Prefixes() {
				out = append(out, p.String())
			}
		}
	}
	return out
}
