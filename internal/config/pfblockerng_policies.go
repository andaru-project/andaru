package config

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of pfBlockerNG's users, user groups and policies.
const (
	pfblockerngAliasUnknown       msg.Key = "config.pfblockerng.aliasUnknown"
	pfblockerngDoHServerUnknown   msg.Key = "config.pfblockerng.dohServerUnknown"
	pfblockerngIdentifierExpected msg.Key = "config.pfblockerng.identifierExpected"
	pfblockerngIdentifierTaken    msg.Key = "config.pfblockerng.identifierTaken"
	pfblockerngNameBaseline       msg.Key = "config.pfblockerng.nameBaseline"
	pfblockerngNetworkTwice       msg.Key = "config.pfblockerng.networkTwice"
	pfblockerngPolicyBypassAlone  msg.Key = "config.pfblockerng.policyBypassAlone"
	pfblockerngPolicyEmpty        msg.Key = "config.pfblockerng.policyEmpty"
	pfblockerngPolicyGroupEmpty   msg.Key = "config.pfblockerng.policyGroupEmpty"
	pfblockerngPolicyListOff      msg.Key = "config.pfblockerng.policyListOff"
	pfblockerngPolicyListUnknown  msg.Key = "config.pfblockerng.policyListUnknown"
	pfblockerngUsedByPolicy       msg.Key = "config.pfblockerng.usedByPolicy"
	pfblockerngUsedByUserGroup    msg.Key = "config.pfblockerng.usedByUserGroup"
	pfblockerngUserGroupUnknown   msg.Key = "config.pfblockerng.userGroupUnknown"
	pfblockerngUserUnknown        msg.Key = "config.pfblockerng.userUnknown"
)

// pfbUser is a person or a device: the addresses, networks and MAC addresses that pfB-DNS knows it by.
type pfbUser struct {
	identity
	Identifiers []string `json:"identifiers"`
}

// pfbUserGroup is whom a policy is for: users by their IDs, networks, and address aliases by theirs.
type pfbUserGroup struct {
	identity
	Users    []string `json:"users,omitempty"`
	Networks []string `json:"networks,omitempty"`
	Aliases  []string `json:"aliases,omitempty"`
}

// pfbPolicy is what pfB-DNS does otherwise for the members of UserGroups, while Schedule is active or always. The policies are
// in order, and the settings of all DNS lists are the last. What a policy leaves out falls through to the next.
type pfbPolicy struct {
	identity
	Enabled    bool     `json:"enabled"`
	UserGroups []string `json:"userGroups"`
	Schedule   string   `json:"schedule,omitempty"`
	// Bypass has neither a later policy nor the settings block anything.
	Bypass bool `json:"bypass,omitempty"`
	// DNSLists are the IDs of the lists that block for these clients, beside those that do so for everyone.
	DNSLists []string `json:"dnsLists,omitempty"`
	// Response is the answer to what the settings below block: a list keeps its own. "" is that of pfbDNSSettings.
	Response string `json:"response,omitempty"`
	// The rest is as in pfbDNSSettings; nil and "" fall through. False and off hold in the later policies and the settings too, but
	// Wildcard, which is for the lists of this policy alone.
	Wildcard           *bool    `json:"wildcard,omitempty"`
	WildcardExclusions []string `json:"wildcardExclusions,omitempty"`
	TLDAllow           *bool    `json:"tldAllow,omitempty"`
	TLDs               []string `json:"tlds,omitempty"`
	Top1M              *bool    `json:"top1m,omitempty"`
	Top1MCount         int      `json:"top1mCount,omitempty"`
	Top1MTLDs          []string `json:"top1mTlds,omitempty"`
	IDN                string   `json:"idn,omitempty"`
	IDNMalicious       *bool    `json:"idnMalicious,omitempty"`
	IDNSuspicious      *bool    `json:"idnSuspicious,omitempty"`
	CNAMEValidation    *bool    `json:"cnameValidation,omitempty"`
	SafeSearch         *bool    `json:"safeSearch,omitempty"`
	YouTube            string   `json:"youtube,omitempty"`
	BlockDoH           *bool    `json:"blockDoh,omitempty"`
	DoHServers         []string `json:"dohServers,omitempty"`
	// NoAAAA is false when the lists that hide IPv6 addresses do not do so for these clients; nothing turns it on.
	NoAAAA *bool `json:"noAaaa,omitempty"`
}

// dohServers are the DNS over HTTPS servers that s names, by their paths.
func (s *pfbSettings) dohServers() map[string]string {
	out := map[string]string{}
	add := func(path string, servers []string) {
		for i, server := range servers {
			out[fmt.Sprintf("/pfblockerng/%s/dohServers/%d", path, i)] = server
		}
	}
	if s.DNSSettings != nil {
		add("dnsSettings", s.DNSSettings.DoHServers)
	}
	for i, p := range s.Policies {
		add(fmt.Sprintf("policies/%d", i), p.DoHServers)
	}
	return out
}

func isOn(b *bool) bool { return b != nil && *b }

// blocks says whether the policy blocks or changes a name with no list on.
func (p *pfbPolicy) blocks() bool {
	return p.Enabled && (isOn(p.TLDAllow) || p.IDN != "" && p.IDN != "off" || isOn(p.SafeSearch) || p.YouTube != "" && p.YouTube != "off" || isOn(p.BlockDoH))
}

// pfbBlocksAlone says whether the settings or a policy block or change a name with no list on.
func pfbBlocksAlone(s *pfbDNSSettings, policies []pfbPolicy) bool {
	return s.blocks() || slices.ContainsFunc(policies, func(p pfbPolicy) bool { return p.blocks() })
}

// decides says whether the policy does anything, Bypass aside: what only says how a list counts does nothing by itself.
func (p *pfbPolicy) decides() bool {
	return len(p.DNSLists) > 0 || p.TLDAllow != nil || p.Top1M != nil || p.IDN != "" || p.CNAMEValidation != nil && !*p.CNAMEValidation ||
		p.SafeSearch != nil || p.YouTube != "" || p.BlockDoH != nil || p.NoAAAA != nil
}

// clientNetwork reads an IP address, or a network, and gives its one form: without host bits, and an address without a length.
func clientNetwork(s string) (string, bool) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap().String(), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return "", false
	}
	if p.IsSingleIP() {
		return p.Addr().String(), true
	}
	return p.Masked().String(), true
}

// clientIdentifier is clientNetwork, or a device's MAC address in lower case with colons.
func clientIdentifier(s string) (string, bool) {
	if n, ok := clientNetwork(s); ok {
		return n, true
	}
	m, err := net.ParseMAC(s)
	if err != nil || len(m) != 6 || m[0]&1 != 0 || m.String() == "00:00:00:00:00:00" {
		return "", false
	}
	return m.String(), true
}

// foldName is name as Core compares those of users, user groups and policies.
func foldName(name string) string { return strings.ToLower(strings.ToUpper(name)) }

// validatePfbPolicies checks the users, the user groups and the policies as Core does, which would name none of them by its ID.
func validatePfbPolicies(d *declaration, seen map[string]bool, unique func(string, identity, string), bad func(string, *msg.Error)) {
	s := &d.PfBlockerNG
	clear(seen)
	users := map[string]bool{}
	owner := map[string]string{}
	for i, u := range s.Users {
		p := fmt.Sprintf("/pfblockerng/users/%d", i)
		unique(p, u.identity, foldName(u.Name))
		users[u.ID] = true
		for j, raw := range u.Identifiers {
			id, ok := clientIdentifier(raw)
			if other, taken := owner[id]; !ok {
				bad(fmt.Sprintf("%s/identifiers/%d", p, j), msg.New(pfblockerngIdentifierExpected))
			} else if taken {
				bad(fmt.Sprintf("%s/identifiers/%d", p, j), msg.New(pfblockerngIdentifierTaken).With(map[string]any{"user": other}))
			} else {
				owner[id] = u.Name
			}
		}
	}
	clear(seen)
	groups := map[string]*pfbUserGroup{}
	for i := range s.UserGroups {
		g := &s.UserGroups[i]
		p := fmt.Sprintf("/pfblockerng/userGroups/%d", i)
		unique(p, g.identity, foldName(g.Name))
		groups[g.ID] = g
		for j, id := range g.Users {
			if !users[id] {
				bad(fmt.Sprintf("%s/users/%d", p, j), msg.New(pfblockerngUserUnknown))
			}
		}
		held := map[string]bool{}
		for j, raw := range g.Networks {
			n, ok := clientNetwork(raw)
			if !ok {
				bad(fmt.Sprintf("%s/networks/%d", p, j), msg.New(pfblockerngHostsExpected))
			} else if held[n] {
				bad(fmt.Sprintf("%s/networks/%d", p, j), msg.New(pfblockerngNetworkTwice))
			}
			held[n] = true
		}
		for j, id := range g.Aliases {
			if !slices.ContainsFunc(d.Aliases.Addresses, func(a address) bool { return a.ID == id }) {
				bad(fmt.Sprintf("%s/aliases/%d", p, j), msg.New(pfblockerngAliasUnknown))
			}
		}
	}
	clear(seen)
	lists := map[string]*pfbDNSList{}
	for i := range s.DNSLists {
		lists[s.DNSLists[i].ID] = &s.DNSLists[i]
	}
	for i := range s.Policies {
		x := &s.Policies[i]
		p := fmt.Sprintf("/pfblockerng/policies/%d", i)
		unique(p, x.identity, foldName(x.Name))
		if foldName(x.Name) == "baseline" {
			bad(p+"/name", msg.New(pfblockerngNameBaseline))
		}
		for j, id := range x.UserGroups {
			if g := groups[id]; g == nil {
				bad(fmt.Sprintf("%s/userGroups/%d", p, j), msg.New(pfblockerngUserGroupUnknown))
			} else if x.Enabled && len(g.Users)+len(g.Networks)+len(g.Aliases) == 0 {
				bad(fmt.Sprintf("%s/userGroups/%d", p, j), msg.New(pfblockerngPolicyGroupEmpty).With(map[string]any{"group": g.Name, "policy": x.Name}))
			}
		}
		if x.Schedule != "" && !slices.ContainsFunc(d.Schedules, func(s schedule) bool { return s.ID == x.Schedule }) {
			bad(p+"/schedule", msg.New(policyScheduleMissing))
		}
		if x.Bypass && (x.decides() || x.Response != "" || x.Wildcard != nil || x.CNAMEValidation != nil) {
			bad(p+"/bypass", msg.New(pfblockerngPolicyBypassAlone))
		} else if !x.Bypass && !x.decides() {
			bad(p+"/dnsLists", msg.New(pfblockerngPolicyEmpty))
		}
		if isOn(x.TLDAllow) && len(x.TLDs) == 0 {
			bad(p+"/tlds", msg.New(pfblockerngTLDsEmpty))
		}
		if isOn(x.Top1M) && len(x.Top1MTLDs) == 0 {
			bad(p+"/top1mTlds", msg.New(pfblockerngTop1MTLDsEmpty))
		}
		if !x.Enabled { // it keeps no list from being deleted or turned off
			continue
		}
		for j, id := range x.DNSLists {
			if l := lists[id]; l == nil {
				bad(fmt.Sprintf("%s/dnsLists/%d", p, j), msg.New(pfblockerngPolicyListUnknown))
			} else if !l.Enabled {
				bad(fmt.Sprintf("%s/dnsLists/%d", p, j), msg.New(pfblockerngPolicyListOff).With(map[string]any{"list": l.Name, "policy": x.Name}))
			}
		}
	}
}

// normalizePfbPolicies gives each address its one form, which Core asks for.
func normalizePfbPolicies(s *pfbSettings) {
	for i := range s.Users {
		for j, raw := range s.Users[i].Identifiers {
			if id, ok := clientIdentifier(raw); ok {
				s.Users[i].Identifiers[j] = id
			}
		}
	}
	for i := range s.UserGroups {
		for j, raw := range s.UserGroups[i].Networks {
			if n, ok := clientNetwork(raw); ok {
				s.UserGroups[i].Networks[j] = n
			}
		}
	}
	slices.SortFunc(s.Users, func(a, b pfbUser) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(s.UserGroups, func(a, b pfbUserGroup) int { return strings.Compare(a.ID, b.ID) })
}
