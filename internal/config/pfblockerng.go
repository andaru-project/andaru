package config

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// Message keys of pfBlockerNG's section.
const (
	pfblockerngAliasRule          msg.Key = "config.pfblockerng.aliasRule"
	pfblockerngContentsAliasOnly  msg.Key = "config.pfblockerng.contentsAliasOnly"
	pfblockerngCredentialField    msg.Key = "config.pfblockerng.credentialField"
	pfblockerngCredentialNotTaken msg.Key = "config.pfblockerng.credentialNotTaken"
	pfblockerngCredentialRequired msg.Key = "config.pfblockerng.credentialRequired"
	pfblockerngCredentialUnknown  msg.Key = "config.pfblockerng.credentialUnknown"
	pfblockerngDirectionRequired  msg.Key = "config.pfblockerng.directionRequired"
	pfblockerngHeadersNotTaken    msg.Key = "config.pfblockerng.headersNotTaken"
	pfblockerngHostsExpected      msg.Key = "config.pfblockerng.hostsExpected"
	pfblockerngListEmpty          msg.Key = "config.pfblockerng.listEmpty"
	pfblockerngPlaceholder        msg.Key = "config.pfblockerng.placeholderNotTaken"
	pfblockerngScriptReserved     msg.Key = "config.pfblockerng.scriptReserved"
	pfblockerngScriptUnknown      msg.Key = "config.pfblockerng.scriptUnknown"
)

// pfbSettings is what Andaru holds of pfBlockerNG's settings; internal/render makes Core's document of it.
type pfbSettings struct {
	// IPLists are in order: Core keeps an address that several lists of a class hold in the first of them.
	IPLists []pfbIPList `json:"ipLists,omitempty"`
	Scripts []pfbScript `json:"scripts,omitempty"`
	// Hooks run in this order, each at the point in time its name says.
	Hooks       []pfbHook        `json:"hooks,omitempty"`
	Credentials []pfbCredentials `json:"credentials,omitempty"`
	IPSettings  *pfbIPSettings   `json:"ipSettings,omitempty"`
}

// pfbIPList is one IP list: its feeds and entries, and what the rules of its set do.
type pfbIPList struct {
	identity
	Enabled bool   `json:"enabled"`
	Family  string `json:"family"`
	Action  string `json:"action"`
	// Contents is what Core prepares an alias list as; empty is native, the list as it is.
	Contents string `json:"contents,omitempty"`
	// Inbound and Outbound are the rule of each direction; nil is none.
	Inbound  *pfbListRule `json:"inbound,omitempty"`
	Outbound *pfbListRule `json:"outbound,omitempty"`
	Update   pfbUpdate    `json:"update"`
	// DownloadFrom is the box's address that downloads leave from.
	DownloadFrom string `json:"downloadFrom,omitempty"`
	// Script reads a feed's format as it is downloaded. It is the ID of one of Scripts, or the file name of one that
	// pfBlockerNG ships.
	Script         string    `json:"script,omitempty"`
	Entries        string    `json:"entries,omitempty"`
	ResolveEntries bool      `json:"resolveEntries,omitempty"`
	Feeds          []pfbFeed `json:"feeds,omitempty"`
}

// pfbListRule is the rule of one direction: the zones it arrives from or leaves to (none: the uplinks), and the other
// side's addresses and the ports.
type pfbListRule struct {
	Zones     []string `json:"zones,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Not       bool     `json:"not,omitempty"`
	Ports     []string `json:"ports,omitempty"`
}

type pfbUpdate struct {
	Every string `json:"every"`
	// At is when the list's updates count from; nil is the settings' time.
	At *pfbSlot `json:"at,omitempty"`
}

// pfbSlot is a quarter hour of the week; weekday 1 is Monday.
type pfbSlot struct {
	Weekday int `json:"weekday"`
	Hour    int `json:"hour"`
	Minute  int `json:"minute"`
}

type pfbFeed struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	Format string `json:"format"`
	State  string `json:"state"`
	// Credential names a set of credentials. UserField and PasswordField are its fields that the download signs in with, and
	// {field} in Source or a header's value stands for one.
	Credential    string      `json:"credential,omitempty"`
	UserField     string      `json:"userField,omitempty"`
	PasswordField string      `json:"passwordField,omitempty"`
	Headers       []pfbHeader `json:"headers,omitempty"`
}

type pfbHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// pfbScript is a list script of the administrator's own, in Starlark. Its name is the file name that Core keeps it under, by
// which another script may load it.
type pfbScript struct {
	identity
	Content string `json:"content"`
}

// pfbHook is a Starlark hook of the administrator's own, which Core runs before or after an Update: its name is its file
// name, hook_pre_….star or hook_post_….star, and says which. Timeout is in seconds.
type pfbHook struct {
	identity
	Content string `json:"content"`
	Timeout int    `json:"timeout"`
	Enabled bool   `json:"enabled"`
}

// pfbCredentials is a set of credentials that feeds name, its secrets by field.
type pfbCredentials struct {
	identity
	Secrets map[string]*secretReference `json:"secrets"`
}

func (c *pfbCredentials) secrets() []channelSecret { return namedSecrets(c.Secrets) }

// stored are c's secrets, none when there is no c.
func (c *pfbCredentials) stored() map[string]*secretReference {
	if c == nil {
		return nil
	}
	return c.Secrets
}

// pfbIPSettings are the settings of all IP lists.
type pfbIPSettings struct {
	Place             string           `json:"place"`
	Combined          []string         `json:"combined,omitempty"`
	ScheduledUpdates  bool             `json:"scheduledUpdates"`
	UpdateAt          pfbSlot          `json:"updateAt"`
	ApplyWindow       string           `json:"applyWindow,omitempty"`
	MaxFailures       int              `json:"maxFailures,omitempty"`
	CheckText         bool             `json:"checkText"`
	BlockPrivateHosts bool             `json:"blockPrivateHosts"`
	AllowedHosts      []string         `json:"allowedHosts,omitempty"`
	Proxy             *pfbProxy        `json:"proxy,omitempty"`
	IPinfoToken       *secretReference `json:"ipinfoToken,omitempty"`
}

type pfbProxy struct {
	URL      string           `json:"url"`
	Username string           `json:"username,omitempty"`
	Password *secretReference `json:"password,omitempty"`
}

func (s *pfbIPSettings) secrets() []channelSecret {
	var out []channelSecret
	if s != nil && s.IPinfoToken != nil {
		out = append(out, channelSecret{"/ipinfoToken", s.IPinfoToken})
	}
	if s != nil && s.Proxy != nil && s.Proxy.Password != nil {
		out = append(out, channelSecret{"/proxy/password", s.Proxy.Password})
	}
	return out
}

// realized says whether Core runs: a list is on.
func (p *pfbSettings) realized() bool {
	return slices.ContainsFunc(p.IPLists, func(l pfbIPList) bool { return l.Enabled })
}

// realizedSecrets are the secrets that Core's settings file holds: those of the settings and of each set a feed names.
func (p *pfbSettings) realizedSecrets() []heldSecret {
	if !p.realized() {
		return nil
	}
	var out []heldSecret
	for i := range p.Credentials {
		c := &p.Credentials[i]
		if slices.ContainsFunc(p.IPLists, func(l pfbIPList) bool {
			return slices.ContainsFunc(l.Feeds, func(f pfbFeed) bool { return f.Credential == c.ID })
		}) {
			for _, s := range c.secrets() {
				out = append(out, heldSecret{path: fmt.Sprintf("/pfblockerng/credentials/%d%s", i, s.path), ref: s.ref})
			}
		}
	}
	for _, s := range p.IPSettings.secrets() {
		out = append(out, heldSecret{path: "/pfblockerng/ipSettings" + s.path, ref: s.ref})
	}
	return out
}

// listAddresses are the address references of p's sets that the administrator's own rules may name, by the families each
// holds: an alias list that is on, and the set with all lists of a class.
func (p *pfbSettings) listAddresses() map[string][]int {
	out := map[string][]int{}
	for _, l := range p.IPLists {
		if l.Enabled && l.Action == "alias" {
			out[l.ID] = []int{l.family()}
		}
	}
	if p.IPSettings != nil && p.realized() {
		for _, class := range p.IPSettings.Combined {
			out["combined:"+class] = []int{4, 6}
		}
	}
	return out
}

// searchable are the alias lists and combined lists a rule may name, as aliases to search among; family is "" for either.
func (p *pfbSettings) searchable(family string) []address {
	var out []address
	for _, l := range p.IPLists {
		if l.Enabled && l.Action == "alias" && (family == "" || family == l.Family) {
			out = append(out, address{ID: l.ID, Name: l.Name, Description: l.Description, Kind: listKind})
		}
	}
	// A combined list holds both families. Its name is only searched by: the web UI names it by its ID, native as Other.
	if p.IPSettings != nil && p.realized() {
		for _, class := range p.IPSettings.Combined {
			name := "pfBlockerNG " + class
			if class == "native" {
				name += " Other"
			}
			out = append(out, address{ID: "combined:" + class, Name: name, Kind: listKind})
		}
	}
	return out
}

func (l *pfbIPList) family() int {
	if l.Family == "ipv6" {
		return 6
	}
	return 4
}

// pfbPlaceholder is a credential field in a feed's source or a header's value.
var pfbPlaceholder = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

// validatePfBlockerNG checks what Core does not know or would find only at the download; Core judges the rest of the
// document made from d (internal/pfblockerng). checkRule checks a list's rule as one of the administrator's.
func validatePfBlockerNG(d *declaration, checkRule func(path string, r rule, bad func(string, *msg.Error)), bad func(string, *msg.Error)) {
	s := &d.PfBlockerNG
	sets := map[string]*pfbCredentials{}
	seen := map[string]bool{}
	unique := func(p string, v identity, name string) {
		if seen[v.ID] {
			bad(p+"/id", msg.New(fieldIDDuplicate))
		}
		if invalidText(v.Name, true) {
			bad(p+"/name", msg.New(fieldControlCharacters))
		}
		if seen["name:"+name] {
			bad(p+"/name", msg.New(fieldNameTaken))
		}
		seen[v.ID], seen["name:"+name] = true, true
	}
	for i := range s.Credentials {
		c := &s.Credentials[i]
		unique(fmt.Sprintf("/pfblockerng/credentials/%d", i), c.identity, c.Name)
		sets[c.ID] = c
	}
	clear(seen)
	scripts := map[string]bool{}
	for i, s := range s.Scripts {
		unique(fmt.Sprintf("/pfblockerng/scripts/%d", i), s.identity, s.Name)
		scripts[s.ID] = true
		if strings.HasPrefix(strings.ToLower(s.Name), "ip_pre_pfb_") { // Core refuses to save it
			bad(fmt.Sprintf("/pfblockerng/scripts/%d/name", i), msg.New(pfblockerngScriptReserved))
		}
	}
	clear(seen)
	for i, h := range s.Hooks {
		unique(fmt.Sprintf("/pfblockerng/hooks/%d", i), h.identity, h.Name)
	}
	clear(seen)
	feeds := map[string]bool{}
	for _, l := range s.IPLists {
		feeds[l.Family+" "+l.Name+"_custom"] = true // the feed that Core makes of the list's entries
	}
	for i := range s.IPLists {
		l := &s.IPLists[i]
		p := fmt.Sprintf("/pfblockerng/ipLists/%d", i)
		unique(p, l.identity, l.Family+" "+l.Name)
		switch {
		case l.Action == "alias" && (l.Inbound != nil || l.Outbound != nil):
			bad(p+"/action", msg.New(pfblockerngAliasRule))
		case l.Action != "alias" && l.Inbound == nil && l.Outbound == nil:
			bad(p+"/action", msg.New(pfblockerngDirectionRequired))
		case l.Action != "alias" && l.Contents != "":
			bad(p+"/contents", msg.New(pfblockerngContentsAliasOnly))
		}
		if l.Enabled && strings.TrimSpace(l.Entries) == "" && !slices.ContainsFunc(l.Feeds, func(f pfbFeed) bool { return f.State != "disabled" }) {
			bad(p+"/feeds", msg.New(pfblockerngListEmpty))
		}
		if a, err := netip.ParseAddr(l.DownloadFrom); l.DownloadFrom != "" && (err != nil || a.Zone() != "") {
			bad(p+"/downloadFrom", msg.New(policyAddressExpected))
		}
		if l.Script != "" && !strings.HasSuffix(l.Script, ".star") && !scripts[l.Script] { // the latter is pfBlockerNG's own, for Core's check
			bad(p+"/script", msg.New(pfblockerngScriptUnknown))
		}
		// The list's own side of its rule holds one family, as any address of that family does.
		own := ruleSide{Addresses: []string{map[int]string{4: "192.0.2.1", 6: "2001:db8::1"}[l.family()]}}
		for _, side := range []struct {
			name string
			rule *pfbListRule
		}{{"/inbound", l.Inbound}, {"/outbound", l.Outbound}} {
			r := side.rule
			if r == nil {
				continue
			}
			// As a rule of the administrator's. Its own side names the zones, the other one the addresses, so the path below
			// either side is the one in r.
			own.Zones = r.Zones
			whole := rule{identity: l.identity, Enabled: true, Action: "accept", From: own, To: ruleSide{Addresses: r.Addresses, Not: r.Not}, Ports: r.Ports}
			if side.name == "/outbound" {
				whole.From, whole.To = whole.To, whole.From
			}
			checkRule(p+side.name, whole, func(path string, m *msg.Error) {
				for _, s := range []string{"/from/", "/to/"} {
					path = strings.Replace(path, p+side.name+s, p+side.name+"/", 1)
				}
				bad(path, m)
			})
		}
		for j, f := range l.Feeds {
			fp := fmt.Sprintf("%s/feeds/%d", p, j)
			if feeds[l.Family+" "+f.Name] {
				bad(fp+"/name", msg.New(fieldNameTaken))
			}
			feeds[l.Family+" "+f.Name] = true
			if f.Credential != "" && sets[f.Credential] == nil {
				bad(fp+"/credential", msg.New(pfblockerngCredentialUnknown))
				continue
			}
			named := map[string]string{"/userField": f.UserField, "/passwordField": f.PasswordField}
			for _, m := range pfbPlaceholder.FindAllStringSubmatch(f.Source, -1) {
				named["/source"] = firstMissing(sets[f.Credential], named["/source"], m[1])
			}
			for k, h := range f.Headers {
				hp := fmt.Sprintf("/headers/%d/value", k)
				for _, m := range pfbPlaceholder.FindAllStringSubmatch(h.Value, -1) {
					named[hp] = firstMissing(sets[f.Credential], named[hp], m[1])
				}
			}
			switch {
			case f.Credential == "" && (f.UserField != "" || f.PasswordField != "" || len(f.Headers) > 0):
				bad(fp+"/credential", msg.New(pfblockerngCredentialRequired))
				continue
			case f.Credential == "":
				continue // a brace in a source of a feed without credentials is only a brace
			case f.Format == "whois" || f.Format == "asn" || f.Format == "rsync": // Core signs in to no rsync server
				bad(fp+"/credential", msg.New(pfblockerngCredentialNotTaken))
				continue
			}
			if f.UserField+f.PasswordField != "" && pfblockerng.HoldsSignIn(f.Source) {
				if len(f.Headers) > 0 {
					bad(fp+"/headers", msg.New(pfblockerngHeadersNotTaken))
				}
				if m := pfbPlaceholder.FindStringSubmatch(f.Source); m != nil {
					bad(fp+"/source", msg.New(pfblockerngPlaceholder).With(map[string]any{"field": m[1]}))
					continue
				}
			}
			for _, path := range slices.Sorted(maps.Keys(named)) {
				if field := named[path]; field != "" && sets[f.Credential].Secrets[field] == nil {
					bad(fp+path, msg.New(pfblockerngCredentialField).With(map[string]any{"field": field}))
				}
			}
		}
	}
	if s.IPSettings != nil {
		for j, h := range s.IPSettings.AllowedHosts {
			_, e1 := netip.ParsePrefix(h)
			if a, e2 := netip.ParseAddr(h); e1 != nil && (e2 != nil || a.Zone() != "") {
				bad(fmt.Sprintf("/pfblockerng/ipSettings/allowedHosts/%d", j), msg.New(pfblockerngHostsExpected))
			}
		}
	}
}

// firstMissing is have, the first field named so far that c lacks, or else name.
func firstMissing(c *pfbCredentials, have, name string) string {
	if have != "" && c != nil && c.Secrets[have] == nil {
		return have
	}
	return name
}

// checkPfBlockerNGSecrets refuses a secret that Core cannot use.
func checkPfBlockerNGSecrets(d *declaration, secrets secretDocument) []FieldError {
	var out []FieldError
	check := func(path string, refs []channelSecret) {
		for _, s := range refs {
			if s.ref.Unresolved {
				continue
			}
			v := secrets.Scopes["core"][s.ref.Secret].Value
			if v == "" {
				out = append(out, fieldError(path+s.path, msg.New(fieldSecretEmpty)))
			} else if strings.ContainsFunc(v, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
				out = append(out, fieldError(path+s.path, msg.New(fieldControlCharacters)))
			}
		}
	}
	for i := range d.PfBlockerNG.Credentials {
		check(fmt.Sprintf("/pfblockerng/credentials/%d", i), d.PfBlockerNG.Credentials[i].secrets())
	}
	check("/pfblockerng/ipSettings", d.PfBlockerNG.IPSettings.secrets())
	return out
}

// pfBlockerNGChanged reports whether what Core gets differs between two sections, one of them with changed secrets.
func pfBlockerNGChanged(before, after *pfbSettings, changed map[string]bool) bool {
	a, errA := canonical(*before)
	b, errB := canonical(*after)
	return errA != nil || errB != nil || !bytes.Equal(a, b) ||
		slices.ContainsFunc(after.realizedSecrets(), func(h heldSecret) bool { return changed["core\x00"+h.ref.Secret] })
}

func normalizePfBlockerNG(s *pfbSettings) {
	if len(s.IPLists) == 0 {
		s.IPLists = nil
	}
	if len(s.Credentials) == 0 {
		s.Credentials = nil
	}
	if len(s.Scripts) == 0 {
		s.Scripts = nil
	}
	if len(s.Hooks) == 0 {
		s.Hooks = nil
	}
	slices.SortFunc(s.Scripts, func(a, b pfbScript) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(s.Credentials, func(a, b pfbCredentials) int { return strings.Compare(a.ID, b.ID) })
	for i := range s.IPLists {
		l := &s.IPLists[i]
		if l.Contents == "native" {
			l.Contents = ""
		}
		for _, r := range []*pfbListRule{l.Inbound, l.Outbound} {
			if r != nil {
				canonicalizeRefs(r.Addresses, canonicalAddressRef)
				canonicalizeRefs(r.Ports, canonicalPortRef)
				slices.Sort(r.Zones)
				slices.Sort(r.Addresses)
			}
		}
		if a, err := netip.ParseAddr(l.DownloadFrom); err == nil {
			l.DownloadFrom = a.String()
		}
	}
	if s.IPSettings != nil {
		slices.Sort(s.IPSettings.Combined)
	}
}
