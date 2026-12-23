// Package pfblockerng makes the settings document of pfBlockerNG's Core from Andaru's configuration, and has Core's own
// program judge it. Core's names of things stay in here.
package pfblockerng

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/secret"
)

// Settings is the section pfblockerng of a saved declaration, as internal/config validated it.
type Settings struct {
	IPLists     []IPList      `json:"ipLists"`
	Scripts     []Script      `json:"scripts"`
	Hooks       []Hook        `json:"hooks"`
	Credentials []Credentials `json:"credentials"`
	IPSettings  *IPSettings   `json:"ipSettings"`
}

type IPList struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	Family         string    `json:"family"` // ipv4 or ipv6, as Core names its projections
	Action         string    `json:"action"`
	Contents       string    `json:"contents"`
	Inbound        *ListRule `json:"inbound"`
	Outbound       *ListRule `json:"outbound"`
	Update         Update    `json:"update"`
	DownloadFrom   string    `json:"downloadFrom"`
	Script         string    `json:"script"` // the ID of one of Scripts or the name of one of Core's own
	Entries        string    `json:"entries"`
	ResolveEntries bool      `json:"resolveEntries"`
	Feeds          []Feed    `json:"feeds"`
	Countries      []string  `json:"countries"` // two-letter codes
	// SuppressionLimit is an IPv4 list's own widest network; 0 is the settings'.
	SuppressionLimit int   `json:"suppressionLimit"`
	KillStates       *bool `json:"killStates"` // nil is true
}

// ListRule is the administrator's part of a direction's rule, which Core does not know.
type ListRule struct {
	Zones, Addresses []string
	Not              bool
	Ports            []string
}

type Update struct {
	Every string `json:"every"`
	At    *Slot  `json:"at"`
}

type Slot struct {
	Weekday int `json:"weekday"`
	Hour    int `json:"hour"`
	Minute  int `json:"minute"`
}

type Feed struct {
	Name          string   `json:"name"`
	Source        string   `json:"source"`
	Format        string   `json:"format"`
	State         string   `json:"state"`
	Credential    string   `json:"credential"`
	UserField     string   `json:"userField"`
	PasswordField string   `json:"passwordField"`
	Headers       []Header `json:"headers"`
}

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Script is a list script of the administrator's own.
type Script struct {
	ID      string `json:"id"`
	Name    string `json:"name"` // its file name
	Content string `json:"content"`
}

// Hook is a Starlark hook of the administrator's own, which Core runs before or after an Update: hook_pre_….star or
// hook_post_….star.
type Hook struct {
	Name    string `json:"name"` // its file name
	Content string `json:"content"`
	Timeout int    `json:"timeout"`
	Enabled bool   `json:"enabled"`
}

// HookDir is where the hooks' files are placed for Core.
const HookDir = "/run/pfblockerng/hooks"

// when is the point in time of a hook, which its name says.
func (h Hook) when() string {
	if strings.HasPrefix(h.Name, "hook_post_") {
		return "post"
	}
	return "pre"
}

type Credentials struct {
	ID      string            `json:"id"`
	Secrets map[string]Secret `json:"secrets"`
}

// Secret is a reference to a stored secret. Version is another one for each value it is given, in a declaration as the API
// shows it, which is the one that is rendered.
type Secret struct {
	Secret  string `json:"secret"`
	Version string `json:"version"`
}

type IPSettings struct {
	Place             string   `json:"place"`
	Combined          []string `json:"combined"`
	ScheduledUpdates  bool     `json:"scheduledUpdates"`
	UpdateAt          Slot     `json:"updateAt"`
	ApplyWindow       string   `json:"applyWindow"`
	MaxFailures       int      `json:"maxFailures"`
	CheckText         bool     `json:"checkText"`
	BlockPrivateHosts bool     `json:"blockPrivateHosts"`
	AllowedHosts      []string `json:"allowedHosts"`
	Proxy             *struct {
		URL      string  `json:"url"`
		Username string  `json:"username"`
		Password *Secret `json:"password"`
	} `json:"proxy"`
	IPinfoToken *Secret `json:"ipinfoToken"`
	MaxMind     *struct {
		Account    string `json:"account"`
		LicenseKey Secret `json:"licenseKey"`
	} `json:"maxmind"`
	Suppression bool `json:"suppression"`
	Suppressed  []struct {
		Address string `json:"address"`
	} `json:"suppressed"`
	SuppressionLimitV4 int `json:"suppressionLimitV4"`
	SuppressionLimitV6 int `json:"suppressionLimitV6"`
	Reputation         struct {
		Max               bool     `json:"max"`
		MaxLimit          int      `json:"maxLimit"`
		DMax              bool     `json:"dMax"`
		DMaxLimit         int      `json:"dMaxLimit"`
		PMax              bool     `json:"pMax"`
		PMaxLimit         int      `json:"pMaxLimit"`
		ExcludedCountries []string `json:"excludedCountries"`
	} `json:"reputation"`
	KillStates bool `json:"killStates"`
}

// Suppressed is the network that a suppression entry stands for, as Core takes one: an IPv4 network of /8 to /32 or an
// IPv6 one of /32 to /128, without a zone and not IPv4-mapped. An address alone is its /32 or /128. ok is false for anything else.
func Suppressed(address string) (network netip.Prefix, ok bool) {
	p, err := netip.ParsePrefix(address)
	if err != nil {
		a, err := netip.ParseAddr(address)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	// An IPv4-mapped address is IPv4's to suppress, as IPv4.
	if p.Addr().Is4In6() {
		return netip.Prefix{}, false
	}
	lowest := 32
	if p.Addr().Is4() {
		lowest = 8
	}
	return p.Masked(), p.Bits() >= lowest
}

// Read is the section of a declaration, or nil when no list in it is on: pfBlockerNG does not run then.
func Read(declaration json.RawMessage) (*Settings, error) {
	s, err := section(declaration)
	if err != nil || !slices.ContainsFunc(s.IPLists, func(l IPList) bool { return l.Enabled }) {
		return nil, err
	}
	if s.IPSettings == nil {
		// Core's own defaults, but for the limits: those of a fresh install on pfSense.
		s.IPSettings = &IPSettings{Place: "listsFirst", ScheduledUpdates: true, UpdateAt: Slot{Weekday: 7}, BlockPrivateHosts: true, Suppression: true,
			SuppressionLimitV4: 8, SuppressionLimitV6: 32}
	}
	return s, nil
}

func section(declaration json.RawMessage) (*Settings, error) {
	var d struct {
		PfBlockerNG Settings `json:"pfblockerng"`
	}
	if err := json.Unmarshal(declaration, &d); err != nil {
		return nil, fmt.Errorf("decode pfBlockerNG's settings: %w", err)
	}
	return &d.PfBlockerNG, nil
}

// script is the file name of the script that ref names.
func (s *Settings) script(ref string) string {
	for _, own := range s.Scripts {
		if own.ID == ref {
			return own.Name
		}
	}
	return ref
}

// Refs are the secrets that the document holds, by their paths in the declaration.
func (s *Settings) Refs() map[string]Secret {
	out := map[string]Secret{}
	for i, c := range s.Credentials {
		if s.uses(c.ID) {
			for field, ref := range c.Secrets {
				out[fmt.Sprintf("/pfblockerng/credentials/%d/secrets/%s", i, field)] = ref
			}
		}
	}
	if p := s.IPSettings.Proxy; p != nil && p.Password != nil {
		out["/pfblockerng/ipSettings/proxy/password"] = *p.Password
	}
	if t := s.IPSettings.IPinfoToken; t != nil {
		out["/pfblockerng/ipSettings/ipinfoToken"] = *t
	}
	if m := s.IPSettings.MaxMind; m != nil {
		out["/pfblockerng/ipSettings/maxmind/licenseKey"] = m.LicenseKey
	}
	return out
}

// Sources says of each feed that is on, in a list that is on, where its content comes from, by its FeedID: another value
// needs another download. Its headers count, and a secret where it is part of the address or of a header, as a {field},
// by its version. A country is not among them: Core makes it from the country data, and again when that changes.
func (s *Settings) Sources() map[string]string {
	secrets := map[string]map[string]Secret{}
	for _, c := range s.Credentials {
		secrets[c.ID] = c.Secrets
	}
	out := map[string]string{}
	for i := range s.IPLists {
		if !s.IPLists[i].Enabled {
			continue // Core drops what it has of a list that is off, and of a feed
		}
		for _, f := range s.IPLists[i].Feeds {
			if f.State == "disabled" {
				continue
			}
			source, text := f.Format+" "+f.Source, f.Source
			for _, h := range f.Headers {
				text += " " + h.Value
				source += " " + strconv.Quote(h.Name) + strconv.Quote(h.Value) // a header may choose what the server answers
			}
			for _, field := range sortedKeys(secrets[f.Credential]) {
				if ref := secrets[f.Credential][field]; strings.Contains(text, "{"+field+"}") {
					source += " " + ref.Secret + " " + ref.Version
				}
			}
			sum := sha256.Sum256([]byte(source)) // an address may hold a key
			out[s.IPLists[i].FeedID(f.Name)] = hex.EncodeToString(sum[:8])
		}
	}
	return out
}

func (s *Settings) uses(credential string) bool {
	return slices.ContainsFunc(s.IPLists, func(l IPList) bool {
		return slices.ContainsFunc(l.Feeds, func(f Feed) bool { return f.Credential == credential })
	})
}

// File is the content of the file that Core reads its settings from, and the content as it may be shown.
func (s *Settings) File(secrets map[string]secret.SecretValue) (content, shown string) {
	type projection struct {
		Values map[string]any `json:"values"`
	}
	const redacted = "<redacted>"
	hidden := s.document(func(string) string { return redacted })
	// The same configuration has the same revision, above 0 and exact in a JSON number. Core logs it and a preview shows it,
	// so it is not made from the secrets' values, which could be guessed from it, but from their versions. It follows every
	// script, as one that a list names may load any other. It does not follow the hooks: the engine asks for an Update while
	// the lists are not made from the revision that is placed, and a hook changes nothing of them. Core reads the rows and
	// the hooks' files at each Update.
	scripts := map[string]string{}
	for _, own := range s.Scripts {
		scripts[own.Name] = own.Content
	}
	lists := maps.Clone(hidden)
	delete(lists, "hooks")
	sum := sha256.Sum256([]byte(encode([]any{lists, s.Refs(), scripts})))
	revision := binary.BigEndian.Uint64(sum[:])>>12 + 1
	file := func(doc map[string]map[string]any) string {
		wrapped := map[string]projection{}
		for id, values := range doc {
			wrapped[id] = projection{values}
		}
		return encode(map[string]any{"format": 1, "revision": revision, "projections": wrapped})
	}
	return file(s.document(values(secrets))), file(hidden)
}

// values gives a secret's value by its name, for the document to hold.
func values(secrets map[string]secret.SecretValue) func(string) string {
	return func(name string) string { return string(secrets[name]) }
}

// encode is v as indented JSON, its keys sorted.
func encode(v any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		panic(err) // strings, numbers, maps and slices only
	}
	return b.String()
}

// every are Core's update frequencies.
var every = map[string]string{"never": "Never", "1h": "01hour", "2h": "02hours", "3h": "03hours", "4h": "04hours", "6h": "06hours",
	"8h": "08hours", "12h": "12hours", "daily": "EveryDay", "weekly": "Weekly"}

// classes are Core's words for an action and for what an alias list is prepared as.
var classes = map[string]string{"deny": "Deny", "permit": "Permit", "match": "Match", "native": "Native"}

// class is what Core prepares the list as.
func (l *IPList) class() string {
	switch {
	case l.Action != "alias":
		return l.Action
	case l.Contents == "":
		return "native"
	}
	return l.Contents
}

// narrowed says whether a direction's rule holds for some traffic only.
func (l *IPList) narrowed() bool {
	return slices.ContainsFunc([]*ListRule{l.Inbound, l.Outbound}, func(r *ListRule) bool {
		return r != nil && (len(r.Zones)+len(r.Addresses)+len(r.Ports) > 0 || r.Not)
	})
}

// action is Core's word for the list's action and directions. From pfBlockerNG#5119 on, Core takes an address out of a Deny
// list only when an earlier one blocks it in at least the same directions, and it does not know what Andaru's rules narrow.
// So a narrowed Deny list goes to Core as an alias list of the class deny, which stands in for no other list and no other
// list for it. Its set has the same name.
func (l *IPList) action() string {
	switch {
	case !l.Enabled:
		return "Disabled"
	case l.Action == "alias" || l.Action == "deny" && l.narrowed():
		return "Alias_" + classes[l.class()]
	case l.Inbound != nil && l.Outbound != nil:
		return classes[l.Action] + "_Both"
	case l.Inbound != nil:
		return classes[l.Action] + "_Inbound"
	}
	return classes[l.Action] + "_Outbound"
}

func (s Slot) fields() map[string]any {
	return map[string]any{"weekday": s.Weekday, "hour": s.Hour, "minute": s.Minute}
}

// document is Core's settings document: the fields of each of its projections. It states every field that Core reads for
// IP lists, also one at Core's default, which could change, and that the other parts of Core are off. value gives a secret.
func (s *Settings) document(value func(name string) string) map[string]map[string]any {
	ip := s.IPSettings
	groups := map[string][]any{"ipv4": {}, "ipv6": {}}
	schedules := []any{}
	for i := range s.IPLists {
		l := &s.IPLists[i]
		feeds := []any{}
		for _, f := range l.Feeds {
			feeds = append(feeds, s.feed(f, value))
		}
		for _, code := range l.Countries { // after the feeds, as path counts on
			feeds = append(feeds, s.feed(Feed{Name: CountryFeed(l.Name, code), State: "enabled", Format: "geoip", Source: code}, value))
		}
		g := map[string]any{
			"name": l.Name, "action": l.action(), "listClass": l.class(), "updateFrequency": every[l.Update.Every],
			"bindAddress": l.DownloadFrom, "preScript": s.script(l.Script), "postScript": "", "customList": l.Entries,
			"whoisConvert": l.ResolveEntries, "statesRemoval": l.KillStates == nil || *l.KillStates, "feeds": feeds,
		}
		if l.Family == "ipv4" {
			g["suppressionCidr"] = l.SuppressionLimit
		}
		groups[l.Family] = append(groups[l.Family], g)
		if l.Update.At != nil {
			slot := l.Update.At.fields()
			slot["id"], slot["override"] = l.Family+"/"+l.Name, true
			schedules = append(schedules, slot)
		}
	}
	sets := []any{}
	for _, c := range s.Credentials {
		if !s.uses(c.ID) {
			continue
		}
		fields := []any{}
		for _, name := range sortedKeys(c.Secrets) {
			fields = append(fields, map[string]any{"name": name, "value": value(c.Secrets[name].Secret)})
		}
		sets = append(sets, map[string]any{"id": c.ID, "values": fields})
	}
	proxyURL, proxyUser, proxyPassword, ipinfo, account, licenseKey := "", "", "", "", "", ""
	if p := ip.Proxy; p != nil {
		proxyURL, proxyUser = p.URL, p.Username
		if p.Password != nil {
			proxyPassword = value(p.Password.Secret)
		}
	}
	if ip.IPinfoToken != nil {
		ipinfo = value(ip.IPinfoToken.Secret)
	}
	if m := ip.MaxMind; m != nil {
		account, licenseKey = m.Account, value(m.LicenseKey.Secret)
	}
	schedule := ip.UpdateAt.fields()
	schedule["scheduledUpdates"], schedule["groups"] = ip.ScheduledUpdates, schedules
	schedule["categoryUpdates"], schedule["categoryFrequency"], schedule["categoryProviders"] = false, "Never", []any{}
	suppressed := map[bool][]string{} // by whether IPv4
	for _, e := range ip.Suppressed {
		if p, ok := Suppressed(e.Address); ok {
			suppressed[p.Addr().Is4()] = append(suppressed[p.Addr().Is4()], p.String())
		}
	}
	rep := ip.Reputation
	hooks := []any{}
	for i, h := range s.Hooks {
		hooks = append(hooks, map[string]any{"id": strconv.Itoa(i), "when": h.when(), "script": h.Name, "timeout": h.Timeout, "enabled": h.Enabled, "credentialSets": []any{}})
	}
	return map[string]map[string]any{
		"feeds/ipv4":  {"groups": groups["ipv4"]},
		"feeds/ipv6":  {"groups": groups["ipv6"]},
		"feeds/dnsbl": {"groups": []any{}},
		"credentials": {"sets": sets},
		"schedule":    schedule,
		"ingest": {
			"suppression": ip.Suppression, "suppressionCidrV4": ip.SuppressionLimitV4, "suppressionCidrV6": ip.SuppressionLimitV6, "dnsblIp": false,
			"feedHostFilter": ip.BlockPrivateHosts, "feedHostAllowlist": items("cidr", ip.AllowedHosts), "selfAddresses": []any{},
			"proxyUrl": proxyURL, "proxyUser": proxyUser, "proxyPassword": proxyPassword, "proxyUnusable": false,
			"scheduledWorkDisabled": false, "packageDisabled": false, "applyWindow": ip.ApplyWindow,
			"skipFeedLimit": ip.MaxFailures, "feedSanity": ip.CheckText, "requireConverterScripts": true,
		},
		"policy/ip": {
			"dedup": true, "aggregate": true, "aggregates": items("class", ip.Combined), "killStates": ip.KillStates,
			"max": rep.Max, "maxLimit": rep.MaxLimit, "pMax": rep.PMax, "pMaxLimit": rep.PMaxLimit, "dMax": rep.DMax, "dMaxLimit": rep.DMaxLimit,
			// Max and dMax block the /24s of every country but the excluded ones, pMax those of all. The actions' other value
			// writes lists for a Match rule, which Andaru has no use for.
			"countryWhitelistAction": "ignore", "countryBlacklistAction": "block", "countryWhitelist": items("code", rep.ExcludedCountries),
			"etBlock": []any{}, "etMatch": []any{}, "suppressionV4": items("cidr", suppressed[true]), "suppressionV6": items("cidr", suppressed[false]),
		},
		"maintenance": {"enabled": true, "scheduledWorkDisabled": false, "metricsExport": false, "clearIpCounters": "never", "clearDnsblCounters": "never"},
		// The locale names countries in Core's own texts, which Andaru does not show.
		"extras": {"ipinfoToken": ipinfo, "maxmindAccount": account, "maxmindKey": licenseKey, "maxmindLocale": "en", "maxmindCsvDisabled": false},
		"hooks":  {"rows": hooks},
		// The parts of Core that Andaru does not use yet.
		"policy/dnsbl": {"enabled": false},
		"dns":          {"pfbDnsEnabled": false},
		"crowdsec":     {"enabled": false},
		"spoa":         {"enabled": false},
	}
}

// HoldsSignIn says whether a feed's user and password are part of the feed itself, as they would stand in its URL: Core signs
// in with a set of credentials over http and https only. It then fills in no {field} either.
func HoldsSignIn(source string) bool {
	source = strings.ToLower(source)
	return !strings.HasPrefix(source, "http://") && !strings.HasPrefix(source, "https://")
}

// CountryFeed is the name of the feed that holds a country's addresses in the list. The administrator never sees it.
func CountryFeed(list, code string) string { return list + "_country_" + code }

// feed is a feed of a group.
func (s *Settings) feed(f Feed, value func(string) string) map[string]any {
	headers := []any{}
	for _, h := range f.Headers {
		headers = append(headers, map[string]any{"name": h.Name, "value": h.Value})
	}
	out := map[string]any{"header": f.Name, "state": f.State, "format": f.Format, "url": f.Source, "credentials": "",
		"credential": f.Credential, "basicUser": f.UserField, "basicPassword": f.PasswordField, "headers": headers}
	if f.UserField+f.PasswordField == "" || !HoldsSignIn(f.Source) {
		return out
	}
	for _, c := range s.Credentials {
		if c.ID == f.Credential {
			field := func(name string) string {
				if name == "" {
					return ""
				}
				return value(c.Secrets[name].Secret)
			}
			out["credentials"] = url.UserPassword(field(f.UserField), field(f.PasswordField)).String()
		}
	}
	out["credential"], out["basicUser"], out["basicPassword"] = "", "", ""
	return out
}

// items are Core's lists of one-field objects.
func items(field string, values []string) []any {
	out := []any{}
	for _, v := range values {
		out = append(out, map[string]any{field: v})
	}
	return out
}
