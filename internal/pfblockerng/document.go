// Package pfblockerng makes the settings document of pfBlockerNG's Core from Andaru's configuration, and has Core's own
// program judge it. Core's names of things stay in here.
package pfblockerng

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/secret"
)

// Settings is the section pfblockerng of a saved declaration, as internal/config validated it.
type Settings struct {
	IPLists     []IPList      `json:"ipLists"`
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
	Script         string    `json:"script"`
	Entries        string    `json:"entries"`
	ResolveEntries bool      `json:"resolveEntries"`
	Feeds          []Feed    `json:"feeds"`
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

type Credentials struct {
	ID      string            `json:"id"`
	Secrets map[string]Secret `json:"secrets"`
}

// Secret is a reference to a stored secret.
type Secret struct {
	Secret string `json:"secret"`
}

type IPSettings struct {
	Place             string   `json:"place"`
	Deduplicate       bool     `json:"deduplicate"`
	Aggregate         bool     `json:"aggregate"`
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
}

// Read is the section of a declaration, or nil when no list in it is on: pfBlockerNG does not run then.
func Read(declaration json.RawMessage) (*Settings, error) {
	var d struct {
		PfBlockerNG Settings `json:"pfblockerng"`
	}
	if err := json.Unmarshal(declaration, &d); err != nil {
		return nil, fmt.Errorf("decode pfBlockerNG's settings: %w", err)
	}
	s := &d.PfBlockerNG
	if !slices.ContainsFunc(s.IPLists, func(l IPList) bool { return l.Enabled }) {
		return nil, nil
	}
	if s.IPSettings == nil {
		// Core's own defaults.
		s.IPSettings = &IPSettings{Place: "listsFirst", ScheduledUpdates: true, UpdateAt: Slot{Weekday: 7}, BlockPrivateHosts: true}
	}
	return s, nil
}

// Refs are the secrets that the document holds: their names by their paths in the declaration.
func (s *Settings) Refs() map[string]string {
	out := map[string]string{}
	for i, c := range s.Credentials {
		if s.uses(c.ID) {
			for field, ref := range c.Secrets {
				out[fmt.Sprintf("/pfblockerng/credentials/%d/secrets/%s", i, field)] = ref.Secret
			}
		}
	}
	if p := s.IPSettings.Proxy; p != nil && p.Password != nil {
		out["/pfblockerng/ipSettings/proxy/password"] = p.Password.Secret
	}
	if t := s.IPSettings.IPinfoToken; t != nil {
		out["/pfblockerng/ipSettings/ipinfoToken"] = t.Secret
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
	file := func(revision any, doc map[string]map[string]any) string {
		wrapped := map[string]projection{}
		for id, values := range doc {
			wrapped[id] = projection{values}
		}
		return encode(map[string]any{"format": 1, "revision": revision, "projections": wrapped})
	}
	doc := s.document(values(secrets))
	// The same content has the same revision, above 0 and exact in a JSON number.
	sum := sha256.Sum256([]byte(encode(doc)))
	revision := binary.BigEndian.Uint64(sum[:])>>12 + 1
	// The revision is not shown: with the rest of the content, a weak password could be guessed from it.
	const redacted = "<redacted>"
	return file(revision, doc), file(redacted, s.document(func(string) string { return redacted }))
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

// action is Core's word for the list's action and directions.
func (l *IPList) action() string {
	switch {
	case !l.Enabled:
		return "Disabled"
	case l.Action == "alias":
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
		g := map[string]any{
			"name": l.Name, "action": l.action(), "listClass": l.class(), "updateFrequency": every[l.Update.Every],
			"bindAddress": l.DownloadFrom, "preScript": l.Script, "postScript": "", "customList": l.Entries,
			"whoisConvert": l.ResolveEntries, "statesRemoval": true, "feeds": feeds,
		}
		if l.Family == "ipv4" {
			g["suppressionCidr"] = 0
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
	proxyURL, proxyUser, proxyPassword, ipinfo := "", "", "", ""
	if p := ip.Proxy; p != nil {
		proxyURL, proxyUser = p.URL, p.Username
		if p.Password != nil {
			proxyPassword = value(p.Password.Secret)
		}
	}
	if ip.IPinfoToken != nil {
		ipinfo = value(ip.IPinfoToken.Secret)
	}
	schedule := ip.UpdateAt.fields()
	schedule["scheduledUpdates"], schedule["groups"] = ip.ScheduledUpdates, schedules
	schedule["categoryUpdates"], schedule["categoryFrequency"], schedule["categoryProviders"] = false, "Never", []any{}
	return map[string]map[string]any{
		"feeds/ipv4":  {"groups": groups["ipv4"]},
		"feeds/ipv6":  {"groups": groups["ipv6"]},
		"feeds/dnsbl": {"groups": []any{}},
		"credentials": {"sets": sets},
		"schedule":    schedule,
		"ingest": {
			"suppression": true, "suppressionCidrV4": 0, "suppressionCidrV6": 0, "dnsblIp": false,
			"feedHostFilter": ip.BlockPrivateHosts, "feedHostAllowlist": items("cidr", ip.AllowedHosts), "selfAddresses": []any{},
			"proxyUrl": proxyURL, "proxyUser": proxyUser, "proxyPassword": proxyPassword, "proxyUnusable": false,
			"scheduledWorkDisabled": false, "packageDisabled": false, "applyWindow": ip.ApplyWindow,
			"skipFeedLimit": ip.MaxFailures, "feedSanity": ip.CheckText,
		},
		"policy/ip": {
			"dedup": ip.Deduplicate, "aggregate": ip.Aggregate, "aggregates": items("class", ip.Combined), "killStates": false,
			"max": false, "maxLimit": 0, "pMax": false, "pMaxLimit": 0, "dMax": false, "dMaxLimit": 0,
			"countryWhitelistAction": "ignore", "countryBlacklistAction": "none", "countryWhitelist": []any{},
			"etBlock": []any{}, "etMatch": []any{}, "suppressionV4": []any{}, "suppressionV6": []any{},
		},
		"maintenance": {"enabled": true, "scheduledWorkDisabled": false, "metricsExport": false, "clearIpCounters": "never", "clearDnsblCounters": "never"},
		"extras":      {"ipinfoToken": ipinfo},
		// The parts of Core that Andaru does not use yet.
		"policy/dnsbl": {"enabled": false},
		"dns":          {"pfbDnsEnabled": false},
		"crowdsec":     {"enabled": false},
		"spoa":         {"enabled": false},
	}
}

// feed is a feed of a group. Core takes a set of credentials for http and https only: for another source, such as rsync's,
// the user and the password are part of the feed, as they would stand in its URL.
func (s *Settings) feed(f Feed, value func(string) string) map[string]any {
	headers := []any{}
	for _, h := range f.Headers {
		headers = append(headers, map[string]any{"name": h.Name, "value": h.Value})
	}
	out := map[string]any{"header": f.Name, "state": f.State, "format": f.Format, "url": f.Source, "credentials": "",
		"credential": f.Credential, "basicUser": f.UserField, "basicPassword": f.PasswordField, "headers": headers}
	source := strings.ToLower(f.Source)
	if f.UserField+f.PasswordField == "" || f.Format != "rsync" && (strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://")) {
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
