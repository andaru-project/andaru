// Package pfblockerng makes the settings document of pfBlockerNG's Core from Andaru's configuration, and has Core's own
// program judge it. Core's names of things stay in here.
package pfblockerng

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/secret"
)

// Settings is the section pfblockerng of a saved declaration, as internal/config validated it.
type Settings struct {
	IPFeeds     []Feed        `json:"ipFeeds"`
	IPLists     []IPList      `json:"ipLists"`
	DNSFeeds    []Feed        `json:"dnsFeeds"`
	DNSLists    []DNSList     `json:"dnsLists"`
	Scripts     []Script      `json:"scripts"`
	Hooks       []Hook        `json:"hooks"`
	Users       []User        `json:"users"`
	UserGroups  []UserGroup   `json:"userGroups"`
	Policies    []Policy      `json:"policies"`
	Credentials []Credentials `json:"credentials"`
	IPSettings  *IPSettings   `json:"ipSettings"`
	DNSSettings *DNSSettings  `json:"dnsSettings"`
	// localDomain is the domain of the box's own network, "" without a DNS service.
	localDomain string
	// Encrypted is no part of the section: it comes from the DNS service.
	Encrypted Encrypted `json:"-"`
	// Unlogged has pfB-DNS log no answer and no block. It comes from the log settings.
	Unlogged bool `json:"-"`
}

// Encrypted is how pfB-DNS answers beside plain DNS, on the same addresses.
type Encrypted struct {
	DoT, DoH, DoQ bool
	DoHPort       int
	Name          string // what clients know it as, answered with the address that was asked
	DDR           bool   // answer _dns.resolver.arpa (RFC 9462)
	VIPOnly       bool   // listen only on Resolver VIPs (plus loopback)
}

type IPList struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Enabled  bool      `json:"enabled"`
	Family   string    `json:"family"` // ipv4 or ipv6, as Core names its projections
	Action   string    `json:"action"`
	Contents string    `json:"contents"`
	Inbound  *ListRule `json:"inbound"`
	Outbound *ListRule `json:"outbound"`
	Entries  []Entry   `json:"entries"`
	// CIDRLimit is an IPv4 list's own widest network; 0 is the settings'.
	CIDRLimit  int   `json:"cidrLimit"`
	KillStates *bool `json:"killStates"` // nil is true
	// Log is the administrator's part, as a ListRule is: the firewall's rules log, and Core does not know it.
	Log *bool `json:"log"` // nil is true
}

// familyDNS is the family of the feeds of DNS lists, as Core names their projection. The declaration does not state it.
const familyDNS = "dnsbl"

// DNSList is one list of what pfB-DNS blocks.
type DNSList struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Enabled bool       `json:"enabled"`
	Entries []DNSEntry `json:"entries"`
	// Response is its own answer to a blocked name; "" is the settings'. Top1M leaves the settings' TOP1M out of it.
	Response string `json:"response"`
	Top1M    bool   `json:"top1m"`
	// PolicyOnly has the list block only for the clients of the policies that name it.
	PolicyOnly bool `json:"policyOnly"`
}

// DNSEntry is a feed of a DNS list, by its ID, or a category such as ut1/adult, and what is done with the names in it.
type DNSEntry struct {
	Kind    string    `json:"kind"`
	Ref     string    `json:"ref"`
	Enabled bool      `json:"enabled"`
	Action  DNSAction `json:"action"`
}

type DNSAction string

const (
	DNSDeny   DNSAction = "deny"
	DNSPermit DNSAction = "permit"
	DNSNoAAAA DNSAction = "noAaaa" // hides the IPv6 addresses of the names
)

// core is Core's word for the action.
func (a DNSAction) core() string { return strings.ToLower(string(a)) }

// Entry is one source of a list's addresses. Its kinds and what each refers to are Core's: the ID of a feed, the code of a
// country, or an AS number such as AS64500.
type Entry struct {
	Kind    string `json:"kind"` // feed, country or asn
	Ref     string `json:"ref"`
	Enabled bool   `json:"enabled"`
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

// FeedState is whether a feed is downloaded.
type FeedState string

const feedEnabled FeedState = "enabled"

// customSource is the kind of a feed whose content is its Text.
const customSource = "custom"

// Feed is a feed, which any list of its family, or any DNS list, may refer to. Core takes the source and the script of one whose
// ID its catalog has from there.
type Feed struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Family      string    `json:"family"`
	Kind        string    `json:"kind"`        // download, or custom, whose content is Text
	CatalogFeed string    `json:"catalogFeed"` // the one that this is a variant of
	State       FeedState `json:"state"`
	// SkipCertificateCheck and AllowOldTLS are for a server that has no valid certificate, or no newer TLS.
	SkipCertificateCheck bool     `json:"skipCertificateCheck"`
	AllowOldTLS          bool     `json:"allowOldTls"`
	Update               *Update  `json:"update"` // nil is never
	DownloadFrom         string   `json:"downloadFrom"`
	Source               string   `json:"source"`
	Mirrors              []string `json:"mirrors"` // tried in order when Source fails
	Format               string   `json:"format"`
	Credential           string   `json:"credential"`
	UserField            string   `json:"userField"`
	PasswordField        string   `json:"passwordField"`
	Headers              []Header `json:"headers"`
	Script               string   `json:"script"` // the ID of one of Scripts or the name of one of Core's own
	Text                 string   `json:"text"`
	Content              string   `json:"content"` // what Text is, in a DNS list: domains, regex or tlds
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
	Name    string            `json:"name"`
	Secrets map[string]Secret `json:"secrets"`
}

// Secret is a reference to a stored secret. Version is another one for each value it is given, in a declaration as the API
// shows it, which is the one that is rendered.
type Secret struct {
	Secret  string `json:"secret"`
	Version string `json:"version"`
}

// Source is where the data of countries or of AS numbers comes from, by Core's name for it.
type Source string

const (
	SourceMaxMind     Source = "maxmind"
	SourceIPinfo      Source = "ipinfo"
	SourceIP2Location Source = "ip2location"
)

// sourceNames are the names that the texts have for the sources.
var sourceNames = map[Source]string{SourceMaxMind: "MaxMind", SourceIPinfo: "IPinfo", SourceIP2Location: "IP2Location"}

// countries is the source of the data of countries.
func (s *IPSettings) countries() Source { return cmp.Or(s.CountrySource, SourceMaxMind) }

// asns is the source of the data of AS numbers.
func (s *IPSettings) asns() Source { return cmp.Or(s.ASNSource, SourceIPinfo) }

// AppSecFailureAction controls what HAProxy does if an AppSec request cannot be checked.
type AppSecFailureAction string

const (
	DefaultAppSecTimeout                         = 500 * time.Millisecond
	AppSecFailurePassthrough AppSecFailureAction = "passthrough"
	AppSecFailureDeny        AppSecFailureAction = "deny"
)

type IPSettings struct {
	Place             string   `json:"place"`
	Combined          []string `json:"combined"`
	ScheduledUpdates  bool     `json:"scheduledUpdates"`
	UpdateAt          Slot     `json:"updateAt"`
	MaxFailures       int      `json:"maxFailures"`
	CheckText         bool     `json:"checkText"`
	BlockPrivateHosts bool     `json:"blockPrivateHosts"`
	AllowedHosts      []string `json:"allowedHosts"`
	Proxy             *struct {
		URL      string  `json:"url"`
		Username string  `json:"username"`
		Password *Secret `json:"password"`
	} `json:"proxy"`
	CountrySource    Source  `json:"countrySource"`
	ASNSource        Source  `json:"asnSource"`
	IPinfoToken      *Secret `json:"ipinfoToken"`
	IP2LocationToken *Secret `json:"ip2locationToken"`
	MaxMind          *struct {
		Account    string `json:"account"`
		LicenseKey Secret `json:"licenseKey"`
	} `json:"maxmind"`
	ReservedFilter bool `json:"reservedFilter"`
	CIDRLimitV4    int  `json:"cidrLimitV4"`
	CIDRLimitV6    int  `json:"cidrLimitV6"`
	Reputation     struct {
		Max               bool     `json:"max"`
		MaxLimit          int      `json:"maxLimit"`
		DMax              bool     `json:"dMax"`
		DMaxLimit         int      `json:"dMaxLimit"`
		PMax              bool     `json:"pMax"`
		PMaxLimit         int      `json:"pMaxLimit"`
		ExcludedCountries []string `json:"excludedCountries"`
	} `json:"reputation"`
	KillStates bool `json:"killStates"`
	// HAProxy has Core answer an add-on over its SPOA socket, from the Deny lists and from CrowdSec.
	HAProxy bool `json:"haproxy"`
	// CrowdSec is the CrowdSec server whose decisions Core's bouncer keeps in the sets crowdsec_v4 and crowdsec_v6; nil is none.
	CrowdSec *struct {
		Enabled bool   `json:"enabled"`
		URL     string `json:"url"`
		Key     Secret `json:"key"`
		// Log is the administrator's part, as a list's is: the firewall's rules log, and Core does not know it.
		Log    bool `json:"log"`
		AppSec *struct {
			URL           string              `json:"url"`
			Timeout       string              `json:"timeout"`
			FailureAction AppSecFailureAction `json:"failureAction"`
		} `json:"appsec"`
		Captcha *struct {
			Provider string `json:"provider"`
			SiteKey  string `json:"siteKey"`
			Secret   Secret `json:"secret"`
		} `json:"captcha"`
	} `json:"crowdsec"`
}

// DNSSettings are the settings of all DNS lists, and what pfB-DNS blocks or changes by itself. internal/config says what each is.
type DNSSettings struct {
	Response              string   `json:"response"`
	Wildcard              bool     `json:"wildcard"`
	WildcardExclusions    []string `json:"wildcardExclusions"`
	TLDAllow              bool     `json:"tldAllow"`
	TLDs                  []string `json:"tlds"`
	Top1M                 bool     `json:"top1m"`
	Top1MSource           string   `json:"top1mSource"`
	Top1MCount            int      `json:"top1mCount"`
	Top1MTLDs             []string `json:"top1mTlds"`
	CloudflareToken       *Secret  `json:"cloudflareToken"`
	IDN                   string   `json:"idn"`
	IDNMalicious          bool     `json:"idnMalicious"`
	IDNSuspicious         bool     `json:"idnSuspicious"`
	CNAMEValidation       bool     `json:"cnameValidation"`
	SafeSearch            bool     `json:"safeSearch"`
	YouTube               string   `json:"youtube"`
	BlockDoH              bool     `json:"blockDoh"`
	DoHServers            []string `json:"dohServers"`
	Parsing               string   `json:"parsing"`
	ShortRegex            bool     `json:"shortRegex"`
	SharedSuffixes        bool     `json:"sharedSuffixes"`
	AllowSharedSuffixes   bool     `json:"allowSharedSuffixes"`
	FeedsAtPublicSuffixes string   `json:"feedsAtPublicSuffixes"`
	FeedsAtSharedSuffixes string   `json:"feedsAtSharedSuffixes"`
	Categories            string   `json:"categories"`
}

// Core's words for the settings that it names otherwise.
var (
	idnModes     = map[string]string{"off": "off", "confusable": "confusable", "all": "on"}
	youtubeModes = map[string]string{"off": "Disable", "moderate": "Moderate", "strict": "Strict"}
)

// passedTLDs is tlds and those that always pass TLD Allow, as on pfSense: of the box's own network, and of the reverse names of
// addresses.
func (s *Settings) passedTLDs(tlds []string) []string {
	out := slices.Concat(tlds, []string{"arpa"})
	if local := s.localDomain[strings.LastIndexByte(s.localDomain, '.')+1:]; local != "" {
		out = append(out, local)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// dohSelection is what Core is to block of its own DoH servers: a name after = is that server alone, and * is every one, which
// no servers stand for.
func dohSelection(servers []string) []string {
	if len(servers) == 0 {
		return []string{"*"}
	}
	var out []string
	for _, server := range servers {
		out = append(out, "="+server)
	}
	return out
}

// Blocks says whether s blocks or changes a name with no list on.
func (s *DNSSettings) Blocks() bool {
	return s.TLDAllow || s.IDN != "off" || s.SafeSearch || s.YouTube != "off" || s.BlockDoH
}

// Read is the section of a declaration, or nil when no list in it and no CrowdSec is on and no setting blocks by itself. Core may
// still run then, to answer DNS (ForDNS).
func Read(declaration json.RawMessage) (*Settings, error) {
	s, err := section(declaration)
	if err != nil || !s.on() {
		return nil, err
	}
	return s, nil
}

// DNS says whether pfB-DNS answers DNS, and whom it asks.
type DNS string

const (
	DNSOff       DNS = ""
	DNSRecursive DNS = "recursive" // asks Unbound
	// The forward modes use Core's transport names.
	DNSForward      DNS = "normal"
	DNSForwardTLS   DNS = "dot"
	DNSForwardHTTPS DNS = "doh"
	DNSForwardQUIC  DNS = "doq"
	DNSForwardODoH  DNS = "odoh"
)

// ForDNS are the settings of a box where Core only answers DNS: no list, and nothing for it to update.
func ForDNS() *Settings {
	s, _ := section(json.RawMessage("{}"))
	s.IPSettings.ScheduledUpdates = false
	return s
}

func (s *Settings) on() bool {
	return slices.ContainsFunc(s.IPLists, func(l IPList) bool { return l.Enabled }) || s.blocksNames() || s.CrowdSec()
}

// CrowdSecID is what the rules of CrowdSec's two sets and their counters are known by, where a group has its ID.
const CrowdSecID = "crowdsec"

// CrowdSecTable is the set of CrowdSec's bans for a family, 4 or 6.
func CrowdSecTable(family int) string { return fmt.Sprintf("crowdsec_v%d", family) }

// CrowdSec says whether Core's CrowdSec bouncer is on.
func (s *Settings) CrowdSec() bool {
	return s.IPSettings != nil && s.IPSettings.CrowdSec != nil && s.IPSettings.CrowdSec.Enabled
}

// blocksNames says that a DNS list is on, or a setting or policy that blocks by itself. All work only while pfB-DNS answers DNS.
func (s *Settings) blocksNames() bool {
	return s.BlocksByItself() || slices.ContainsFunc(s.DNSLists, func(l DNSList) bool { return l.Enabled })
}

// top1M says that TOP1M is on, in the DNS settings or in a policy that is on: Core downloads it for either.
func (s *Settings) top1M() bool {
	return s.DNSSettings.Top1M || slices.ContainsFunc(s.Policies, func(p Policy) bool { return p.Enabled && p.Top1M != nil && *p.Top1M })
}

// ut1 is the archive of the category blacklists of the university Toulouse Capitole, the one provider of categories.
const ut1 = "https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz"

// categories are those that a DNS list which is on uses.
func (s *Settings) categories() []string {
	var out []string
	for _, l := range s.DNSLists {
		for _, e := range l.Entries {
			if l.Enabled && e.Enabled && e.Kind == "category" {
				out = append(out, e.Ref)
			}
		}
	}
	return out
}

// feeds are the feeds of all lists.
func (s *Settings) feeds() []Feed { return slices.Concat(s.IPFeeds, s.DNSFeeds) }

func section(declaration json.RawMessage) (*Settings, error) {
	var d struct {
		PfBlockerNG Settings `json:"pfblockerng"`
		DNS         struct {
			LocalDomain string `json:"localDomain"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(declaration, &d); err != nil {
		return nil, fmt.Errorf("decode pfBlockerNG's settings: %w", err)
	}
	s := &d.PfBlockerNG
	for i := range s.DNSFeeds {
		s.DNSFeeds[i].Family = familyDNS
	}
	if s.IPSettings == nil {
		// Core's own defaults, but for the limits: those of a fresh install on pfSense.
		s.IPSettings = &IPSettings{Place: "listsFirst", ScheduledUpdates: true, UpdateAt: Slot{Weekday: 7}, BlockPrivateHosts: true, ReservedFilter: true,
			CIDRLimitV4: 8, CIDRLimitV6: 32}
	}
	s.localDomain = d.DNS.LocalDomain
	if s.DNSSettings == nil { // those of a fresh install on pfSense
		s.DNSSettings = &DNSSettings{Response: "null", Top1MSource: "tranco", Top1MCount: 1000, IDN: "off", IDNMalicious: true, YouTube: "off", Parsing: "ports",
			SharedSuffixes: true, FeedsAtPublicSuffixes: "honor", FeedsAtSharedSuffixes: "honor", Categories: "daily"}
	}
	return s, nil
}

// inUse is what an Update makes the lists from: the lists and entries that are on, the feeds that these refer to, and the
// credentials and scripts of those feeds. A script may load any other, so with one of the administrator's own all are in use.
func (s *Settings) inUse() *Settings {
	used := *s
	used.IPLists, used.IPFeeds, used.DNSLists, used.DNSFeeds, used.Credentials, used.Hooks = nil, nil, nil, nil, nil, nil
	// Core follows CrowdSec's settings and the switch for HAProxy at once, without an Update.
	ip := *s.IPSettings
	ip.CrowdSec = nil
	ip.HAProxy = false
	used.IPSettings = &ip
	refs := map[string]bool{}
	for _, l := range s.IPLists {
		if !l.Enabled {
			continue
		}
		l.Entries = slices.DeleteFunc(slices.Clone(l.Entries), func(e Entry) bool { return !e.Enabled })
		for _, e := range l.Entries {
			refs[e.Ref] = true
		}
		used.IPLists = append(used.IPLists, l)
	}
	named := map[string]bool{}
	for _, l := range s.DNSLists {
		if !l.Enabled {
			continue
		}
		l.Entries = slices.DeleteFunc(slices.Clone(l.Entries), func(e DNSEntry) bool { return !e.Enabled })
		for _, e := range l.Entries {
			named[e.Ref] = true
		}
		used.DNSLists = append(used.DNSLists, l)
	}
	used.IPFeeds = slices.DeleteFunc(slices.Clone(s.IPFeeds), func(f Feed) bool { return !refs[f.ID] })
	used.DNSFeeds = slices.DeleteFunc(slices.Clone(s.DNSFeeds), func(f Feed) bool { return !named[f.ID] })
	for _, c := range s.Credentials {
		if used.uses(c.ID) {
			used.Credentials = append(used.Credentials, c)
		}
	}
	if !slices.ContainsFunc(used.feeds(), func(f Feed) bool { return s.script(f.Script) != f.Script }) {
		used.Scripts = nil
	}
	return &used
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
	if t := s.IPSettings.IP2LocationToken; t != nil {
		out["/pfblockerng/ipSettings/ip2locationToken"] = *t
	}
	if m := s.IPSettings.MaxMind; m != nil {
		out["/pfblockerng/ipSettings/maxmind/licenseKey"] = m.LicenseKey
	}
	if s.CrowdSec() { // one that is off gives Core no key
		out["/pfblockerng/ipSettings/crowdsec/key"] = s.IPSettings.CrowdSec.Key
		if c := s.IPSettings.CrowdSec.Captcha; s.IPSettings.HAProxy && c != nil {
			out["/pfblockerng/ipSettings/crowdsec/captcha/secret"] = c.Secret
		}
	}
	if t := s.DNSSettings.CloudflareToken; t != nil {
		out["/pfblockerng/dnsSettings/cloudflareToken"] = *t
	}
	return out
}

func (s *Settings) uses(credential string) bool {
	return slices.ContainsFunc(s.feeds(), func(f Feed) bool { return f.Credential == credential })
}

// File is the content of the file that Core reads its settings from, and the content as it may be shown.
func (s *Settings) File(secrets map[string]secret.SecretValue, dns DNS) (content, shown string) {
	type projection struct {
		Values map[string]any `json:"values"`
	}
	const redacted = "<redacted>"
	hide := func(string) string { return redacted }
	// The same configuration has the same revision, above 0 and exact in a JSON number. Core logs it and a preview shows it,
	// so it is not made from the secrets' values, which could be guessed from it, but from their versions. It is the pending
	// token too, by which Core starts an Update (WithToken), so it follows only what the lists are made from. The rest, such as
	// a feed that no list has and the hooks, Core reads at each Update. What pfB-DNS does, it follows at once, but Core makes
	// the DNS lists only while it answers DNS. Whether a block is logged is part of those lists.
	used, blocks := s.inUse(), dns != DNSOff && s.blocksNames()
	used.Unlogged = used.Unlogged && blocks
	scripts := map[string]string{}
	for _, own := range used.Scripts {
		scripts[own.Name] = own.Content
	}
	sum := sha256.Sum256([]byte(encode([]any{used.document(hide, DNSOff), blocks, used.Refs(), scripts})))
	revision := binary.BigEndian.Uint64(sum[:])>>12 + 1
	file := func(doc map[string]map[string]any) string {
		wrapped := map[string]projection{}
		for id, values := range doc {
			wrapped[id] = projection{values}
		}
		return encode(map[string]any{"format": 1, "revision": revision, "projections": wrapped})
	}
	return file(s.document(values(secrets), dns)), file(s.document(hide, dns))
}

// FileState is what a settings file says of itself.
type FileState struct {
	Revision uint64
	// Token is the pending token, "" without one. Core puts the file's settings into effect in an Update of its own when it
	// has the token of none that it put into effect.
	Token string `json:"pendingToken"`
	// ServesDNS says that Core answers DNS by the file.
	ServesDNS bool `json:"-"`
	// Lists says that a list is on or a DNS setting that blocks by itself, and IPLists that an IP list is on.
	Lists, IPLists bool `json:"-"`
	// CrowdSec says that Core's CrowdSec bouncer is on.
	CrowdSec bool `json:"-"`
	// HAProxy says that Core answers an add-on over its SPOA socket.
	HAProxy bool `json:"-"`
}

// ReadFile is the state of a settings file. Its error says nothing of the content, which holds secrets.
func ReadFile(content []byte) (FileState, error) {
	type group struct{ Action string }
	type lists struct {
		Values struct{ Groups []group }
	}
	var f struct {
		FileState
		Projections struct {
			DNS struct {
				Values struct{ PfbDNSEnabled bool }
			}
			CrowdSec struct {
				Values struct{ Enabled, SPOA bool }
			}
			SPOA struct {
				Values struct{ Enabled bool }
			}
			IPv4  lists `json:"feeds/ipv4"`
			IPv6  lists `json:"feeds/ipv6"`
			Names struct {
				Values struct{ Enabled bool }
			} `json:"policy/dnsbl"`
		}
	}
	if json.Unmarshal(content, &f) != nil || f.Revision == 0 {
		return FileState{}, errors.New("pfBlockerNG's settings file does not read")
	}
	f.ServesDNS = f.Projections.DNS.Values.PfbDNSEnabled
	f.CrowdSec = f.Projections.CrowdSec.Values.Enabled
	f.HAProxy = f.Projections.SPOA.Values.Enabled || f.CrowdSec && f.Projections.CrowdSec.Values.SPOA
	f.IPLists = slices.ContainsFunc(slices.Concat(f.Projections.IPv4.Values.Groups, f.Projections.IPv6.Values.Groups), func(g group) bool { return g.Action != "Disabled" })
	f.Lists = f.IPLists || f.Projections.Names.Values.Enabled
	return f.FileState, nil
}

// WithToken is a settings file with its pending token: its revision, which follows all that an Update makes the lists from.
func WithToken(content []byte) ([]byte, error) {
	f, err := ReadFile(content)
	if err != nil {
		return nil, err
	}
	doc := map[string]json.RawMessage{}
	if json.Unmarshal(content, &doc) != nil {
		return nil, errors.New("pfBlockerNG's settings file does not read")
	}
	doc["pendingToken"] = json.RawMessage(strconv.Quote(strconv.FormatUint(f.Revision, 10)))
	return []byte(encode(doc)), nil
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
	case l.Action == "exempt":
		return "none"
	case l.Action != "alias":
		return l.Action
	case l.Contents == "":
		return "native"
	}
	return l.Contents
}

// Narrowed says whether a direction's rule holds for some traffic only.
func (l *IPList) Narrowed() bool {
	return slices.ContainsFunc([]*ListRule{l.Inbound, l.Outbound}, func(r *ListRule) bool {
		return r != nil && (len(r.Zones)+len(r.Addresses)+len(r.Ports) > 0 || r.Not)
	})
}

// listOff is Core's word for the action of a list that is off.
const listOff = "Disabled"

// action is Core's word for the list's action and directions. From pfBlockerNG#5119 on, Core takes an address out of a Deny
// list only when an earlier one blocks it in at least the same directions, and it does not know what Andaru's rules narrow.
// So a narrowed Deny list goes to Core as an alias list of the class deny, which stands in for no other list and no other
// list for it. Its set has the same name.
func (l *IPList) action() string {
	switch {
	case !l.Enabled:
		return listOff
	case l.Action == "exempt":
		return "Exempt"
	case l.Action == "alias" || l.Action == "deny" && l.Narrowed():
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
// the lists, also one at Core's default, which could change, and that the other parts of Core are off, but for pfB-DNS with dns.
// value gives a secret.
func (s *Settings) document(value func(name string) string, dns DNS) map[string]map[string]any {
	mode, transport := "unbound", DNSForward
	if dns != DNSOff && dns != DNSRecursive {
		mode, transport = "standalone", dns
	}
	e := s.Encrypted
	if dns == DNSOff {
		e = Encrypted{}
	}
	dot := strconv.Itoa(DNSTLSPort)
	ip, names := s.IPSettings, s.DNSSettings
	feeds, groups := map[string][]any{"ipv4": {}, "ipv6": {}, familyDNS: {}}, map[string][]any{"ipv4": {}, "ipv6": {}, familyDNS: {}}
	for _, f := range s.feeds() {
		feeds[f.Family] = append(feeds[f.Family], s.feed(f, value))
	}
	for i := range s.IPLists {
		l := &s.IPLists[i]
		g := map[string]any{"name": l.Name, "action": l.action(), "listClass": l.class(), "statesRemoval": l.KillStates == nil || *l.KillStates, "entries": s.entries(l)}
		if l.Family == "ipv4" {
			g["cidrLimit"] = l.CIDRLimit
		}
		groups[l.Family] = append(groups[l.Family], g)
	}
	answers := []any{} // to the names that each DNS list blocks
	for _, l := range s.DNSLists {
		action, entries := "Disabled", []any{}
		if l.Enabled {
			action = "unbound" // Core's word for on
		}
		for _, e := range l.Entries {
			entries = append(entries, map[string]any{"kind": e.Kind, "ref": e.Ref, "enabled": e.Enabled, "action": e.Action.core()})
		}
		groups[familyDNS] = append(groups[familyDNS], map[string]any{"name": l.Name, "action": action, "entries": entries})
		answers = append(answers, map[string]any{"name": l.Name, "blockResponse": cmp.Or(l.Response, names.Response), "logBlocks": !s.Unlogged, "primary": false, "top1mFilter": l.Top1M})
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
		sets = append(sets, map[string]any{"id": s.setID(c.ID), "values": fields})
	}
	proxyURL, proxyUser, proxyPassword, account, licenseKey := "", "", "", "", ""
	if p := ip.Proxy; p != nil {
		proxyURL, proxyUser = p.URL, p.Username
		if p.Password != nil {
			proxyPassword = value(p.Password.Secret)
		}
	}
	token := func(t *Secret) string {
		if t == nil {
			return ""
		}
		return value(t.Secret)
	}
	if m := ip.MaxMind; m != nil {
		account, licenseKey = m.Account, value(m.LicenseKey.Secret)
	}
	// spoa: the bouncer answers HAProxy too, by the switch that has the lists answer it, as on pfSense.
	crowdsec := map[string]any{"enabled": false, "lapiUrl": "", "apiKey": "", "logLevel": "info", "spoa": false}
	if c := ip.CrowdSec; c != nil && c.Enabled {
		crowdsec["enabled"], crowdsec["lapiUrl"], crowdsec["apiKey"], crowdsec["spoa"] = true, c.URL, value(c.Key.Secret), ip.HAProxy
		if ip.HAProxy {
			if appsec := c.AppSec; appsec != nil {
				crowdsec["appsecUrl"] = appsec.URL
				crowdsec["appsecTimeout"] = cmp.Or(appsec.Timeout, DefaultAppSecTimeout.String())
				crowdsec["appsecFailureAction"] = cmp.Or(appsec.FailureAction, AppSecFailurePassthrough)
			}
			if captcha := c.Captcha; captcha != nil {
				crowdsec["captchaProvider"], crowdsec["captchaSiteKey"] = captcha.Provider, captcha.SiteKey
				crowdsec["captchaSecret"] = value(captcha.Secret.Secret)
			}
		}
	}
	schedule := ip.UpdateAt.fields()
	schedule["scheduledUpdates"] = ip.ScheduledUpdates
	schedule["categoryUpdates"], schedule["categoryFrequency"], schedule["categoryProviders"] = false, "Never", []any{}
	if len(s.categories()) > 0 {
		schedule["categoryUpdates"], schedule["categoryFrequency"] = true, every[names.Categories]
		schedule["categoryProviders"] = []any{map[string]any{"id": "ut1", "title": "UT1", "feed": ut1, "selected": true, "username": "", "password": ""}}
	}
	rep := ip.Reputation
	hooks := []any{}
	for i, h := range s.Hooks {
		hooks = append(hooks, map[string]any{"id": strconv.Itoa(i), "when": h.when(), "script": h.Name, "timeout": h.Timeout, "enabled": h.Enabled, "credentialSets": []any{}})
	}
	tlds := names.TLDs
	if names.TLDAllow {
		tlds = s.passedTLDs(tlds)
	}
	return map[string]map[string]any{
		"feeds/ipv4":  {"feeds": feeds["ipv4"], "groups": groups["ipv4"]},
		"feeds/ipv6":  {"feeds": feeds["ipv6"], "groups": groups["ipv6"]},
		"feeds/dnsbl": {"feeds": feeds[familyDNS], "groups": groups[familyDNS]},
		"credentials": {"sets": sets},
		"schedule":    schedule,
		"ingest": {
			"reservedFilter": ip.ReservedFilter, "cidrLimitV4": ip.CIDRLimitV4, "cidrLimitV6": ip.CIDRLimitV6, "dnsblIp": false, "dnsblParseMode": names.Parsing,
			"feedHostFilter": ip.BlockPrivateHosts, "feedHostAllowlist": items("cidr", ip.AllowedHosts), "selfAddresses": []any{},
			"proxyUrl": proxyURL, "proxyUser": proxyUser, "proxyPassword": proxyPassword, "proxyUnusable": false,
			"scheduledWorkDisabled": false, "packageDisabled": false,
			"skipFeedLimit": ip.MaxFailures, "feedSanity": ip.CheckText, "requireConverterScripts": true,
		},
		"policy/ip": {
			"dedup": true, "aggregate": true, "aggregates": items("class", ip.Combined), "killStates": ip.KillStates,
			"max": rep.Max, "maxLimit": rep.MaxLimit, "pMax": rep.PMax, "pMaxLimit": rep.PMaxLimit, "dMax": rep.DMax, "dMaxLimit": rep.DMaxLimit,
			// Max and dMax block the /24s of every country but the excluded ones, pMax those of all. The actions' other value
			// writes lists for a Match rule, which Andaru has no use for.
			"countryWhitelistAction": "ignore", "countryBlacklistAction": "block", "countryWhitelist": items("code", rep.ExcludedCountries),
			"etBlock": []any{}, "etMatch": []any{},
		},
		"maintenance": {"enabled": true, "scheduledWorkDisabled": false, "metricsExport": false, "clearIpCounters": "never", "clearDnsblCounters": "never"},
		// The locale names countries in Core's own texts, which Andaru does not show.
		"extras": {"countryProvider": ip.countries(), "asnProvider": ip.asns(), "ipinfoToken": token(ip.IPinfoToken), "ip2locationToken": token(ip.IP2LocationToken),
			"maxmindAccount": account, "maxmindKey": licenseKey, "maxmindLocale": "en", "top1mProvider": names.Top1MSource, "top1mToken": token(names.CloudflareToken)},
		"hooks": {"rows": hooks},
		"dns": {"pfbDnsEnabled": dns != DNSOff, "replyLogging": !s.Unlogged, "control": false, "tldWildcard": names.Wildcard,
			"pslIncludePrivate": names.SharedSuffixes, "pslAllowPrivate": names.AllowSharedSuffixes, "pslFeedPrivatePolicy": names.FeedsAtSharedSuffixes, "pslFeedIcannPolicy": names.FeedsAtPublicSuffixes,
			"idnMode": idnModes[names.IDN], "idnBlockMalicious": names.IDNMalicious, "idnEscalateSuspicious": names.IDNSuspicious, "cnameValidation": names.CNAMEValidation, "regexCap": names.ShortRegex},
		// It answers on the addresses in the platform document, and asks Unbound or the servers in that document, and
		// no other: Core's default is to ask public servers while Unbound does not answer.
		"pfbdns": {"mode": mode, "servers": "system", "transport": transport, "unboundFallback": false, "interfaces": "all", "vipOnly": e.VIPOnly,
			"dot": e.DoT, "doh": e.DoH, "doq": e.DoQ, "dotPort": dot, "dohPort": strconv.Itoa(cmp.Or(e.DoHPort, DoHListenPort)), "doqPort": dot,
			"dotInterfaces": "all", "dohInterfaces": "all", "doqInterfaces": "all", "dnsName": e.Name, "ddr": e.DDR, "ztaMode": "off"},
		// Core has four lists of TLDs, which it reads as one.
		"policy/dnsbl": {"enabled": s.blocksNames(), "blockResponse": names.Response, "logBlocks": !s.Unlogged, "groups": answers,
			"tldExclusions": items("domain", names.WildcardExclusions), "tldAllow": names.TLDAllow, "tldAllowGtld": items("tld", tlds),
			"top1m": names.Top1M, "top1mCount": names.Top1MCount, "top1mInclusions": items("tld", names.Top1MTLDs),
			"safeSearch": names.SafeSearch, "safeSearchYoutube": youtubeModes[names.YouTube], "safeSearchDoh": names.BlockDoH, "safeSearchDohList": items("host", dohSelection(names.DoHServers))},
		"policy/clients": s.clients(),
		"crowdsec":       crowdsec,
		// Core answers HAProxy from every Deny list that it finds, so only while an IP list is on: the lists that the last
		// Update left stay when the last one is turned off, as nothing updates them then. The bouncer answers by its own field.
		"spoa": {"enabled": ip.HAProxy && slices.ContainsFunc(s.IPLists, func(l IPList) bool { return l.Enabled })},
	}
}

// HoldsSignIn says whether a feed's user and password are part of the feed itself, as they would stand in its URL: Core signs
// in with a set of credentials over http and https only. It then fills in no {field} either.
func HoldsSignIn(source string) bool {
	source = strings.ToLower(source)
	return !strings.HasPrefix(source, "http://") && !strings.HasPrefix(source, "https://")
}

// entries are a list's entries for Core, which gives a country and an AS number a name in its logs that no feed of the list has.
func (s *Settings) entries(l *IPList) []any {
	taken := map[string]bool{}
	for _, f := range s.IPFeeds {
		taken[f.Name] = true
	}
	out := []any{}
	for _, e := range l.Entries {
		name := ""
		if e.Kind != "feed" {
			for name = e.Kind + "_" + e.Ref; taken[name]; {
				name += "_"
			}
		}
		out = append(out, map[string]any{"kind": e.Kind, "ref": e.Ref, "enabled": e.Enabled, "name": name, "preScript": "", "postScript": ""})
	}
	return out
}

// coreSet is what Core takes as the ID of a set of credentials.
var coreSet = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// setID is Core's ID of the set of credentials ref: its name where Core takes it, as a feed of the catalog asks for its set by
// the name that the catalog has for it.
func (s *Settings) setID(ref string) string {
	if c := s.set(ref); coreSet.MatchString(c.Name) {
		return c.Name
	}
	return ref
}

// set is the set of credentials ref, empty when there is none.
func (s *Settings) set(ref string) Credentials {
	for _, c := range s.Credentials {
		if c.ID == ref {
			return c
		}
	}
	return Credentials{}
}

// feed is a feed for Core. It states every field, also one that a Custom Source has no use for, at Core's default.
func (s *Settings) feed(f Feed, value func(string) string) map[string]any {
	headers := []any{}
	for _, h := range f.Headers {
		headers = append(headers, map[string]any{"name": h.Name, "value": h.Value})
	}
	update, slot := Update{Every: "never"}, Slot{Weekday: 7}
	if f.Update != nil {
		update = *f.Update
	}
	if update.At != nil {
		slot = *update.At
	}
	out := slot.fields()
	maps.Copy(out, map[string]any{"skipCertificateCheck": f.SkipCertificateCheck, "allowOldTls": f.AllowOldTLS, "id": f.ID, "catalogFeed": f.CatalogFeed, "name": f.Name, "state": cmp.Or(f.State, feedEnabled), "typed": f.Kind == customSource, "text": f.Text,
		"format": cmp.Or(f.Format, "auto"), "url": f.Source, "mirrors": items("url", f.Mirrors), "credentials": "", "credential": s.setID(f.Credential), "basicUser": f.UserField, "basicPassword": f.PasswordField,
		"headers": headers, "preScript": s.script(f.Script), "postScript": "", "updateFrequency": every[update.Every], "ownTime": update.At != nil,
		"bindAddress": f.DownloadFrom, "bindAddressV6": ""})
	if f.Family == familyDNS {
		out["content"] = cmp.Or(f.Content, "domains")
	}
	if f.UserField+f.PasswordField == "" || !HoldsSignIn(f.Source) {
		return out
	}
	held := s.set(f.Credential).Secrets
	field := func(name string) string {
		if name == "" {
			return ""
		}
		return value(held[name].Secret)
	}
	out["credentials"] = url.UserPassword(field(f.UserField), field(f.PasswordField)).String()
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
