package config

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const pfblockerngCaptchaProviderSecret msg.Key = "config.pfblockerng.captchaProviderSecret"

// Message keys of pfBlockerNG's section.
const (
	pfblockerngAppSecTimeout      msg.Key = "config.pfblockerng.appsecTimeout"
	pfblockerngAliasRule          msg.Key = "config.pfblockerng.aliasRule"
	pfblockerngContentsAliasOnly  msg.Key = "config.pfblockerng.contentsAliasOnly"
	pfblockerngCredentialField    msg.Key = "config.pfblockerng.credentialField"
	pfblockerngCredentialNotTaken msg.Key = "config.pfblockerng.credentialNotTaken"
	pfblockerngCredentialRequired msg.Key = "config.pfblockerng.credentialRequired"
	pfblockerngCredentialUnknown  msg.Key = "config.pfblockerng.credentialUnknown"
	pfblockerngCredentialNeedsTLS msg.Key = "config.pfblockerng.credentialNeedsTls"
	pfblockerngDirectionRequired  msg.Key = "config.pfblockerng.directionRequired"
	pfblockerngDownloadFromNone   msg.Key = "config.pfblockerng.downloadFromNone"
	pfblockerngDNSListEmpty       msg.Key = "config.pfblockerng.dnsListEmpty"
	pfblockerngEntryTwice         msg.Key = "config.pfblockerng.entryTwice"
	pfblockerngExemptRule         msg.Key = "config.pfblockerng.exemptRule"
	pfblockerngExemptSetting      msg.Key = "config.pfblockerng.exemptSetting"
	pfblockerngFeedFamily         msg.Key = "config.pfblockerng.feedFamily"
	pfblockerngFeedUnknown        msg.Key = "config.pfblockerng.feedUnknown"
	pfblockerngHeadersNotTaken    msg.Key = "config.pfblockerng.headersNotTaken"
	pfblockerngHostsExpected      msg.Key = "config.pfblockerng.hostsExpected"
	pfblockerngCrowdSecURL        msg.Key = "pfblockerng.check.crowdsecURL" // the sentence of Core's refusal
	pfblockerngLimitIPv4Only      msg.Key = "config.pfblockerng.limitIPv4Only"
	pfblockerngListEmpty          msg.Key = "config.pfblockerng.listEmpty"
	pfblockerngMirrorSignIn       msg.Key = "config.pfblockerng.mirrorSignIn"
	pfblockerngMirrorTwice        msg.Key = "config.pfblockerng.mirrorTwice"
	pfblockerngPlaceholder        msg.Key = "config.pfblockerng.placeholderNotTaken"
	pfblockerngScriptKind         msg.Key = "config.pfblockerng.scriptKind"
	pfblockerngScriptReserved     msg.Key = "config.pfblockerng.scriptReserved"
	pfblockerngScriptByID         msg.Key = "config.pfblockerng.scriptByID"
	pfblockerngASNRange           msg.Key = "config.pfblockerng.asnRange"
	pfblockerngScriptUnknown      msg.Key = "config.pfblockerng.scriptUnknown"
	pfblockerngFeedRefused        msg.Key = "config.pfblockerng.feedRefused"
	pfblockerngTLDsEmpty          msg.Key = "config.pfblockerng.tldsEmpty"
	pfblockerngTop1MTLDsEmpty     msg.Key = "config.pfblockerng.top1mTldsEmpty"
	pfblockerngUsedByFeed         msg.Key = "config.pfblockerng.usedByFeed"
	pfblockerngUsedByList         msg.Key = "config.pfblockerng.usedByList"
)

// pfbSettings is what Andaru holds of pfBlockerNG's settings; internal/render makes Core's document of it.
type pfbSettings struct {
	IPFeeds []pfbFeed `json:"ipFeeds,omitempty"`
	// IPLists are in order: Core keeps an address that several lists of a class hold in the first of them.
	IPLists []pfbIPList `json:"ipLists,omitempty"`
	// DNSFeeds have no family.
	DNSFeeds []pfbFeed `json:"dnsFeeds,omitempty"`
	// DNSLists are in order: Core names the first list that blocks a name.
	DNSLists   []pfbDNSList   `json:"dnsLists,omitempty"`
	Users      []pfbUser      `json:"users,omitempty"`
	UserGroups []pfbUserGroup `json:"userGroups,omitempty"`
	// Policies are in order: of rules of the same strength for a name, that of the first decides.
	Policies []pfbPolicy `json:"policies,omitempty"`
	Scripts  []pfbScript `json:"scripts,omitempty"`
	// Hooks run in this order, each at the point in time its name says.
	Hooks       []pfbHook        `json:"hooks,omitempty"`
	Credentials []pfbCredentials `json:"credentials,omitempty"`
	IPSettings  *pfbIPSettings   `json:"ipSettings,omitempty"`
	DNSSettings *pfbDNSSettings  `json:"dnsSettings,omitempty"`
}

// pfbIPList is one IP list: what its addresses come from, and what the rules of its set do. The lists with the action exempt
// have no set: what they hold is left out of the Deny lists.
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
	Entries  []pfbEntry   `json:"entries,omitempty"`
	// CIDRLimit is an IPv4 list's own widest network, over the settings' limit; 0 is the settings' limit.
	CIDRLimit int `json:"cidrLimit,omitempty"`
	// KillStates says whether Kill States ends the connections of the list's addresses; nil is yes.
	KillStates *bool `json:"killStates,omitempty"`
	// Log says whether the list's rules write what they match to the firewall log; nil is yes, as on pfSense.
	Log *bool `json:"log,omitempty"`
}

// pfbDNSList is one list of what pfB-DNS blocks: domain names, regular expressions and TLDs.
type pfbDNSList struct {
	identity
	Enabled bool          `json:"enabled"`
	Entries []pfbDNSEntry `json:"entries,omitempty"`
	// Response is the list's own answer to a blocked name; empty is the settings'.
	Response string `json:"response,omitempty"`
	// Top1M has the list block no name that the settings' TOP1M has.
	Top1M bool `json:"top1m,omitempty"`
	// PolicyOnly has the list block only for the clients of the policies that name it.
	PolicyOnly bool `json:"policyOnly,omitempty"`
}

// pfbDNSEntry is one source of a DNS list, a feed by its ID or a category such as ut1/adult, and what is done with the names in it: deny,
// permit, which wins over deny, or noAaaa, which hides their IPv6 addresses.
type pfbDNSEntry struct {
	Kind    string `json:"kind"`
	Ref     string `json:"ref"`
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
}

// pfbEntry is one source of a list's addresses: Ref is the ID of a feed, the two-letter code of a country or an AS number
// such as AS64500, as Kind says.
type pfbEntry struct {
	Kind    string `json:"kind"`
	Ref     string `json:"ref"`
	Enabled bool   `json:"enabled"`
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
	// At is when the feed's updates count from; nil is the settings' time.
	At *pfbSlot `json:"at,omitempty"`
}

// pfbSlot is a quarter hour of the week; weekday 1 is Monday.
type pfbSlot struct {
	Weekday int `json:"weekday"`
	Hour    int `json:"hour"`
	Minute  int `json:"minute"`
}

// pfbFeed is a feed, which any list of its family, or any DNS list, may refer to. A feed of Core's catalog has the catalog's
// ID, and Core takes its source and script from there. Any other has a random one, and a variant of a catalog feed names it in
// CatalogFeed.
type pfbFeed struct {
	identity
	Family string `json:"family,omitempty"`
	// Kind is download, or custom: a Custom Source, whose content is Text.
	Kind        string `json:"kind"`
	CatalogFeed string `json:"catalogFeed,omitempty"`
	// State is enabled or hold.
	State string `json:"state,omitempty"`
	// SkipCertificateCheck takes any certificate, and AllowOldTLS takes TLS 1.0 and 1.1 too. Neither goes with Credential.
	SkipCertificateCheck bool `json:"skipCertificateCheck,omitempty"`
	AllowOldTLS          bool `json:"allowOldTls,omitempty"`
	// Update is how often it is downloaded, or how often the domain names in Text are looked up; nil is never.
	Update *pfbUpdate `json:"update,omitempty"`
	// DownloadFrom is the box's address that downloads leave from.
	DownloadFrom string `json:"downloadFrom,omitempty"`
	Source       string `json:"source,omitempty"`
	// Mirrors are addresses that are tried in order when Source fails. They do not go with Credential.
	Mirrors []string `json:"mirrors,omitempty"`
	Format  string   `json:"format,omitempty"`
	// Credential names a set of credentials. UserField and PasswordField are its fields that the download signs in with, and
	// {field} in Source or a header's value stands for one.
	Credential    string      `json:"credential,omitempty"`
	UserField     string      `json:"userField,omitempty"`
	PasswordField string      `json:"passwordField,omitempty"`
	Headers       []pfbHeader `json:"headers,omitempty"`
	// Script reads the feed's format as it is downloaded. It is the ID of one of Scripts, or the file name of one that
	// pfBlockerNG ships.
	Script string `json:"script,omitempty"`
	// Text is what a Custom Source holds: addresses, networks and domain names, one on each line. That of a DNS list holds what
	// Content says: domains, regex or tlds.
	Text    string `json:"text,omitempty"`
	Content string `json:"content,omitempty"`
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

// pfbIPSettings are the settings of all IP lists. Those of the downloads hold for the feeds of the DNS lists too.
type pfbIPSettings struct {
	Place             string    `json:"place"`
	Combined          []string  `json:"combined,omitempty"`
	ScheduledUpdates  bool      `json:"scheduledUpdates"`
	UpdateAt          pfbSlot   `json:"updateAt"`
	MaxFailures       int       `json:"maxFailures,omitempty"`
	CheckText         bool      `json:"checkText"`
	BlockPrivateHosts bool      `json:"blockPrivateHosts"`
	AllowedHosts      []string  `json:"allowedHosts,omitempty"`
	Proxy             *pfbProxy `json:"proxy,omitempty"`
	// CountrySource and ASNSource are where the data of countries and of AS numbers comes from; left out, MaxMind and IPinfo.
	CountrySource    string           `json:"countrySource,omitempty"`
	ASNSource        string           `json:"asnSource,omitempty"`
	IPinfoToken      *secretReference `json:"ipinfoToken,omitempty"`
	IP2LocationToken *secretReference `json:"ip2locationToken,omitempty"`
	MaxMind          *pfbMaxMind      `json:"maxmind,omitempty"`
	CrowdSec         *pfbCrowdSec     `json:"crowdsec,omitempty"`
	// HAProxy lets the HAProxy add-on ask Core about each client: Core then answers from the Deny lists and from CrowdSec.
	HAProxy bool `json:"haproxy,omitempty"`
	// ReservedFilter keeps private and reserved addresses out of every list's feeds, and holds feeds to the limits: a wider
	// network becomes the address it was written with. 0 is no limit.
	ReservedFilter bool           `json:"reservedFilter"`
	CIDRLimitV4    int            `json:"cidrLimitV4,omitempty"`
	CIDRLimitV6    int            `json:"cidrLimitV6,omitempty"`
	Reputation     *pfbReputation `json:"reputation,omitempty"`
	KillStates     bool           `json:"killStates,omitempty"`
}

// pfbReputation blocks a whole /24 of IPv4 addresses of which the Deny lists hold more than a limit: Max in each feed,
// DMax and PMax across them. Max and DMax leave out the /24s of ExcludedCountries.
type pfbReputation struct {
	Max               bool     `json:"max"`
	MaxLimit          int      `json:"maxLimit"`
	DMax              bool     `json:"dMax"`
	DMaxLimit         int      `json:"dMaxLimit"`
	PMax              bool     `json:"pMax"`
	PMaxLimit         int      `json:"pMaxLimit"`
	ExcludedCountries []string `json:"excludedCountries,omitempty"`
}

// pfbMaxMind is the access to MaxMind, from which Core downloads which addresses are in which country.
type pfbMaxMind struct {
	Account    string           `json:"account"`
	LicenseKey *secretReference `json:"licenseKey"`
}

// crowdSecKeyPath is where the bouncer's key is in the settings.
const (
	crowdSecKeyPath           = "/crowdsec/key"
	crowdSecCaptchaSecretPath = "/crowdsec/captcha/secret"
)

// pfbCrowdSec is the access to a CrowdSec server, whose decisions Core's bouncer keeps in two sets of their own.
type pfbCrowdSec struct {
	Enabled bool             `json:"enabled"`
	URL     string           `json:"url"`
	Key     *secretReference `json:"key"`
	// Log says whether CrowdSec's rules write what they block to the firewall log; off unless set, as on pfSense.
	Log    bool `json:"log,omitempty"`
	AppSec *struct {
		URL           string `json:"url"`
		Timeout       string `json:"timeout,omitempty"`
		FailureAction string `json:"failureAction,omitempty"`
	} `json:"appsec,omitempty"`
	Captcha *struct {
		Provider string           `json:"provider"`
		SiteKey  string           `json:"siteKey"`
		Secret   *secretReference `json:"secret"`
	} `json:"captcha,omitempty"`
}

// A provider change needs its own credential. A keep or reference to a stored secret does not confirm it.
func pfbCaptchaReusesSecret(value map[string]any, old *pfbIPSettings) bool {
	if old == nil || old.CrowdSec == nil || old.CrowdSec.Captcha == nil {
		return false
	}
	crowdsec, _ := value["crowdsec"].(map[string]any)
	captcha, ok := crowdsec["captcha"].(map[string]any)
	if !ok || captcha["provider"] == old.CrowdSec.Captcha.Provider {
		return false
	}
	secret, _ := captcha["secret"].(map[string]any)
	replacement, _ := secret["set"].(string)
	return replacement == ""
}

type pfbProxy struct {
	URL      string           `json:"url"`
	Username string           `json:"username,omitempty"`
	Password *secretReference `json:"password,omitempty"`
}

// pfbDNSSettings are the settings of all DNS lists, and what pfB-DNS blocks or changes by itself.
type pfbDNSSettings struct {
	// Response is the answer to a blocked name: null (0.0.0.0 or ::), nxdomain or nodata.
	Response string `json:"response"`
	// Wildcard blocks the domains of feeds with all below them, but for WildcardExclusions.
	Wildcard           bool     `json:"wildcard"`
	WildcardExclusions []string `json:"wildcardExclusions,omitempty"`
	// TLDAllow blocks each name whose public suffix, such as com or co.uk, is not in TLDs, nor the last part of that.
	TLDAllow bool     `json:"tldAllow"`
	TLDs     []string `json:"tlds,omitempty"`
	// Top1M keeps the lists that say so from blocking the Top1MCount most visited domains of Top1MTLDs, as Top1MSource has them.
	Top1M       bool     `json:"top1m"`
	Top1MSource string   `json:"top1mSource"`
	Top1MCount  int      `json:"top1mCount"`
	Top1MTLDs   []string `json:"top1mTlds,omitempty"`
	// CloudflareToken is what Cloudflare Radar asks for, with Top1MSource cloudflare alone.
	CloudflareToken *secretReference `json:"cloudflareToken,omitempty"`
	// IDN blocks names with letters of other alphabets: off, confusable, for which IDNMalicious and IDNSuspicious say what
	// counts, or all.
	IDN           string `json:"idn"`
	IDNMalicious  bool   `json:"idnMalicious"`
	IDNSuspicious bool   `json:"idnSuspicious"`
	// CNAMEValidation checks the names that an answer leads to as well.
	CNAMEValidation bool   `json:"cnameValidation"`
	SafeSearch      bool   `json:"safeSearch"`
	YouTube         string `json:"youtube"` // off, moderate or strict
	// BlockDoH blocks the DNS over HTTPS servers that pfBlockerNG knows; with DoHServers, only those of them.
	BlockDoH   bool     `json:"blockDoh"`
	DoHServers []string `json:"dohServers,omitempty"`
	// Parsing is which lines of a feed count that are no plain domain: strict, ports or lenient.
	Parsing string `json:"parsing"`
	// ShortRegex leaves out regular expressions of more than 200 characters, and refuses a Custom List with one.
	ShortRegex bool `json:"shortRegex"`
	// SharedSuffixes has Wildcard know suffixes such as github.io, under which domains of many owners are, and
	// AllowSharedSuffixes lets TLDAllow pass the names under them. The last two are what an entry of a feed does that is such a
	// suffix, or a public one such as co.uk: honor, apex (it alone) or ignore.
	SharedSuffixes        bool   `json:"sharedSuffixes"`
	AllowSharedSuffixes   bool   `json:"allowSharedSuffixes"`
	FeedsAtPublicSuffixes string `json:"feedsAtPublicSuffixes"`
	FeedsAtSharedSuffixes string `json:"feedsAtSharedSuffixes"`
	// Categories is how often the category blacklists update while a list uses one, as the every of a feed.
	Categories string `json:"categories"`
}

// blocks says whether s blocks or changes a name with no list on.
func (s *pfbDNSSettings) blocks() bool {
	return s != nil && (s.TLDAllow || s.IDN != "off" || s.SafeSearch || s.YouTube != "off" || s.BlockDoH)
}

func (s *pfbDNSSettings) secrets() []channelSecret {
	if s == nil || s.CloudflareToken == nil {
		return nil
	}
	return []channelSecret{{"/cloudflareToken", s.CloudflareToken}}
}

func (s *pfbIPSettings) secrets() []channelSecret {
	var out []channelSecret
	if s != nil && s.IPinfoToken != nil {
		out = append(out, channelSecret{"/ipinfoToken", s.IPinfoToken})
	}
	if s != nil && s.IP2LocationToken != nil {
		out = append(out, channelSecret{"/ip2locationToken", s.IP2LocationToken})
	}
	if s != nil && s.MaxMind != nil && s.MaxMind.LicenseKey != nil {
		out = append(out, channelSecret{"/maxmind/licenseKey", s.MaxMind.LicenseKey})
	}
	if s != nil && s.Proxy != nil && s.Proxy.Password != nil {
		out = append(out, channelSecret{"/proxy/password", s.Proxy.Password})
	}
	if s != nil && s.CrowdSec != nil {
		if s.CrowdSec.Key != nil {
			out = append(out, channelSecret{crowdSecKeyPath, s.CrowdSec.Key})
		}
		if c := s.CrowdSec.Captcha; c != nil && c.Secret != nil {
			out = append(out, channelSecret{crowdSecCaptchaSecretPath, c.Secret})
		}
	}
	return out
}

// listOn says whether an IP list is on. Only then does an Update fill the combined sets.
func (p *pfbSettings) listOn() bool {
	return slices.ContainsFunc(p.IPLists, func(l pfbIPList) bool { return l.Enabled })
}

// realized says whether Core has the section: a list or CrowdSec is on, or a setting that blocks by itself. Core may run without, for DNS alone.
func (p *pfbSettings) realized() bool {
	return pfbBlocksAlone(p.DNSSettings, p.Policies) || p.listOn() || slices.ContainsFunc(p.DNSLists, func(l pfbDNSList) bool { return l.Enabled }) ||
		p.IPSettings != nil && p.IPSettings.CrowdSec != nil && p.IPSettings.CrowdSec.Enabled
}

// pfbFeeds says whether c holds feeds, whose IDs their creator may give.
func pfbFeeds(c Collection) bool {
	return c == CollectionPfBlockerNGIPFeeds || c == CollectionPfBlockerNGDNSFeeds
}

// realizedSecrets are the secrets that Core's settings file holds.
func (p *pfbSettings) realizedSecrets() []heldSecret {
	if !p.realized() {
		return nil
	}
	return p.coreSecrets()
}

// coreSecrets are the secrets of what Core judges: those of the settings and of each set a feed names.
func (p *pfbSettings) coreSecrets() []heldSecret {
	var out []heldSecret
	for i := range p.Credentials {
		c := &p.Credentials[i]
		if slices.ContainsFunc(slices.Concat(p.IPFeeds, p.DNSFeeds), func(f pfbFeed) bool { return f.Credential == c.ID }) {
			for _, s := range c.secrets() {
				out = append(out, heldSecret{path: fmt.Sprintf("/pfblockerng/credentials/%d%s", i, s.path), ref: s.ref})
			}
		}
	}
	for _, s := range p.IPSettings.secrets() {
		if s.path == crowdSecKeyPath && !p.IPSettings.CrowdSec.Enabled {
			continue // Core is given no key of a CrowdSec that is off
		}
		if s.path == crowdSecCaptchaSecretPath && (!p.IPSettings.CrowdSec.Enabled || !p.IPSettings.HAProxy) {
			continue
		}
		out = append(out, heldSecret{path: "/pfblockerng/ipSettings" + s.path, ref: s.ref})
	}
	for _, s := range p.DNSSettings.secrets() {
		out = append(out, heldSecret{path: "/pfblockerng/dnsSettings" + s.path, ref: s.ref})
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
	if p.IPSettings != nil && p.listOn() {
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
	// A combined list holds both families. Its name is only searched by: the web UI names it by its ID, native as Alias Native.
	if p.IPSettings != nil && p.listOn() {
		for _, class := range p.IPSettings.Combined {
			name := "pfBlockerNG " + class
			if class == "native" {
				name = "pfBlockerNG Alias Native"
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
	scripts := map[string]string{} // the file names, by ID and by themselves
	for i, s := range s.Scripts {
		unique(fmt.Sprintf("/pfblockerng/scripts/%d", i), s.identity, s.Name)
		scripts[s.ID], scripts[s.Name] = s.Name, s.Name
		if name := strings.ToLower(s.Name); strings.HasPrefix(name, "ip_pre_pfb_") || strings.HasPrefix(name, "dnsbl_pre_pfb_") { // Core refuses to save it
			bad(fmt.Sprintf("/pfblockerng/scripts/%d/name", i), msg.New(pfblockerngScriptReserved))
		}
	}
	clear(seen)
	for i, h := range s.Hooks {
		unique(fmt.Sprintf("/pfblockerng/hooks/%d", i), h.identity, h.Name)
	}
	clear(seen)
	feeds := map[string]*pfbFeed{}
	for i := range s.IPFeeds {
		f := &s.IPFeeds[i]
		p := fmt.Sprintf("/pfblockerng/ipFeeds/%d", i)
		unique(p, f.identity, f.Family+" "+f.Name)
		feeds[f.ID] = f
		validatePfbFeed(p, f, "ip_pre_", scripts, sets, bad)
	}
	clear(seen)
	for i := range s.IPLists {
		l := &s.IPLists[i]
		p := fmt.Sprintf("/pfblockerng/ipLists/%d", i)
		unique(p, l.identity, l.Family+" "+l.Name)
		exempt := l.Action == "exempt" // which has no set, so neither a rule nor a setting of one
		hasRule := !exempt && l.Action != "alias"
		switch {
		case exempt && (l.Inbound != nil || l.Outbound != nil):
			bad(p+"/action", msg.New(pfblockerngExemptRule))
		case exempt && l.CIDRLimit != 0:
			bad(p+"/cidrLimit", msg.New(pfblockerngExemptSetting))
		case exempt && l.KillStates != nil && !*l.KillStates:
			bad(p+"/killStates", msg.New(pfblockerngExemptSetting))
		case exempt && l.Log != nil && !*l.Log:
			bad(p+"/log", msg.New(pfblockerngExemptSetting))
		case l.Action == "alias" && (l.Inbound != nil || l.Outbound != nil):
			bad(p+"/action", msg.New(pfblockerngAliasRule))
		case hasRule && l.Inbound == nil && l.Outbound == nil:
			bad(p+"/action", msg.New(pfblockerngDirectionRequired))
		case l.Action != "alias" && l.Contents != "":
			bad(p+"/contents", msg.New(pfblockerngContentsAliasOnly))
		}
		if l.Enabled && !slices.ContainsFunc(l.Entries, func(e pfbEntry) bool { return e.Enabled }) {
			bad(p+"/entries", msg.New(pfblockerngListEmpty).With(map[string]any{"list": l.Name}))
		}
		held := map[string]bool{}
		for j, e := range l.Entries {
			ep := fmt.Sprintf("%s/entries/%d/ref", p, j)
			switch f := feeds[e.Ref]; {
			case held[e.Ref]:
				bad(ep, msg.New(pfblockerngEntryTwice))
			case e.Kind == "asn" && !validASN(e.Ref):
				bad(ep, msg.New(pfblockerngASNRange))
			case e.Kind == "feed" && f == nil:
				bad(ep, msg.New(pfblockerngFeedUnknown))
			case e.Kind == "feed" && f.Family != l.Family:
				bad(ep, msg.New(pfblockerngFeedFamily).With(map[string]any{"feed": f.Name}))
			}
			held[e.Ref] = true
		}
		if l.CIDRLimit != 0 && l.Family != "ipv4" && !exempt {
			bad(p+"/cidrLimit", msg.New(pfblockerngLimitIPv4Only))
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
	}
	clear(seen)
	dnsFeeds := map[string]bool{}
	for i := range s.DNSFeeds {
		f := &s.DNSFeeds[i]
		p := fmt.Sprintf("/pfblockerng/dnsFeeds/%d", i)
		unique(p, f.identity, f.Name)
		if feeds[f.ID] != nil { // the status names a feed by its ID alone
			bad(p+"/id", msg.New(fieldIDDuplicate))
		}
		dnsFeeds[f.ID] = true
		validatePfbFeed(p, f, "dnsbl_pre_", scripts, sets, bad)
	}
	clear(seen)
	for i, l := range s.DNSLists {
		p := fmt.Sprintf("/pfblockerng/dnsLists/%d", i)
		unique(p, l.identity, l.Name)
		if l.Enabled && !slices.ContainsFunc(l.Entries, func(e pfbDNSEntry) bool { return e.Enabled }) {
			bad(p+"/entries", msg.New(pfblockerngDNSListEmpty).With(map[string]any{"list": l.Name}))
		}
		held := map[string]bool{}
		for j, e := range l.Entries {
			if held[e.Ref] {
				bad(fmt.Sprintf("%s/entries/%d/ref", p, j), msg.New(pfblockerngEntryTwice))
			} else if e.Kind == "feed" && !dnsFeeds[e.Ref] {
				bad(fmt.Sprintf("%s/entries/%d/ref", p, j), msg.New(pfblockerngFeedUnknown))
			}
			held[e.Ref] = true
		}
	}
	validatePfbPolicies(d, seen, unique, bad)
	if d := s.DNSSettings; d != nil {
		if d.TLDAllow && len(d.TLDs) == 0 {
			bad("/pfblockerng/dnsSettings/tlds", msg.New(pfblockerngTLDsEmpty))
		}
		if d.Top1M && len(d.Top1MTLDs) == 0 {
			bad("/pfblockerng/dnsSettings/top1mTlds", msg.New(pfblockerngTop1MTLDsEmpty))
		}
	}
	if s.IPSettings != nil {
		for j, h := range s.IPSettings.AllowedHosts {
			_, e1 := netip.ParsePrefix(h)
			if a, e2 := netip.ParseAddr(h); e1 != nil && (e2 != nil || a.Zone() != "") {
				bad(fmt.Sprintf("/pfblockerng/ipSettings/allowedHosts/%d", j), msg.New(pfblockerngHostsExpected))
			}
		}
		// Whether the address is one that the bouncer takes is Core's check, made while CrowdSec is on. A username,
		// password or query is refused here as well: with CrowdSec off nothing else looks at the address, and it is an
		// ordinary setting, so a password in it would be in the history and in every backup.
		if c := s.IPSettings.CrowdSec; c != nil {
			if u, err := url.Parse(c.URL); err != nil || u.User != nil || u.RawQuery != "" {
				bad("/pfblockerng/ipSettings/crowdsec/url", msg.New(pfblockerngCrowdSecURL))
			}
			if a := c.AppSec; a != nil {
				u, err := url.Parse(a.URL)
				if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" ||
					u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.ContainsAny(a.URL, "# \t\r\n") {
					bad("/pfblockerng/ipSettings/crowdsec/appsec/url", msg.New(pfblockerngCrowdSecURL))
				}
				if a.Timeout != "" {
					timeout, err := time.ParseDuration(a.Timeout)
					if err != nil || timeout < 50*time.Millisecond || timeout > 30*time.Second {
						bad("/pfblockerng/ipSettings/crowdsec/appsec/timeout", msg.New(pfblockerngAppSecTimeout))
					}
				}
			}
		}
	}
}

// validatePfbFeed checks a feed's own fields against the scripts and the sets of credentials that there are.
func validatePfbFeed(p string, f *pfbFeed, prefix string, scripts map[string]string, sets map[string]*pfbCredentials, bad func(string, *msg.Error)) {
	if a, err := netip.ParseAddr(f.DownloadFrom); f.DownloadFrom != "" && (err != nil || a.Zone() != "") {
		bad(p+"/downloadFrom", msg.New(policyAddressExpected))
	} else if a.IsValid() && a.Unmap().IsUnspecified() {
		bad(p+"/downloadFrom", msg.New(pfblockerngDownloadFromNone))
	}
	if f.SkipCertificateCheck && f.Credential != "" {
		bad(p+"/skipCertificateCheck", msg.New(pfblockerngCredentialNeedsTLS))
	}
	if f.AllowOldTLS && f.Credential != "" {
		bad(p+"/allowOldTls", msg.New(pfblockerngCredentialNeedsTLS))
	}
	if len(f.Mirrors) > 0 && f.Credential != "" {
		bad(p+"/mirrors", msg.New(pfblockerngMirrorSignIn))
	}
	for i, mirror := range f.Mirrors {
		path := fmt.Sprintf("%s/mirrors/%d", p, i)
		if mirror == f.Source || slices.Contains(f.Mirrors[:i], mirror) {
			bad(path, msg.New(pfblockerngMirrorTwice))
		}
	}
	switch own := strings.HasSuffix(f.Script, ".star"); { // a file name is that of one of pfBlockerNG's own, for Core's check
	case own && scripts[f.Script] != "":
		bad(p+"/script", msg.New(pfblockerngScriptByID).With(map[string]any{"script": f.Script}))
	case f.Script != "" && !own && scripts[f.Script] == "":
		bad(p+"/script", msg.New(pfblockerngScriptUnknown))
	case f.Script != "" && !strings.HasPrefix(cmp.Or(scripts[f.Script], f.Script), prefix): // Core has the scripts of each kind apart
		bad(p+"/script", msg.New(pfblockerngScriptKind).With(map[string]any{"prefix": prefix}))
	}
	if f.Credential != "" && sets[f.Credential] == nil {
		bad(p+"/credential", msg.New(pfblockerngCredentialUnknown))
		return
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
		bad(p+"/credential", msg.New(pfblockerngCredentialRequired))
		return
	case f.Credential == "":
		return // a brace in a source of a feed without credentials is only a brace
	case f.Format == "rsync": // Core signs in to no rsync server
		bad(p+"/credential", msg.New(pfblockerngCredentialNotTaken))
		return
	}
	if f.UserField+f.PasswordField != "" && pfblockerng.HoldsSignIn(f.Source) {
		if len(f.Headers) > 0 {
			bad(p+"/headers", msg.New(pfblockerngHeadersNotTaken))
		}
		if m := pfbPlaceholder.FindStringSubmatch(f.Source); m != nil {
			bad(p+"/source", msg.New(pfblockerngPlaceholder).With(map[string]any{"field": m[1]}))
			return
		}
	}
	for _, path := range slices.Sorted(maps.Keys(named)) {
		if field := named[path]; field != "" && sets[f.Credential].Secrets[field] == nil {
			bad(p+path, msg.New(pfblockerngCredentialField).With(map[string]any{"field": field}))
		}
	}
}

// validASN reports whether ref, AS and a number, is within the 32 bits of an AS number.
func validASN(ref string) bool {
	_, err := strconv.ParseUint(strings.TrimPrefix(ref, "AS"), 10, 32)
	return err == nil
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
	check("/pfblockerng/dnsSettings", d.PfBlockerNG.DNSSettings.secrets())
	return out
}

// pfBlockerNGChanged reports whether what Core gets differs between two sections, one of them with changed secrets.
func pfBlockerNGChanged(before, after *pfbSettings, changed map[string]bool) bool {
	a, errA := canonical(*before)
	b, errB := canonical(*after)
	return errA != nil || errB != nil || !bytes.Equal(a, b) ||
		slices.ContainsFunc(after.coreSecrets(), func(h heldSecret) bool { return changed["core\x00"+h.ref.Secret] })
}

func normalizePfBlockerNG(s *pfbSettings) {
	if len(s.IPFeeds) == 0 {
		s.IPFeeds = nil
	}
	if len(s.IPLists) == 0 {
		s.IPLists = nil
	}
	if len(s.DNSFeeds) == 0 {
		s.DNSFeeds = nil
	}
	if len(s.DNSLists) == 0 {
		s.DNSLists = nil
	}
	if len(s.Credentials) == 0 {
		s.Credentials = nil
	}
	if len(s.Users) == 0 {
		s.Users = nil
	}
	if len(s.UserGroups) == 0 {
		s.UserGroups = nil
	}
	if len(s.Policies) == 0 {
		s.Policies = nil
	}
	normalizePfbPolicies(s)
	if len(s.Scripts) == 0 {
		s.Scripts = nil
	}
	if len(s.Hooks) == 0 {
		s.Hooks = nil
	}
	for _, feeds := range [][]pfbFeed{s.IPFeeds, s.DNSFeeds} {
		slices.SortFunc(feeds, func(a, b pfbFeed) int { return strings.Compare(a.ID, b.ID) })
		for i := range feeds {
			if a, err := netip.ParseAddr(feeds[i].DownloadFrom); err == nil {
				feeds[i].DownloadFrom = a.String()
			}
		}
	}
	slices.SortFunc(s.Scripts, func(a, b pfbScript) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(s.Credentials, func(a, b pfbCredentials) int { return strings.Compare(a.ID, b.ID) })
	for i := range s.IPLists {
		l := &s.IPLists[i]
		if l.Contents == "native" {
			l.Contents = ""
		}
		if l.KillStates != nil && *l.KillStates { // the default
			l.KillStates = nil
		}
		if l.Log != nil && *l.Log { // the default
			l.Log = nil
		}
		for _, r := range []*pfbListRule{l.Inbound, l.Outbound} {
			if r != nil {
				canonicalizeRefs(r.Addresses, canonicalAddressRef)
				canonicalizeRefs(r.Ports, canonicalPortRef)
				slices.Sort(r.Zones)
				slices.Sort(r.Addresses)
			}
		}
	}
	if d := s.DNSSettings; d != nil {
		for _, names := range [][]string{d.WildcardExclusions, d.TLDs, d.Top1MTLDs, d.DoHServers} {
			slices.Sort(names)
		}
	}
	if s.IPSettings != nil {
		slices.Sort(s.IPSettings.Combined)
		if r := s.IPSettings.Reputation; r != nil {
			slices.Sort(r.ExcludedCountries)
		}
	}
}
