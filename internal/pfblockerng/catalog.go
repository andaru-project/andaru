package pfblockerng

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// BundleFile is the feeds bundle that comes with pfBlockerNG in the image: its catalog of known feeds, the list scripts it
// ships and their texts. A Core that runs may have a newer one (Client.Catalog).
const BundleFile = "/usr/lib/pfblockerng/share/feeds.bundle"

type bundle struct {
	Version    string
	Catalog    json.RawMessage
	Categories catalogCategories
	Scripts    map[string]string            // by file name
	Texts      map[string]map[string]string // by locale, such as pt_BR
}

// readBundle reads the bundle at path. Its first line is a signature, which Core checks; this copy came with the image.
func readBundle(path string) (b bundle, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	_, payload, _ := bytes.Cut(data, []byte("\n"))
	if err := json.Unmarshal(payload, &b); err != nil {
		return b, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

// Catalog is pfBlockerNG's catalog of known feeds, reduced to what the Feeds page shows: the feeds of each kind by what
// they block, and the credentials that some need. Its groups are not there: a group is the user's own.
type Catalog struct {
	// Version is that of its bundle, and Newer that of one which Core has and uses once it is accepted (Client.AcceptCatalog).
	Version string `json:"version"`
	Newer   string `json:"waiting,omitempty"`

	Categories  catalogCategories             `json:"categories"`
	IPv4        []CatalogFeed                 `json:"ipv4"`
	IPv6        []CatalogFeed                 `json:"ipv6"`
	DNSBL       []CatalogFeed                 `json:"dnsbl"`
	Credentials map[string]CatalogCredentials `json:"credentials"`
	// I18n are pfBlockerNG's own catalogs of texts, by locale, which the catalog's texts name ({"i18n": key}).
	I18n map[string]map[string]string `json:"i18n"`
}

// catalogCategories are what feeds can block: those of IP feeds, of both families, and those of DNSBL feeds.
type catalogCategories struct {
	IP    []CatalogCategory `json:"ip"`
	DNSBL []CatalogCategory `json:"dnsbl"`
}

type CatalogCategory struct {
	ID          string      `json:"id"`
	Label       catalogText `json:"label"`
	Description catalogText `json:"description"`
}

// CatalogFeed is a feed of the catalog, or an alternative of one, which has the facts of its feed where it says nothing else.
type CatalogFeed struct {
	// ID is the ID of the feed that is made of it.
	ID   string `json:"id"`
	Name string `json:"name"`
	// ShortName is the name that a feed made of it gets, and that Core's logs have.
	ShortName string `json:"shortName"`
	// AlternativeOf is the ID of the feed that it is an alternative of.
	AlternativeOf string   `json:"alternativeOf,omitempty"`
	Categories    []string `json:"categories"`
	// Permit says that it lists what to allow, not what to block.
	Permit       bool `json:"permit,omitempty"`
	Discontinued bool `json:"discontinued,omitempty"`
	Experimental bool `json:"experimental,omitempty"`
	// Every is how often to update it, as a feed's update.every; "" when the catalog says nothing Andaru knows.
	Every   string        `json:"every,omitempty"`
	Website string        `json:"website,omitempty"`
	Info    []catalogInfo `json:"info,omitempty"`
	// IncludedIn are the IDs of the feeds that hold all of its entries.
	IncludedIn []string `json:"includedIn,omitempty"`

	// What is known of it, in the catalog's words: "" is not known.
	Method            string   `json:"method,omitempty"`            // honeypot, curated, automatic or compiled
	FirstPublished    string   `json:"firstPublished,omitempty"`    // such as 2010-05, or < 2010 for before it
	FirstPublishedURL string   `json:"firstPublishedUrl,omitempty"` // what says so
	UpdateFrequency   string   `json:"updateFrequency,omitempty"`   // irregular, or a duration such as PT30M
	License           string   `json:"license,omitempty"`           // an SPDX expression or custom
	LicenseURL        string   `json:"licenseUrl,omitempty"`
	CommercialUse     string   `json:"commercialUse,omitempty"` // yes or no
	Languages         []string `json:"languages,omitempty"`     // none for no language in particular

	Source string `json:"source"`
	// Mirrors are tried in order when Source fails.
	Mirrors []string `json:"mirrors,omitempty"`
	// Script is the file name of a script pfBlockerNG ships, which the feed needs to be read.
	Script string `json:"script,omitempty"`
	// Credential names one of the catalog's Credentials; the fields sign in, or are {field} in Source or a header.
	Credential    string   `json:"credential,omitempty"`
	UserField     string   `json:"userField,omitempty"`
	PasswordField string   `json:"passwordField,omitempty"`
	Headers       []Header `json:"headers,omitempty"`
}

// CatalogCredentials are what a provider's feeds sign in with: the fields to store, and where one registers.
type CatalogCredentials struct {
	Label    catalogText    `json:"label"`
	Register string         `json:"register,omitempty"`
	Fields   []CatalogField `json:"fields"`
}

type CatalogField struct {
	ID    string      `json:"id"`
	Label catalogText `json:"label"`
}

// catalogText is a text of pfBlockerNG's catalog, a key of its catalogs of texts.
type catalogText struct {
	I18n string `json:"i18n"`
}

// catalogInfo is a sentence about a feed. Warning says that it warns.
type catalogInfo struct {
	Text    catalogText `json:"text"`
	Warning bool        `json:"warning,omitempty"`
}

// frequency is how often Core updates a feed: its own word, Andaru's update.every, and the time between two updates.
type frequency struct {
	core, every string
	time        time.Duration
}

// catalogEvery are Core's frequencies, the most frequent first.
var catalogEvery = []frequency{
	{"01hour", "1h", time.Hour}, {"02hours", "2h", 2 * time.Hour}, {"03hours", "3h", 3 * time.Hour}, {"04hours", "4h", 4 * time.Hour},
	{"06hours", "6h", 6 * time.Hour}, {"08hours", "8h", 8 * time.Hour}, {"12hours", "12h", 12 * time.Hour}, {"EveryDay", "daily", day}, {"Weekly", "weekly", 7 * day},
	{"Never", "never", math.MaxInt64},
}

const day = 24 * time.Hour

// catalogPermit says of each action of a group whether its feeds list what to allow. A group with another action fails the
// catalog, so the image's build sees it rather than the page offering a list of good addresses to block.
var catalogPermit = map[string]bool{"block": false, "deny": false, "permit": true}

// feedStatus is what the catalog says of a feed that is not in normal use.
type feedStatus string

const (
	discontinued feedStatus = "discontinued"
	experimental feedStatus = "experimental"
)

// rawFeed is a feed of the catalog, or an alternative of one.
type rawFeed struct {
	ID         string
	Status     feedStatus
	Info       []rawInfo
	Feed       string
	Website    string
	URL        string
	Mirrors    []string
	Header     string
	Script     string
	Credential string
	Basic      []string
	Headers    map[string]string
	Alternate  []rawFeed

	Categories        []string
	IncludedIn        []string `json:"included_in"`
	Method            string
	FirstPublished    string `json:"first_published"`
	FirstPublishedURL string `json:"first_published_url"`
	UpdateFrequency   string `json:"update_frequency"`
	License           string
	LicenseURL        string `json:"license_url"`
	CommercialUse     string `json:"commercial_use"`
	Languages         []string
}

type rawGroup struct {
	Status       feedStatus
	Action, Cron string
	Feeds        []rawFeed
}

type rawInfo struct {
	I18n    string
	Warning bool
}

// ordered is a JSON object in the order of its keys, which a map would lose.
type ordered[T any] []struct {
	Key   string
	Value T
}

func (o *ordered[T]) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return fmt.Errorf("no JSON object: %v", err)
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return err
		}
		k, _ := key.(string)
		*o = append(*o, struct {
			Key   string
			Value T
		}{k, v})
	}
	return nil
}

// ReadCatalog is the catalog of the bundle at path, with its texts in every locale.
func ReadCatalog(path string) (*Catalog, error) {
	b, err := readBundle(path)
	if err != nil {
		return nil, err
	}
	texts := map[string]map[string]string{}
	for locale, t := range b.Texts {
		texts[strings.ReplaceAll(locale, "_", "-")] = t
	}
	c, err := newCatalog(b.Catalog, b.Categories, texts)
	if err == nil {
		c.Version = b.Version
	}
	return c, err
}

// newCatalog reads a catalog of pfBlockerNG's, whose texts are texts, by locale. One of another form fails as a whole, in
// the image's build too (TestShippedCatalog).
func newCatalog(data []byte, categories catalogCategories, texts map[string]map[string]string) (*Catalog, error) {
	var raw struct {
		IPv4, IPv6, DNSBL ordered[rawGroup]
		Credentials       map[string]struct {
			Label    catalogText
			Register string
			Fields   ordered[struct{ Label catalogText }]
		}
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("the catalog of feeds: %w", err)
	}
	if len(categories.IP) == 0 || len(categories.DNSBL) == 0 {
		return nil, errors.New("the catalog of feeds has no categories")
	}
	c := &Catalog{Categories: categories, Credentials: map[string]CatalogCredentials{}, I18n: texts}
	for _, kind := range []struct {
		to  *[]CatalogFeed
		raw ordered[rawGroup]
	}{{&c.IPv4, raw.IPv4}, {&c.IPv6, raw.IPv6}, {&c.DNSBL, raw.DNSBL}} {
		feeds, err := catalogFeeds(kind.raw)
		if err != nil {
			return nil, err
		}
		*kind.to = feeds
	}
	for id, s := range raw.Credentials {
		set := CatalogCredentials{Label: s.Label, Register: link(s.Register), Fields: []CatalogField{}}
		for _, field := range s.Fields {
			set.Fields = append(set.Fields, CatalogField{ID: field.Key, Label: field.Value.Label})
		}
		c.Credentials[id] = set
	}
	return c, nil
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func catalogFeeds(raw ordered[rawGroup]) ([]CatalogFeed, error) {
	out := []CatalogFeed{}
	for _, entry := range raw {
		g := entry.Value
		permit, ok := catalogPermit[g.Action]
		if !ok {
			return nil, fmt.Errorf("group %s has action %q, which Andaru does not know", entry.Key, g.Action)
		}
		for _, f := range g.Feeds {
			if g.Status == discontinued {
				f.Status = discontinued
			}
			out = append(out, catalogFeed(f, g.Cron, permit))
			for _, a := range f.Alternate {
				feed := catalogFeed(alternative(a, f), g.Cron, permit)
				feed.AlternativeOf = f.ID
				out = append(out, feed)
			}
		}
	}
	return out, nil
}

// alternative is a, an alternative of f, with the facts of f where it has none of its own, as pfSense's page has it. What
// includes it, whether it is experimental, and how it is downloaded, only it can say.
func alternative(a, f rawFeed) rawFeed {
	if f.Status == discontinued {
		a.Status = discontinued
	}
	a.Feed, a.Website, a.Method = cmp.Or(a.Feed, f.Feed), cmp.Or(a.Website, f.Website), cmp.Or(a.Method, f.Method)
	// A link belongs to the fact that it is about.
	if a.FirstPublished == "" {
		a.FirstPublished, a.FirstPublishedURL = f.FirstPublished, f.FirstPublishedURL
	}
	if a.License == "" {
		a.License, a.LicenseURL = f.License, f.LicenseURL
	}
	a.UpdateFrequency, a.CommercialUse = cmp.Or(a.UpdateFrequency, f.UpdateFrequency), cmp.Or(a.CommercialUse, f.CommercialUse)
	if a.Info == nil {
		a.Info = f.Info
	}
	if a.Categories == nil {
		a.Categories = f.Categories
	}
	if a.Languages == nil {
		a.Languages = f.Languages
	}
	return a
}

func catalogFeed(f rawFeed, cron string, permit bool) CatalogFeed {
	known := func(fact string) string {
		if fact == "unknown" {
			return ""
		}
		return fact
	}
	out := CatalogFeed{
		ID: f.ID, Name: cmp.Or(f.Feed, f.Header), ShortName: f.Header, Categories: append([]string{}, f.Categories...), Permit: permit,
		Discontinued: f.Status == discontinued, Experimental: f.Status == experimental, Every: updateEvery(cron, f.UpdateFrequency), Website: link(f.Website), IncludedIn: f.IncludedIn,
		Method: known(f.Method), FirstPublished: known(f.FirstPublished), FirstPublishedURL: link(f.FirstPublishedURL), UpdateFrequency: known(f.UpdateFrequency),
		License: known(f.License), LicenseURL: link(f.LicenseURL), CommercialUse: known(f.CommercialUse), Languages: f.Languages,
		Source: f.URL, Mirrors: f.Mirrors, Script: f.Script, Credential: f.Credential,
	}
	for _, i := range f.Info {
		out.Info = append(out.Info, catalogInfo{catalogText{i.I18n}, i.Warning})
	}
	if len(f.Basic) == 2 {
		out.UserField, out.PasswordField = f.Basic[0], f.Basic[1]
	}
	for _, name := range slices.Sorted(maps.Keys(f.Headers)) {
		out.Headers = append(out.Headers, Header{Name: name, Value: f.Headers[name]})
	}
	return out
}

// duration is one of the catalog's, of ISO 8601, with one number and one unit.
var duration = regexp.MustCompile(`^P(T?)(\d{1,4})([MHDW])$`)

// updateEvery is how often to update a feed of the catalog: as its group there says, or less often when its provider
// updates it less often than that.
func updateEvery(cron, stated string) string {
	group := slices.IndexFunc(catalogEvery, func(f frequency) bool { return f.core == cron })
	if group < 0 {
		return ""
	}
	every := catalogEvery[group].every
	if m := duration.FindStringSubmatch(stated); m != nil {
		clock, number, letter := m[1], m[2], m[3]
		count, _ := strconv.Atoi(number)
		unit := map[string]time.Duration{"TM": time.Minute, "TH": time.Hour, "D": day, "W": 7 * day, "M": 30 * day}[clock+letter]
		for _, f := range catalogEvery[group+1:] {
			if f.time <= time.Duration(count)*unit {
				every = f.every
			}
		}
	}
	return every
}

// CountriesFile is Core's own table of countries, as the image takes it from pfBlockerNG.
const CountriesFile = "/usr/lib/pfblockerng/catalog/countries.json"

// Country is a country that a list can hold, by its two-letter code. The page names it, in its own language.
type Country struct {
	Code      string `json:"code"`
	Continent string `json:"continent"`
}

// continents are the continents of the table, as Core names them, in the page's words.
var continents = map[string]string{"Africa": "africa", "Antarctica": "antarctica", "Asia": "asia", "Europe": "europe",
	"North America": "northAmerica", "Oceania": "oceania", "South America": "southAmerica"}

// ReadCountries reads the table at path, in which each country is [GeoNames ID, code, name, continent]. A file of another
// form fails as a whole, in the image's build too (TestShippedCountries).
func ReadCountries(path string) ([]Country, error) {
	var rows [][]any
	if err := readJSON(path, &rows); err != nil {
		return nil, err
	}
	var out []Country
	for i, row := range rows {
		if len(row) != 4 {
			return nil, fmt.Errorf("%s: row %d has %d columns", path, i, len(row))
		}
		code, _ := row[1].(string)
		continent, _ := row[3].(string)
		if len(code) != 2 || strings.ToUpper(code) != code || continents[continent] == "" {
			return nil, fmt.Errorf("%s: row %d is no country: %v", path, i, row)
		}
		out = append(out, Country{code, continents[continent]})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no country", path)
	}
	return out, nil
}

// DoHServersFile is Core's own list of DNS over HTTPS servers, which it blocks with BlockDoH.
const DoHServersFile = "/usr/lib/pfblockerng/share/pfb_dnsbl.doh.conf"

var dohServer = regexp.MustCompile(`(?m)^local-zone: "([^"]+)"`)

// ReadDoHServers reads the names of the servers in the list at path. TestShippedDoHServers reads Core's in the image's build.
func ReadDoHServers(path string) ([]string, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range dohServer.FindAllSubmatch(text, -1) {
		name := line[1]
		out = append(out, string(name))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no server", path)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// link is raw when a page may link to it, else "".
func link(raw string) string {
	for _, scheme := range []string{"https://", "http://", "mailto:"} {
		if strings.HasPrefix(raw, scheme) {
			return raw
		}
	}
	return ""
}
