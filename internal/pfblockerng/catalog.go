package pfblockerng

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
)

// BundleFile is the feeds bundle that comes with pfBlockerNG in the image: its catalog of known feeds, the list scripts it
// ships and their texts. A Core that runs may have a newer one (Client.Catalog).
const BundleFile = "/usr/lib/pfblockerng/share/feeds.bundle"

type bundle struct {
	Catalog json.RawMessage
	Scripts map[string]string            // by file name
	Texts   map[string]map[string]string // by locale, such as pt_BR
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

// Catalog is the IP part of pfBlockerNG's catalog of known feeds, reduced to what the Feeds page shows: groups that a list
// can be made of, each feed with its alternatives, and the credentials that some need.
type Catalog struct {
	IPv4        []CatalogGroup                `json:"ipv4"`
	IPv6        []CatalogGroup                `json:"ipv6"`
	Credentials map[string]CatalogCredentials `json:"credentials"`
	// I18n are pfBlockerNG's own catalogs of texts, by locale, which the catalog's texts name ({"i18n": key}).
	I18n map[string]map[string]string `json:"i18n"`
}

// CatalogGroup is a group of the catalog, which becomes one list.
type CatalogGroup struct {
	Name        string        `json:"name"`
	Description catalogText   `json:"description"`
	Info        []catalogInfo `json:"info,omitempty"`
	Action      string        `json:"action"` // deny or permit
	// Every is how often its lists update, as a list's update.every; "" when the catalog says nothing Andaru knows.
	Every        string        `json:"every,omitempty"`
	Discontinued bool          `json:"discontinued,omitempty"`
	Feeds        []CatalogFeed `json:"feeds"`
}

// CatalogFeed is one feed of a provider, with the variants a list can take of it: the first is the catalog's own, the others
// its alternatives.
type CatalogFeed struct {
	Provider string `json:"provider"`
	Website  string `json:"website,omitempty"`
	// Discontinued is the feed's state, or its group's when the group is discontinued.
	Discontinued bool             `json:"discontinued,omitempty"`
	Variants     []CatalogVariant `json:"variants"`
}

// CatalogVariant is what a feed is made of: its name, its source, and how it signs in.
type CatalogVariant struct {
	// ID is the ID of the feed that is made of it.
	ID     string        `json:"id"`
	Name   string        `json:"name"`
	Info   []catalogInfo `json:"info,omitempty"`
	Source string        `json:"source"`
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

// catalogInfo is a sentence about a group or a feed. Warning says that it warns.
type catalogInfo struct {
	Text    catalogText `json:"text"`
	Warning bool        `json:"warning,omitempty"`
}

// catalogEvery is Core's frequency of updates as Andaru's update.every.
var catalogEvery = map[string]string{
	"Never": "never", "01hour": "1h", "02hours": "2h", "03hours": "3h", "04hours": "4h", "06hours": "6h", "08hours": "8h",
	"12hours": "12h", "EveryDay": "daily", "Weekly": "weekly",
}

// catalogAction is the catalog's action as a list's. A group with another fails the catalog, so the image's build
// sees it rather than the page losing the group.
var catalogAction = map[string]string{"block": "deny", "deny": "deny", "permit": "permit"}

// rawFeed is a feed of the catalog, or an alternative of one.
type rawFeed struct {
	ID         string
	Status     string
	Info       []rawInfo
	Feed       string
	Website    string
	URL        string
	Header     string
	Script     string
	Credential string
	Basic      []string
	Headers    map[string]string
	Alternate  []rawFeed
}

type rawGroup struct {
	Status, Action, Cron string
	Description          catalogText
	Info                 []rawInfo
	Feeds                []rawFeed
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
	return newCatalog(b.Catalog, texts)
}

// newCatalog reads a catalog of pfBlockerNG's, whose texts are texts, by locale. One of another form fails as a whole, in
// the image's build too (TestShippedCatalog).
func newCatalog(data []byte, texts map[string]map[string]string) (*Catalog, error) {
	var raw struct {
		IPv4, IPv6  ordered[rawGroup]
		Credentials map[string]struct {
			Label    catalogText
			Register string
			Fields   ordered[struct{ Label catalogText }]
		}
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("the catalog of feeds: %w", err)
	}
	ipv4, err := catalogGroups(raw.IPv4)
	if err != nil {
		return nil, err
	}
	ipv6, err := catalogGroups(raw.IPv6)
	if err != nil {
		return nil, err
	}
	c := &Catalog{IPv4: ipv4, IPv6: ipv6, Credentials: map[string]CatalogCredentials{}, I18n: texts}
	// Only the credentials a feed names: others are DNSBL's. A discontinued feed may name some that are gone.
	for _, g := range slices.Concat(c.IPv4, c.IPv6) {
		for _, f := range g.Feeds {
			for _, v := range f.Variants {
				s, ok := raw.Credentials[v.Credential]
				if !ok {
					continue
				}
				set := CatalogCredentials{Label: s.Label, Register: link(s.Register), Fields: []CatalogField{}}
				for _, field := range s.Fields {
					set.Fields = append(set.Fields, CatalogField{ID: field.Key, Label: field.Value.Label})
				}
				c.Credentials[v.Credential] = set
			}
		}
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

func catalogGroups(raw ordered[rawGroup]) ([]CatalogGroup, error) {
	out := []CatalogGroup{}
	for _, entry := range raw {
		g := entry.Value
		group := CatalogGroup{Name: entry.Key, Description: g.Description, Info: infos(g.Info), Action: catalogAction[g.Action], Every: catalogEvery[g.Cron], Discontinued: g.Status == "discontinued"}
		if group.Action == "" {
			return nil, fmt.Errorf("group %s has action %q, which Andaru does not know", entry.Key, g.Action)
		}
		for _, f := range g.Feeds {
			// An alternative without a state of its own has its feed's, as on pfSense.
			feed := CatalogFeed{Provider: f.Feed, Website: link(f.Website), Discontinued: group.Discontinued || f.Status == "discontinued"}
			for _, v := range append([]rawFeed{f}, f.Alternate...) {
				feed.Variants = append(feed.Variants, catalogVariant(v))
			}
			group.Feeds = append(group.Feeds, feed)
		}
		if len(group.Feeds) > 0 {
			out = append(out, group)
		}
	}
	return out, nil
}

func infos(raw []rawInfo) (out []catalogInfo) {
	for _, i := range raw {
		out = append(out, catalogInfo{catalogText{i.I18n}, i.Warning})
	}
	return out
}

func catalogVariant(f rawFeed) CatalogVariant {
	v := CatalogVariant{ID: f.ID, Name: f.Header, Info: infos(f.Info), Source: f.URL, Script: f.Script, Credential: f.Credential}
	if len(f.Basic) == 2 {
		v.UserField, v.PasswordField = f.Basic[0], f.Basic[1]
	}
	for _, name := range slices.Sorted(maps.Keys(f.Headers)) {
		v.Headers = append(v.Headers, Header{Name: name, Value: f.Headers[name]})
	}
	return v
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

// DoHServersFile is Core's own list of the DNS over HTTPS servers that it can block.
const DoHServersFile = "/usr/lib/pfblockerng/share/pfb_dnsbl.doh.conf"

// ReadDoHServers reads the list at path, a local-zone of Unbound's in each line. A file of another form fails as a whole, in the
// image's build too (TestShippedDoHServers).
func ReadDoHServers(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		name, ok := strings.CutPrefix(line, `local-zone: "`)
		name, end := strings.CutSuffix(name, `" always_nxdomain`)
		if !ok || !end || name == "" {
			return nil, fmt.Errorf("%s: no server: %q", path, line)
		}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no server", path)
	}
	slices.Sort(out)
	return out, nil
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
