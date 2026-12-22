package pfblockerng

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// CatalogFile is pfBlockerNG's catalog of known feeds, as the image takes it from the pinned commit, with the catalogs of
// its texts in i18n beside it.
const CatalogFile = "/usr/lib/pfblockerng/catalog/feeds.json"

// catalogLimit bounds what is read of the catalog and of each catalog of its texts.
const catalogLimit = 4 << 20

// Catalog is the IP part of pfBlockerNG's catalog of known feeds, reduced to what the Feeds page shows: groups that a list
// can be made of, each feed with its alternatives, and the credentials that some need. What does not read as Andaru takes
// it is left out, one group, feed or alternative at a time. Its English descriptions are left out too: the page has texts
// of its own.
type Catalog struct {
	IPv4        []CatalogGroup                `json:"ipv4"`
	IPv6        []CatalogGroup                `json:"ipv6"`
	Credentials map[string]CatalogCredentials `json:"credentials"`
	// I18n are pfBlockerNG's own catalogs of the texts the credentials name ({"i18n": key}), by locale.
	I18n map[string]map[string]string `json:"i18n"`
}

// CatalogGroup is a group of the catalog, which becomes one list.
type CatalogGroup struct {
	Name   string `json:"name"`
	Action string `json:"action"` // deny or permit
	// Every is how often its lists update, as a list's update.every; "" when the catalog says nothing Andaru knows.
	Every        string        `json:"every,omitempty"`
	Discontinued bool          `json:"discontinued,omitempty"`
	Feeds        []CatalogFeed `json:"feeds"`
}

// CatalogFeed is one feed of a provider, with the variants a list can take of it: the first is the catalog's own, the others
// its alternatives.
type CatalogFeed struct {
	Provider     string           `json:"provider"`
	Website      string           `json:"website,omitempty"`
	Discontinued bool             `json:"discontinued,omitempty"`
	Variants     []CatalogVariant `json:"variants"`
}

// CatalogVariant is what a list's feed is made of: its name, its source, and how it signs in.
type CatalogVariant struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	// PastSources are addresses the feed had before: a list's feed with one of them is this feed.
	PastSources []string `json:"pastSources,omitempty"`
	// Script is the file name of a script pfBlockerNG ships, which the list needs to read the feed.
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

var (
	catalogGroup  = regexp.MustCompile(`^[A-Za-z0-9_]{1,24}$`)
	catalogFeed   = regexp.MustCompile(`^[A-Za-z0-9_]{1,128}$`)
	catalogField  = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	catalogScript = regexp.MustCompile(`^ip_pre_[A-Za-z0-9_]{1,64}\.star$`)
	catalogHeader = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
	catalogKey    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	catalogLocale = regexp.MustCompile(`^([a-z]{2,3}(?:_[A-Z]{2})?)\.json$`)
)

// catalogEvery is Core's frequency of updates as Andaru's update.every.
var catalogEvery = map[string]string{
	"Never": "never", "01hour": "1h", "02hours": "2h", "03hours": "3h", "04hours": "4h", "06hours": "6h", "08hours": "8h",
	"12hours": "12h", "EveryDay": "daily", "Weekly": "weekly",
}

// ReadCatalog reads the catalog at path. Only a catalog that is missing, too large or no JSON object fails: anything in it
// that does not read is left out.
func ReadCatalog(path string) (*Catalog, error) {
	data, err := readLimited(path)
	if err != nil {
		return nil, err
	}
	keys, top, err := object(data)
	if err != nil || keys == nil {
		return nil, fmt.Errorf("the catalog of feeds is no JSON object: %v", err)
	}
	c := &Catalog{IPv4: []CatalogGroup{}, IPv6: []CatalogGroup{}, Credentials: map[string]CatalogCredentials{}, I18n: map[string]map[string]string{}}
	credentials := catalogCredentials(top["credentials"])
	c.IPv4 = catalogGroups(top["ipv4"], credentials)
	c.IPv6 = catalogGroups(top["ipv6"], credentials)
	// Only the credentials a feed names, and only their texts.
	used := map[string]bool{}
	for _, g := range slices.Concat(c.IPv4, c.IPv6) {
		for _, f := range g.Feeds {
			for _, v := range f.Variants {
				if v.Credential != "" {
					c.Credentials[v.Credential] = credentials[v.Credential]
				}
			}
		}
	}
	for _, s := range c.Credentials {
		used[s.Label.I18n] = true
		for _, f := range s.Fields {
			used[f.Label.I18n] = true
		}
	}
	c.I18n = catalogTexts(filepath.Join(filepath.Dir(path), "i18n"), used)
	return c, nil
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, catalogLimit+1))
	if err == nil && len(data) > catalogLimit {
		err = fmt.Errorf("%s is larger than %d bytes", path, catalogLimit)
	}
	return data, err
}

// object reads a JSON object, its keys in their order; keys is nil when data is no object.
func object(data json.RawMessage) (keys []string, values map[string]json.RawMessage, err error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, nil, err
	}
	keys, values = []string{}, map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, nil, err
		}
		key, _ := tok.(string)
		if _, seen := values[key]; !seen {
			keys = append(keys, key)
		}
		values[key] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, nil, err
	}
	if dec.More() {
		return nil, nil, errors.New("more after the object")
	}
	return keys, values, nil
}

func catalogCredentials(raw json.RawMessage) map[string]CatalogCredentials {
	out := map[string]CatalogCredentials{}
	var all map[string]json.RawMessage
	if json.Unmarshal(raw, &all) != nil {
		return out
	}
	for id, one := range all {
		var s struct {
			Label    catalogText                `json:"label"`
			Register string                     `json:"register"`
			Fields   map[string]json.RawMessage `json:"fields"`
		}
		if json.Unmarshal(one, &s) != nil {
			continue
		}
		set := CatalogCredentials{Label: s.Label, Register: link(s.Register, true), Fields: []CatalogField{}}
		for field, rf := range s.Fields {
			var f struct {
				Label catalogText `json:"label"`
			}
			if json.Unmarshal(rf, &f) == nil && catalogField.MatchString(field) && catalogKey.MatchString(f.Label.I18n) {
				set.Fields = append(set.Fields, CatalogField{ID: field, Label: f.Label})
			}
		}
		if !catalogField.MatchString(id) || !catalogKey.MatchString(s.Label.I18n) || len(set.Fields) == 0 {
			continue
		}
		slices.SortFunc(set.Fields, func(a, b CatalogField) int { return strings.Compare(a.ID, b.ID) })
		out[id] = set
	}
	return out
}

// rawFeed is a feed of the catalog, or an alternative of one.
type rawFeed struct {
	Status     string            `json:"status"`
	Feed       string            `json:"feed"`
	Website    string            `json:"website"`
	URL        string            `json:"url"`
	PastURLs   []json.RawMessage `json:"past_urls"`
	Header     string            `json:"header"`
	Script     string            `json:"script"`
	Credential string            `json:"credential"`
	Basic      []string          `json:"basic"`
	Headers    json.RawMessage   `json:"headers"`
	Alternate  []json.RawMessage `json:"alternate"`
}

func catalogGroups(raw json.RawMessage, credentials map[string]CatalogCredentials) []CatalogGroup {
	out := []CatalogGroup{}
	names, groups, err := object(raw)
	if err != nil {
		return out
	}
	for _, name := range names {
		var g struct {
			Status string            `json:"status"`
			Action string            `json:"action"`
			Cron   string            `json:"cron"`
			Feeds  []json.RawMessage `json:"feeds"`
		}
		if !catalogGroup.MatchString(name) || json.Unmarshal(groups[name], &g) != nil {
			continue
		}
		group := CatalogGroup{Name: name, Every: catalogEvery[g.Cron], Discontinued: g.Status == "discontinued", Feeds: []CatalogFeed{}}
		switch g.Action {
		case "block", "deny":
			group.Action = "deny"
		case "permit":
			group.Action = "permit"
		default:
			continue
		}
		for _, rf := range g.Feeds {
			var f rawFeed
			if json.Unmarshal(rf, &f) != nil {
				continue
			}
			feed := CatalogFeed{Provider: strings.TrimSpace(f.Feed), Website: link(f.Website, false), Discontinued: f.Status == "discontinued", Variants: []CatalogVariant{}}
			if v, ok := catalogVariant(f, credentials); ok {
				feed.Variants = append(feed.Variants, v)
			}
			// An alternative stands in for the feed: without the feed's own, none is offered.
			for _, ra := range f.Alternate {
				var a rawFeed
				if len(feed.Variants) > 0 && json.Unmarshal(ra, &a) == nil {
					if v, ok := catalogVariant(a, credentials); ok {
						feed.Variants = append(feed.Variants, v)
					}
				}
			}
			if feed.Provider != "" && len(feed.Variants) > 0 {
				group.Feeds = append(group.Feeds, feed)
			}
		}
		if len(group.Feeds) > 0 && !slices.ContainsFunc(out, func(o CatalogGroup) bool { return o.Name == name }) {
			out = append(out, group)
		}
	}
	return out
}

func catalogVariant(f rawFeed, credentials map[string]CatalogCredentials) (CatalogVariant, bool) {
	v := CatalogVariant{Name: f.Header, Source: link(f.URL, false), Script: f.Script, Credential: f.Credential}
	if !catalogFeed.MatchString(v.Name) || v.Source == "" || v.Source != f.URL || (v.Script != "" && !catalogScript.MatchString(v.Script)) {
		return v, false
	}
	for _, raw := range f.PastURLs {
		var past string
		if json.Unmarshal(raw, &past) == nil && link(past, false) == past && past != "" {
			v.PastSources = append(v.PastSources, past)
		}
	}
	if v.Credential == "" {
		return v, len(f.Basic) == 0 && len(f.Headers) == 0
	}
	set, ok := credentials[v.Credential]
	has := func(field string) bool {
		return slices.ContainsFunc(set.Fields, func(f CatalogField) bool { return f.ID == field })
	}
	if !ok {
		return v, false
	}
	if len(f.Basic) > 0 {
		if len(f.Basic) != 2 || !has(f.Basic[0]) || !has(f.Basic[1]) {
			return v, false
		}
		v.UserField, v.PasswordField = f.Basic[0], f.Basic[1]
	}
	if len(f.Headers) > 0 {
		names, values, err := object(f.Headers)
		if err != nil || names == nil {
			return v, false
		}
		for _, name := range names {
			var value string
			if !catalogHeader.MatchString(name) || json.Unmarshal(values[name], &value) != nil {
				return v, false
			}
			v.Headers = append(v.Headers, Header{Name: name, Value: value})
		}
	}
	return v, true
}

// link is raw when it is an http or https address with a host, or, with mail, a mailto: one; else "".
func link(raw string, mail bool) string {
	u, err := url.Parse(raw)
	switch {
	case err != nil || raw != strings.TrimSpace(raw):
		return ""
	case u.Scheme == "http" || u.Scheme == "https":
		if u.Host == "" {
			return ""
		}
	case u.Scheme == "mailto" && mail:
		if u.Opaque == "" {
			return ""
		}
	default:
		return ""
	}
	return raw
}

// catalogTexts are the used keys of each catalog of texts in dir that reads.
func catalogTexts(dir string, used map[string]bool) map[string]map[string]string {
	out := map[string]map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		m := catalogLocale.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		data, err := readLimited(filepath.Join(dir, e.Name()))
		var all map[string]json.RawMessage
		if err != nil || json.Unmarshal(data, &all) != nil {
			continue
		}
		texts := map[string]string{}
		for key, raw := range all {
			var text string
			if used[key] && json.Unmarshal(raw, &text) == nil {
				texts[key] = text
			}
		}
		if len(texts) > 0 {
			out[m[1]] = texts
		}
	}
	return out
}
