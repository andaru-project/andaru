package notify

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/andaru-project/andaru/internal/msg"
)

// ellipsis marks where a sender cut a text short: Clip's, dynamic DNS's and add-on scripts' excerpts'.
const ellipsis = "…"

// minSecret is the shortest text, in bytes, Scrub looks for: a value, a form of it, or what is left of one in a text
// cut short. A shorter one would match ordinary words and numbers all through a message, and is no secret worth
// the name.
const minSecret = 6

// Secrets are the values of every secret in the secret store, by the name Scrub shows in their place. An error is one
// to try again for: the notification waits rather than pass on text that may hold one.
type Secrets func() (map[string]string, error)

// form is a secret's value as text may carry it, and the secret's name.
type form struct{ text, name string }

// Scrub replaces in r's subject, detail and lines, their params and any message or text within them, each secret in
// values, as it is and in the forms text takes it in (secretForms), with [secrets.<name>]; so does the start of a form
// that ends where a text was cut short, before an ellipsis. Overlapping secrets become one name each, in their order. Every
// notification the layer records and hands on to its channels passes here, whatever its source did about its own
// secrets. A name is no secret: it says which secret was there, not what it holds.
// It reports false, and changes nothing, when r's key holds one: the key is the notification's identity, which a
// scrub would change from one raise to the next, so such a raise is refused rather than recorded.
func Scrub(r *Raise, values map[string]string) bool {
	forms := secretForms(values)
	if len(forms) == 0 {
		return true
	}
	if scrubText(r.Key, forms) != r.Key {
		return false
	}
	r.Subject, r.Detail = scrubMessage(r.Subject, forms), scrubMessage(r.Detail, forms)
	for i, l := range r.Lines {
		r.Lines[i] = scrubMessage(l, forms)
	}
	return true
}

// secretForms are values as text may carry them, each at least minSecret long: as they are, each line of one that
// has several (a PEM key), with what Clip makes a space a space, quoted as Go and JSON quote them (HTML-escaped or
// not, slashes escaped or not), query- and path-escaped, a URL's parts an error may show alone (its host, in Unicode
// and in punycode, when it has a dot or is an IPv6 address; its path; its password; itself with the password masked, as url and net/http mask it), and in
// base64, whole and at each alignment within a longer encoding (a Basic credential, SMTP's PLAIN), less the edges
// the bytes around it change; longest first, and once each, under the first name in order.
func secretForms(values map[string]string) []form {
	var forms []form
	for name, value := range values {
		addAt := func(f string, floor int) {
			if len(f) >= floor {
				forms = append(forms, form{f, name})
			}
		}
		add := func(f string) { addAt(f, minSecret) }
		for _, v := range append(strings.Split(value, "\n"), value) {
			if v = strings.TrimSpace(v); len(v) < minSecret {
				continue
			}
			add(v)
			add(strings.Map(func(c rune) rune {
				if banned(c, true) {
					return ' '
				}
				return c
			}, v))
			for _, q := range []string{strconv.Quote(v), strconv.QuoteToASCII(v), jsonQuote(v, true), jsonQuote(v, false)} {
				add(q[1 : len(q)-1])
				add(strings.ReplaceAll(q[1:len(q)-1], "/", `\/`))
			}
			add(url.QueryEscape(v))
			add(url.PathEscape(v))
			if u, err := url.Parse(v); err == nil && u.Host != "" {
				if host := u.Hostname(); strings.ContainsAny(host, ".:") { // a lone name is a word in a message
					add(host)
					if a, err := idna.Lookup.ToASCII(host); err == nil { // as net/http dials it
						add(a)
					}
				}
				add(u.EscapedPath())
				if p, ok := u.User.Password(); ok {
					add(p)
					add(u.Redacted())
					add(strings.Replace(u.Redacted(), ":xxxxx@", ":***@", 1)) // as net/http's errors mask it
				}
			}
			add(base64.StdEncoding.EncodeToString([]byte(v)))
			for k := range 3 { // v after k bytes of something else
				enc := base64.StdEncoding.EncodeToString(append(make([]byte, k), v...))
				start, end := 0, (k+len(v))/3*4 // a last group v does not fill depends on what follows it
				if k > 0 {
					start = 4 // the first group holds the bytes before it
				}
				// One whole group is three bytes of v alone: a six-byte password after "u:" shares its others.
				addAt(enc[start:end], 4)
			}
		}
	}
	slices.SortFunc(forms, func(a, b form) int {
		return cmp.Or(cmp.Compare(len(b.text), len(a.text)), strings.Compare(a.text, b.text), strings.Compare(a.name, b.name))
	})
	return slices.CompactFunc(forms, func(a, b form) bool { return a.text == b.text })
}

// jsonQuote is v as a JSON string, its <, > and & escaped as Go does by default, or written as they are.
func jsonQuote(v string, html bool) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(html)
	_ = e.Encode(v) // a string always encodes
	return strings.TrimSuffix(b.String(), "\n")
}

func scrubMessage(m *msg.Error, forms []form) *msg.Error {
	if m == nil || m.Params == nil {
		return m
	}
	return m.With(scrubMap(m.Params, forms, false))
}

// scrubMap is m with its texts scrubbed, but its key when it is a message as JSON decodes it (decoded), which names
// it in the catalog. A map within params is such a message, unless it is an add-on's texts or arguments, or the
// message's own params.
func scrubMap(m map[string]any, forms []form, decoded bool) map[string]any {
	c := make(map[string]any, len(m))
	for k, v := range m {
		switch v := v.(type) {
		case string:
			if decoded && k == "key" {
				c[k] = v
			} else {
				c[k] = scrubText(v, forms)
			}
		case map[string]any:
			c[k] = scrubMap(v, forms, k != "texts" && k != "args" && k != "params")
		default:
			c[k] = scrubValue(v, forms)
		}
	}
	return c
}

// scrubValue is v with its texts scrubbed: a param, or a message, an add-on's texts or arguments within one.
func scrubValue(v any, forms []form) any {
	switch v := v.(type) {
	case string:
		return scrubText(v, forms)
	case *msg.Error:
		return scrubMessage(v, forms)
	case map[string]any:
		return scrubMap(v, forms, false)
	case []any:
		c := make([]any, len(v))
		for i, x := range v {
			c[i] = scrubValue(x, forms)
		}
		return c
	}
	return v
}

// scrubText replaces each run of s that one of forms covers, or one's start ends where s was cut short, with its
// name; a byte two cover is the longer one's.
func scrubText(s string, forms []form) string {
	var hide []string
	mark := func(from, to int, name string) {
		if hide == nil {
			hide = make([]string, len(s))
		}
		for i := from; i < to; i++ {
			if hide[i] == "" {
				hide[i] = name
			}
		}
	}
	var ends []int // where s was cut short: before each ellipsis
	for i := 0; ; {
		j := strings.Index(s[i:], ellipsis)
		if j < 0 {
			break
		}
		ends = append(ends, i+j)
		i += j + len(ellipsis)
	}
	for _, f := range forms {
		for i := 0; ; i++ {
			j := strings.Index(s[i:], f.text)
			if j < 0 {
				break
			}
			i += j
			mark(i, i+len(f.text), f.name)
		}
		// A form a cut ended: the longest of its starts s holds before the cut.
		for _, end := range ends {
			for p := max(0, end-len(f.text)+1); p <= end-minSecret; p++ {
				if strings.HasPrefix(f.text, s[p:end]) {
					mark(p, end, f.name)
					break
				}
			}
		}
	}
	if hide == nil {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case hide[i] == "":
			b.WriteByte(s[i])
		case i == 0 || hide[i-1] != hide[i]:
			b.WriteString("[secrets." + hide[i] + "]")
		}
	}
	return b.String()
}
