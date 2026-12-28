// Package redact keeps secrets out of what a process writes: it finds a secret's value, in the forms text carries it
// in, and puts Redacted in its place; and it hides a log attribute whose name says it holds a secret.
package redact

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/andaru-project/andaru/internal/secret"
)

// Ellipsis marks where a sender cut a text short: notify's, dynamic DNS's and add-on scripts' excerpts'.
const Ellipsis = "…"

// MinSecret is the shortest text, in bytes, Text looks for: a value, a form of it, or what is left of one in a text
// cut short. A shorter one would match ordinary words and numbers all through a message, and is no secret worth
// the name.
const MinSecret = 6

// Redacted is what Text puts where a secret was, whatever its length.
const Redacted = "***"

// Banned reports whether c is a character notification text may not hold, and notify.Clip makes a space: control
// characters (but a new line where lines may break), invisible format characters other than the zero-width joiner and
// non-joiner, and line and paragraph separators.
func Banned(c rune, lines bool) bool {
	return unicode.IsControl(c) && !(lines && c == '\n') || unicode.Is(unicode.Cf, c) && c != '\u200c' && c != '\u200d' ||
		c == '\u2028' || c == '\u2029'
}

// Forms are values as text may carry them, each at least MinSecret long: as they are, each line of one that
// has several (a PEM key), with what notify.Clip makes a space a space, quoted as Go and JSON quote them (HTML-escaped or
// not, slashes escaped or not), query- and path-escaped, a URL's parts an error may show alone (its host, in Unicode
// and in punycode, when it has a dot or is an IPv6 address; its path; its password; itself with the password masked, as url and net/http mask it), and in
// base64, whole and at each alignment within a longer encoding (a Basic credential, SMTP's PLAIN), less the edges
// the bytes around it change; longest first, and once each.
func Forms(values []secret.SecretValue) []string { return forms(values, false) }

// DataForms are Forms but for the host of a URL that says more than its host, and the base64 groups shorter than
// MinSecret: the forms data (a bus event, an API error) is scrubbed of. Such a host names a machine data names too (an
// alias's member, a certificate's domain), and a group of four is data's (a certificate's) as often as not; so a
// password of 6 or 7 bytes may not be found in a Basic credential in data, depending on the user name's length.
func DataForms(values []secret.SecretValue) []string { return forms(values, true) }

func forms(values []secret.SecretValue, data bool) []string {
	var forms []string
	group := 4 // the shortest base64 group looked for
	if data {
		group = MinSecret
	}
	for _, sv := range values {
		value := string(sv)
		addAt := func(f string, floor int) {
			if len(f) >= floor {
				forms = append(forms, f)
			}
		}
		add := func(f string) { addAt(f, MinSecret) }
		for _, v := range append(strings.Split(value, "\n"), value) {
			if v = strings.TrimSpace(v); len(v) < MinSecret {
				continue
			}
			add(v)
			add(strings.Map(func(c rune) rune {
				if Banned(c, true) {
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
				// A lone name is a word in a message; in data, a host is a machine's name, unless it is all the URL says.
				if host := u.Hostname(); strings.ContainsAny(host, ".:") &&
					(!data || u.User == nil && u.RawQuery == "" && u.Fragment == "" && strings.Trim(u.Path, "/") == "") {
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
				addAt(enc[start:end], group)
			}
		}
	}
	slices.SortFunc(forms, func(a, b string) int { return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b)) })
	return slices.Compact(forms)
}

// jsonQuote is v as a JSON string, its <, > and & escaped as Go does by default, or written as they are.
func jsonQuote(v string, html bool) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(html)
	_ = e.Encode(v) // a string always encodes
	return strings.TrimSuffix(b.String(), "\n")
}

// Text replaces each run of s that forms cover, or that a form's start ends where s was cut short, with
// Redacted. Only text whoever wrote it cannot read back may be scrubbed of a cut form: a writer that sees what became
// of its text could learn a secret a character at a time.
func Text(s string, forms []string) string { return scrub(s, forms, true) }

// Data is Text for data (DataForms) that whoever wrote it may read back: a cut form stays.
func Data(s string, forms []string) string { return scrub(s, forms, false) }

func scrub(s string, forms []string, cuts bool) string {
	var hide []bool
	mark := func(from, to int) {
		if hide == nil {
			hide = make([]bool, len(s))
		}
		for i := from; i < to; i++ {
			hide[i] = true
		}
	}
	var ends []int // where s was cut short: before each Ellipsis
	for i := 0; cuts; {
		j := strings.Index(s[i:], Ellipsis)
		if j < 0 {
			break
		}
		ends = append(ends, i+j)
		i += j + len(Ellipsis)
	}
	for _, f := range forms {
		for i := 0; ; i++ {
			j := strings.Index(s[i:], f)
			if j < 0 {
				break
			}
			i += j
			mark(i, i+len(f))
		}
		// A form a cut ended: the longest of its starts s holds before the cut.
		for _, end := range ends {
			for p := max(0, end-len(f)+1); p <= end-MinSecret; p++ {
				if strings.HasPrefix(f, s[p:end]) {
					mark(p, end)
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
		case !hide[i]:
			b.WriteByte(s[i])
		case i == 0 || !hide[i-1]:
			b.WriteString(Redacted)
		}
	}
	return b.String()
}
