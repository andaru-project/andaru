package notify

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

// ellipsis ends a text a sender cut short: Clip's, and dynamic DNS's.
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
// that ends a text cut short, before its ellipsis, as Clip leaves it. Overlapping secrets become one name each, in their order. Every
// notification the layer records and hands on to its channels passes here, whatever its source did about its own
// secrets. A name is no secret: it says which secret was there, not what it holds.
func Scrub(r *Raise, values map[string]string) {
	forms := secretForms(values)
	if len(forms) == 0 {
		return
	}
	r.Subject, r.Detail = scrubMessage(r.Subject, forms), scrubMessage(r.Detail, forms)
	for i, l := range r.Lines {
		r.Lines[i] = scrubMessage(l, forms)
	}
}

// secretForms are values as text may carry them, each at least minSecret long: as they are, each line of one that
// has several (a PEM key), query-, path- and JSON-escaped, a URL's host, and in base64, whole and at each alignment within a longer
// encoding (a Basic credential, SMTP's PLAIN), less the edges the bytes around it change; longest first, and once
// each, under the first name in order.
func secretForms(values map[string]string) []form {
	var forms []form
	for name, value := range values {
		add := func(f string) {
			if len(f) >= minSecret {
				forms = append(forms, form{f, name})
			}
		}
		for _, v := range append(strings.Split(value, "\n"), value) {
			if v = strings.TrimSpace(v); len(v) < minSecret {
				continue
			}
			j, _ := json.Marshal(v)
			add(v)
			add(url.QueryEscape(v))
			add(url.PathEscape(v))
			add(string(j[1 : len(j)-1]))
			add(base64.StdEncoding.EncodeToString([]byte(v)))
			if u, err := url.Parse(v); err == nil && u.Host != "" { // a URL's host alone, as a failed dial names it
				add(u.Hostname())
			}
			for k := range 3 { // v after k bytes of something else
				enc := base64.StdEncoding.EncodeToString(append(make([]byte, k), v...))
				start, end := 0, (k+len(v))/3*4 // a last group v does not fill depends on what follows it
				if k > 0 {
					start = 4 // the first group holds the bytes before it
				}
				if end > start {
					add(enc[start:end])
				}
			}
		}
	}
	slices.SortFunc(forms, func(a, b form) int {
		return cmp.Or(cmp.Compare(len(b.text), len(a.text)), strings.Compare(a.text, b.text), strings.Compare(a.name, b.name))
	})
	return slices.CompactFunc(forms, func(a, b form) bool { return a.text == b.text })
}

func scrubMessage(m *msg.Error, forms []form) *msg.Error {
	if m == nil || m.Params == nil {
		return m
	}
	return m.With(scrubValue(m.Params, forms).(map[string]any))
}

// scrubValue is v with its texts scrubbed: a param, or a message, an add-on's texts or arguments within one.
func scrubValue(v any, forms []form) any {
	switch v := v.(type) {
	case string:
		return scrubText(v, forms)
	case *msg.Error:
		return scrubMessage(v, forms)
	case map[string]any:
		c := make(map[string]any, len(v))
		for k, x := range v {
			c[k] = scrubValue(x, forms)
		}
		return c
	case []any:
		c := make([]any, len(v))
		for i, x := range v {
			c[i] = scrubValue(x, forms)
		}
		return c
	}
	return v
}

// scrubText replaces each run of s that one of forms covers, or one's start ends before a cut's ellipsis, with its name; a byte two cover is the
// longer one's.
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
	for _, f := range forms {
		for i := 0; ; i++ {
			j := strings.Index(s[i:], f.text)
			if j < 0 {
				break
			}
			i += j
			mark(i, i+len(f.text), f.name)
		}
		// A form a cut ended: the longest of its starts the text ends with, before the ellipsis that marks the cut.
		if body, cut := strings.CutSuffix(s, ellipsis); cut {
			for p := max(0, len(body)-len(f.text)+1); p <= len(body)-minSecret; p++ {
				if strings.HasPrefix(f.text, body[p:]) {
					mark(p, len(body), f.name)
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
