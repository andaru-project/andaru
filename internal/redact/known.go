package redact

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/andaru-project/andaru/internal/secret"
)

// known are the forms of the secrets this process knows, which its outputs scrub: the engine's are its secret store's
// values, learnt at its start and after each save.
var known atomic.Pointer[learnt]

type learnt struct{ text, data []string }

// learning guards base, the values Learn learnt, and added, those Add learnt since.
var (
	learning sync.Mutex
	base     []secret.SecretValue
	added    []secret.SecretValue
)

// Learn makes values the secrets this process's outputs scrub, in place of those it knew, Add's too.
func Learn(values []secret.SecretValue) {
	learning.Lock()
	defer learning.Unlock()
	base, added = values, nil
	known.Store(&learnt{Forms(values), DataForms(values)})
}

// Add makes values secrets this process's outputs scrub too, beside those it knew: a helper learns each secret as it
// reads one, and a library or a tool it runs on one may print it in an error.
func Add(values ...secret.SecretValue) {
	learning.Lock()
	defer learning.Unlock()
	n := len(added)
	for _, v := range values {
		if !slices.Contains(added, v) && !slices.Contains(base, v) {
			added = append(added, v)
		}
	}
	if len(added) > n {
		all := slices.Concat(base, added)
		known.Store(&learnt{Forms(all), DataForms(all)})
	}
}

// Known are the forms of the secrets this process knows (Learn), for text such as its logs: none before it learns
// them.
func Known() []string {
	if l := known.Load(); l != nil {
		return l.text
	}
	return nil
}

// KnownData are the DataForms of the secrets this process knows (Learn), for JSON: none before it learns them.
func KnownData() []string {
	if l := known.Load(); l != nil {
		return l.data
	}
	return nil
}

// JSON is the JSON document b with each of its strings scrubbed of forms (DataForms) as Text does, but for a form's
// start before an ellipsis: whoever wrote b may read it back, a publisher on the bus, and could otherwise learn a
// secret a character at a time. Its object keys and numbers stay as they are. It is b itself when it holds
// neither a form, as a JSON encoder writes a string in one of the forms a value takes, nor an escaped backslash: a
// string can be JSON or quoted text itself, and b then holds a form in it escaped twice. When b is not one JSON
// document, it is scrubbed as text.
func JSON(b []byte, forms []string) []byte {
	if len(forms) == 0 || !bytes.Contains(b, []byte(`\\`)) && scrub(string(b), forms, false) == string(b) {
		return b
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return []byte(scrub(string(b), forms, false))
	}
	if _, err := d.Token(); err != io.EOF {
		return []byte(scrub(string(b), forms, false))
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	_ = e.Encode(scrubJSON(v, forms)) // what JSON decodes always encodes
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

func scrubJSON(v any, forms []string) any {
	switch v := v.(type) {
	case string:
		return scrub(v, forms, false)
	case map[string]any:
		c := make(map[string]any, len(v))
		for k, x := range v {
			c[k] = scrubJSON(x, forms)
		}
		return c
	case []any:
		for i, x := range v {
			v[i] = scrubJSON(x, forms)
		}
	}
	return v
}
