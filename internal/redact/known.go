package redact

import (
	"bytes"
	"encoding/json"
	"io"
	"sync/atomic"

	"github.com/andaru-project/andaru/internal/secret"
)

// known are the forms of the secrets this process knows, which its outputs (Known) scrub: the engine's are its secret
// store's values, learnt at its start and after each save.
var known atomic.Pointer[[]string]

// Learn makes values the secrets this process's outputs scrub, in place of those it knew.
func Learn(values []secret.SecretValue) {
	forms := Forms(values)
	known.Store(&forms)
}

// Known are the forms of the secrets this process knows (Learn): none before it learns them.
func Known() []string {
	if f := known.Load(); f != nil {
		return *f
	}
	return nil
}

// JSON is the JSON document b with Text applied to each of its strings, its object keys too; b itself when none
// holds a form. A JSON encoder writes a string in one of the forms a value takes, so b is decoded only when it holds
// one. When b is not one JSON document, it is scrubbed as text.
func JSON(b []byte, forms []string) []byte {
	if len(forms) == 0 || Text(string(b), forms) == string(b) {
		return b
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return []byte(Text(string(b), forms))
	}
	if _, err := d.Token(); err != io.EOF {
		return []byte(Text(string(b), forms))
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
		return Text(v, forms)
	case map[string]any:
		c := make(map[string]any, len(v))
		for k, x := range v {
			c[Text(k, forms)] = scrubJSON(x, forms)
		}
		return c
	case []any:
		for i, x := range v {
			v[i] = scrubJSON(x, forms)
		}
	}
	return v
}
