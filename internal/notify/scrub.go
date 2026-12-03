package notify

import (
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/secret"
)

// Secrets are the values of every secret in the secret store. An error is one to try again for: the notification
// waits rather than pass on text that may hold one.
type Secrets func() ([]secret.SecretValue, error)

// Scrub replaces in r's subject, detail and lines, their params and any message or text within them, each secret in
// values, as it is and in the forms text takes it in (redact.Forms), with redact.Redacted; so does the start of a
// form that ends where a text was cut short, before an ellipsis. A run that secrets cover, overlapping or side by
// side, becomes one redact.Redacted. Every notification the layer records and hands on to its channels passes here,
// whatever its source did about its own secrets, and whatever the bus scrubbed of the values the engine knew when it
// was published: this reads the store's values as the notification arrives.
// It reports false, and changes nothing, when r's key holds one: the key is the notification's identity, which a
// scrub would change from one raise to the next, so such a raise is refused rather than recorded.
func Scrub(r *Raise, values []secret.SecretValue) bool {
	forms := redact.Forms(values)
	if len(forms) == 0 {
		return true
	}
	if redact.Text(r.Key, forms) != r.Key {
		return false
	}
	r.Subject, r.Detail = scrubMessage(r.Subject, forms), scrubMessage(r.Detail, forms)
	for i, l := range r.Lines {
		r.Lines[i] = scrubMessage(l, forms)
	}
	return true
}

func scrubMessage(m *msg.Error, forms []string) *msg.Error {
	if m == nil || m.Params == nil {
		return m
	}
	return m.With(scrubMap(m.Params, forms, false))
}

// scrubMap is m with its texts scrubbed, but its key when it is a message as JSON decodes it (decoded), which names
// it in the catalog. A map within params is such a message, unless it is an add-on's texts or arguments, or the
// message's own params.
func scrubMap(m map[string]any, forms []string, decoded bool) map[string]any {
	c := make(map[string]any, len(m))
	for k, v := range m {
		switch v := v.(type) {
		case string:
			if decoded && k == "key" {
				c[k] = v
			} else {
				c[k] = redact.Text(v, forms)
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
func scrubValue(v any, forms []string) any {
	switch v := v.(type) {
	case string:
		return redact.Text(v, forms)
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
