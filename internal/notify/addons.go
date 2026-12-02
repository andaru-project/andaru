package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/msg"
)

// Addons is the manifest of the add-on slug as the live generation runs it, whose catalogs hold the messages its
// notifications name; nil when none runs. An error is one to try again, such as a store that cannot be read.
type Addons func(slug string) (*addon.Manifest, error)

// addonTexts reads the subject, detail and lines an add-on raised (data, the event's data as it came): each is plain
// text, kept as decoded into r, read as common.detail, or a message of its own, {"i18n": key, "args": {...}}, as its
// scripts' messages are, resolved here against its own catalogs. refused is an error in the event, which is skipped;
// err one to try it again for.
func addonTexts(data json.RawMessage, slug string, addons Addons, r *Raise) (refused, err error) {
	var raw struct {
		Subject, Detail json.RawMessage
		Lines           []json.RawMessage
	}
	// The length check guards the indexing below: both decode the same lines.
	if err := json.Unmarshal(data, &raw); err != nil || len(raw.Lines) != len(r.Lines) {
		return errors.New("unreadable texts"), nil
	}
	var m *addon.Manifest
	resolve := func(raw json.RawMessage, decoded **msg.Error, lines bool) (refused, retry error) {
		if *decoded == nil {
			return nil, nil
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil { // plain text
			return nil, nil
		}
		if _, keyed := fields["i18n"]; !keyed {
			// The message form of plain text, as Event writes it; an engine key is not an add-on's.
			if detail, ok := (*decoded).Params["detail"].(string); (*decoded).Key != msg.Detail || len((*decoded).Params) != 1 || !ok || detail == "" {
				return errors.New(`an add-on's text is plain text or {"i18n": key, "args": {...}}`), nil
			}
			return nil, nil
		}
		key, args, refused := addonMessage(raw)
		if refused != nil {
			return refused, nil
		}
		if m == nil && addons != nil {
			if m, retry = addons(slug); retry != nil {
				return nil, retry
			}
		}
		if m == nil {
			return fmt.Errorf("no add-on %s runs to name message %q", slug, key), nil
		}
		english, refused := m.Message(key, args)
		if refused != nil {
			return refused, nil
		}
		texts, values := map[string]any{}, map[string]any{}
		for l, t := range m.MessageTexts(key) {
			texts[l] = t
		}
		for k, v := range args {
			// One its English does not name, nor then a translation (the catalog's own rule), would only be stored.
			if !strings.Contains(texts[addon.DefaultLocale].(string), "{"+k+"}") {
				return fmt.Errorf("message %q has no placeholder {%s}", key, k), nil
			}
			values[k] = v
		}
		// Its English for logs, and its text in every locale it ships with its arguments, as a script's message carries
		// them, for the UI and each channel to show in their language.
		*decoded = msg.New(msg.Detail).With(map[string]any{"detail": english, "texts": texts, "args": values})
		// A translation too long to show, alone or with its arguments, is dropped, not the event: that locale shows the
		// closest one left. English stays, for validate to refuse.
		for l, t := range texts {
			if l != addon.DefaultLocale && !(text(t.(string), textMax(lines), lines) && text((*decoded).In(l), 2*detailMax, lines)) {
				delete(texts, l)
			}
		}
		return nil, nil
	}
	for i, t := range append([]json.RawMessage{raw.Subject, raw.Detail}, raw.Lines...) {
		into := &r.Subject
		switch {
		case i == 1:
			into = &r.Detail
		case i > 1:
			into = &r.Lines[i-2]
		}
		if refused, retry := resolve(t, into, i > 0); refused != nil || retry != nil {
			return refused, retry
		}
	}
	return nil, nil
}

// textMax is how long a text may be: a subject's one line, or a detail's.
func textMax(lines bool) int {
	if lines {
		return detailMax
	}
	return 256
}

// addonArgsMax bounds a message's arguments, all of which the layer stores.
const addonArgsMax = 32

// addonMessage reads {"i18n": key, "args": {name: value}}: a key of the add-on's messages, and arguments that are
// strings or integers, as its scripts give them.
func addonMessage(raw json.RawMessage) (key string, args map[string]string, refused error) {
	var a struct {
		I18n string         `json:"i18n"`
		Args map[string]any `json:"args"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	d.UseNumber()
	if d.Decode(&a) != nil || !strings.HasPrefix(a.I18n, addon.MessagesPrefix) {
		return "", nil, fmt.Errorf(`an add-on's message is {"i18n": key, "args": {...}}, its key starting with %q`, addon.MessagesPrefix)
	}
	if len(a.Args) > addonArgsMax {
		return "", nil, fmt.Errorf("message %q has more than %d arguments", a.I18n, addonArgsMax)
	}
	args = map[string]string{}
	for name, v := range a.Args {
		switch v := v.(type) {
		case string:
			args[name] = v
		case json.Number:
			if _, err := v.Int64(); err != nil {
				return "", nil, fmt.Errorf("message %q argument %s is not a string or an integer", a.I18n, name)
			}
			args[name] = v.String()
		default:
			return "", nil, fmt.Errorf("message %q argument %s is not a string or an integer", a.I18n, name)
		}
	}
	return a.I18n, args, nil
}
