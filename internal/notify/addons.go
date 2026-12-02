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
	if err := json.Unmarshal(data, &raw); err != nil || len(raw.Lines) != len(r.Lines) {
		return errors.New("unreadable texts"), nil
	}
	var m *addon.Manifest
	text := func(raw json.RawMessage, decoded **msg.Error) error {
		if *decoded == nil {
			return nil
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil { // plain text
			return nil
		}
		if _, keyed := fields["i18n"]; !keyed {
			// The message form of plain text, as Event writes it; an engine key is not an add-on's.
			if detail, ok := (*decoded).Params["detail"].(string); (*decoded).Key != msg.Detail || len((*decoded).Params) != 1 || !ok || detail == "" {
				return errors.New(`an add-on's text is plain text or {"i18n": key, "args": {...}}`)
			}
			return nil
		}
		key, args, refused := addonMessage(raw)
		if refused != nil {
			return refused
		}
		if m == nil {
			if addons != nil {
				if m, err = addons(slug); err != nil {
					return err
				}
			}
			if m == nil {
				return fmt.Errorf("no add-on %s runs to name message %q", slug, key)
			}
		}
		english, refused := m.Message(key, args)
		if refused != nil {
			return refused
		}
		texts := map[string]any{}
		for l, t := range m.MessageTexts(key) {
			texts[l] = t
		}
		values := map[string]any{}
		for k, v := range args {
			values[k] = v
		}
		// Its English for logs, and its text in every locale it ships with its arguments, as a script's message carries
		// them, for the UI and each channel to show in their language.
		*decoded = msg.New(msg.Detail).With(map[string]any{"detail": english, "texts": texts, "args": values})
		return nil
	}
	for i, t := range append([]json.RawMessage{raw.Subject, raw.Detail}, raw.Lines...) {
		into := &r.Subject
		switch {
		case i == 1:
			into = &r.Detail
		case i > 1:
			into = &r.Lines[i-2]
		}
		if refused := text(t, into); err != nil {
			return nil, err
		} else if refused != nil {
			return refused, nil
		}
	}
	return nil, nil
}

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
