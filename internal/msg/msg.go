// Package msg is the engine's message for a user: a catalog key and its arguments, which the presentation layer turns
// into text. Its English, for logs, the CLI and operators, is the same catalog's.
package msg

import (
	"encoding/json"
	"errors"

	"github.com/andaru-project/andaru/web/src/locales"
)

// Key names a message in the presentation layer's catalog: engine.<key> in web/src/locales/en.json.
type Key string

// Keys shared by the engine's packages.
const (
	ActorRequired    Key = "common.actorRequired"
	AuditUnavailable Key = "common.auditUnavailable"
	MethodNotAllowed Key = "common.methodNotAllowed"
	NotFound         Key = "common.notFound"
	RequestInvalid   Key = "common.requestInvalid"
	// Detail is text from elsewhere with nothing to add, and a message saved as plain English before messages had keys.
	Detail Key = "common.detail"
)

// Error is a message for the user: its key and arguments.
type Error struct {
	Key    Key
	Params map[string]any // string, number or bool values: the catalog text's {placeholders}; an add-on's message adds its texts and args maps
}

// Error is the message in English, for logs, the CLI and operators; the web UI renders it in the user's language.
func (e *Error) Error() string { return e.In("en") }

// In is the message in locale, else in English: for a channel with no web UI to render it, such as e-mail.
func (e *Error) In(locale string) string {
	if e == nil {
		return ""
	}
	return locales.Text(locale, "engine."+string(e.Key), e.Params)
}

// New is the message key.
func New(key Key) *Error { return &Error{Key: key} }

// Wrap is the message key for err, whose text comes from elsewhere (a remote service, a driver, a library): the
// catalog text's {detail}.
func Wrap(key Key, err error) *Error {
	return &Error{Key: key, Params: map[string]any{"detail": err.Error()}}
}

// Keep is the message err holds, kept with errors.As, else err's text as the detail of key, as Wrap makes it.
func Keep(key Key, err error) *Error {
	if m, ok := errors.AsType[*Error](err); ok {
		return m
	}
	return Wrap(key, err)
}

// With is a copy of e with params filling its catalog text's placeholders.
func (e *Error) With(params map[string]any) *Error {
	c := *e
	c.Params = params
	return &c
}

// wire is a message as the API sends it and state files keep it: its English for clients that do not render keys, and
// the key and params the web UI renders.
type wire struct {
	Message string         `json:"message"`
	Key     Key            `json:"key"`
	Params  map[string]any `json:"params,omitempty"`
}

func (e *Error) MarshalJSON() ([]byte, error) { return json.Marshal(wire{e.Error(), e.Key, e.Params}) }

// UnmarshalJSON reads a message, or the plain English a state file or bus event held before messages had keys.
func (e *Error) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*e = Error{Key: Detail, Params: map[string]any{"detail": s}}
		return nil
	}
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	if w.Message != "" && !locales.Known("engine."+string(w.Key), w.Params) {
		// A key this engine's catalog lacks, from a newer Andaru: its English is all there is to show.
		*e = Error{Key: Detail, Params: map[string]any{"detail": w.Message}}
		return nil
	}
	*e = Error{Key: w.Key, Params: w.Params}
	return nil
}
