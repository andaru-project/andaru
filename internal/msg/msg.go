// Package msg is the engine's message for a user: a catalog key and its arguments, which the presentation layer turns
// into text. Its English, for logs, the CLI and operators, is the same catalog's.
package msg

import "github.com/andaru-project/andaru/web/src/locales"

// Key names a message in the presentation layer's catalog: engine.<key> in web/src/locales/en.json.
type Key string

// Keys shared by the engine's packages.
const (
	ActorRequired    Key = "common.actorRequired"
	AuditUnavailable Key = "common.auditUnavailable"
	MethodNotAllowed Key = "common.methodNotAllowed"
	NotFound         Key = "common.notFound"
	RequestInvalid   Key = "common.requestInvalid"
)

// Error is a message for the user: its key and arguments.
type Error struct {
	Key    Key
	Params map[string]any // string, number or bool values: the catalog text's {placeholders}; an add-on's message adds its texts and args maps
}

// Error is the message in English, for logs, the CLI and operators; the web UI renders it in the user's language.
func (e *Error) Error() string { return locales.Text("en", "engine."+string(e.Key), e.Params) }

// New is the message key.
func New(key Key) *Error { return &Error{Key: key} }

// Wrap is the message key for err, whose text comes from elsewhere (a remote service, a driver, a library): the
// catalog text's {detail}.
func Wrap(key Key, err error) *Error {
	return &Error{Key: key, Params: map[string]any{"detail": err.Error()}}
}

// With is a copy of e with params filling its catalog text's placeholders.
func (e *Error) With(params map[string]any) *Error {
	c := *e
	c.Params = params
	return &c
}
