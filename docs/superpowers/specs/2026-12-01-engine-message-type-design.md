# Engine messages as a type

Follows the [localization design](2026-12-01-localization-design.md), whose engine step gave about 1,500 messages a
catalog key beside their English (andaru#324 to andaru#331). This design makes the key the message's identity in Go's
type system, so a message without one cannot be written, and keeps English only where it belongs: in logs.

## The idea

A message the engine sends is a code with arguments. The presentation layer (the web UI, the CLI, any client) turns
it into text in its language. The engine writes no user-facing text.

Beside the code, every message carries a plain English sentence for logs and for operators, as an exception carries
its message beside its code. That sentence is the engine's own: written for whoever reads the log, not a translation
of the catalog's text, and never shown to users by the web UI.

## The type

A package `internal/msg`:

```go
// Key names a message in the presentation layer's catalog (web/src/locales/en.json, under engine.).
type Key string

// Error is a message for the user: its key and arguments.
type Error struct {
	Key    Key
	Params map[string]any // string, number or bool values only
}

// Error is the message in English, for logs and operators: the catalog's own text, filled from Params.
func (e *Error) Error() string { return locales.Text("en", "engine."+string(e.Key), e.Params) }
```

- **One English.** Go embeds the web UI's catalog files (package `web/src/locales`) and renders the English from
  them, so no sentence is written twice. Messages first carried a hand-written `Log` beside the key; 1,318 of 1,326
  copied the catalog word for word.

- **Keys are constants,** declared in the package that uses them: `const natPortMissing msg.Key =
  "config.nat.portMissing"`. The key's text is written once; a misspelt constant name does not compile, and the guard
  below checks the text against the catalog.
- **Error is an error.** A function deep in validation returns `*msg.Error`, and the handler that writes the response
  finds it with `errors.As`: the key and arguments reach the API however far the error travels. This closes the gap
  the current guard has: English made by `errors.New` and sent as `err.Error()`.
- **Helpers take a `*msg.Error`.** `bad`, `fault`, `writeError`, `find` and their siblings take the message, not a key
  and a string. There is no helper that takes bare English for the user, so none can be called with it.
- **English from elsewhere** (a remote service's reply, an add-on's text, a parser's error) is an argument of a keyed
  message: `msg.Wrap(fleetPollFailed, err)` makes the error's text its `{detail}`, and the catalog
  decides where it goes.

## On the wire

Unchanged in shape: an error, field error or finding carries `code` (what clients branch on), `key`, `params`, and
`message`, which holds the catalog's English. The web UI renders `engine.<key>`, showing `message` only for a key it does not
know (an engine newer than the page); the CLI prints
`message`, the English an operator reads at a shell. `key` becomes required in the OpenAPI document.

## Logs

Not localized. A log line is the engine's English: `slog` calls write their own text, and a logged `*msg.Error`
logs its English with its key and arguments as attributes.

## The guard

One test: every `msg.Key` constant in the engine's source has an `engine.<key>` entry (or its plural forms) in
`web/src/locales/en.json`. It parses the source for constants of type `msg.Key` and reads the catalog; it needs no
knowledge of helpers, closures or message types, because the compiler now does that work. Keys are only ever
constants: a literal or computed `msg.Key` (in `msg.New`, a `msg.Error` literal or a conversion) fails. Where a
message's params are a literal map (`msg.New(k, …).With(map…)`), each placeholder of its catalog text must be among
them. It also refuses catalog entries under `engine.` that no constant names, so the catalog keeps no dead text, and a
literal of a wire message type (a struct with `Key`, `Message` and `Params`) that sets `Message` without `Key`.

The earlier source-parsing guard (andaru#331) went when the last package moved, with the helpers that took bare
English (`writeError`, `writeKeyedError`, `plainFault`, `findText`).

## Order

The keys are already literals at every message site, so the move is a script per package: each key literal becomes
a constant, each `FieldError{Key, Message, Params}` and `writeKeyedError(…)` becomes a `*msg.Error`, and each
helper's signature changes with its callers. One PR per package, as before: config, addon, engine handlers, render,
Netplane. The web UI does not change.

## Not in scope

- Translating logs.
- A typed check of a message's arguments against its catalog text. Go cannot see the catalog's placeholders; the
  guard checks literal params maps, and a missing argument elsewhere shows the English fallback (`engineText`).
