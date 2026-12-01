// Package addonscript holds the contract of add-on scripts (the helper's request and answer, and the actions a handler
// returns), runs a job in the sandboxed helper, andaru-addon-script, and carries out the actions. The interpreter itself
// is in package interp, which the engine never links.
package addonscript

import (
	"encoding/json"
	"regexp"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
)

// Limits of one run: a render, a handler, or one test.
const (
	MaxSteps  = 100_000_000
	Timeout   = 10 * time.Second
	MaxOutput = 16 << 20 // files, errors and actions together, each counting 64 bytes beside its text
)

// Jobs.
const (
	JobRender = "render"
	JobEvent  = "event"
	JobReload = "reload"
)

// Functions are the function each job calls in its entry file.
var Functions = map[string]string{JobRender: "render", JobEvent: "on_event", JobReload: "reload"}

// JSONPointer is the path of a render error: an RFC 6901 pointer below the add-on's settings, empty for the settings
// themselves, with no control character.
var JSONPointer = regexp.MustCompile(`^(/([^~/\x00-\x1f\x7f]|~[01])*)*$`)

// FileName is a file render writes to the add-on's settings directory, named as a data file is.
var FileName = addon.DataFileName

// Request is one run: the job, the entry file that defines its function, the add-on's scripts/ and data/ files by
// their paths in its catalog entry, and the job's inputs.
type Request struct {
	Job     string            `json:"job"`
	Entry   string            `json:"entry"`
	Files   map[string]string `json:"files"`
	Context json.RawMessage   `json:"context"`
	Topic   string            `json:"topic,omitempty"`
	Event   json.RawMessage   `json:"event,omitempty"`
}

// FieldError is a render error at a settings path, a JSON Pointer below the add-on's settings.
type FieldError struct {
	Path string `json:"path"`
	// Message is an i18n key of the add-on's messages (MessagesPrefix), with Args its placeholders' values.
	Message string            `json:"message"`
	Args    map[string]string `json:"args,omitempty"`
}

// Action is one step a handler asks Andaru to carry out on the add-on's own runtime.
type Action struct {
	Action   string `json:"action"` // socket, expect, signal, restart or log
	Name     string `json:"name,omitempty"`
	Data     string `json:"data,omitempty"`
	Contains string `json:"contains,omitempty"`
	Message  string `json:"message,omitempty"`
}

// Answer is what a run returns: render's files and errors, or a handler's actions.
type Answer struct {
	Files   map[string]string `json:"files,omitempty"`
	Errors  []FieldError      `json:"errors,omitempty"`
	Actions []Action          `json:"actions,omitempty"`
}

// Error is a script's failure: a Starlark error, the step limit or the timeout.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

// MaxRequest bounds a request: the add-on's script and data files with the job's inputs.
const MaxRequest = 32 << 20

// BundleDir holds, per add-on, what its handlers run on: its scripts and the context of its last render. It is root's,
// apart from the directories the add-on's user owns.
const BundleDir = "/run/andaru-addon-scripts/"

// BundlePath is slug's bundle, a generation file.
func BundlePath(slug string) string { return BundleDir + slug + ".json" }

// Bundle is what an add-on's handlers run on.
type Bundle struct {
	Scripts addon.Scripts     `json:"scripts"`
	Sockets []string          `json:"sockets,omitempty"`
	Files   map[string]string `json:"files"`
	Context json.RawMessage   `json:"context"`
}
