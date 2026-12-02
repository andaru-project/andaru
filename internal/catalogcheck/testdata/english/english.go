// Package english is what TestEnglishFixture checks: a line marked "want" gives the named text field the engine's
// English.
package english

import (
	"errors"
	"fmt"
	"strings"
)

// Result is text a person reads.
type Result struct {
	Summary string `json:"summary"`
	Error   string `json:"error,omitempty"`
}

// Aliased's field is a string by an alias.
type Aliased struct {
	Summary text `json:"summary"`
}

type text = string

// Keyed holds English only beside the key naming it.
type Keyed struct {
	Key     string `json:"key"`
	Message string `json:"message"`
}

// note has text-named fields no person reads: no JSON.
type note struct {
	Summary string
	Error   string
}

const done = "done"

func direct(err error, name string) {
	_ = Result{Summary: "done"}     // want Summary
	_ = Result{Summary: done}       // want Summary
	_ = Result{"done", ""}          // want Summary
	_ = &Result{Error: err.Error()} // want Error
	_ = Result{Summary: name, Error: ""}
	_ = []*Result{{Error: "broken"}} // want Error
	var r Result
	r.Summary = fmt.Sprintf("%d done", 2) // want Summary
	r.Summary = "a " + name               // want Summary
	r.Summary = name
	r.Error = ""
}

func variables(n int, name string) {
	var r Result
	summary := fmt.Sprintf("%d done", n)
	r.Summary = summary // want Summary
	text := name
	text += " is done"
	r.Error = text // want Error
	plain := name
	r.Error = plain
	err := errors.New("broken")
	msg := err.Error()
	r.Error = msg // want Error
}

func wrappers(names []string) {
	var r Result
	r.Summary = strings.TrimSpace(fmt.Sprintf("%d done", 2))   // want Summary
	r.Summary = strings.Join([]string{"done", names[0]}, ", ") // want Summary
	parts := []string{names[0]}
	parts = append(parts, "done")
	r.Summary = strings.Join(parts, ", ") // want Summary
	r.Summary = strings.Join(names, ", ")
	r.Summary = strings.TrimSuffix(names[0], ".json")
	r.Summary = string(done) // want Summary
}

func emit(r *Result, text string) { r.Error = strings.TrimSpace(text) }

func arguments(r *Result, name string) {
	emit(r, fmt.Sprintf("%s failed", name)) // want Error
	reason := "failed"
	emit(r, reason) // want Error
	emit(r, name)
}

func keyed(name string) {
	_ = Keyed{Key: "k", Message: "done"}
	_ = Keyed{Message: "done"}          // want Message
	_ = Keyed{Key: "", Message: "done"} // want Message
	var k Keyed
	k.Key, k.Message = name, "done"
	k.Message = "done" // want Message
	var other Keyed
	k.Key, other.Message = "k", "done" // want Message
	_ = Aliased{Summary: "done"}       // want Summary
}

func joined(r *Result, parts ...string) { r.Summary = strings.Join(parts, " ") }

func suffixed(r *Result, name string) {
	name += " failed"
	r.Error = name // want Error
}

func helpers(r *Result, name string) {
	joined(r, name, "failed") // want Summary
	suffixed(r, name)
	r.Summary = strings.ReplaceAll(name, "", "failed") // want Summary
}

func unrelated() {
	_ = note{Summary: "done", Error: "broken"}
	var n note
	n.Error = fmt.Sprint("broken")
}

func converted(n int) {
	text := label(fmt.Sprint(n, " done"))
	_ = Result{Summary: string(text)} // want Summary
}

// label is a named string type: a conversion to it keeps its text English.
type label string
