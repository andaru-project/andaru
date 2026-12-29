package update

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/redact"
)

// Message keys of why an update did not pass, and of what the check found.
const (
	whyChecksText    msg.Key = "update.why.checks"
	whyUnknownResult msg.Key = "update.why.noResult"
	whyBootsText     msg.Key = "update.why.boots"
	whyLeftText      msg.Key = "update.why.left"
	whySnapshotText  msg.Key = "update.why.snapshot"
	whySnapshotError msg.Key = "update.why.snapshotDetail"
	whyOther         msg.Key = "update.why.other"

	foundEngine     msg.Key = "update.found.engine"
	foundWeb        msg.Key = "update.found.web"
	foundGeneration msg.Key = "update.found.generation"
	foundLists      msg.Key = "update.found.lists"
	foundNetwork    msg.Key = "update.found.network"
	foundService    msg.Key = "update.found.service"
	foundAnswer     msg.Key = "update.found.answer"
	foundOther      msg.Key = "update.found.other"
)

// Why is the reason that andaru-update-state records for an update that did not pass.
type Why string

const (
	WhyChecks   Why = "checks"
	WhyBoots    Why = "boots"
	WhyLeft     Why = "left"
	WhySnapshot Why = "snapshot"
)

// Failed is the last update that did not pass, as andaru-update-state records it.
type Failed struct {
	Image string `json:"image"`
	// OSName is the image's PRETTY_NAME: Andaru <version> (Fedora CoreOS <build>).
	OSName string  `json:"version"`
	Digest string  `json:"digest"`
	Booted string  `json:"booted"` // when its last start began
	At     string  `json:"at"`     // when its trial ended
	Checks []Fault `json:"checks"`
	Why    Why     `json:"why"`
	// Output is what the commands that failed wrote.
	Output   string `json:"detail"`
	Reverted bool   `json:"reverted"` // the image before it runs again, with the state from before the update
}

// LastFailed is the last update that did not pass, nil for none. A value of a kind that this Andaru does not expect, from
// another version, is left out.
func (r Record) LastFailed() (*Failed, error) {
	if len(r.Failed) == 0 {
		return nil, nil
	}
	var f Failed
	err := json.Unmarshal(r.Failed, &f)
	if _, odd := errors.AsType[*json.UnmarshalTypeError](err); err != nil && !odd {
		return nil, err
	}
	if f.Image == "" {
		return nil, nil
	}
	return &f, nil
}

// ID tells one failed update from the next, also of the same image.
func (f Failed) ID() string { return f.At + " " + f.Booted + " " + f.Image }

// Version is Andaru's version of the image, or empty.
func (f Failed) Version() string {
	version, _, _ := strings.Cut(strings.TrimPrefix(f.OSName, "Andaru "), " (")
	return strings.TrimSpace(version)
}

// Name is the version, or what else names the image.
func (f Failed) Name() string {
	for _, name := range []string{f.Version(), f.Digest} {
		if name != "" {
			return name
		}
	}
	return f.Image
}

func (f Failed) is(d *Deployment) bool {
	if d == nil {
		return false
	}
	if f.Digest != "" && d.Digest != "" {
		return f.Digest == d.Digest
	}
	return f.Version() != "" && f.Version() == d.Version
}

// Reason says why it did not pass.
func (f Failed) Reason() *msg.Error {
	switch f.Why {
	case WhyChecks:
		if len(f.Checks) == 0 {
			return msg.New(whyUnknownResult)
		}
		return msg.New(whyChecksText)
	case WhyBoots:
		return msg.New(whyBootsText)
	case WhyLeft:
		return msg.New(whyLeftText)
	case WhySnapshot:
		if f.Output == "" {
			return msg.New(whySnapshotText)
		}
		return msg.New(whySnapshotError).With(map[string]any{"detail": redact.Text(f.Output, redact.Known())})
	}
	return msg.New(whyOther)
}

// Found says what failed at the check's last look, each fault once: a unit that does not run gives no answer either.
func (f Failed) Found() []*msg.Error {
	var out []*msg.Error
	var said []string
	for _, c := range f.Checks {
		if c.Check == CheckAnswer && slices.Contains(f.Checks, Fault{CheckService, c.Target}) ||
			c.Check == CheckService && slices.Contains(f.Checks, Fault{CheckWeb, c.Target}) {
			continue
		}
		m := c.message()
		if m == nil || slices.Contains(said, m.Error()) {
			continue
		}
		out, said = append(out, m), append(said, m.Error())
	}
	return out
}

func (c Fault) message() *msg.Error {
	switch c.Check {
	case CheckEngine:
		return msg.New(foundEngine)
	case CheckWeb:
		return msg.New(foundWeb)
	case CheckGeneration:
		return msg.New(foundGeneration)
	case CheckLists:
		return msg.New(foundLists)
	}
	target := map[string]any{"target": c.Target}
	switch {
	case c.Target == "":
	case c.Check == CheckNetwork:
		return msg.New(foundNetwork).With(target)
	case c.Check == CheckService:
		return msg.New(foundService).With(target)
	case c.Check == CheckAnswer:
		return msg.New(foundAnswer).With(target)
	}
	if name := strings.TrimSpace(string(c.Check) + " " + c.Target); name != "" {
		return msg.New(foundOther).With(map[string]any{"check": name})
	}
	return nil
}

// Place is where an image that did not pass is now.
type Place string

const (
	PlaceBooted    Place = "booted"
	PlaceStaged    Place = "staged" // the next start is into it
	PlaceRollback  Place = "rollback"
	PlaceAvailable Place = "available"
)

// FailedUpdate is the last update that did not pass, as the API serves it.
type FailedUpdate struct {
	Version  string       `json:"version,omitempty"`
	Digest   string       `json:"digest,omitempty"`
	Booted   *time.Time   `json:"booted,omitempty"`
	At       *time.Time   `json:"at,omitempty"`
	Reverted bool         `json:"reverted"`
	Reason   *msg.Error   `json:"reason"`
	Found    []*msg.Error `json:"found"`
	Place    Place        `json:"place,omitempty"`
}

// Time reads a time of the record, nil for one that is none.
func Time(s string) *time.Time {
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return &at
}

// WithFailed is s as it is served in boot, with the last update that did not pass: it is shown as that, not offered as new.
// After a return, a status from before it still has that update staged.
func (s Status) WithFailed(r Record, boot string) (Status, error) {
	f, err := r.LastFailed()
	if err != nil || f == nil || r.Trial != nil && r.Trial.Image == f.Image {
		return s, err
	}
	if f.Reverted && s.Boot != boot && (f.is(s.Staged) || s.RollbackQueued && f.is(s.Rollback)) {
		if s.Staged != nil {
			s.Rollback = s.Staged
		}
		s.Staged, s.Download, s.RollbackQueued, s.RebootNeeded = nil, nil, false, false
		if s.State == StateStaged {
			s.State = StateUpToDate
		}
	}
	view := &FailedUpdate{Version: f.Version(), Digest: f.Digest, Booted: Time(f.Booted), At: Time(f.At), Reverted: f.Reverted,
		Reason: f.Reason(), Found: f.Found()}
	if view.Found == nil {
		view.Found = []*msg.Error{}
	}
	switch {
	case f.is(s.Booted):
		view.Place = PlaceBooted
	case f.is(s.Staged) || s.RollbackQueued && f.is(s.Rollback):
		view.Place = PlaceStaged
	case f.is(s.Rollback):
		view.Place = PlaceRollback
	case f.is(s.Available):
		view.Place = PlaceAvailable
	}
	if f.is(s.Available) {
		s.Available, s.Download = nil, nil
		if s.State == StateAvailable {
			s.State = StateUpToDate
		}
	}
	s.Failed = view
	return s, nil
}

// BootID names the running boot, empty when it cannot be read.
func BootID() string {
	id, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(id))
}
