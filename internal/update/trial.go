package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

// ErrTrial is returned for every operation on the installed image while an update is on trial: until the check's result
// the box may go back, and must find what it goes back to.
var ErrTrial = msg.New(onTrial)

// ErrUnreadable is returned in place of ErrTrial while the record cannot be read: an update may be on trial, and nobody
// can tell when it ends.
var ErrUnreadable = msg.New(unreadable)

const (
	onTrial    msg.Key = "update.trial"
	unreadable msg.Key = "update.trialUnreadable"

	// checkTime is how long a new image has to be healthy, and healthyTime for how long it must be so without a break.
	checkTime   = 10 * time.Minute
	healthyTime = time.Minute
	lookEvery   = 5 * time.Second
	// excusedTime is for how long something must have failed before the update to be no fault of the new image. Two looks
	// of the baseline more than baselineGap apart do not say what was between them.
	excusedTime = 5 * time.Minute
	baselineGap = 150 * time.Second
)

// Check is what a look at the box's health asks. The record and the baseline name it, across images.
type Check string

const (
	CheckEngine     Check = "engine"
	CheckWeb        Check = "web"
	CheckGeneration Check = "generation"
	CheckLists      Check = "lists"
	CheckNetwork    Check = "network"
	CheckService    Check = "service" // a unit runs
	CheckAnswer     Check = "answer"  // and does its work
	CheckRestart    Check = "restart" // and was not started again since the last look with another fault
)

// Fault is a check of the box's health that fails, and what it looked at: a unit or an interface.
type Fault struct {
	Check  Check  `json:"check"`
	Target string `json:"target,omitempty"`
}

// Record is Dir/record.json, which andaru-update-state (image/files/usr/libexec) reads and writes too, and an older or a
// newer image after it. An image is named by its deployment: <stateroot>/deploy/<commit>.<serial>.
type Record struct {
	Passed []string        `json:"passed,omitempty"`
	Trial  *Trial          `json:"trial,omitempty"`
	Failed json.RawMessage `json:"failed,omitempty"`
}

// Trial is the update on trial. The script writes all of it but Checks.
type Trial struct {
	From     string  `json:"from"`
	Image    string  `json:"image"`
	Snapshot string  `json:"snapshot"`
	Boots    int     `json:"boots"`
	Phase    string  `json:"phase,omitempty"`
	Booted   string  `json:"booted,omitempty"`
	Version  string  `json:"version,omitempty"`
	Digest   string  `json:"digest,omitempty"`
	Why      string  `json:"why,omitempty"`
	Detail   string  `json:"detail,omitempty"`
	Checks   []Fault `json:"checks,omitempty"`
}

func recordPath(dir string) string { return filepath.Join(dir, "record.json") }

// ReadRecord reads the record in dir; without one, no image has passed and none is on trial.
func ReadRecord(dir string) (Record, error) {
	var r Record
	raw, err := os.ReadFile(recordPath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &r)
	}
	if err != nil {
		return Record{}, fmt.Errorf("read the record of the updates: %w", err)
	}
	return r, nil
}

func (r Record) write(dir string) error {
	if err := writeAtomicJSON(recordPath(dir), r); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// ReadTrial reports whether an update is on trial.
func ReadTrial(dir string) (bool, error) {
	r, err := ReadRecord(dir)
	return r.Trial != nil, err
}

// Refusal is why nothing may change now, ErrTrial or ErrUnreadable, or nil.
func Refusal(dir string) *msg.Error {
	onTrial, err := ReadTrial(dir)
	switch {
	case err != nil:
		slog.Error("the record of the updates cannot be read; changes are refused", "error", err)
		return ErrUnreadable
	case onTrial:
		return ErrTrial
	}
	return nil
}

// OnTrial says whether anything is refused.
func OnTrial(dir string) bool { return Refusal(dir) != nil }

// Lock takes the lock every operation on the installed image holds, until the function it returns is called. During a
// trial nobody gets it but the check, so that an operation needs no rule of its own.
func Lock(dir string) (func(), error) {
	unlock, err := lock(dir)
	if refusal := Refusal(dir); refusal != nil {
		if err == nil {
			unlock()
		}
		return nil, refusal
	}
	return unlock, err
}

// UnknownRun begins the name of a unit's run that could not be read.
const UnknownRun = "unknown "

// TrialCheck watches the running image after a start.
type TrialCheck struct {
	Dir string
	// Images are the deployments on the disk, and the one that runs.
	Images func(ctx context.Context) (booted string, all []string, err error)
	// Health is what fails on the box, and the units it looked at with what tells one run of a unit from the next: an
	// UnknownRun is like no other, and says nothing of the unit.
	Health func(ctx context.Context) ([]Fault, map[string]string)
	// Generation is the confirmed generation, 0 for none.
	Generation func() int
}

// Run returns once the running image is on the list of those that passed. An error is a failed check: what follows is
// up to the unit (andaru-update-trial.service).
func (c TrialCheck) Run(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	booted, _, err := c.Images(ctx)
	if err != nil {
		return err
	}
	r, err := ReadRecord(c.Dir)
	if err != nil {
		return err
	}
	if slices.Contains(r.Passed, booted) {
		return nil
	}
	// Without an image to go back to, as on a new box, nothing is refused, and nothing else writes the record.
	excused := map[Fault]bool{}
	if r.Trial != nil {
		unlock, err := waitLock(ctx, c.Dir)
		if err != nil {
			return err
		}
		defer unlock()
		excused = readBaseline(c.Dir).excused(r.Trial.From, c.Generation())
	}
	if err = c.healthy(ctx, excused, func(faults []Fault) {
		// A look without a fault says nothing of why the check fails.
		if r.Trial == nil || len(faults) == 0 || slices.Equal(faults, r.Trial.Checks) {
			return
		}
		before := r.Trial.Checks
		r.Trial.Checks = faults
		if err := r.write(c.Dir); err != nil {
			r.Trial.Checks = before                               // tried again at the next look
			slog.Warn("what fails is not recorded", "error", err) // it only tells the administrator later
		}
	}); err != nil {
		return err
	}
	_, all, err := c.Images(context.WithoutCancel(ctx)) // healthy just before the time is up is healthy
	if err != nil {
		return err
	}
	return r.pass(booted, all).write(c.Dir)
}

// pass is r with image on the list, and without the trial, an update that failed before, and the images that are no longer
// on the disk.
func (r Record) pass(image string, all []string) Record {
	r.Passed = append(slices.DeleteFunc(slices.Clone(r.Passed), func(p string) bool { return p == image || !slices.Contains(all, p) }), image)
	r.Trial, r.Failed = nil, nil
	return r
}

// healthy waits until nothing but what is excused has failed, and no unit was started again, for healthyTime. note hears
// what fails at each look, and while nothing does, which units were started again since.
func (c TrialCheck) healthy(ctx context.Context, excused map[Fault]bool, note func([]Fault)) error {
	var since time.Time
	var ran map[string]string
	var failing, restarts, said []Fault
	for {
		start := time.Now()
		found, units := c.Health(ctx)
		if ctx.Err() != nil {
			return fmt.Errorf("the image is not healthy: %s: %w", list(failing), ctx.Err())
		}
		now := time.Now()
		faults := slices.DeleteFunc(found, func(f Fault) bool {
			return excused[f]
		})
		// Also at a look that finds it running: it may be starting again and again, as before. One that ran and only gave
		// no right answer must not begin to.
		for f := range excused {
			if f.Check != CheckAnswer && f.Check != CheckWeb {
				delete(units, f.Target)
			}
		}
		if len(faults) > 0 {
			failing, restarts = faults, nil
			since, ran = now, nil
		} else {
			if !maps.Equal(units, ran) {
				restarts = restarted(restarts, ran, units)
				since, ran = now, units
			}
			failing = restarts
		}
		note(failing)
		if !slices.Equal(failing, said) {
			slog.Info("the image is being checked", "failing", list(failing))
			said = failing
		}
		if len(faults) == 0 && start.Sub(since) >= healthyTime {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(lookEvery):
		}
	}
}

// restarted is known with a fault for each other unit that runs in both, but not the same run of it.
func restarted(known []Fault, before, now map[string]string) []Fault {
	known = slices.Clone(known)
	for _, unit := range slices.Sorted(maps.Keys(now)) {
		run, ok := before[unit]
		if !ok || run == now[unit] || strings.HasPrefix(run, UnknownRun) || strings.HasPrefix(now[unit], UnknownRun) {
			continue
		}
		if f := (Fault{CheckRestart, unit}); !slices.Contains(known, f) {
			known = append(known, f)
		}
	}
	return known
}

func list(faults []Fault) string {
	if len(faults) == 0 {
		return "nothing now"
	}
	out := make([]string, len(faults))
	for i, f := range faults {
		out[i] = strings.TrimSpace(string(f.Check) + " " + f.Target)
	}
	return strings.Join(out, ", ")
}

// waitLock waits for the lock until ctx ends: what may hold it at the start is another's look at whether it is free.
func waitLock(ctx context.Context, dir string) (func(), error) {
	for {
		unlock, err := lock(dir)
		if !errors.Is(err, ErrLocked) {
			return unlock, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w", err, ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

// baseline is Dir/baseline.json: what failed before an update, for the image and the generation it failed with.
type baseline struct {
	Image      string        `json:"image"`
	Generation int           `json:"generation"`
	Boot       string        `json:"boot"`
	At         time.Duration `json:"at"` // since that boot
	Faults     []oldFault    `json:"faults"`
}

type oldFault struct {
	Fault
	Since time.Duration `json:"since"`
}

func baselinePath(dir string) string { return filepath.Join(dir, "baseline.json") }

// readBaseline reads the baseline in dir; one that cannot be read excuses nothing, and a damaged one goes.
func readBaseline(dir string) (b baseline) {
	raw, err := os.ReadFile(baselinePath(dir))
	if err == nil {
		if err = json.Unmarshal(raw, &b); err != nil {
			_ = os.Remove(baselinePath(dir))
		}
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("what failed before the update is not known", "error", err)
		}
		return baseline{}
	}
	return b
}

// excused is what had failed without a break for excusedTime with image and generation.
func (b baseline) excused(image string, generation int) map[Fault]bool {
	out := map[Fault]bool{}
	if b.Image != image || b.Generation != generation {
		return out
	}
	for _, f := range b.Faults {
		if b.At-f.Since >= excusedTime {
			out[f.Fault] = true
		}
	}
	return out
}

// NoteFaults writes what fails now, at after the start of boot, for the trial of a later update.
func NoteFaults(dir, image string, generation int, boot string, at time.Duration, faults []Fault) error {
	prev := readBaseline(dir)
	if len(faults) == 0 && len(prev.Faults) == 0 {
		return nil // a healthy box writes nothing
	}
	next := baseline{Image: image, Generation: generation, Boot: boot, At: at, Faults: []oldFault{}}
	follows := prev.Image == image && prev.Generation == generation && prev.Boot == boot && at-prev.At <= baselineGap
	for _, f := range faults {
		since := at
		if i := slices.IndexFunc(prev.Faults, func(o oldFault) bool { return o.Fault == f }); follows && i >= 0 {
			since = prev.Faults[i].Since
		}
		next.Faults = append(next.Faults, oldFault{f, since})
	}
	return writeAtomicJSON(baselinePath(dir), next)
}
