package update

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	oldImage = "fedora-coreos/deploy/aaaa.0"
	newImage = "fedora-coreos/deploy/bbbb.0"
)

func putRecord(t *testing.T, dir, record string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "record.json"), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
}

func recordOf(t *testing.T, dir string) Record {
	t.Helper()
	r, err := ReadRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// trialRecord is what the script writes for the first boot of newImage.
const trialRecord = `{"passed":["gone/deploy/cccc.0","` + oldImage + `"],"trial":{"from":"` + oldImage + `","image":"` + newImage +
	`","snapshot":"s","boots":1,"version":"2","digest":"sha256:bbbb","booted":"2026-01-02T03:04:05Z"}`

func TestLockRefusesDuringATrial(t *testing.T) {
	for name, c := range map[string]struct {
		record string
		want   error
	}{
		"none":            {"", nil},
		"no trial":        {`{"passed":["x"]}`, nil},
		"a trial":         {trialRecord + `}`, ErrTrial},
		"half a record":   {`{"passed":`, ErrUnreadable},
		"the state's way": {`{"trial":{"phase":"restoring"}}`, ErrTrial},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if c.record != "" {
				putRecord(t, dir, c.record)
			}
			if onTrial, err := ReadTrial(dir); (err != nil) != (name == "half a record") || err == nil && onTrial != (c.want != nil) {
				t.Errorf("ReadTrial: %v, %v", onTrial, err)
			}
			if OnTrial(dir) != (c.want != nil) {
				t.Errorf("OnTrial: %v, want %v", OnTrial(dir), c.want)
			}
			unlock, err := Lock(dir)
			if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
				t.Fatalf("Lock: %v, want %v", err, c.want)
			}
			if err == nil {
				unlock()
			}
			// The lock was not kept by a refusal, and one that another holds during a trial is no other answer.
			free, err := lock(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer free()
			if c.want != nil {
				if _, err = Lock(dir); !errors.Is(err, c.want) {
					t.Errorf("Lock while the check runs: %v", err)
				}
			}
		})
	}
	if ExitCode(ErrTrial) != ExitTrial || ExitCode(ErrUnreadable) != ExitTrial || ExitError(ExitTrial) != ErrTrial {
		t.Error("the trial's exit status does not lead back to it")
	}
}

// Each operation on the image, a new one too, refuses by itself and runs nothing.
func TestEveryOperationRefusesDuringATrial(t *testing.T) {
	dir := t.TempDir()
	putRecord(t, dir, trialRecord+`}`)
	m := reflect.ValueOf(Manager{Dir: dir, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		t.Errorf("ran %s %q", name, args)
		return nil, nil
	}})
	if m.NumMethod() < 4 {
		t.Fatalf("%d operations", m.NumMethod())
	}
	for i := range m.NumMethod() {
		out := m.Method(i).Call([]reflect.Value{reflect.ValueOf(t.Context())})
		if err, _ := out[len(out)-1].Interface().(error); !errors.Is(err, ErrTrial) {
			t.Errorf("%s: %v", m.Type().Method(i).Name, err)
		}
	}
}

// box is a host for TrialCheck: health says what fails at a time since the check began, and which runs of units there are.
type box struct {
	dir        string
	health     func(at time.Duration) ([]Fault, map[string]string)
	generation int
	looks      atomic.Int32
}

func (b *box) check() TrialCheck {
	start := time.Now()
	return TrialCheck{Dir: b.dir,
		Images: func(context.Context) (string, []string, error) { return newImage, []string{newImage, oldImage}, nil },
		Health: func(context.Context) ([]Fault, map[string]string) {
			b.looks.Add(1)
			return b.health(time.Since(start))
		},
		Generation: func() int { return b.generation }}
}

func units() map[string]string { return map[string]string{"engine": "1", "kea": "1"} }

func TestTrialPassesOnceHealthyForAMinute(t *testing.T) {
	engineDown := Fault{"engine", "engine"}
	for name, c := range map[string]struct {
		health func(at time.Duration) ([]Fault, map[string]string)
		want   time.Duration
	}{
		"at once": {func(time.Duration) ([]Fault, map[string]string) { return nil, units() }, time.Minute},
		"after a slow start": {func(at time.Duration) ([]Fault, map[string]string) {
			if at < 30*time.Second {
				return []Fault{engineDown}, units()
			}
			return nil, units()
		}, 90 * time.Second},
		"a fault in the minute starts it again": {func(at time.Duration) ([]Fault, map[string]string) {
			if at == 50*time.Second {
				return []Fault{{"service", "kea"}}, units()
			}
			return nil, units()
		}, 115 * time.Second},
		// The minute is between the end of the first healthy look and the start of the last.
		"slow looks": {func(at time.Duration) ([]Fault, map[string]string) {
			time.Sleep(56 * time.Second)
			if at == 0 {
				return []Fault{engineDown}, units()
			}
			return nil, units()
		}, 239 * time.Second},
		"so does another run of a unit": {func(at time.Duration) ([]Fault, map[string]string) {
			u := units()
			if at >= 50*time.Second {
				u["kea"] = "2"
			}
			return nil, u
		}, 110 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := &box{dir: t.TempDir(), health: c.health}
				putRecord(t, b.dir, trialRecord+`,"failed":{"image":"`+newImage+`","why":"checks"}}`)
				start := time.Now()
				if err := b.check().Run(t.Context()); err != nil {
					t.Fatal(err)
				}
				if took := time.Since(start); took != c.want {
					t.Errorf("passed after %s, want %s", took, c.want)
				}
				if got, want := recordOf(t, b.dir), (Record{Passed: []string{oldImage, newImage}}); !reflect.DeepEqual(got, want) {
					t.Errorf("the record is %+v, want %+v", got, want)
				}
				if unlock, err := Lock(b.dir); err != nil {
					t.Errorf("changes are still refused: %v", err)
				} else {
					unlock()
				}
			})
		})
	}
}

// Healthy just before the time is up is healthy, though the deployments are asked for once more after that.
func TestTrialPassesInTheLastMoment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &box{dir: t.TempDir(), health: func(at time.Duration) ([]Fault, map[string]string) {
			if at < checkTime-healthyTime-lookEvery {
				return []Fault{{"engine", "engine"}}, units()
			}
			return nil, units()
		}}
		putRecord(t, b.dir, trialRecord+`}`)
		check := b.check()
		images := check.Images
		check.Images = func(ctx context.Context) (string, []string, error) {
			time.Sleep(2 * lookEvery)
			booted, all, _ := images(ctx)
			return booted, all, ctx.Err()
		}
		if err := check.Run(t.Context()); err != nil {
			t.Error(err)
		}
	})
}

func TestTrialFails(t *testing.T) {
	// The checks are what the way back tells the administrator.
	for name, c := range map[string]struct {
		health func(at time.Duration) ([]Fault, map[string]string)
		checks []Fault
	}{
		"never healthy": {func(time.Duration) ([]Fault, map[string]string) {
			return []Fault{{"engine", "engine"}, {"network", "lan0"}}, units()
		}, []Fault{{"engine", "engine"}, {"network", "lan0"}}},
		// Healthy at each look, but never the same run of the unit.
		"a unit that starts again and again": {func(at time.Duration) ([]Fault, map[string]string) {
			return nil, map[string]string{"engine": at.String(), "kea": "1"}
		}, []Fault{{"restart", "engine"}}},
		"two that take turns": {func(at time.Duration) ([]Fault, map[string]string) {
			n := int(at / lookEvery)
			return nil, map[string]string{"engine": strconv.Itoa(n / 2), "kea": strconv.Itoa((n + 1) / 2)}
		}, []Fault{{"restart", "kea"}, {"restart", "engine"}}},
		"runs that cannot be read": {func(at time.Duration) ([]Fault, map[string]string) {
			return nil, map[string]string{"engine": UnknownRun + at.String()}
		}, nil},
		"that one, after another was slow to start": {func(at time.Duration) ([]Fault, map[string]string) {
			if at < 30*time.Second {
				return []Fault{{"web", "web"}}, units()
			}
			return nil, map[string]string{"engine": at.String(), "kea": "1"}
		}, []Fault{{"restart", "engine"}}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := &box{dir: t.TempDir(), health: c.health}
				putRecord(t, b.dir, trialRecord+`}`)
				start := time.Now()
				if err := b.check().Run(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("the check ended with %v", err)
				}
				if took := time.Since(start); took != checkTime {
					t.Errorf("gave up after %s", took)
				}
				var want Record
				if err := json.Unmarshal([]byte(trialRecord+`}`), &want); err != nil {
					t.Fatal(err)
				}
				want.Trial.Checks = c.checks // beside all the script wrote
				if got := recordOf(t, b.dir); !reflect.DeepEqual(got, want) {
					t.Errorf("the record is %+v, want %+v", got, want)
				}
			})
		})
	}
}

// A new box has nothing to go back to: a failed check takes note of nothing and refuses nothing meanwhile.
func TestCheckWithoutATrial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		healthy := false
		b := &box{dir: t.TempDir()}
		b.health = func(time.Duration) ([]Fault, map[string]string) {
			unlock, err := Lock(b.dir)
			if err != nil {
				t.Fatalf("an operation is refused: %v", err)
			}
			unlock()
			if healthy {
				return nil, units()
			}
			return []Fault{{"engine", "engine"}}, units()
		}
		if err := b.check().Run(t.Context()); err == nil {
			t.Fatal("an image that is not healthy passed")
		}
		if got := recordOf(t, b.dir); !reflect.DeepEqual(got, Record{}) {
			t.Errorf("the record is %+v", got)
		}
		healthy = true
		if err := b.check().Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := recordOf(t, b.dir); !reflect.DeepEqual(got, Record{Passed: []string{newImage}}) {
			t.Errorf("the record is %+v", got)
		}
		looks := b.looks.Load()
		if err := b.check().Run(t.Context()); err != nil || b.looks.Load() != looks {
			t.Errorf("an image that passed is checked again: %d looks, %v", b.looks.Load()-looks, err)
		}
	})
}

// The download of an update holds the lock for as long as it takes. The record is written nevertheless: the update that
// follows is protected by it.
func TestCheckWithoutATrialNeedsNoLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &box{dir: t.TempDir(), health: func(time.Duration) ([]Fault, map[string]string) { return nil, units() }}
		unlock, err := lock(b.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if err := b.check().Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := recordOf(t, b.dir); !reflect.DeepEqual(got, Record{Passed: []string{newImage}}) {
			t.Errorf("the record is %+v", got)
		}
	})
}

// A unit that failed before the update and starts again and again looks well at some looks, each time as another run.
func TestTrialLeavesOutTheRunsOfWhatFailedBefore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		down := Fault{"service", "kea"}
		b := &box{dir: t.TempDir()}
		b.health = func(at time.Duration) ([]Fault, map[string]string) {
			runs := map[string]string{"engine": "1", "kea": at.String()}
			if at%(30*time.Second) == 0 {
				return nil, runs
			}
			return []Fault{down}, runs
		}
		for m := range 7 {
			if err := NoteFaults(b.dir, oldImage, 0, "boot", time.Duration(m)*time.Minute, []Fault{down}); err != nil {
				t.Fatal(err)
			}
		}
		putRecord(t, b.dir, trialRecord+`}`)
		if err := b.check().Run(t.Context()); err != nil {
			t.Error(err)
		}
	})
}

// One that ran and did not answer before is no excuse for one that crashes now.
func TestTrialSeesTheRunsOfWhatOnlyDidNotAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mute := Fault{CheckAnswer, "kea"}
		b := &box{dir: t.TempDir(), health: func(at time.Duration) ([]Fault, map[string]string) {
			return []Fault{mute}, map[string]string{"engine": "1", "kea": at.String()}
		}}
		for m := range 7 {
			if err := NoteFaults(b.dir, oldImage, 0, "boot", time.Duration(m)*time.Minute, []Fault{mute}); err != nil {
				t.Fatal(err)
			}
		}
		putRecord(t, b.dir, trialRecord+`}`)
		if err := b.check().Run(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("the check ended with %v", err)
		}
	})
}

func TestNoteFaultsWritesNothingOnAHealthyBox(t *testing.T) {
	dir := t.TempDir()
	note := func(faults ...Fault) {
		t.Helper()
		if err := NoteFaults(dir, oldImage, 1, "one", time.Minute, faults); err != nil {
			t.Fatal(err)
		}
	}
	note()
	if _, err := os.Stat(baselinePath(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a healthy box wrote a baseline: %v", err)
	}
	note(Fault{"service", "kea"})
	note()
	if b := readBaseline(dir); b.Image != oldImage || len(b.Faults) != 0 {
		t.Errorf("a fault that is over is still noted: %+v", b)
	}
}

func TestTrialWaitsForTheLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &box{dir: t.TempDir(), health: func(time.Duration) ([]Fault, map[string]string) { return nil, units() }}
		putRecord(t, b.dir, trialRecord+`}`)
		unlock, err := lock(b.dir)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- b.check().Run(t.Context()) }()
		synctest.Wait()
		if b.looks.Load() != 0 {
			t.Error("the check began without the lock")
		}
		unlock()
		if err = <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestTrialLeavesOutWhatFailedBefore(t *testing.T) {
	down, flapping := Fault{"service", "kea"}, Fault{"network", "wan0"}
	// note looks at each minute for ten minutes before the update.
	note := func(t *testing.T, dir, image string, generation int) {
		for m := range 11 {
			faults := []Fault{down}
			if m != 6 { // seen well once, four minutes before the end
				faults = append(faults, flapping)
			}
			if err := NoteFaults(dir, image, generation, "boot", time.Duration(m)*time.Minute, faults); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		image      string
		generation int
		now        []Fault
		pass       bool
	}{
		"failed for long":                 {oldImage, 7, []Fault{down}, true},
		"was well in between":             {oldImage, 7, []Fault{flapping}, false},
		"something else":                  {oldImage, 7, []Fault{down, {"service", "unbound"}}, false},
		"noted with another image":        {"x/deploy/dddd.0", 7, []Fault{down}, false},
		"noted for another configuration": {oldImage, 6, []Fault{down}, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := &box{dir: t.TempDir(), generation: 7}
				b.health = func(at time.Duration) ([]Fault, map[string]string) {
					// What is excused may start again and again.
					return slices.Clone(c.now), map[string]string{"engine": "1", "kea": at.String()}
				}
				note(t, b.dir, c.image, c.generation)
				putRecord(t, b.dir, trialRecord+`}`)
				if err := b.check().Run(t.Context()); (err == nil) != c.pass {
					t.Errorf("the check ended with %v", err)
				}
			})
		})
	}
}

func TestNoteFaultsNeedsLooksWithoutABreak(t *testing.T) {
	fault := Fault{"service", "kea"}
	for name, second := range map[string]struct {
		boot string
		at   time.Duration
	}{
		"a gap":        {"one", 10 * time.Minute},
		"another boot": {"two", 2 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for _, n := range []struct {
				boot string
				at   time.Duration
			}{{"one", time.Minute}, second} {
				if err := NoteFaults(dir, oldImage, 1, n.boot, n.at, []Fault{fault}); err != nil {
					t.Fatal(err)
				}
			}
			if b := readBaseline(dir); len(b.Faults) != 1 || b.Faults[0].Since != second.at {
				t.Errorf("the baseline is %+v", b)
			}
		})
	}
	dir := t.TempDir()
	if err := os.WriteFile(baselinePath(dir), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readBaseline(dir).excused("", 0); len(got) != 0 {
		t.Errorf("a baseline that cannot be read excuses %v", got)
	}
	if _, err := os.Stat(baselinePath(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a damaged baseline stays: %v", err)
	}
}

func TestListNamesTheFaults(t *testing.T) {
	if got := list([]Fault{{"lists", ""}, {"service", "kea"}}); got != "lists, service kea" {
		t.Error(got)
	}
}

// The last look may find a service that starts again and again running: the record keeps what failed.
func TestTrialKeepsWhatFailedBetweenGoodLooks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		putRecord(t, dir, trialRecord+`}`)
		kea := Fault{CheckService, "kea"}
		b := &box{dir: dir, health: func(at time.Duration) ([]Fault, map[string]string) {
			if at%(30*time.Second) == 0 && at < checkTime-20*time.Second {
				return []Fault{kea}, units()
			}
			return nil, units()
		}}
		if err := b.check().Run(t.Context()); err == nil {
			t.Fatal("passed")
		}
		if got := recordOf(t, dir).Trial; got == nil || !slices.Equal(got.Checks, []Fault{kea}) {
			t.Errorf("recorded %+v", got)
		}
	})
}
