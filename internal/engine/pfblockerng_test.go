package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
)

// pfbBench is the engine's part of the Updates with a Core that does nothing, and a clock that the test moves.
type pfbBench struct {
	*pfbUpdates
	t       *testing.T
	core    *pfbtest.Core
	clock   time.Time
	set     pfbFile
	run     pfbLive
	empty   bool
	updates int
	places  int64
}

func newPfbBench(t *testing.T) *pfbBench {
	b := &pfbBench{t: t, core: pfbtest.New(t), clock: time.Date(2026, 12, 20, 10, 5, 0, 0, time.UTC)}
	b.run.settings = &pfblockerng.Settings{IPSettings: &pfblockerng.IPSettings{ScheduledUpdates: true}, IPLists: []pfblockerng.IPList{{ID: "pfl_1", Name: "Abuse", Family: "ipv4", Enabled: true,
		Feeds: []pfblockerng.Feed{{Name: "a", Format: "auto", Source: "https://a.example/1"}}}}}
	b.core.Started = func() { b.core.Update["startedAt"] = b.clock.Unix() }
	b.restart()
	b.save(7)
	return b
}

// restart is an engine that starts anew on what the last one kept.
func (b *pfbBench) restart() {
	path := filepath.Join(b.t.TempDir(), "state.json")
	if b.pfbUpdates != nil {
		path = b.path
	}
	b.pfbUpdates = &pfbUpdates{path: path, core: pfblockerng.Client{Socket: b.core.Socket},
		file:    func() (pfbFile, error) { return b.set, nil },
		live:    func(context.Context) (pfbLive, error) { return b.run, nil },
		damaged: func() bool { return b.empty }, updated: func() { b.updates++ },
		now: func() time.Time { return b.clock }, poke: make(chan struct{}, 1), looking: make(chan struct{}, 1)}
	b.load()
}

// save is a confirmed apply of settings with another revision.
func (b *pfbBench) save(revision uint64) {
	b.places++
	b.set = pfbFile{on: true, revision: revision, placed: b.places}
}

// after moves the clock, looks, and is what Core was asked then.
func (b *pfbBench) after(d time.Duration, want string) {
	b.t.Helper()
	b.clock = b.clock.Add(d)
	b.step(b.t.Context())
	if took := b.core.Took(); took != want {
		b.t.Fatalf("at %s Core was asked %q, want %q", b.clock.Format(time.TimeOnly), took, want)
	}
}

// ends ends the Update that runs, and looks.
func (b *pfbBench) ends(result string) {
	b.t.Helper()
	b.clock = b.clock.Add(5 * time.Second)
	b.core.Running = false
	b.core.Update["finishedAt"], b.core.Update["result"] = b.clock.Unix(), result
	b.after(0, "")
}

// applied has the settings applied by an Update at the next quarter hour, and stops at two minutes after it.
func (b *pfbBench) applied() {
	b.t.Helper()
	b.after(0, "")
	b.clock = b.clock.Truncate(pfbEvery)
	b.after(pfbEvery, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	b.after(2*time.Minute, "")
	if b.state.Applied != b.set.revision {
		b.t.Fatalf("applied %d", b.state.Applied)
	}
}

// A change waits for the next quarter hour, is asked for once, and then nothing is.
func TestPfbUpdateAtTheQuarterHour(t *testing.T) {
	b := newPfbBench(t)
	b.after(0, "")
	if wait := b.step(t.Context()); wait != pfbLook {
		t.Errorf("looks again in %v", wait)
	}
	b.after(9*time.Minute+30*time.Second, "")
	if wait := b.step(t.Context()); wait != 30*time.Second {
		t.Errorf("looks again in %v, not at the quarter hour", wait)
	}
	b.after(30*time.Second, "manual ip none")
	if wait := b.step(t.Context()); wait != pfbPoll || b.core.Took() != "" {
		t.Errorf("looks again in %v while it runs", wait)
	}
	b.ends(pfblockerng.Succeeded)
	if b.updates != 1 {
		t.Errorf("%d were told of", b.updates)
	}
	b.after(15*time.Minute, "")
	b.restart()
	b.after(0, "")
	b.after(15*time.Minute, "")
	b.save(8)
	b.after(time.Minute, "")
	b.after(14*time.Minute, "manual ip none")
}

// An apply that waits for its confirmation is not asked for, nor right after the confirmation.
func TestPfbUpdateNotBeforeTheConfirmation(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.save(8)
	b.run.pending = true
	b.after(15*time.Minute, "")
	if err := b.updateNow(t.Context()); !errors.Is(err, errPfbPending) || b.core.Took() != "" {
		t.Fatalf("%v", err)
	}
	b.run.pending = false
	b.after(time.Minute, "")
	b.after(14*time.Minute, "manual ip none")
}

// The settings that an Update read are not known when they were placed after it started, as by a rollback or an apply.
func TestPfbUpdateOvertaken(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.save(8)
	b.after(13*time.Minute, "manual ip none")
	b.clock = b.clock.Add(time.Second)
	b.save(7) // the rollback's: what was applied before, but the Update may have read the other
	b.ends(pfblockerng.Succeeded)
	b.after(14*time.Minute+54*time.Second, "manual ip none") // the sources are the same
	b.ends(pfblockerng.Succeeded)
	b.after(15*time.Minute, "")

	// In the second in which it starts, with another source, and back.
	feed := &b.run.settings.IPLists[0].Feeds[0]
	b.save(8)
	b.after(15*time.Minute, "manual ip none")
	feed.Source = "https://a.example/2"
	b.save(9)
	b.after(0, "")
	feed.Source = "https://a.example/1"
	b.save(8)
	b.ends(pfblockerng.Succeeded)
	b.after(15*time.Minute, "manual ip scheduled")

	// A download that an apply with the same sources overtakes is enough.
	b.save(10)
	b.ends(pfblockerng.Succeeded)
	b.after(15*time.Minute, "manual ip none")
}

// An apply of what is applied already, with no Update in between, asks for none, also not after Core's own.
func TestPfbUpdateNotForTheSameSettings(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.save(7)
	b.after(time.Minute, "")
	b.core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
	b.ends(pfblockerng.Succeeded)
	b.after(15*time.Minute, "")
	// With one in between it may have read others.
	b.save(8)
	b.save(7)
	b.core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
	b.ends(pfblockerng.Succeeded)
	b.after(15*time.Minute, "manual ip none")
}

// during has do done once, while Core is asked method.
func (b *pfbBench) during(method string, do func()) {
	b.core.Called = func(called string) {
		if called == method {
			b.core.Called = nil
			do()
		}
	}
}

// An apply that begins while the scripts are compared has no Update before its confirmation.
func TestPfbUpdateNotIntoAnApply(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.save(8)
	apply := func() { b.run.pending = true; b.save(9) }
	b.during("ListListScripts", apply)
	b.after(13*time.Minute, "")
	b.after(time.Minute, "")
	b.run.pending = false
	b.after(14*time.Minute, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	b.during("ListListScripts", apply)
	if err := b.updateNow(t.Context()); !errors.Is(err, errPfbPending) || b.core.Took() != "" {
		t.Fatalf("a person's: %v", err)
	}
}

// Settings that were placed before Core said that the Update ended are not known to be those it read.
func TestPfbUpdateOvertakenAtItsEnd(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.save(8)
	b.after(13*time.Minute, "manual ip none")
	b.during("GetUpdate", func() { b.save(9) })
	b.ends(pfblockerng.Succeeded)
	b.save(8) // the rollback's
	b.after(0, "")
	if b.state.Applied != 0 {
		t.Fatalf("applied %d", b.state.Applied)
	}
	b.after(14*time.Minute+55*time.Second, "manual ip none")
	// The last list is turned off meanwhile.
	b.during("GetUpdate", func() { b.set = pfbFile{} })
	b.ends(pfblockerng.Succeeded)
	if b.state.Applied != 0 {
		t.Fatalf("applied %d", b.state.Applied)
	}
}

// An Update that ended with success, but of settings that are no longer there, is no failure of those that are.
func TestPfbUpdateOvertakenIsNoFailure(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.save(8)
	b.after(12*time.Minute, "")
	b.after(time.Minute, "manual ip none")
	b.save(9)
	b.after(15*time.Minute, "") // due, while the other runs
	b.clock, b.core.Running = b.clock.Add(5*time.Second), false
	b.core.Update["finishedAt"], b.core.Update["result"] = b.clock.Unix(), pfblockerng.Succeeded
	b.after(0, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	if b.state.Fails != 0 || b.state.Applied != 9 {
		t.Fatalf("%+v", b.state)
	}
}

// A state that cannot be written is told of in the log, whatever else the look does.
func TestPfbStateNotWritten(t *testing.T) {
	for name, set := range map[string]func(b *pfbBench){
		"no list is on": func(b *pfbBench) { b.state.Refused, b.set = 1, pfbFile{} },
		"Core answers": func(b *pfbBench) {
			b.state.Refused, b.state.Failed, b.state.Fails, b.state.Retry = 1, 7, 1, b.clock.Add(time.Hour).Unix()
		},
		"an Update lost":  func(b *pfbBench) { b.state.Asked, b.state.Last = 1, pfblockerng.UpdateState{} },
		"an Update asked": func(*pfbBench) {},
	} {
		t.Run(name, func(t *testing.T) {
			b := newPfbBench(t)
			b.after(0, "")
			set(b)
			b.path = filepath.Join(t.TempDir(), "missing", "state.json")
			b.clock = b.clock.Add(10 * time.Minute)
			b.step(t.Context())
			if !strings.Contains(b.failing, "missing") {
				t.Errorf("logged %q", b.failing)
			}
		})
	}
}

// asks is the hours after which each automatic Update was asked for in a time of days, each ending with result.
func (b *pfbBench) asks(days int, result string) (hours []float64, asked []string) {
	b.t.Helper()
	start := b.clock
	for b.clock.Sub(start) < time.Duration(days)*24*time.Hour {
		b.clock = b.clock.Add(pfbEvery)
		b.step(b.t.Context())
		if took := b.core.Took(); took != "" {
			hours, asked = append(hours, b.clock.Sub(start).Hours()), append(asked, took)
			b.ends(result)
			b.restart() // the wait outlasts the engine
			b.clock = b.clock.Add(-5 * time.Second)
			b.after(0, "")
		}
	}
	return hours, asked
}

// What fails is asked for ever more rarely. A download that did not end with success is asked for again: an Update that fails
// as a whole may not have reached a feed whose source changed, which Core then has no failure of.
func TestPfbUpdateWaitsLonger(t *testing.T) {
	for result, again := range map[string]string{pfblockerng.Failed: "manual ip scheduled", "skipped": "manual ip scheduled"} {
		t.Run(result, func(t *testing.T) {
			b := newPfbBench(t)
			b.applied()
			b.clock = b.clock.Truncate(pfbEvery)
			b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/2"
			b.save(8)
			hours, asked := b.asks(4, result)
			if want := []float64{0.25, 0.5, 1, 2, 4, 8, 16, 40, 64, 88}; !slices.Equal(hours, want) {
				t.Fatalf("asked after %v hours, want %v", hours, want)
			}
			for i, force := range asked {
				if want := map[bool]string{true: "manual ip scheduled", false: again}[i == 0]; force != want {
					t.Errorf("%d: %s, want %s", i, force, want)
				}
			}
			if s, err := b.status(t.Context(), nil); err != nil || s.NextUpdate == nil || s.NextUpdate.Unix() != b.state.Retry || !s.NextUpdate.After(b.clock.Add(22*time.Minute)) {
				t.Errorf("promises %v: %v", s.NextUpdate, err)
			}
			// Other settings start anew, and so does a person, who gets the download.
			b.save(9)
			b.after(pfbEvery, again)
			b.ends(result)
			if err := b.updateNow(t.Context()); err != nil || b.core.Took() != "manual ip scheduled" {
				t.Fatal(err)
			}
			b.ends(result)
			if b.state.Fails != 1 {
				t.Errorf("%d failures after a person asked", b.state.Fails)
			}
			b.after(pfbEvery, again)
			b.ends(pfblockerng.Succeeded)
			if b.state.Fails != 0 || b.state.Applied != 9 {
				t.Errorf("after a success: %+v", b.state)
			}
		})
	}
}

// One that Core lost, as when it was killed, waits as a failed one does.
func TestPfbUpdateLost(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	before := b.core.Update
	b.save(8)
	b.after(13*time.Minute, "manual ip none")
	b.core.Running, b.core.Update = false, before
	b.after(15*time.Minute, "")
	b.after(15*time.Minute, "manual ip none")
}

// A clock that is set back hides no Update, and no wait outlasts it.
func TestPfbUpdateClockSetBack(t *testing.T) {
	b := newPfbBench(t)
	b.after(0, "")
	b.after(10*time.Minute, "manual ip none")
	b.ends(pfblockerng.Failed)
	b.clock = b.clock.AddDate(-1, 0, 0)
	b.after(0, "manual ip none") // another quarter hour
	b.ends(pfblockerng.Succeeded)
	b.after(pfbEvery, "")
	if b.state.Applied != 7 {
		t.Fatalf("%+v", b.state)
	}
}

// Core's own Update that fails changes nothing of the engine's.
func TestPfbUpdateOfCoresOwnFails(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
	b.ends(pfblockerng.Failed)
	if told, _ := b.told(); told != pfbFailed {
		t.Error("nobody is told")
	}
	b.after(pfbEvery, "")
	b.after(pfbEvery, "")
	// A person who asks after it gets the download, also with a change that waits.
	b.save(8)
	if err := b.updateNow(t.Context()); err != nil || b.core.Took() != "manual ip scheduled" {
		t.Fatal(err)
	}
}

// A Core that refuses, or does not answer, at three quarter hours in a row is told of, and tried once in each.
func TestPfbUpdateRefused(t *testing.T) {
	for name, set := range map[string]func(b *pfbBench, on bool){
		"the Update": func(b *pfbBench, on bool) { b.core.Refuse["StartUpdate"] = map[bool]string{true: "unavailable"}[on] },
		"the scripts": func(b *pfbBench, on bool) {
			b.core.Refuse["ListListScripts"] = map[bool]string{true: "internal"}[on]
		},
		"to answer": func(b *pfbBench, on bool) {
			if on {
				b.core.Stop()
			} else {
				b.core.Start(b.t)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newPfbBench(t)
			b.after(0, "")
			set(b, true)
			for i := range 3 {
				if told, _ := b.told(); told != pfbFine {
					t.Fatalf("told after %d", i)
				}
				b.after(10*time.Minute, "")
				b.after(time.Minute, "")
				b.after(4*time.Minute, "")
				if s, err := b.status(t.Context(), nil); err != nil || s.NextUpdate != nil {
					t.Fatalf("promises %v: %v", s.NextUpdate, err)
				}
			}
			if told, _ := b.told(); told != pfbRefused {
				t.Fatal("nobody is told")
			}
			set(b, false)
			for range 11 {
				b.clock = b.clock.Add(time.Minute)
				b.step(t.Context())
			}
			if told, _ := b.told(); told != pfbFine || b.core.Took() != "manual ip none" {
				t.Fatalf("told %d once Core takes it", told)
			}
		})
	}
}

// What is told waits for no look at Core, and a request for one no longer than it may.
func TestPfbToldDuringALook(t *testing.T) {
	b := newPfbBench(t)
	if err := b.lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	if told, err := b.told(); told != pfbFine || err != nil {
		t.Fatal(told, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := b.status(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("status: %v", err)
	}
	if err := b.updateNow(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("update now: %v", err)
	}
}

// One that failed is asked for at the next quarter hour again, not before, also by an engine that started since.
func TestPfbUpdateFails(t *testing.T) {
	b := newPfbBench(t)
	b.after(0, "")
	b.after(10*time.Minute, "manual ip none")
	b.restart()
	b.ends(pfblockerng.Failed)
	if told, err := b.told(); err != nil || told != pfbFailed {
		t.Fatalf("told %d %v", told, err)
	}
	b.after(time.Minute, "")
	b.after(13*time.Minute, "")
	b.after(time.Minute, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	if told, _ := b.told(); told != pfbFine {
		t.Fatal("still failed")
	}
	b.after(15*time.Minute, "")
}

// While another Update runs, or Core does not answer, the Update of a passed quarter hour is not lost.
func TestPfbUpdateLater(t *testing.T) {
	b := newPfbBench(t)
	b.after(0, "")
	b.clock = b.clock.Add(time.Minute)
	b.core.Running, b.core.Update = true, map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
	b.after(10*time.Minute, "")
	b.core.Running, b.core.Update["finishedAt"], b.core.Update["result"] = false, b.clock.Unix(), pfblockerng.Succeeded
	b.after(5*time.Second, "manual ip none")
}

func TestPfbUpdateOnceCoreAnswers(t *testing.T) {
	b := newPfbBench(t)
	b.after(0, "")
	b.core.Stop()
	b.after(10*time.Minute, "")
	b.core.Start(t)
	b.after(time.Minute, "manual ip none")
	b.core.Running = false
	b.ends(pfblockerng.Succeeded)
	b.save(8)
	b.core.Refuse["StartUpdate"] = string(pfblockerng.Conflict) // one started since the look
	b.clock = b.clock.Add(14 * time.Minute)
	if wait := b.step(t.Context()); wait != pfbPoll {
		t.Errorf("looks again in %v", wait)
	}
	delete(b.core.Refuse, "StartUpdate")
	if wait := b.step(t.Context()); wait != pfbPoll || b.core.Took() != "manual ip none" {
		t.Fatalf("looks again in %v", wait)
	}
}

// Core's own Update keeps what was applied, and does not apply a change, which it may not see.
func TestPfbUpdateOfCoresOwn(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	own := func() {
		b.clock = b.clock.Add(time.Second)
		b.core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
		b.ends(pfblockerng.Succeeded)
	}
	own()
	b.after(13*time.Minute, "")
	b.save(8)
	own()
	b.after(14*time.Minute+54*time.Second, "manual ip none")
}

// A Core whose state was deleted has to make everything anew.
func TestPfbUpdateAfterCoreForgot(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.core.Update = nil
	b.after(time.Minute, "")
	b.after(14*time.Minute, "manual ip none")
}

// Only an Update that downloads sees that a feed's source changed; a new feed is downloaded by any.
func TestPfbUpdateOfAChangedSource(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	list := &b.run.settings.IPLists[0]
	list.Feeds = append(list.Feeds, pfblockerng.Feed{Name: "b", Source: "https://b.example/"})
	b.save(8)
	b.after(13*time.Minute, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	list.Feeds[0].Source = "https://a.example/2"
	b.save(9)
	b.after(15*time.Minute, "manual ip scheduled")
	b.ends(pfblockerng.Failed)
	list.Feeds[0].Source = "https://a.example/1" // Core may have the other's content by now
	b.save(8)
	b.after(15*time.Minute, "manual ip scheduled")
	b.ends(pfblockerng.Succeeded)
	b.after(15*time.Minute, "")
}

// fails is Core's failure of the list's feed.
func fails(code string) []map[string]any {
	return []map[string]any{{"resource": "feed/ipv4:a_v4", "stage": "download", "code": code, "message": "hunter2", "since": 100}}
}

// shown is what the notifications are told of the failures.
func (b *pfbBench) shown() string {
	b.t.Helper()
	failed, known, err := b.lists()
	if err != nil {
		b.t.Fatal(err)
	}
	if !known {
		return "unknown"
	}
	var out []string
	for _, line := range pfbListLines(failed) {
		out = append(out, line.In("en"))
	}
	return strings.Join(out, "\n")
}

const (
	pfbTimedOut = "Abuse (IPv4), feed a: The server gave no complete answer. It could not be reached, its certificate is not valid, or the connection ended early."
	pfbOldToo   = pfbTimedOut + " Any entries it has are from before its source was changed."
)

// The failures are read once the engine has started and once for each Update that ended.
func TestPfbFailures(t *testing.T) {
	b := newPfbBench(t)
	reads := 0
	b.core.Called = func(method string) {
		if method == "GetUpdateFailures" {
			reads++
		}
	}
	if s := b.shown(); s != "unknown" {
		t.Fatalf("before a look: %s", s)
	}
	b.applied()
	if b.shown() != "" || reads != 2 {
		t.Fatalf("%d reads: %s", reads, b.shown())
	}
	b.core.Failures = fails("curl_incomplete")
	b.after(time.Minute, "")
	if b.shown() != "" {
		t.Fatal("read with no Update in between")
	}
	b.core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
	told := b.updates
	b.ends(pfblockerng.Succeeded)
	if b.shown() != pfbTimedOut || reads != 3 || b.updates == told {
		t.Fatalf("%d reads: %s", reads, b.shown())
	}
	b.restart()
	if s := b.shown(); s != "unknown" {
		t.Fatalf("after a restart: %s", s)
	}
	b.after(0, "")
	if b.shown() != pfbTimedOut {
		t.Fatalf("after a restart: %s", b.shown())
	}
	// Nothing is told of a list that is off, nor of any while none is on.
	b.run.settings.IPLists[0].Enabled = false
	b.after(0, "")
	if b.shown() != "" {
		t.Fatal(b.shown())
	}
	b.run.settings.IPLists[0].Enabled = true
	b.after(0, "")
	b.set = pfbFile{}
	if b.shown() != "" {
		t.Fatal(b.shown())
	}
}

// An Update whose failures Core does not tell is not taken into account until it does.
func TestPfbFailuresNotTold(t *testing.T) {
	b := newPfbBench(t)
	b.after(0, "")
	b.after(10*time.Minute, "manual ip none")
	b.core.Refuse["GetUpdateFailures"] = "internal"
	b.ends(pfblockerng.Succeeded)
	if b.state.Applied != 0 || !strings.Contains(b.failing, "internal") {
		t.Fatalf("%+v, logged %q", b.state, b.failing)
	}
	delete(b.core.Refuse, "GetUpdateFailures")
	b.after(time.Minute, "")
	if b.state.Applied != 7 {
		t.Fatalf("%+v", b.state)
	}
}

// A feed that failed since its source changed has the old one's content, until a download succeeds. Core tries it again itself.
func TestPfbFailuresOfAChangedSource(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/2"
	b.save(8)
	b.after(13*time.Minute, "manual ip scheduled")
	b.core.Failures = fails("curl_incomplete")
	b.ends(pfblockerng.Succeeded)
	if b.shown() != pfbOldToo || b.state.Applied != 8 {
		t.Fatalf("applied %d: %s", b.state.Applied, b.shown())
	}
	b.restart()
	b.after(pfbEvery, "")
	if b.shown() != pfbOldToo {
		t.Fatalf("after a restart: %s", b.shown())
	}
	retry := func() {
		b.core.Update = map[string]any{"trigger": "retry", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
		b.ends(pfblockerng.Succeeded)
	}
	b.core.Failures = nil
	retry()
	if b.shown() != "" {
		t.Fatal(b.shown())
	}
	// A later failure is of a feed that has the new source's content.
	b.core.Failures = fails("curl_incomplete")
	b.after(time.Minute, "")
	retry()
	if b.shown() != pfbTimedOut {
		t.Fatal(b.shown())
	}
}

// An engine that starts while an Update runs tells the failures of the last one that ended, which Core answers with.
func TestPfbFailuresWhileAnUpdateRuns(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.core.Failures = fails("curl_incomplete")
	b.core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
	b.ends(pfblockerng.Succeeded)
	b.core.Running, b.core.Update = true, map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
	b.restart()
	b.after(0, "")
	if b.shown() != pfbTimedOut {
		t.Fatalf("while an Update runs: %q", b.shown())
	}
}

// A feed whose earlier source is not known may have an old one's entries: it is said so, and asked for again.
func TestPfbFailuresOfAnUnknownSource(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.IPSettings.ScheduledUpdates = false
	b.applied()
	id := b.run.settings.IPLists[0].FeedID("a")
	b.state.Sources[id] = ""
	b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/2"
	b.save(8)
	b.after(13*time.Minute, "manual ip scheduled")
	b.core.Failures = fails("curl_incomplete")
	b.ends(pfblockerng.Succeeded)
	if b.shown() != pfbOldToo || !b.state.Old[id] {
		t.Fatalf("old %v: %s", b.state.Old, b.shown())
	}
	b.after(pfbEvery, "manual ip none")
}

// The failures are read again for each Update that GetUpdate answers with, running or not, and what was read stays when a
// read fails.
func TestPfbFailuresOfEachUpdate(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.core.Failures = fails("curl_incomplete")
	b.core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
	b.ends(pfblockerng.Succeeded)
	// Another one ended, and its failures do not read; then one more starts before the next look.
	b.core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
	b.core.Refuse["GetUpdateFailures"] = "internal"
	b.ends(pfblockerng.Succeeded)
	if b.shown() != pfbTimedOut {
		t.Fatalf("after a read that failed: %q", b.shown())
	}
	delete(b.core.Refuse, "GetUpdateFailures")
	b.core.Running, b.core.Update = true, map[string]any{"trigger": "retry", "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix() + 1}
	b.after(time.Minute, "")
	if b.shown() != pfbTimedOut {
		t.Fatalf("while the next one runs: %q", b.shown())
	}
	// A failure that an Update left while the next one runs is read too.
	b.core.Failures = append(fails("curl_incomplete"), map[string]any{"resource": "ip-set/feeds", "stage": "apply", "code": "set_not_read", "since": 100})
	b.core.Update["startedAt"] = b.clock.Unix() + 2
	b.after(time.Minute, "")
	if !strings.Contains(b.shown(), "all lists use") {
		t.Fatalf("not read while an Update runs: %q", b.shown())
	}
}

// A new revision starts with a whole allowance of tries, whatever the last one used.
func TestPfbFailuresCapOfANewRevision(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.IPSettings.ScheduledUpdates, b.run.settings.IPSettings.MaxFailures = false, 1
	b.applied()
	b.clock = b.clock.Truncate(pfbEvery)
	b.core.Failures = fails("curl_incomplete")
	b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/2"
	b.save(8)
	b.after(pfbEvery, "manual ip scheduled")
	b.ends(pfblockerng.Succeeded)
	b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/3"
	b.save(9)
	b.after(pfbEvery, "manual ip scheduled")
	b.ends(pfblockerng.Succeeded)
	if b.state.Applied != 0 {
		t.Fatalf("no try left for revision 9: %+v", b.state)
	}
}

// A feed whose new source was downloaded but failed after that is downloaded again: Core reads its old download otherwise.
func TestPfbFailuresAfterTheDownload(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.IPSettings.ScheduledUpdates = false
	b.applied()
	b.clock = b.clock.Truncate(pfbEvery)
	b.core.Failures = []map[string]any{{"resource": "feed/ipv4:a_v4", "stage": "parse", "code": "converter_script_needed", "params": map[string]any{"kind": "json"}, "since": 100}}
	b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/2"
	b.save(8)
	b.after(pfbEvery, "manual ip scheduled")
	b.ends(pfblockerng.Succeeded)
	b.after(pfbEvery, "manual ip scheduled")
}

// Core's download of every feed passes over a list that is never updated: one without an Update of its own downloads it.
func TestPfbFailuresAfterTheDownloadNever(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.IPSettings.ScheduledUpdates = false
	b.run.settings.IPLists[0].Update.Every = "never"
	b.applied()
	b.clock = b.clock.Truncate(pfbEvery)
	b.core.Failures = []map[string]any{{"resource": "feed/ipv4:a_v4", "stage": "parse", "code": "converter_script_needed", "params": map[string]any{"kind": "json"}, "since": 100}}
	b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/2"
	b.save(8)
	b.after(pfbEvery, "manual ip scheduled")
	b.ends(pfblockerng.Succeeded)
	b.after(pfbEvery, "manual ip none")
}

// An Update without a download that got the feed's new source, which then failed after it, is followed by one that downloads.
func TestPfbFailuresAfterTheDownloadOfARetry(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.IPSettings.ScheduledUpdates = false
	b.applied()
	b.clock = b.clock.Truncate(pfbEvery)
	b.core.Failures = fails("curl_incomplete")
	b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/2"
	b.save(8)
	b.after(pfbEvery, "manual ip scheduled")
	b.ends(pfblockerng.Succeeded)
	b.after(pfbEvery, "manual ip none")
	b.core.Failures = []map[string]any{{"resource": "feed/ipv4:a_v4", "stage": "parse", "code": "converter_script_needed", "params": map[string]any{"kind": "json"}, "since": 100}}
	b.ends(pfblockerng.Succeeded)
	b.after(2*pfbEvery, "manual ip scheduled")
}

// A feed whose source did not change and that failed after its download does not make the retry download every feed.
func TestPfbFailuresAfterTheDownloadOfAnother(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.IPSettings.ScheduledUpdates = false
	list := &b.run.settings.IPLists[0]
	list.Feeds = append(list.Feeds, pfblockerng.Feed{Name: "b", Format: "auto", Source: "https://b.example/1"})
	b.applied()
	b.clock = b.clock.Truncate(pfbEvery)
	b.core.Failures = append(fails("curl_incomplete"), map[string]any{"resource": "feed/ipv4:b_v4", "stage": "parse", "code": "converter_script_needed", "params": map[string]any{"kind": "json"}, "since": 100})
	list.Feeds[0].Source = "https://a.example/2"
	b.save(8)
	b.after(pfbEvery, "manual ip scheduled")
	b.ends(pfblockerng.Succeeded)
	b.after(pfbEvery, "manual ip none")
}

// Core downloads a failed feed again until it fails once more after maxFailures failures in a day: the engine asks no more.
func TestPfbFailuresWithoutAScheduleCapped(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.IPSettings.ScheduledUpdates, b.run.settings.IPSettings.MaxFailures = false, 3
	b.applied()
	b.clock = b.clock.Truncate(pfbEvery)
	b.core.Failures = fails("curl_incomplete")
	b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/2"
	b.save(8)
	if hours, _ := b.asks(2, pfblockerng.Succeeded); !slices.Equal(hours, []float64{0.25, 0.5, 1, 2}) {
		t.Fatalf("asked after %v hours", hours)
	}
	if b.shown() != pfbOldToo || b.state.Applied != 8 {
		t.Fatalf("applied %d: %s", b.state.Applied, b.shown())
	}
}

// Core tries no feed again while scheduled Updates are off: the engine asks, with its waits, until the new source answered.
func TestPfbFailuresWithoutASchedule(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.IPSettings.ScheduledUpdates = false
	b.applied()
	b.clock = b.clock.Truncate(pfbEvery)
	b.core.Failures = fails("curl_incomplete")
	b.run.settings.IPLists[0].Feeds[0].Source = "https://a.example/2"
	b.save(8)
	hours, asked := b.asks(2, pfblockerng.Succeeded)
	if want := []float64{0.25, 0.5, 1, 2, 4, 8, 16, 40}; !slices.Equal(hours, want) {
		t.Fatalf("asked after %v hours, want %v", hours, want)
	}
	for i, force := range asked {
		if want := map[bool]string{true: "manual ip scheduled", false: "manual ip none"}[i == 0]; force != want {
			t.Errorf("%d: %s, want %s", i, force, want)
		}
	}
	if told, _ := b.told(); told != pfbFine || b.shown() != pfbOldToo {
		t.Fatalf("told %d: %s", told, b.shown())
	}
	b.core.Failures = nil
	b.after(24*time.Hour, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	if b.shown() != "" || b.state.Applied != 8 {
		t.Fatalf("applied %d: %s", b.state.Applied, b.shown())
	}
	// A feed whose source did not change waits for a person, as before.
	b.core.Failures = fails("curl_incomplete")
	if err := b.updateNow(t.Context()); err != nil || b.core.Took() != "manual ip scheduled" {
		t.Fatal(err)
	}
	b.ends(pfblockerng.Succeeded)
	b.after(48*time.Hour, "")
}

// A file that does not read has an Update at once, one for each time.
func TestPfbUpdateMendsAFile(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	b.empty = true
	b.after(time.Minute, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	b.after(time.Minute, "")
	b.after(15*time.Minute, "") // still, whatever the reason
	b.empty = false
	b.after(time.Minute, "")
	b.empty = true
	b.after(time.Minute, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	b.empty = false
	b.run.damaged = 12
	b.after(time.Minute, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	b.restart()
	b.after(time.Minute, "")
	b.after(15*time.Minute, "")
	b.run.damaged = 13
	b.after(time.Minute, "manual ip none")
}

// The administrator's scripts are there before the Update that uses them, and come back when Core has others.
func TestPfbUpdateScripts(t *testing.T) {
	b := newPfbBench(t)
	script := pfblockerng.Script{ID: "lsc_1", Name: "ip_pre_x.star", Content: "one"}
	b.run.settings.Scripts = []pfblockerng.Script{script}
	b.after(0, "")
	b.after(10*time.Minute, "save ip_pre_x.star, manual ip none")
	b.ends(pfblockerng.Succeeded)
	b.after(15*time.Minute, "")
	b.core.Scripts["ip_pre_x.star"] = "another"
	b.after(15*time.Minute, "save ip_pre_x.star, manual ip none")
	// An Update that started before the script changed says nothing of it.
	b.ends(pfblockerng.Succeeded)
	b.core.Scripts = map[string]string{}
	b.core.Refuse["StartUpdate"] = string(pfblockerng.Conflict)
	before := b.clock.Add(15 * time.Minute).Unix()
	b.after(15*time.Minute, "save ip_pre_x.star")
	delete(b.core.Refuse, "StartUpdate")
	b.core.Update = map[string]any{"trigger": "manual", "scope": "ip", "forceParse": false, "forceDownload": "none", "startedAt": before}
	b.core.Running = true
	b.after(0, "")
	b.core.Running = false
	b.core.Update["finishedAt"], b.core.Update["result"] = before+1, pfblockerng.Succeeded
	b.after(5*time.Second, "manual ip none")
}

// Update now applies what waits, and downloads the feeds when nothing does.
func TestPfbUpdateNow(t *testing.T) {
	b := newPfbBench(t)
	now := func(want error, asked string) {
		t.Helper()
		if err := b.updateNow(t.Context()); !errors.Is(err, want) || b.core.Took() != asked {
			t.Fatalf("%v, want %v and %q", err, want, asked)
		}
	}
	b.clock = b.clock.Add(time.Minute)
	now(nil, "manual ip none")
	now(pfblockerng.Conflict, "")
	b.ends(pfblockerng.Succeeded)
	now(nil, "manual ip scheduled")
	b.ends(pfblockerng.Succeeded)
	b.after(10*time.Minute, "")
	b.set = pfbFile{}
	now(errPfbOff, "")
	b.after(15*time.Minute, "")
	if len(b.poke) != 1 {
		t.Error("nobody looks how it ends")
	}
}

func TestReadPfbFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if f, err := readPfbFile(path); err != nil || f.on {
		t.Fatalf("%+v %v", f, err)
	}
	placed := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	for content, want := range map[string]uint64{`{"format":1,"revision":4503599627370496,"projections":{}}`: 1 << 52, `{"password":"hunter2`: 0, `{}`: 0} {
		if err := errors.Join(os.WriteFile(path, []byte(content), 0o600), os.Chtimes(path, placed, placed)); err != nil {
			t.Fatal(err)
		}
		f, err := readPfbFile(path)
		if want == 0 && err == nil || want != 0 && f != (pfbFile{true, want, placed.UnixNano()}) {
			t.Errorf("%s: %+v %v", content, f, err)
		}
	}
}

// It looks at its start and at each nudge, until the engine stops.
func TestPfbUpdatesRun(t *testing.T) {
	b := newPfbBench(t)
	looks := make(chan struct{})
	b.file = func() (pfbFile, error) { looks <- struct{}{}; return pfbFile{}, nil }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); b.pfbUpdates.run(ctx) }()
	<-looks
	b.nudge()
	<-looks
	cancel()
	<-done
}
