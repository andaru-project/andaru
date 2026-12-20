package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
}

func newPfbBench(t *testing.T) *pfbBench {
	b := &pfbBench{t: t, core: pfbtest.New(t), clock: time.Date(2026, 12, 20, 10, 5, 0, 0, time.UTC)}
	b.run.settings = &pfblockerng.Settings{IPLists: []pfblockerng.IPList{{ID: "pfl_1", Name: "Abuse", Family: "ipv4", Enabled: true,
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
		now: func() time.Time { return b.clock }, poke: make(chan struct{}, 1)}
}

// save is a confirmed apply of settings with another revision.
func (b *pfbBench) save(revision uint64) {
	b.set = pfbFile{on: true, revision: revision, placed: b.clock.Unix()}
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
	b.after(14*time.Minute+54*time.Second, "manual ip download")
	b.ends(pfblockerng.Succeeded)
	b.after(15*time.Minute, "")
}

// One that failed is asked for at the next quarter hour again, not before, also by an engine that started since.
func TestPfbUpdateFails(t *testing.T) {
	b := newPfbBench(t)
	b.after(0, "")
	b.after(10*time.Minute, "manual ip none")
	b.restart()
	b.ends(pfblockerng.Failed)
	if bad, err := b.failed(); err != nil || !bad {
		t.Fatalf("failed: %v %v", bad, err)
	}
	b.after(time.Minute, "")
	b.after(13*time.Minute, "")
	b.after(time.Minute, "manual ip none")
	b.ends(pfblockerng.Succeeded)
	if bad, _ := b.failed(); bad {
		t.Fatal("still failed")
	}
	b.after(15*time.Minute, "")
}

// While another Update runs, or Core does not answer, the Update of a passed quarter hour is not lost.
func TestPfbUpdateLater(t *testing.T) {
	b := newPfbBench(t)
	b.after(0, "")
	b.clock = b.clock.Add(time.Minute)
	b.core.Running, b.core.Update = true, map[string]any{"trigger": "scheduled", "scope": "both", "force": "none", "startedAt": b.clock.Unix()}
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
	b.after(14*time.Minute, "")
	delete(b.core.Refuse, "StartUpdate")
	b.after(5*time.Second, "manual ip none")
}

// Core's own Update keeps what was applied, and does not apply a change, which it may not see.
func TestPfbUpdateOfCoresOwn(t *testing.T) {
	b := newPfbBench(t)
	b.applied()
	own := func() {
		b.clock = b.clock.Add(time.Second)
		b.core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "force": "none", "startedAt": b.clock.Unix()}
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
	b.after(15*time.Minute, "manual ip download")
	b.ends(pfblockerng.Failed)
	list.Feeds[0].Source = "https://a.example/1" // Core may have the other's content by now
	b.save(8)
	b.after(15*time.Minute, "manual ip download")
	b.ends(pfblockerng.Succeeded)
	b.after(15*time.Minute, "")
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
	b.core.Update = map[string]any{"trigger": "manual", "scope": "ip", "force": "none", "startedAt": before}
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
	now(nil, "manual ip download")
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
		if want == 0 && err == nil || want != 0 && f != (pfbFile{true, want, placed.Unix()}) {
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
