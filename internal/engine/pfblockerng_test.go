package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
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
	// refuse is what writing the token fails with.
	refuse error
}

// newPfbBench runs revision 7, confirmed and not followed yet.
func newPfbBench(t *testing.T) *pfbBench {
	b := &pfbBench{t: t, core: pfbtest.New(t), clock: time.Date(2026, 12, 20, 10, 5, 0, 0, time.UTC)}
	b.run.settings = &pfblockerng.Settings{IPSettings: &pfblockerng.IPSettings{ScheduledUpdates: true}, IPLists: []pfblockerng.IPList{{ID: "pfl_1", Name: "Abuse", Family: "ipv4", Enabled: true,
		Feeds: []pfblockerng.Feed{{Name: "a", Format: "auto", Source: "https://a.example/1"}}}}}
	b.core.Started = func() { b.core.Update["startedAt"] = b.clock.Unix() }
	b.restart()
	b.save(7)
	return b
}

// restart is an engine that starts anew: it keeps nothing.
func (b *pfbBench) restart() {
	b.pfbUpdates = &pfbUpdates{core: pfblockerng.Client{Socket: b.core.Socket},
		file: func() (pfbFile, error) { return b.set, nil },
		live: func(context.Context) (pfbLive, error) { return b.run, nil },
		follow: func(_ context.Context, id int) error {
			if b.refuse == nil && !b.run.pending && id == b.run.id {
				b.set.Token = strconv.FormatUint(b.set.Revision, 10)
				b.core.Mu.Lock()
				b.core.Calls = append(b.core.Calls, "token "+b.set.Token)
				b.core.Mu.Unlock()
			}
			return b.refuse
		},
		damaged: func() bool { return b.empty }, updated: func() { b.updates++ },
		now: func() time.Time { return b.clock }, poke: make(chan struct{}, 1), looking: make(chan struct{}, 1)}
}

// save is an apply of settings with another revision, confirmed unless run.pending says otherwise.
func (b *pfbBench) save(revision uint64) {
	b.run.id++
	b.set = pfbFile{on: true, FileState: pfblockerng.FileState{Revision: revision}}
}

// after moves the clock, looks, and is what was done then.
func (b *pfbBench) after(d time.Duration, want string) {
	b.t.Helper()
	b.clock = b.clock.Add(d)
	b.step(b.t.Context())
	if took := b.core.Took(); took != want {
		b.t.Fatalf("at %s there was %q, want %q", b.clock.Format(time.TimeOnly), took, want)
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

// starts has Core start an Update by itself.
func (b *pfbBench) starts(trigger string) {
	b.core.Running, b.core.Update = true, map[string]any{"trigger": trigger, "scope": "both", "forceParse": false, "forceDownload": "none", "startedAt": b.clock.Unix()}
}

// followed has Core know the settings, and stops at two minutes later.
func (b *pfbBench) followed() {
	b.t.Helper()
	b.after(0, "token "+strconv.FormatUint(b.set.Revision, 10)+", settings")
	b.after(2*time.Minute, "")
}

// Core is told once of a confirmed change, and starts its Update itself: the engine asks for none.
func TestPfbFollow(t *testing.T) {
	b := newPfbBench(t)
	b.after(0, "token 7, settings")
	b.core.Pending = true
	if wait := b.step(t.Context()); wait != pfbLook {
		t.Errorf("looks again in %v", wait)
	}
	b.after(9*time.Minute, "")
	b.starts("apply")
	if wait := b.step(t.Context()); wait != pfbPoll {
		t.Errorf("looks again in %v while it runs", wait)
	}
	told := b.updates
	b.core.Pending = false
	b.ends(pfblockerng.Succeeded)
	if b.updates == told {
		t.Error("nobody hears that it ended")
	}
	b.after(time.Hour, "")
	b.save(8)
	b.after(time.Minute, "token 8, settings")
	// An engine that starts anew has nothing to do again. A boot places the file without its token.
	b.restart()
	b.after(time.Minute, "")
	b.set.Token = ""
	b.after(time.Minute, "token 8, settings")
}

// What is not confirmed is not followed, also when it is taken back: what ran before then has its own token again.
func TestPfbFollowNotBeforeTheConfirmation(t *testing.T) {
	b := newPfbBench(t)
	b.followed()
	b.run.pending = true
	b.save(8)
	b.after(time.Minute, "")
	if err := b.updateNow(t.Context(), false, pfblockerng.DownloadNone); !errors.Is(err, errPfbPending) || b.core.Took() != "" {
		t.Fatalf("%v", err)
	}
	b.run.pending = false
	b.save(7) // rolled back
	b.after(time.Minute, "token 7, settings")
	b.run.pending = true
	b.save(9)
	b.after(time.Minute, "")
	b.run.pending = false
	b.after(time.Minute, "token 9, settings")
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

// An apply that begins while the scripts are compared is not followed before its confirmation, and is no fault.
func TestPfbFollowNotIntoAnApply(t *testing.T) {
	b := newPfbBench(t)
	b.followed()
	apply := func() { b.run.pending = true; b.save(9) }
	b.save(8)
	b.during("ListListScripts", apply)
	b.after(time.Minute, "")
	if b.failing != "" || !b.refusing.IsZero() {
		t.Fatalf("a fault: %s", b.failing)
	}
	b.run.pending = false
	b.during("ListListScripts", apply)
	if err := b.updateNow(t.Context(), false, pfblockerng.DownloadNone); !errors.Is(err, errPfbPending) || b.core.Took() != "" {
		t.Fatalf("a person's: %v", err)
	}
	// One that began and was confirmed meanwhile has other scripts: it is followed at the next look.
	b.run.pending = false
	b.during("ListListScripts", func() { b.save(10) })
	b.after(time.Minute, "")
	b.after(time.Minute, "token 10, settings")
	// One that begins once the token is there has no Update asked for.
	b.during("ListListScripts", func() {})
	live := b.live
	reads := 0
	b.live = func(ctx context.Context) (pfbLive, error) {
		if reads++; reads == 2 {
			b.run.pending = true
		}
		return live(ctx)
	}
	if err := b.updateNow(t.Context(), false, pfblockerng.DownloadNone); !errors.Is(err, errPfbPending) || b.core.Took() != "" {
		t.Fatalf("a person's, with the token: %v", err)
	}
}

// The administrator's scripts are there before the token that has Core run them. While they cannot be, there is no token.
func TestPfbFollowScripts(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.Scripts = []pfblockerng.Script{{ID: "lsc_1", Name: "ip_pre_x.star", Content: "one"}}
	b.core.Refuse["SaveListScript"] = "internal"
	b.after(0, "")
	if b.set.Token != "" {
		t.Fatal("a token without its scripts")
	}
	delete(b.core.Refuse, "SaveListScript")
	b.after(time.Minute, "save ip_pre_x.star, token 7, settings")
	b.after(time.Minute, "")
	b.run.settings.Scripts = nil
	b.save(8)
	b.after(time.Minute, "delete ip_pre_x.star, token 8, settings")
}

// While an Update runs, no script changes under it: the change follows once it ended.
func TestPfbFollowAfterAnUpdate(t *testing.T) {
	b := newPfbBench(t)
	b.starts("scheduled")
	b.after(0, "")
	b.clock, b.core.Running = b.clock.Add(5*time.Second), false
	b.core.Update["finishedAt"], b.core.Update["result"] = b.clock.Unix(), pfblockerng.Succeeded
	b.after(0, "token 7, settings")
}

// A Core that refuses, or does not answer, for half an hour is told of, and tried at each look.
func TestPfbRefused(t *testing.T) {
	for name, set := range map[string]func(b *pfbBench, on bool){
		"the settings": func(b *pfbBench, on bool) {
			b.refuse = map[bool]error{true: errors.New("not written")}[on]
		},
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
			b.followed()
			b.save(8)
			set(b, true)
			for range 30 {
				b.after(time.Minute, "")
				if told, _ := b.told(); told != pfbFine {
					t.Fatalf("told %d at %s", told, b.clock.Format(time.TimeOnly))
				}
				if s, err := b.status(t.Context(), nil); err != nil || !s.Waiting || s.NextUpdate != nil {
					t.Fatalf("waiting %v, promises %v: %v", s.Waiting, s.NextUpdate, err)
				}
			}
			was := b.updates
			b.after(time.Minute, "")
			if told, _ := b.told(); told != pfbRefused || b.updates == was {
				t.Fatal("nobody is told")
			}
			set(b, false)
			b.after(time.Minute, "token 8, settings")
			if told, _ := b.told(); told != pfbFine {
				t.Fatalf("told %d once Core takes it", told)
			}
		})
	}
}

// Nothing is told of a Core that does not run because no list is on.
func TestPfbRefusedNotWhileOff(t *testing.T) {
	b := newPfbBench(t)
	b.followed()
	b.core.Stop()
	b.after(time.Minute, "")
	b.set = pfbFile{}
	b.after(20*time.Minute, "")
	b.save(8)
	b.after(20*time.Minute, "")
	if told, _ := b.told(); told != pfbFine {
		t.Fatalf("told %d", told)
	}
}

// What is told waits for no look at Core, and a request for one no longer than it may.
func TestPfbToldDuringALook(t *testing.T) {
	b := newPfbBench(t)
	if err := b.lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	if told, err := b.told(); told != pfbUnknown || err != nil {
		t.Fatal(told, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := b.status(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("status: %v", err)
	}
	if err := b.updateNow(ctx, false, pfblockerng.DownloadNone); !errors.Is(err, context.Canceled) {
		t.Errorf("update now: %v", err)
	}
}

// An Update that failed is told of until one succeeds, whoever started it. After a start nothing is known before a look
// finds an Update that ended.
func TestPfbToldOfAFailure(t *testing.T) {
	b := newPfbBench(t)
	b.followed()
	told := func(want int32) {
		t.Helper()
		if got, err := b.told(); err != nil || got != want {
			t.Fatalf("told %d, want %d: %v", got, want, err)
		}
	}
	told(pfbFine)
	b.starts("apply")
	b.ends(pfblockerng.Failed)
	told(pfbFailed)
	b.restart()
	told(pfbUnknown)
	b.after(0, "")
	told(pfbFailed)
	b.starts("apply")
	b.after(time.Minute, "")
	told(pfbFailed)
	b.restart()
	b.after(0, "")
	told(pfbUnknown) // Core shows the one that runs
	b.ends(pfblockerng.Succeeded)
	told(pfbFine)
}

// Update now follows a change first, and forces only what it is told to.
func TestPfbUpdateNow(t *testing.T) {
	b := newPfbBench(t)
	now := func(parse bool, download string, want error, asked string) {
		t.Helper()
		if err := b.updateNow(t.Context(), parse, download); !errors.Is(err, want) || b.core.Took() != asked {
			t.Fatalf("%v, want %v and %q", err, want, asked)
		}
	}
	now(false, pfblockerng.DownloadNone, nil, "token 7, settings, manual both none")
	now(false, pfblockerng.DownloadNone, pfblockerng.Conflict, "")
	b.ends(pfblockerng.Failed)
	now(false, pfblockerng.DownloadNone, nil, "manual both none")
	b.ends(pfblockerng.Succeeded)
	now(true, pfblockerng.DownloadAll, nil, "manual both all parse")
	b.ends(pfblockerng.Succeeded)
	if len(b.poke) != 1 {
		t.Error("nobody looks how it ends")
	}
	b.set = pfbFile{}
	now(false, pfblockerng.DownloadNone, errPfbOff, "")
}

// A file that does not read has an Update at once, one for each time, and one that Core refuses is asked for again.
func TestPfbUpdateMendsAFile(t *testing.T) {
	const update = "manual both none"
	b := newPfbBench(t)
	b.followed()
	b.empty = true
	b.core.Refuse["StartUpdate"] = "unavailable"
	b.after(time.Minute, "")
	b.core.Refuse["StartUpdate"] = string(pfblockerng.Conflict) // one started since the look
	b.after(time.Minute, "")
	if b.failing != "" {
		t.Fatalf("a fault: %s", b.failing)
	}
	delete(b.core.Refuse, "StartUpdate")
	b.after(time.Minute, update)
	b.ends(pfblockerng.Succeeded)
	b.after(time.Minute, "") // still, whatever the reason
	b.empty = false
	b.after(time.Minute, "")
	b.empty = true
	b.after(time.Minute, update)
	b.ends(pfblockerng.Succeeded)
	b.empty = false
	b.run.damaged = 12
	b.run.pending = true
	b.after(time.Minute, "")
	b.run.pending = false
	b.save(8)
	b.after(time.Minute, "token 8, settings, "+update)
	b.ends(pfblockerng.Succeeded)
	b.after(time.Minute, "")
	b.run.damaged = 13
	b.after(time.Minute, update)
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

const pfbTimedOut = "Abuse (IPv4), feed a: The server gave no complete answer. It could not be reached, its certificate is not valid, or the connection ended early."

// The failures are read once the engine has started and once for each Update that Core shows, running or not.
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
	b.followed()
	if b.shown() != "" || reads != 1 {
		t.Fatalf("%d reads: %s", reads, b.shown())
	}
	b.core.Failures = fails("curl_incomplete")
	b.after(time.Minute, "")
	if b.shown() != "" {
		t.Fatal("read with no Update in between")
	}
	b.starts("scheduled")
	told := b.updates
	b.ends(pfblockerng.Succeeded)
	if b.shown() != pfbTimedOut || reads != 2 || b.updates == told {
		t.Fatalf("%d reads: %s", reads, b.shown())
	}
	// A failure that an Update left while the next one runs is read too.
	b.core.Failures = append(fails("curl_incomplete"), map[string]any{"resource": "ip-set/feeds", "stage": "apply", "code": "set_not_read", "since": 100})
	b.clock = b.clock.Add(time.Second)
	b.starts("retry")
	b.after(time.Minute, "")
	if !strings.Contains(b.shown(), "all lists use") {
		t.Fatalf("not read while an Update runs: %q", b.shown())
	}
	b.core.Failures = fails("curl_incomplete")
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

// Failures that Core does not tell are read at the next look, and what was read stays until then.
func TestPfbFailuresNotTold(t *testing.T) {
	b := newPfbBench(t)
	b.followed()
	b.core.Failures = fails("curl_incomplete")
	b.starts("scheduled")
	b.ends(pfblockerng.Succeeded)
	b.core.Failures = nil
	b.starts("scheduled")
	b.core.Refuse["GetUpdateFailures"] = "internal"
	b.ends(pfblockerng.Succeeded)
	if b.shown() != pfbTimedOut || !strings.Contains(b.failing, "internal") {
		t.Fatalf("%q, logged %q", b.shown(), b.failing)
	}
	delete(b.core.Refuse, "GetUpdateFailures")
	b.after(time.Minute, "")
	if b.shown() != "" {
		t.Fatal(b.shown())
	}
}

func TestReadPfbFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if f, err := readPfbFile(path); err != nil || f.on {
		t.Fatalf("%+v %v", f, err)
	}
	for content, want := range map[string]pfblockerng.FileState{`{"format":1,"revision":4503599627370496,"projections":{}}`: {Revision: 1 << 52},
		`{"revision":7,"pendingToken":"7"}`: {Revision: 7, Token: "7"}, `{"password":"hunter2`: {}, `{}`: {}} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := readPfbFile(path)
		if ok := want.Revision != 0; f != (pfbFile{ok, want}) || (err == nil) != ok {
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
