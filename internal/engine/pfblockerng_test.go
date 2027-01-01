package engine

import (
	"context"
	"encoding/json"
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
	set     pfblockerng.FileState
	run     pfbLive
	empty   bool
	updates int
	// refuse is what writing the token fails with.
	refuse error
}

const pfbTestFeed = "00000000-0000-4000-8000-000000000001"

// newPfbBench runs revision 7, confirmed and not followed yet.
func newPfbBench(t *testing.T) *pfbBench {
	b := &pfbBench{t: t, core: pfbtest.New(t), clock: time.Date(2026, 12, 20, 10, 5, 0, 0, time.UTC)}
	b.run.settings = &pfblockerng.Settings{IPSettings: &pfblockerng.IPSettings{}, IPLists: []pfblockerng.IPList{{ID: "pfl_1", Name: "Abuse", Family: "ipv4", Enabled: true,
		Entries: []pfblockerng.Entry{{Kind: "feed", Ref: pfbTestFeed, Enabled: true}}}},
		IPFeeds: []pfblockerng.Feed{{ID: pfbTestFeed, Name: "a", Family: "ipv4", Kind: "download", Format: "auto", Source: "https://a.example/1"}}}
	b.core.Started = func() { b.core.Update["startedAt"] = b.clock.Unix() }
	b.restart()
	b.save(7)
	return b
}

// restart is an engine that starts anew: it keeps nothing.
func (b *pfbBench) restart() {
	b.pfbUpdates = &pfbUpdates{core: pfblockerng.Client{Socket: b.core.Socket},
		file: func() (pfblockerng.FileState, error) { return b.set, nil },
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
	b.set = pfblockerng.FileState{Revision: revision, Lists: true, IPLists: true}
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

func TestPfbUpdateObserverRetainsSimulatorProof(t *testing.T) {
	previous := systemRoot
	systemRoot = t.TempDir()
	t.Cleanup(func() { systemRoot = previous })
	b := newPfbBench(t)
	b.followed()
	path := systemRoot + pfblockerng.SettingsFile
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"format":1,"revision":7,"pendingToken":"7"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	placed := b.clock.Add(-time.Second)
	if err := os.Chtimes(path, placed, placed); err != nil {
		t.Fatal(err)
	}
	b.starts(pfblockerng.UpdateApply)
	b.ends(pfblockerng.Succeeded)
	b.starts("scheduled")
	b.ends(pfblockerng.Succeeded)
	_, _, inputs, err := readPfbListInputs()
	if err != nil {
		t.Fatal(err)
	}
	state, err := b.pfbUpdates.core.Update(t.Context())
	if err != nil || state.Trigger != "scheduled" || !b.listProof.reusable(inputs, state) {
		t.Fatalf("the observer did not retain the full Update's proof across scheduled work: %+v, %v", state, err)
	}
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
	// An engine that starts anew cannot know what Core was told, and tells it once more. A boot places the file without its
	// token.
	b.restart()
	b.after(time.Minute, "settings")
	b.after(time.Minute, "")
	b.set.Token = ""
	b.after(time.Minute, "token 8, settings")
}

// What is not confirmed is not followed, also when it is taken back: what ran before then has its own token again.
func TestPfbFollowNotBeforeTheConfirmation(t *testing.T) {
	b := newPfbBench(t)
	script := func(content string) { // the generation's own
		settings := *b.run.settings
		settings.Scripts = []pfblockerng.Script{{ID: "lsc_1", Name: "ip_pre_x.star", Content: content}}
		b.run.settings = &settings
	}
	unchanged := func(when string) {
		t.Helper()
		if got := b.core.Scripts["ip_pre_x.star"]; got != "one" {
			t.Fatalf("%s Core has the script %q", when, got)
		}
	}
	script("one")
	b.after(0, "save ip_pre_x.star, token 7, settings")
	b.run.pending = true
	b.save(8)
	script("two")
	b.after(time.Minute, "")
	unchanged("before the confirmation")
	if err := b.updateNow(t.Context(), false, pfblockerng.DownloadNone); !errors.Is(err, errPfbPending) || b.core.Took() != "" {
		t.Fatalf("%v", err)
	}
	unchanged("after a person asked")
	b.run.pending = false
	b.save(7) // rolled back
	script("one")
	b.after(time.Minute, "token 7, settings")
	unchanged("after the rollback")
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

// Core is told of a token until it took it: once more after it refused, and after an engine's start in between. Until then
// the change waits.
func TestPfbFollowToldAgain(t *testing.T) {
	b := newPfbBench(t)
	waits := func(want bool) {
		t.Helper()
		if s, err := b.status(t.Context(), nil); err != nil || s.Waiting != want || s.NextUpdate != nil {
			t.Fatalf("waiting %v, promises %v: %v", s.Waiting, s.NextUpdate, err)
		}
	}
	b.core.Refuse["SettingsChanged"] = "internal"
	b.after(0, "token 7")
	waits(true)
	delete(b.core.Refuse, "SettingsChanged")
	b.after(time.Minute, "settings")
	waits(false)
	b.save(8)
	b.core.Refuse["SettingsChanged"] = "internal"
	b.after(time.Minute, "token 8")
	b.restart()
	delete(b.core.Refuse, "SettingsChanged")
	waits(true)
	b.after(time.Minute, "settings")
	waits(false)
	// The same token again, as after a rollback, is told again: Core has read a file without it in between.
	b.save(8)
	b.core.Refuse["SettingsChanged"] = "internal"
	b.after(time.Minute, "token 8")
	delete(b.core.Refuse, "SettingsChanged")
	b.after(time.Minute, "settings")
	b.after(time.Minute, "")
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

// Scheduled Updates that go on meanwhile do not hide that a change cannot be followed.
func TestPfbRefusedDuringUpdates(t *testing.T) {
	b := newPfbBench(t)
	b.followed()
	b.save(8)
	b.refuse = errors.New("not written")
	for range 6 {
		b.after(5*time.Minute, "")
		b.starts("scheduled")
		b.after(time.Minute, "")
		b.ends(pfblockerng.Succeeded)
	}
	if told, _ := b.told(); told != pfbRefused {
		t.Fatalf("told %d", told)
	}
	b.starts("scheduled")
	b.after(time.Minute, "")
	if told, _ := b.told(); told != pfbRefused {
		t.Fatalf("told %d while one runs", told)
	}
	b.refuse = nil
	b.core.Running = false
	b.core.Update["finishedAt"], b.core.Update["result"] = b.clock.Unix(), pfblockerng.Succeeded
	b.after(0, "token 8, settings")
	if told, _ := b.told(); told != pfbFine {
		t.Fatalf("told %d once it is followed", told)
	}
	// One that only did not answer for a while is no news once an Update runs.
	b.core.Stop()
	b.after(time.Minute, "")
	b.core.Start(t)
	b.starts("scheduled")
	b.after(time.Minute, "")
	if !b.refusing.IsZero() {
		t.Fatal("still refusing")
	}
	// Nor during an apply that waits for its confirmation: there is nothing to follow yet.
	b.core.Stop()
	b.after(time.Minute, "")
	b.core.Start(t)
	b.run.pending = true
	b.save(9)
	b.after(time.Minute, "")
	if !b.refusing.IsZero() {
		t.Fatal("still refusing during an apply")
	}
}

// Nothing is told of a Core that does not run because no list is on.
func TestPfbRefusedNotWhileOff(t *testing.T) {
	b := newPfbBench(t)
	b.followed()
	b.core.Stop()
	b.after(time.Minute, "")
	b.set = pfblockerng.FileState{Revision: 1} // of the DNS service only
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
	b.after(0, "settings")
	told(pfbFailed)
	b.starts("apply")
	b.after(time.Minute, "")
	told(pfbFailed)
	b.restart()
	b.after(0, "")
	told(pfbUnknown) // Core shows the one that runs
	b.core.Running = false
	b.core.Update["finishedAt"], b.core.Update["result"] = b.clock.Unix(), pfblockerng.Succeeded
	b.after(0, "settings")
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
	b.core.Refuse["SettingsChanged"] = "unavailable"
	if err := b.updateNow(t.Context(), false, pfblockerng.DownloadNone); err == nil || strings.Contains(b.core.Took(), "manual") {
		t.Fatalf("an Update of settings that Core did not take: %v", err)
	}
	delete(b.core.Refuse, "SettingsChanged")
	b.save(7)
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
	b.set = pfblockerng.FileState{Revision: 1} // of the DNS service only
	now(false, pfblockerng.DownloadNone, errPfbOff, "")
}

// The first look during an Update tells of what failed before it.
func TestPfbFailuresKnownAtOnce(t *testing.T) {
	b := newPfbBench(t)
	b.followed()
	b.starts("apply")
	b.restart()
	b.updates = 0
	b.after(time.Minute, "")
	if b.updates != 1 {
		t.Fatalf("told %d times of what failed before the Update that runs", b.updates)
	}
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
	return []map[string]any{{"resource": "feed/ipv4:" + pfbTestFeed + "", "stage": "download", "code": code, "message": "hunter2", "since": 100}}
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

const pfbTimedOut = "Feed a (IPv4): The server gave no complete answer. It could not be reached, its certificate is not valid, or the connection ended early."

// The failures are read at each look: Updates leave them, and country data gets old between two.
func TestPfbFailures(t *testing.T) {
	b := newPfbBench(t)
	if s := b.shown(); s != "unknown" {
		t.Fatalf("before a look: %s", s)
	}
	b.followed()
	if b.shown() != "" {
		t.Fatal(b.shown())
	}
	told := b.updates
	b.core.Failures = []map[string]any{{"resource": "extra/geoip", "stage": "download", "code": "country_data_old", "since": 100}}
	b.after(time.Minute, "")
	if !strings.Contains(b.shown(), "since 1970-01-01") || b.updates == told {
		t.Fatalf("old country data with no Update in between: %q", b.shown())
	}
	told = b.updates
	b.after(time.Minute, "")
	if b.updates != told {
		t.Fatal("nothing changed")
	}
	b.core.Failures = fails("curl_incomplete")
	b.starts("scheduled")
	told = b.updates
	b.ends(pfblockerng.Succeeded)
	if b.shown() != pfbTimedOut || b.updates == told {
		t.Fatal(b.shown())
	}
	// A failure that an Update left while the next one runs is read too.
	b.core.Failures = append(fails("curl_incomplete"), map[string]any{"resource": "ip-set/feeds", "stage": "apply", "code": "set_not_read", "since": 100})
	b.clock = b.clock.Add(time.Second)
	b.starts("retry")
	b.after(time.Minute, "")
	if !strings.Contains(b.shown(), "all groups use") {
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
	b.set = pfblockerng.FileState{}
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

// A box whose Core only answers DNS has a file and no list on.
func TestReadPfbFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if f, err := readPfbFile(path); err != nil || f.Lists {
		t.Fatalf("%+v %v", f, err)
	}
	for content, want := range map[string]pfblockerng.FileState{`{"format":1,"revision":4503599627370496,"projections":{}}`: {Revision: 1 << 52},
		`{"revision":7,"pendingToken":"7"}`: {Revision: 7, Token: "7"}, `{"password":"hunter2`: {}, `{}`: {}} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := readPfbFile(path)
		if f != want || (err == nil) != (want.Revision != 0) {
			t.Errorf("%s: %+v %v", content, f, err)
		}
	}
	lists, err := pfblockerng.Read(json.RawMessage(`{"pfblockerng":{"ipLists":[{"id":"ipl_1","name":"Deny","enabled":true,"family":"ipv4","action":"deny","inbound":{}}]}}`))
	if err != nil || lists == nil {
		t.Fatal(lists, err)
	}
	for settings, on := range map[*pfblockerng.Settings]bool{lists: true, pfblockerng.ForDNS(): false} {
		content, _ := settings.File(nil, pfblockerng.DNSRecursive)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if f, err := readPfbFile(path); err != nil || f.Lists != on {
			t.Errorf("%+v %v, a list is on: %v", f, err, on)
		}
	}
}

// It looks at its start and at each nudge, until the engine stops.
func TestPfbUpdatesRun(t *testing.T) {
	b := newPfbBench(t)
	looks := make(chan struct{})
	b.file = func() (pfblockerng.FileState, error) { looks <- struct{}{}; return pfblockerng.FileState{}, nil }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); b.pfbUpdates.run(ctx) }()
	<-looks
	b.nudge()
	<-looks
	cancel()
	<-done
}
