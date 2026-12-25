package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const (
	// pfbEvery is how often the engine may ask for an Update by itself: at each quarter hour.
	pfbEvery = 15 * time.Minute
	// pfbLook is how often Core is looked at, and pfbPoll how often while an Update runs.
	pfbLook = time.Minute
	pfbPoll = 5 * time.Second
	// pfbStepLimit bounds one look, and an API request with its wait for one.
	pfbStepLimit = 10 * time.Second
	// pfbRefusals is at how many quarter hours in a row Core has to refuse, or not to answer, to be told of.
	pfbRefusals = 3
)

// pfbWaits are the waits after an Update of the engine's own that did not count, the last one for all that follow: a feed's
// provider shuts out who asks too often.
var pfbWaits = []time.Duration{pfbEvery, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 24 * time.Hour}

// Why there is no Update now, besides pfblockerng.Conflict while one runs.
var (
	errPfbOff     = errors.New("no IP list is on")
	errPfbPending = errors.New("an apply waits for its confirmation")
)

// pfbState is what the engine keeps of Core's Updates, in <stateDir>/pfblockerng-state.json.
type pfbState struct {
	// Applied is the revision of the settings that Core's lists are made from, 0 while that is not known, and Placed the
	// settings file of it.
	Applied uint64 `json:"applied,omitempty"`
	Placed  int64  `json:"placed,omitempty"`
	// Sources are where the feeds' contents came from (pfblockerng.Settings.Sources), "" where that is not known. Reload says
	// that Core did not run the download it was asked for, or that it failed as a whole: the next Update downloads again.
	Sources map[string]string `json:"sources,omitempty"`
	Reload  bool              `json:"reload,omitempty"`
	// Old are the feeds whose source changed and that no download with success is known of since.
	Old map[string]bool `json:"old,omitempty"`
	// Asked is the settings file that was there when the engine asked for the Update that has not ended yet, else 0.
	// Download says that it downloads every feed.
	Asked    int64 `json:"asked,omitempty"`
	Download bool  `json:"download,omitempty"`
	// Last is the last Update that ended, as it was taken into account here.
	Last pfblockerng.UpdateState `json:"last,omitzero"`
	// Fails are the engine's own Updates in a row that did not count, with the settings of the revision Failed. It asks for no
	// other before Retry, in Unix seconds.
	Fails  int    `json:"fails,omitempty"`
	Failed uint64 `json:"failed,omitempty"`
	Retry  int64  `json:"retry,omitempty"`
	// Refused are the quarter hours in a row at which Core did not answer, or refused the scripts or the Update.
	Refused int `json:"refused,omitempty"`
	// Repaired is the last generation that failed on a damaged file for which an Update was asked.
	Repaired int `json:"repaired,omitempty"`
}

// pfbFile is the settings file that Core reads.
type pfbFile struct {
	on       bool // it exists: a list is on
	revision uint64
	placed   int64 // tells this file from one placed before or after it: its time, which is compared with no clock
}

// pfbLive is what the engine knows of the configuration that runs.
type pfbLive struct {
	// pending says that an apply or a rollback has not ended.
	pending bool
	// settings is nil while no list is on.
	settings *pfblockerng.Settings
	// damaged is the last generation, when it failed on a list's file that does not read, else 0.
	damaged int
}

// pfbUpdates has Core's lists follow the confirmed configuration. Core reads its settings at once, but makes its lists in
// an Update: the engine asks for one at the next quarter hour while the last one was made from other settings, at once when
// a list's file is damaged, or when a person asks.
//
// Core does not say which settings an Update read. The engine keeps which settings file was there when it asked: if the same
// one is there when the Update ended, that is the one it read.
type pfbUpdates struct {
	// looking is held by a look and by what an API request does. The state is under it.
	looking chan struct{}
	// unlocking is held from the read of the temporary unlocks to their change.
	unlocking sync.Mutex
	path      string
	core      pfblockerng.Client
	file      func() (pfbFile, error)
	live      func(context.Context) (pfbLive, error)
	// damaged says the loaded filter's lists are empty because a file does not read.
	damaged func() bool
	// updated hears of each Update that ended.
	updated func()
	now     func() time.Time
	poke    chan struct{}

	state pfbState
	// trouble is what there is to tell of the state: the notifications must not wait for a look.
	trouble atomic.Int32
	// failures are what Core's Updates that ended left failed, and failed the same in the lists' names, for the notifications.
	// failuresOf is the Update that GetUpdate answered with when they were last read, and read says that they were read since
	// the engine started: they are read again whenever GetUpdate answers with another Update, running or not.
	failures   []pfblockerng.Failure
	failuresOf pfblockerng.UpdateState
	read       bool
	failed     atomic.Pointer[[]pfblockerng.ListFailure]
	// seen are the sources of the last look.
	seen map[string]string
	// quarter is the quarter hour of the last look; due that one passed and its Update was not asked for yet.
	quarter time.Time
	due     bool
	// repaired says that an Update was asked for the damaged file that damaged tells of.
	repaired bool
	// failing is the last look's error, logged once.
	failing string
}

func newPfbUpdates(stateDir string, store *config.Store) *pfbUpdates {
	u := &pfbUpdates{path: filepath.Join(stateDir, "pfblockerng-state.json"),
		core:    pfblockerng.Client{Socket: systemRoot + pfblockerng.CoreSocket},
		file:    func() (pfbFile, error) { return readPfbFile(systemRoot + pfblockerng.SettingsFile) },
		live:    livePfb(stateDir, store),
		damaged: func() bool { return generation.ListsDamaged(systemRoot) },
		now:     time.Now, poke: make(chan struct{}, 1), looking: make(chan struct{}, 1)}
	u.load()
	return u
}

func readPfbFile(path string) (pfbFile, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return pfbFile{}, nil
	}
	if err != nil {
		return pfbFile{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return pfbFile{}, err
	}
	var doc struct {
		Revision uint64 `json:"revision"`
	}
	if json.NewDecoder(f).Decode(&doc) != nil || doc.Revision == 0 { // its error could quote a secret
		return pfbFile{}, errors.New("pfBlockerNG's settings file does not read")
	}
	return pfbFile{on: true, revision: doc.Revision, placed: info.ModTime().UnixNano()}, nil
}

func livePfb(stateDir string, store *config.Store) func(context.Context) (pfbLive, error) {
	return func(ctx context.Context) (pfbLive, error) {
		p, all, err := generation.List(generation.Dir(stateDir))
		if err != nil {
			return pfbLive{}, err
		}
		live := pfbLive{pending: p.Pending != nil}
		if len(all) > 0 && all[0].ListDamaged() {
			live.damaged = all[0].ID
		}
		for _, g := range all {
			if p.Live == nil || g.ID != *p.Live || g.SavedVersion == "" || g.Standby {
				continue
			}
			v, err := store.Version(ctx, config.Version(g.SavedVersion))
			if err != nil {
				return pfbLive{}, err
			}
			if live.settings, err = pfblockerng.Read(v.Value); err != nil {
				return pfbLive{}, err
			}
		}
		return live, nil
	}
}

func (u *pfbUpdates) nudge() {
	select {
	case u.poke <- struct{}{}:
	default:
	}
}

// run looks at start, at each nudge, and when the last look said.
func (u *pfbUpdates) run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-u.poke:
		case <-timer.C:
		}
		timer.Reset(u.step(ctx))
	}
}

// load reads the state. One that does not read costs an Update.
func (u *pfbUpdates) load() {
	data, err := os.ReadFile(u.path)
	if err == nil {
		err = json.Unmarshal(data, &u.state)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("read the state of pfBlockerNG's Updates; it starts empty", "error", err)
		u.state = pfbState{}
	}
	u.tell()
}

// What there is to tell of the Updates.
const (
	pfbFine int32 = iota
	pfbFailed
	pfbRefused
)

func (u *pfbUpdates) tell() {
	switch {
	case u.state.Refused >= pfbRefusals:
		u.trouble.Store(pfbRefused)
	case u.state.Last.Result == pfblockerng.Failed:
		u.trouble.Store(pfbFailed)
	default:
		u.trouble.Store(pfbFine)
	}
}

// lock waits for a look that runs, no longer than ctx.
func (u *pfbUpdates) lock(ctx context.Context) error {
	select {
	case u.looking <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (u *pfbUpdates) unlock() { <-u.looking }

func (u *pfbUpdates) save() error {
	u.tell()
	data, err := json.Marshal(u.state)
	if err != nil {
		return err
	}
	return writeFileAtomic(u.path, append(data, '\n'), 0o600)
}

// step takes a turn, and logs its error once.
func (u *pfbUpdates) step(ctx context.Context) time.Duration {
	if u.lock(ctx) != nil {
		return pfbLook
	}
	defer u.unlock()
	wait, err := u.turn(ctx)
	switch {
	case err == nil:
		u.failing = ""
	case u.failing != err.Error() && !errors.Is(err, context.Canceled):
		u.failing = err.Error()
		slog.Warn("pfBlockerNG's Updates", "error", err)
	}
	return wait
}

// turn looks at Core once, asks for an Update when one is due, and says when to look again.
func (u *pfbUpdates) turn(ctx context.Context) (time.Duration, error) {
	now := u.now()
	quarter := now.Truncate(pfbEvery)
	passed := !u.quarter.IsZero() && !quarter.Equal(u.quarter)
	u.quarter = quarter
	idle := min(pfbLook, quarter.Add(pfbEvery).Sub(now))

	ctx, cancel := context.WithTimeout(ctx, pfbStepLimit)
	defer cancel()
	look, err := u.look(ctx)
	if errors.Is(err, errPfbOff) {
		u.due = false
		if u.state.Refused != 0 {
			u.state.Refused = 0
			return idle, u.save()
		}
		return idle, nil
	}
	// An apply that waits for its confirmation has the next quarter hour after it.
	passed = passed && !look.live.pending
	u.due = (u.due || passed && !now.Before(u.retry(look.file, now))) && !look.live.pending
	if err == nil {
		if passed && !u.due && u.state.Refused != 0 { // Core answers, and there is nothing to ask
			u.state.Refused = 0
			err = u.save()
			u.updated()
		}
		if u.due && !look.update.Running && u.state.Asked != 0 {
			u.missed(look.file, u.state.Download) // Core knows nothing of the last one: it stopped before it ran
			err = errors.Join(err, u.save())
		}
		switch {
		case look.update.Running:
			return pfbPoll, err
		case look.live.pending || !u.due && !u.damage(look.live):
			return idle, err
		}
		asked := u.ask(ctx, look, false)
		switch {
		case asked == nil || errors.Is(asked, pfblockerng.Conflict):
			return pfbPoll, err
		case errors.Is(asked, errPfbPending): // an apply began since the look
			return idle, err
		}
		err = errors.Join(err, asked)
		if _, refused := errors.AsType[pfblockerng.Refusal](err); refused {
			u.due = false // until the next quarter hour
		}
	}
	if passed && look.live.settings != nil {
		u.state.Refused++
		err = errors.Join(err, u.save())
		u.updated()
	}
	return idle, err
}

// retry is the time before which the engine asks for no Update by itself, zero for none. Other settings start anew. So does
// a time further ahead than any wait: the clock was set back since.
func (u *pfbUpdates) retry(file pfbFile, now time.Time) time.Time {
	at := time.Unix(u.state.Retry, 0)
	if u.state.Fails == 0 || u.state.Failed != file.revision || at.Sub(now) > pfbWaits[len(pfbWaits)-1] {
		return time.Time{}
	}
	return at
}

// pfbSeen is what one look found.
type pfbSeen struct {
	file   pfbFile
	live   pfbLive
	update pfblockerng.UpdateState
}

// look reads the settings and Core's last Update, and takes that into account. What it read before an error is there.
func (u *pfbUpdates) look(ctx context.Context) (seen pfbSeen, err error) {
	if seen.file, err = u.file(); err != nil {
		return seen, err
	}
	if !seen.file.on {
		return seen, errPfbOff
	}
	if seen.live, err = u.live(ctx); err != nil {
		return seen, err
	}
	if seen.live.settings == nil {
		if !seen.live.pending {
			err = errors.New("the settings file is not the configuration's")
		}
		return seen, err
	}
	if seen.update, err = u.core.Update(ctx); err != nil {
		return seen, err
	}
	// Only an Update changes what failed: they are read again for each that GetUpdate answers with, running or not.
	if !u.read || seen.update != u.failuresOf {
		failures, err := u.core.Failures(ctx)
		if err != nil {
			return seen, err
		}
		u.failures, u.failuresOf, u.read = failures, seen.update, true
	}
	// Again, as Core may have read what was placed before it answered.
	if seen.file, err = u.file(); err != nil {
		return seen, err
	}
	if !seen.file.on {
		return seen, errPfbOff
	}
	err = u.account(seen)
	failed := seen.live.settings.Failed(u.failures, u.state.Old)
	if was := u.failed.Swap(&failed); was != nil && !reflect.DeepEqual(*was, failed) {
		u.updated()
	}
	return seen, err
}

// account takes Core's last Update into account, once when it ended.
func (u *pfbUpdates) account(seen pfbSeen) error {
	s, up, sources := &u.state, seen.update, seen.live.settings.Sources()
	before := u.seen
	u.seen = sources
	switch {
	case up.Trigger == "" && !up.Running:
		if s.Applied == 0 && s.Sources == nil && s.Last == up {
			return nil
		}
		// Core has nothing from before: its state was deleted.
		s.Applied, s.Sources, s.Reload, s.Old, s.Asked, s.Last = 0, nil, false, nil, 0, up
		return u.save()
	case up == s.Last:
		if s.Applied != seen.file.revision || s.Placed == seen.file.placed {
			return nil
		}
		s.Placed = seen.file.placed // the same settings again, and no Update in between
		return u.save()
	}
	// It may have read what is there now, or what was there at the last look.
	mixed := s.mix(before)
	if mixed = s.mix(sources) || mixed; up.Running {
		if mixed {
			return u.save()
		}
		return nil
	}
	s.Last = up
	own := s.Asked != 0 && up.Trigger == "manual"
	if up.Result == pfblockerng.Succeeded {
		maps.DeleteFunc(s.Old, func(feed string, _ bool) bool {
			return !slices.ContainsFunc(u.failures, func(f pfblockerng.Failure) bool { return f.Kept() == feed })
		})
	}
	switch {
	case own && up.Result == pfblockerng.Succeeded && s.Asked == seen.file.placed:
		s.Applied, s.Placed, s.Sources = seen.file.revision, seen.file.placed, sources
		if ip := seen.live.settings.IPSettings; len(s.Old) > 0 && !ip.ScheduledUpdates &&
			(ip.MaxFailures == 0 || s.Failed != seen.file.revision || s.Fails < ip.MaxFailures) {
			// Core tries a feed again by its schedule only. Any Update downloads one whose download failed, but one that has its
			// list and is on hold or never updated, until it failed once more after maxFailures failures in a day: the engine
			// asks no more often than that. One that failed after its download is read again from the copy Core kept before, unless
			// the Update downloads. A list that is never updated needs no such Update: any that is asked for gets its feed while it has no list, and
			// none that the engine asks for does once it has one.
			never := map[string]bool{}
			for _, l := range seen.live.settings.IPLists {
				for _, f := range l.Feeds {
					never[l.FeedID(f.Name)] = l.Update.Every == "never"
				}
			}
			u.missed(seen.file, slices.ContainsFunc(u.failures, func(f pfblockerng.Failure) bool {
				return s.Old[f.Kept()] && !f.Downloading() && !never[f.Kept()]
			}))
		} else {
			s.Fails, s.Retry = 0, 0
		}
	case own && up.Result == pfblockerng.Succeeded: // of settings that are gone: no failure of those that are there
		s.Applied = 0
	case own:
		// A download that failed as a whole may not have reached a feed whose source changed: Core keeps no failure of it,
		// and reads its old download again in an Update without one.
		u.missed(seen.file, s.Download)
	case s.Placed != seen.file.placed: // Core's own, perhaps of other settings than those applied
		s.Applied = 0
	}
	s.Asked = 0
	err := u.save()
	u.updated()
	return err
}

// missed takes into account that the engine's own Update did not count, and whether the next one downloads every feed.
func (u *pfbUpdates) missed(file pfbFile, download bool) {
	s := &u.state
	if s.Failed != file.revision {
		s.Fails = 0
	}
	s.Reload = s.Reload || download
	s.Applied, s.Asked, s.Failed, s.Fails = 0, 0, file.revision, s.Fails+1
	s.Retry = u.now().Truncate(pfbEvery).Add(pfbWaits[min(s.Fails, len(pfbWaits))-1]).Unix()
	u.due = false
}

// mix takes into account that a feed's content may come from sources now. It says whether that is new.
func (s *pfbState) mix(sources map[string]string) (changed bool) {
	for id, source := range sources {
		was, ok := s.Sources[id]
		switch {
		case !ok:
			if s.Sources == nil {
				s.Sources = map[string]string{}
			}
			s.Sources[id] = source
		case was != source && was != "":
			s.Sources[id] = ""
		default:
			continue
		}
		changed = true
	}
	return changed
}

// reload says whether a feed's content may be another source's: only an Update that downloads replaces it.
func (u *pfbUpdates) reload(settings *pfblockerng.Settings) bool {
	for id, source := range settings.Sources() {
		if was, ok := u.state.Sources[id]; ok && was != source {
			return true
		}
	}
	return u.state.Reload
}

// damage says whether a list's file does not read and no Update was asked for it yet.
func (u *pfbUpdates) damage(live pfbLive) bool {
	if !u.damaged() {
		u.repaired = false
	} else if !u.repaired {
		return true
	}
	return live.damaged != 0 && live.damaged != u.state.Repaired
}

// ask makes Core's scripts the administrator's, and asks for an Update when Core's lists are not made from the settings as
// they are, or a file is damaged. A download for a changed source is asked for until an Update with it ends with success:
// Core itself downloads a feed that failed again, in an Update of its schedule or in any that is asked for,
// but one that has its list and is on hold or never updated.
// A person who asks with nothing to apply, or after a failure, wants the feeds downloaded.
func (u *pfbUpdates) ask(ctx context.Context, seen pfbSeen, person bool) error {
	s := &u.state
	if err := u.core.SyncScripts(ctx, seen.live.settings.Scripts, func() error {
		s.Applied = 0
		return u.save()
	}); err != nil {
		return err
	}
	applied, refused := s.Applied == seen.file.revision, s.Refused != 0
	if applied && !person && !u.damage(seen.live) {
		u.due, s.Refused = false, 0
		if refused {
			u.updated()
			return u.save()
		}
		return nil
	}
	download := u.reload(seen.live.settings) || person && (applied || s.Fails > 0 || s.Last.Result == pfblockerng.Failed)
	// An apply may have begun since the look.
	if live, err := u.live(ctx); err != nil {
		return err
	} else if live.pending {
		return errPfbPending
	}
	if err := u.core.StartUpdate(ctx, download); err != nil {
		return err
	}
	u.due, u.repaired = false, u.damaged()
	s.Asked, s.Download, s.Refused = seen.file.placed, download, 0
	if download {
		sources := seen.live.settings.Sources()
		for feed, source := range sources {
			if was, ok := s.Sources[feed]; ok && was != source {
				if s.Old == nil {
					s.Old = map[string]bool{}
				}
				s.Old[feed] = true
			}
		}
		s.Sources, s.Reload = sources, false
	}
	if person {
		s.Fails, s.Retry = 0, 0
	}
	if seen.live.damaged != 0 {
		s.Repaired = seen.live.damaged
	}
	if refused {
		u.updated()
	}
	return u.save()
}

// updateNow asks for an Update at once.
func (u *pfbUpdates) updateNow(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, pfbStepLimit)
	defer cancel()
	if err := u.lock(ctx); err != nil {
		return err
	}
	defer u.unlock()
	seen, err := u.look(ctx)
	switch {
	case err != nil:
		return err
	case seen.live.pending:
		return errPfbPending
	case seen.update.Running:
		return pfblockerng.Conflict
	}
	defer u.nudge()
	return u.ask(ctx, seen, true)
}

// lists are the lists and feeds that failed while a list is on, and whether that is known yet. It waits for no look.
func (u *pfbUpdates) lists() (failed []pfblockerng.ListFailure, known bool, err error) {
	file, err := u.file()
	if err != nil || !file.on {
		return nil, err == nil, err
	}
	if p := u.failed.Load(); p != nil {
		return *p, true, nil
	}
	return nil, false, nil
}

// told is what there is to tell of the Updates while a list is on. It waits for no look.
func (u *pfbUpdates) told() (int32, error) {
	file, err := u.file()
	if err != nil || !file.on {
		return pfbFine, err
	}
	return u.trouble.Load(), nil
}
