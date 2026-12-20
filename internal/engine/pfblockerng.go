package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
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
	// pfbStepLimit bounds one look: an API request may wait for it.
	pfbStepLimit = 10 * time.Second
)

// Why there is no Update now, besides pfblockerng.Conflict while one runs.
var (
	errPfbOff     = errors.New("no IP list is on")
	errPfbPending = errors.New("an apply waits for its confirmation")
)

// pfbState is what the engine keeps of Core's Updates, in <stateDir>/pfblockerng-state.json.
type pfbState struct {
	// Applied is the revision of the settings that Core's lists are made from, 0 while that is not known.
	Applied uint64 `json:"applied,omitempty"`
	// Sources are where the feeds' contents came from in that Update (pfblockerng.Settings.Sources), and Reload says that
	// some may have come from elsewhere since.
	Sources map[string]string `json:"sources,omitempty"`
	Reload  bool              `json:"reload,omitempty"`
	// Last is the last Update that ended, as it was taken into account here.
	Last pfblockerng.UpdateState `json:"last,omitzero"`
	// Since is when Core's copies of the scripts last changed: no Update that started before has used them.
	Since int64 `json:"since,omitempty"`
	// Repaired is the last generation that failed on a damaged file for which an Update was asked.
	Repaired int `json:"repaired,omitempty"`
}

// pfbFile is the settings file that Core reads.
type pfbFile struct {
	on       bool // it exists: a list is on
	revision uint64
	placed   int64 // Unix seconds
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
// Core does not say which settings an Update read. Their file does: one that was placed before the Update started is the
// one that it read.
//
// shortcut: times are the wall clock's, so a clock set back may cost an Update more; compare Core's own revision once its
// API gives the one an Update read.
type pfbUpdates struct {
	mu   sync.Mutex
	path string
	core pfblockerng.Client
	file func() (pfbFile, error)
	live func(context.Context) (pfbLive, error)
	// damaged says the loaded filter's lists are empty because a file does not read.
	damaged func() bool
	// updated hears of each Update that ended.
	updated func()
	now     func() time.Time
	poke    chan struct{}

	state  pfbState
	loaded bool
	// quarter is the quarter hour of the last look; due that one passed and its Update was not asked for yet.
	quarter time.Time
	due     bool
	// repaired says that an Update was asked for the damaged file that damaged tells of.
	repaired bool
	// failing is the last look's error, logged once.
	failing string
}

func newPfbUpdates(stateDir string, store *config.Store) *pfbUpdates {
	return &pfbUpdates{path: filepath.Join(stateDir, "pfblockerng-state.json"),
		core:    pfblockerng.Client{Socket: systemRoot + pfblockerng.CoreSocket},
		file:    func() (pfbFile, error) { return readPfbFile(systemRoot + pfblockerng.SettingsFile) },
		live:    livePfb(stateDir, store),
		damaged: func() bool { return generation.ListsDamaged(systemRoot) },
		updated: func() {}, now: time.Now, poke: make(chan struct{}, 1)}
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
	return pfbFile{on: true, revision: doc.Revision, placed: info.ModTime().Unix()}, nil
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
	if u.loaded {
		return
	}
	u.loaded = true
	data, err := os.ReadFile(u.path)
	if err == nil {
		err = json.Unmarshal(data, &u.state)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("read the state of pfBlockerNG's Updates; it starts empty", "error", err)
		u.state = pfbState{}
	}
}

func (u *pfbUpdates) save() error {
	data, err := json.Marshal(u.state)
	if err != nil {
		return err
	}
	return writeFileAtomic(u.path, append(data, '\n'), 0o600)
}

// step looks at Core once, asks for an Update when one is due, and says when to look again.
func (u *pfbUpdates) step(ctx context.Context) time.Duration {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	quarter := now.Truncate(pfbEvery)
	passed := !u.quarter.IsZero() && !quarter.Equal(u.quarter)
	u.quarter = quarter
	idle := min(pfbLook, quarter.Add(pfbEvery).Sub(now))

	ctx, cancel := context.WithTimeout(ctx, pfbStepLimit)
	defer cancel()
	look, err := u.look(ctx)
	if errors.Is(err, errPfbOff) {
		u.due, u.failing = false, ""
		return idle
	}
	// An apply that waits for its confirmation has the next quarter hour after it.
	u.due = (u.due || passed) && !look.live.pending
	if err == nil {
		switch {
		case look.update.Running:
			return pfbPoll
		case look.live.pending || !u.due && !u.damage(look.live):
			u.failing = ""
			return idle
		}
		if err = u.ask(ctx, look, false); err == nil || errors.Is(err, pfblockerng.Conflict) {
			u.failing = ""
			return pfbPoll
		}
	}
	if u.failing != err.Error() && !errors.Is(err, context.Canceled) {
		u.failing = err.Error()
		slog.Warn("pfBlockerNG's Updates", "error", err)
	}
	return idle
}

// pfbSeen is what one look found.
type pfbSeen struct {
	file   pfbFile
	live   pfbLive
	update pfblockerng.UpdateState
}

// look reads the settings and Core's last Update, and takes that into account. What it read before an error is there.
func (u *pfbUpdates) look(ctx context.Context) (seen pfbSeen, err error) {
	u.load()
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
	return seen, u.account(seen)
}

// account takes Core's last Update into account, once when it ended.
func (u *pfbUpdates) account(seen pfbSeen) error {
	s, up := &u.state, seen.update
	switch {
	case up.Trigger == "" && !up.Running:
		if s.Applied == 0 && s.Sources == nil && s.Last == up {
			return nil
		}
		// Core has nothing from before: its state was deleted.
		s.Applied, s.Sources, s.Reload, s.Last = 0, nil, false, up
		return u.save()
	case up.Running || up == s.Last:
		return nil
	}
	s.Last = up
	read := seen.file.placed < up.Started // the settings that are there now
	reload := u.reload(seen.live.settings)
	switch good := up.Result == pfblockerng.Succeeded && read && s.Since <= up.Started; {
	case good && up.Trigger == "manual" && (!reload || up.Force == "download" || up.Force == "both"):
		s.Applied, s.Sources, s.Reload = seen.file.revision, seen.live.settings.Sources(), false
	case good && s.Applied == seen.file.revision: // Core's own Update, of the same settings
	default:
		s.Applied, s.Reload = 0, reload || !read
	}
	err := u.save()
	u.updated()
	return err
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
// they are, or a file is damaged. A person who asks with nothing to apply wants the feeds downloaded.
func (u *pfbUpdates) ask(ctx context.Context, seen pfbSeen, person bool) error {
	now := u.now().Unix()
	if err := u.core.SyncScripts(ctx, seen.live.settings.Scripts, func() error {
		u.state.Applied, u.state.Since = 0, now+1
		return u.save()
	}); err != nil {
		return err
	}
	applied := u.state.Applied == seen.file.revision
	if applied && !person && !u.damage(seen.live) {
		u.due = false
		return nil
	}
	if err := u.core.StartUpdate(ctx, u.reload(seen.live.settings) || person && applied); err != nil {
		return err
	}
	u.due = false
	u.repaired = u.damaged()
	since, repaired := u.state.Since, u.state.Repaired
	u.state.Since = min(u.state.Since, now) // this one starts after the scripts changed, if in the same second
	if seen.live.damaged != 0 {
		u.state.Repaired = seen.live.damaged
	}
	if u.state.Since == since && u.state.Repaired == repaired {
		return nil
	}
	return u.save()
}

// updateNow asks for an Update at once.
func (u *pfbUpdates) updateNow(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, pfbStepLimit)
	defer cancel()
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

// failed says whether pfBlockerNG is on and its last Update failed as a whole.
func (u *pfbUpdates) failed() (bool, error) {
	file, err := u.file()
	if err != nil {
		return false, err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.load()
	return file.on && u.state.Last.Result == pfblockerng.Failed, nil
}
