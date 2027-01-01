package engine

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const (
	// pfbLook is how often Core is looked at, and pfbPoll how often while an Update runs.
	pfbLook = time.Minute
	pfbPoll = 5 * time.Second
	// pfbStepLimit bounds one look, and an API request with its wait for one.
	pfbStepLimit = 10 * time.Second
	// pfbQuarter is how often Core starts an Update by itself: at each quarter hour.
	pfbQuarter = 15 * time.Minute
	// pfbRefusing is how long Core has to refuse, or not to answer, to be told of.
	pfbRefusing = 30 * time.Minute
)

// Why there is no Update now, besides pfblockerng.Conflict while one runs.
var (
	errPfbOff     = errors.New("no group, and no DNS setting that blocks by itself, is on")
	errPfbPending = errors.New("an apply waits for its confirmation")
)

// pfbLive is what the engine knows of the configuration that runs.
type pfbLive struct {
	// pending says that an apply or a rollback has not ended.
	pending bool
	// id is the generation that runs, and settings its own, nil while no list, no CrowdSec and no DNS setting that blocks by itself is on.
	id       int
	settings *pfblockerng.Settings
	// damaged is the last generation, when it failed on a list's file that does not read, else 0.
	damaged int
}

// pfbUpdates has Core's lists follow the confirmed configuration. Core puts its settings file into effect in an Update of
// its own once the file has a token (pfblockerng.WithToken): the engine sends Core the list scripts, and has the token
// written. It asks for an Update itself only when a list's file is damaged, or when a person asks.
type pfbUpdates struct {
	// looking is held by a look and by what an API request does. What is not atomic is under it.
	looking chan struct{}
	// unlocking is held from the read of the temporary unlocks to their change.
	unlocking sync.Mutex
	core      pfblockerng.Client
	file      func() (pfblockerng.FileState, error)
	live      func(context.Context) (pfbLive, error)
	// follow writes the token into the settings file of a generation that runs and is confirmed (Realizer.FollowLists).
	follow func(ctx context.Context, id int) error
	// damaged says the loaded filter's lists are empty because a file does not read.
	damaged func() bool
	// updated hears of each Update that ended, and of a change of what there is to tell.
	updated func()
	now     func() time.Time
	poke    chan struct{}

	// ended is the last Update that had ended when Core was last asked, nil while that is not known. failed is what failed, in
	// the lists' names, for the notifications.
	ended  *pfblockerng.UpdateState
	failed atomic.Pointer[[]pfblockerng.ListFailure]
	// trouble is what there is to tell of the Updates: the notifications must not wait for a look.
	trouble atomic.Int32
	// settled is the token that Core was last told of, "" while that is not known: the change it stands for waits until then.
	// settledToken mirrors settled for lock-free reads by the traffic simulator.
	settled      string
	settledToken atomic.Value
	listProof    pfbListProof
	// refusing is since when Core refuses, or does not answer, zero while it does.
	refusing time.Time
	// repaired says that an Update was asked for the damaged file that damaged tells of, and mended is the last generation
	// that failed on one for which it was.
	repaired bool
	mended   int
	// failing is the last look's error, logged once.
	failing string
	// An open page repeats these reads, any number of them at once. Their errors are logged once too.
	noStatus, noSchedule, noUnlocks, noCrowdSec, noSPOA lastError
}

// lastError is how a read that is repeated failed last, so that the same error is not logged each time.
type lastError struct{ text atomic.Value }

// news says whether err is an error and not the one before. That the page was closed meanwhile is none.
func (e *lastError) news(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	text := ""
	if err != nil {
		text = err.Error()
	}
	return e.text.Swap(text) != text && err != nil
}

func newPfbUpdates(stateDir string, store *config.Store, follow func(ctx context.Context, id int) error) *pfbUpdates {
	return &pfbUpdates{core: pfblockerng.Client{Socket: systemRoot + pfblockerng.CoreSocket},
		file:    func() (pfblockerng.FileState, error) { return readPfbFile(systemRoot + pfblockerng.SettingsFile) },
		live:    livePfb(stateDir, store),
		follow:  follow,
		damaged: func() bool { return generation.ListsDamaged(systemRoot) },
		now:     time.Now, poke: make(chan struct{}, 1), looking: make(chan struct{}, 1)}
}

// readPfbFile is the state of the settings file at path, the zero one without a file.
func readPfbFile(path string) (pfblockerng.FileState, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return pfblockerng.FileState{}, nil
	}
	if err != nil {
		return pfblockerng.FileState{}, err
	}
	return pfblockerng.ReadFile(content)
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
			live.id = g.ID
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

// What there is to tell of the Updates.
const (
	pfbUnknown int32 = iota // since the engine started
	pfbFine
	pfbFailed
	pfbRefused
)

func (u *pfbUpdates) tell() {
	now := pfbFine
	switch {
	case !u.refusing.IsZero() && u.now().Sub(u.refusing) >= pfbRefusing:
		now = pfbRefused
	case u.ended == nil:
		now = pfbUnknown
	case u.ended.Result == pfblockerng.Failed:
		now = pfbFailed
	}
	if u.trouble.Swap(now) != now {
		u.updated()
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

// turn looks at Core once, has it follow a confirmed change, and says when to look again.
func (u *pfbUpdates) turn(ctx context.Context) (time.Duration, error) {
	defer u.tell()
	ctx, cancel := context.WithTimeout(ctx, pfbStepLimit)
	defer cancel()
	seen, err := u.look(ctx)
	if errors.Is(err, errPfbOff) {
		u.refusing = time.Time{}
		return pfbLook, nil
	}
	if err == nil && seen.update.Running {
		if seen.live.pending || u.follows(seen.file) {
			u.refusing = time.Time{}
		}
		return pfbPoll, nil
	}
	wait := pfbLook
	if err == nil && !seen.live.pending {
		if u.damage(seen.live) {
			if err = u.ask(ctx, seen, false, pfblockerng.DownloadNone); err == nil {
				wait = pfbPoll
			}
		} else {
			err = u.settle(ctx, seen)
		}
		// An apply or an Update began since the look.
		if errors.Is(err, errPfbPending) || errors.Is(err, pfblockerng.Conflict) {
			err = nil
		}
	}
	switch {
	case err == nil:
		u.refusing = time.Time{}
	case seen.live.settings != nil && u.refusing.IsZero():
		u.refusing = u.now()
	}
	return wait, err
}

// pfbSeen is what one look found.
type pfbSeen struct {
	file   pfblockerng.FileState
	live   pfbLive
	update pfblockerng.UpdateState
}

// look reads the settings, Core's last Update and what the Updates left failed. What it read before an error is there.
func (u *pfbUpdates) look(ctx context.Context) (seen pfbSeen, err error) {
	if seen.file, err = u.file(); err != nil {
		return seen, err
	}
	if !seen.file.Lists {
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
	// They are read after the Update, which leaves them before it ends.
	failures, err := u.core.Failures(ctx)
	if err != nil {
		return seen, err
	}
	changed := !seen.update.Running && (u.ended == nil || seen.update != *u.ended)
	if changed {
		u.ended = &seen.update
	}
	if !seen.live.pending && u.follows(seen.file) {
		u.rememberListProof(seen.file.Token, seen.update)
	}
	failed := seen.live.settings.Failed(failures)
	if was := u.failed.Swap(&failed); changed || was == nil || !reflect.DeepEqual(*was, failed) {
		u.updated()
	}
	u.tell()
	return seen, nil
}

// rememberListProof records a full rebuild before a scheduled Update replaces its status, even when nobody simulates traffic.
func (u *pfbUpdates) rememberListProof(token string, update pfblockerng.UpdateState) {
	if !rebuiltBothLists(update) {
		return
	}
	if applied := u.listProof.applied.Load(); applied != nil && applied.started == update.Started && applied.inputs.token == token {
		return
	}
	_, _, inputs, err := readPfbListInputs()
	if err == nil && inputs.token == token {
		u.listProof.reusable(inputs, update)
	}
}

// damage says whether a list's file does not read and no Update was asked for it yet.
func (u *pfbUpdates) damage(live pfbLive) bool {
	if !u.damaged() {
		u.repaired = false
	} else if !u.repaired {
		return true
	}
	return live.damaged != 0 && live.damaged != u.mended
}

// follows says whether Core was told of the file's token.
func (u *pfbUpdates) follows(file pfblockerng.FileState) bool {
	return file.Token != "" && file.Token == u.settled
}

// settle has Core follow the confirmed settings. The scripts go first: the token has Core start an Update that may run them.
// What fails here is tried again at the next look.
func (u *pfbUpdates) settle(ctx context.Context, seen pfbSeen) error {
	if u.follows(seen.file) {
		return nil
	}
	token := seen.file.Token
	if token == "" {
		if err := u.core.SyncScripts(ctx, seen.live.settings.Scripts); err != nil {
			return err
		}
		u.settled = "" // the token may be one that Core was told of before, as after a rollback
		u.settledToken.Store("")
		if err := u.follow(ctx, seen.live.id); err != nil {
			return err
		}
		// It is not written once an apply has begun since the look.
		file, err := u.file()
		if err != nil {
			return err
		}
		if token = file.Token; token == "" {
			return errPfbPending
		}
	}
	if _, err := u.core.SettingsChanged(ctx); err != nil {
		return err
	}
	u.settled = token
	u.settledToken.Store(token)
	return nil
}

// waiting says whether the settings file has IP lists whose token Core has not yet been told of.
// It does not wait for a look.
func (u *pfbUpdates) waiting() bool {
	file, err := u.file()
	if err != nil {
		return true
	}
	if !file.Lists {
		return false
	}
	settled, _ := u.settledToken.Load().(string)
	return file.Token == "" || file.Token != settled
}

// ask asks for an Update, of confirmed settings only.
func (u *pfbUpdates) ask(ctx context.Context, seen pfbSeen, parse bool, download string) error {
	if err := u.settle(ctx, seen); err != nil {
		return err
	}
	if live, err := u.live(ctx); err != nil {
		return err
	} else if live.pending {
		return errPfbPending
	}
	if err := u.core.StartUpdate(ctx, parse, download); err != nil {
		return err
	}
	u.repaired, u.mended = u.damaged(), seen.live.damaged
	return nil
}

// updateNow asks for an Update at once.
func (u *pfbUpdates) updateNow(ctx context.Context, parse bool, download string) error {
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
	return u.ask(ctx, seen, parse, download)
}

// lists are the lists and feeds that failed while a list is on, and whether that is known yet. It waits for no look.
func (u *pfbUpdates) lists() (failed []pfblockerng.ListFailure, known bool, err error) {
	file, err := u.file()
	if err != nil || !file.Lists {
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
	if err != nil || !file.Lists {
		return pfbFine, err
	}
	return u.trouble.Load(), nil
}
