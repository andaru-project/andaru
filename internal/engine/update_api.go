package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/reset"
	"github.com/andaru-project/andaru/internal/update"
)

// Message keys of the software update API.
const (
	updateApplyPending        msg.Key = "api.update.applyPending"
	updateFailed              msg.Key = "api.update.failed"
	updateInProgress          msg.Key = "api.update.inProgress"
	updateOperationInProgress msg.Key = "api.update.operationInProgress"
	updateStatusUnavailable   msg.Key = "api.update.statusUnavailable"
	updateStatusUnreadable    msg.Key = "api.update.statusUnreadable"
	updateSystemBusy          msg.Key = "api.update.systemBusy"
)

const (
	updateAPIPrefix = "/api/v1/system/update"
	rebootCooldown  = 60 * time.Second
)

// updateRunner asks PID 1 to execute privileged bootc/reboot verbs on behalf of the unprivileged engine.
type updateRunner interface {
	RunVerb(ctx context.Context, verb string) error
}

type systemdUpdateRunner struct {
	stateDir string
	exec     func(ctx context.Context, name string, args ...string) error
}

func newSystemdUpdateRunner(stateDir string) updateRunner {
	return systemdUpdateRunner{stateDir: stateDir, exec: runUpdateCommand}
}

// runUpdateCommand runs systemd-run --wait, which exits with the verb's status: one naming a refusal is that error,
// which the engine answers with 409.
func runUpdateCommand(ctx context.Context, name string, args ...string) error {
	err := runHelper(ctx, name, args...)
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		if refused := update.ExitError(exit.ExitCode()); refused != nil {
			return fmt.Errorf("%w: %w", refused, err)
		}
	}
	return err
}

// RunVerb starts a transient systemd unit named andaru-update-run-<suffix> so it never clashes
// with the packaged andaru-update-check.service while still matching andaru-update-*.service.
func (s systemdUpdateRunner) RunVerb(ctx context.Context, verb string) error {
	runtimeLimit := "RuntimeMaxSec=300"
	if verb == "update-stage" {
		runtimeLimit = "RuntimeMaxSec=900"
	}
	suffix := strings.TrimPrefix(verb, "update-")
	args := []string{
		"--quiet", "--collect", "--wait",
		"--unit=andaru-update-run-" + suffix, "-p", runtimeLimit,
		andaruBinary, "realize", "--state-dir", s.stateDir, verb,
	}
	return s.exec(ctx, "/usr/bin/systemd-run", args...)
}

type updateAPI struct {
	stateDir  string
	updateDir string
	runner    updateRunner
	checkIdle func(stateDir string) error
	now       func() time.Time
	boot      string

	mu             sync.Mutex
	busyOp         string
	stageStartedAt time.Time
	lastProgress   *update.Progress
	rebootingUntil time.Time
	lastErr        *msg.Error
	lastErrAt      time.Time
}

func newUpdateAPI(stateDir, updateDir string, runner updateRunner) http.Handler {
	if runner == nil {
		runner = newSystemdUpdateRunner(stateDir)
	}
	return &updateAPI{
		stateDir:  stateDir,
		updateDir: updateDir,
		runner:    runner,
		checkIdle: reset.CheckPendingApply,
		now:       time.Now,
		boot:      update.BootID(),
	}
}

func (u *updateAPI) clock() time.Time {
	if u.now != nil {
		return u.now()
	}
	return time.Now()
}

func (u *updateAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case updateAPIPrefix:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
			return
		}
		u.handleStatus(w, r)
	case updateAPIPrefix + "/check":
		u.handleSyncAction(w, r, update.StateChecking, "update-check", false)
	case updateAPIPrefix + "/stage":
		u.handleStage(w, r)
	case updateAPIPrefix + "/rollback":
		u.handleSyncAction(w, r, update.StateRollingBack, "update-rollback", true)
	case updateAPIPrefix + "/reboot":
		u.handleReboot(w, r)
	default:
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
	}
}

func reconcileBootedStatus(st update.Status) update.Status {
	// Right after rebooting into a staged image or queued rollback (before the post-boot check
	// timer runs), status.json may still report the new buildVersion as pending reboot.
	// Guard on Booted.Version != buildVersion so a same-version rebuild/re-tag isn't falsely
	// reconciled before reboot.
	if !st.RebootNeeded || buildVersion == "" {
		return st
	}
	if st.Booted != nil && st.Booted.Version == buildVersion {
		return st
	}
	if st.Staged != nil && st.Staged.Version == buildVersion {
		prev := st.Booted
		st.Booted = st.Staged
		st.Rollback = prev
		st.Staged = nil
		st.Available = nil
		st.Download = nil
		st.RollbackQueued = false
		st.RebootNeeded = false
		st.State = update.StateUpToDate
		st.Error = nil
		return st
	}
	if st.RollbackQueued && st.Rollback != nil && st.Rollback.Version == buildVersion {
		prev := st.Booted
		st.Booted = st.Rollback
		st.Rollback = prev
		st.Staged = nil
		st.Download = nil
		st.RollbackQueued = false
		st.RebootNeeded = false
		st.State = update.StateUpToDate
		st.Error = nil
		if a := st.Available; a != nil && a.Digest != "" && a.Digest == st.Booted.Digest { // offered while the older one ran
			st.Available = nil
		}
		if st.Available != nil {
			st.State = update.StateAvailable
		}
	}
	return st
}

// shown is st as it is after what happened since bootc said it: a restart into another image, or a return from it.
func (u *updateAPI) shown(ctx context.Context, st update.Status) update.Status {
	st = reconcileBootedStatus(st)
	r, err := update.ReadRecord(u.updateDir)
	if err == nil {
		st, err = st.WithFailed(r, u.boot)
	}
	if err != nil {
		slog.WarnContext(ctx, "the last update that did not pass is not known", "error", err)
	}
	st.Boot = ""
	return st
}

func (u *updateAPI) expireRebootLocked(now time.Time) {
	if u.busyOp == "rebooting" && !u.rebootingUntil.IsZero() && !now.Before(u.rebootingUntil) {
		u.busyOp = ""
		u.rebootingUntil = time.Time{}
	}
}

func (u *updateAPI) handleStatus(w http.ResponseWriter, r *http.Request) {
	st, err := update.ReadStatus(u.updateDir)
	if err != nil {
		slog.ErrorContext(r.Context(), "update status unavailable", "error", err)
		writeMessage(w, r, http.StatusServiceUnavailable, "UPDATE_UNAVAILABLE", msg.New(updateStatusUnavailable))
		return
	}
	st = u.shown(r.Context(), st)
	now := u.clock()
	u.mu.Lock()
	u.expireRebootLocked(now)
	busy := u.busyOp
	stageStartedAt := u.stageStartedAt
	lastProgress := u.lastProgress
	lastErr := u.lastErr
	lastErrAt := u.lastErrAt
	if lastErr != nil && st.Error == nil && st.CheckedAt != nil && st.CheckedAt.After(lastErrAt) {
		u.lastErr = nil
		u.lastErrAt = time.Time{}
		lastErr = nil
	}
	u.mu.Unlock()
	if busy != "" && busy != "rebooting" {
		st.State = busy
		st.Error = nil
		if busy == update.StateStaging {
			st.Progress = u.currentStageProgress(st, stageStartedAt, lastProgress)
		}
	} else if lastErr != nil && st.Error == nil {
		st.State = update.StateError
		st.Error = lastErr
	}
	writeJSON(w, r, http.StatusOK, st)
}

func (u *updateAPI) currentStageProgress(st update.Status, stageStartedAt time.Time, lastProgress *update.Progress) *update.Progress {
	// Ignore any stale progress.json from an older crashed run predating this stage attempt.
	if prog, err := update.ReadProgress(u.updateDir); err == nil && prog != nil && !prog.StartedAt.Before(stageStartedAt.Add(-2*time.Second)) {
		copyProg := *prog
		u.mu.Lock()
		if u.busyOp == update.StateStaging && u.stageStartedAt.Equal(stageStartedAt) && (u.lastProgress == nil || !copyProg.UpdatedAt.Before(u.lastProgress.UpdatedAt)) {
			u.lastProgress = &copyProg
		}
		u.mu.Unlock()
		return prog
	}
	// If the worker already cleaned up progress.json right before exiting, keep the last observed progress
	// rather than flashing backwards to "starting".
	if lastProgress != nil {
		copyProg := *lastProgress
		return &copyProg
	}
	if st.Staged != nil || st.RebootNeeded {
		return nil
	}
	p := update.StartingProgress(stageStartedAt)
	return &p
}

func (u *updateAPI) beginOp(w http.ResponseWriter, r *http.Request, opState string, requireIdle bool) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
		return false
	}
	if requireIdle && u.checkIdle != nil {
		if err := u.checkIdle(u.stateDir); err != nil {
			writeMessage(w, r, http.StatusConflict, "SYSTEM_BUSY", msg.New(updateApplyPending))
			return false
		}
	}
	now := u.clock()
	u.mu.Lock()
	u.expireRebootLocked(now)
	if u.busyOp != "" {
		current := u.busyOp
		u.mu.Unlock()
		writeMessage(w, r, http.StatusConflict, "UPDATE_IN_PROGRESS", msg.New(updateOperationInProgress).With(map[string]any{"operation": current}))
		return false
	}
	// An operation started outside the engine, such as the box's own timed check, is not in busyOp. The other verbs
	// report its lock themselves; staging answers before its verb runs, so one that starts in between still fails it
	// after the 202.
	if opState == update.StateStaging && update.Running(u.updateDir) {
		u.mu.Unlock()
		writeRunnerError(w, r, update.ErrLocked)
		return false
	}
	u.busyOp = opState
	if opState == update.StateStaging {
		u.stageStartedAt = now.UTC()
		u.lastProgress = nil
	}
	u.lastErr = nil
	u.lastErrAt = time.Time{}
	u.mu.Unlock()
	return true
}

// runnerError is the answer to a failed update verb: 409 for a refusal, else 502 with err's text as the detail.
func runnerError(err error) (int, string, *msg.Error) {
	switch {
	case errors.Is(err, update.ErrTrial):
		return http.StatusConflict, "UPDATE_TRIAL", update.ErrTrial
	case errors.Is(err, update.ErrLocked):
		return http.StatusConflict, "UPDATE_IN_PROGRESS", msg.New(updateInProgress)
	case errors.Is(err, update.ErrBusy):
		return http.StatusConflict, "SYSTEM_BUSY", msg.New(updateSystemBusy)
	}
	return http.StatusBadGateway, "UPDATE_FAILED", msg.Wrap(updateFailed, err)
}

func writeRunnerError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, m := runnerError(err)
	writeMessage(w, r, status, code, m)
}

func (u *updateAPI) handleSyncAction(w http.ResponseWriter, r *http.Request, opState, verb string, requireIdle bool) {
	if !u.beginOp(w, r, opState, requireIdle) {
		return
	}
	defer func() {
		u.mu.Lock()
		u.busyOp = ""
		u.mu.Unlock()
	}()

	if err := u.runner.RunVerb(r.Context(), verb); err != nil {
		slog.WarnContext(r.Context(), "software update verb failed", "verb", verb, "error", err)
		writeRunnerError(w, r, err)
		return
	}
	st, err := update.ReadStatus(u.updateDir)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "UPDATE_UNAVAILABLE", msg.New(updateStatusUnreadable))
		return
	}
	st = u.shown(r.Context(), st)
	st.Failed = nil // what the check found is for who may read the status, which this one may not be
	writeJSON(w, r, http.StatusOK, st)
}

// handleStage runs `bootc upgrade` asynchronously so slow image downloads never hit the 180s web
// proxy timeout or orphan the busy guard when a client disconnects.
func (u *updateAPI) handleStage(w http.ResponseWriter, r *http.Request) {
	if !u.beginOp(w, r, update.StateStaging, true) {
		return
	}
	u.mu.Lock()
	startedAt := u.stageStartedAt
	u.mu.Unlock()

	st, err := update.ReadStatus(u.updateDir)
	if err != nil {
		st = update.Status{Supported: true}
	}
	st = u.shown(r.Context(), st)
	st.Failed = nil // as in handleSyncAction
	st.State = update.StateStaging
	st.Error = nil
	starting := update.StartingProgress(startedAt)
	st.Progress = &starting

	bgCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 16*time.Minute)
	go func() {
		defer cancel()
		err := u.runner.RunVerb(bgCtx, "update-stage")
		u.mu.Lock()
		u.busyOp = ""
		u.stageStartedAt = time.Time{}
		u.lastProgress = nil
		if err != nil {
			slog.Warn("software update stage failed", "error", err)
			_, _, u.lastErr = runnerError(err)
			u.lastErrAt = u.clock()
		}
		u.mu.Unlock()
	}()

	writeJSON(w, r, http.StatusAccepted, st)
}

func (u *updateAPI) handleReboot(w http.ResponseWriter, r *http.Request) {
	if !u.beginOp(w, r, "rebooting", true) {
		return
	}
	if err := u.runner.RunVerb(r.Context(), "update-reboot"); err != nil {
		u.mu.Lock()
		u.busyOp = ""
		u.rebootingUntil = time.Time{}
		u.mu.Unlock()
		slog.WarnContext(r.Context(), "software update reboot failed", "error", err)
		writeRunnerError(w, r, err)
		return
	}
	// Hold busyOp="rebooting" for rebootCooldown so no duplicate reboot or update starts while
	// the host shuts down, without wedging the engine if a reboot is cancelled.
	u.mu.Lock()
	u.rebootingUntil = u.clock().Add(rebootCooldown)
	u.mu.Unlock()
	writeJSON(w, r, http.StatusAccepted, map[string]bool{"rebooting": true})
}
