package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
	"github.com/andaru-project/andaru/internal/update"
)

const (
	undoneKey = "update/failed"
	// undoneFile, in the state directory, holds the ID of the failed update that was told last: a dismissed notification
	// stays away. The state from before an update that was undone does not name it yet.
	undoneFile = "update-failed-told"
	// undoneEvents is how many of the latest audit events are searched for one that a crash kept from being noted.
	undoneEvents = 100
)

// undoneUpdate tells once of an update that did not pass.
type undoneUpdate struct {
	dir      string // the record's
	stateDir string
	audits   interface {
		Append(context.Context, audit.Event) (audit.Event, error)
		ListEventsBefore(ctx context.Context, before uint64, limit int) ([]audit.Event, error)
	}
}

// last is the last update that did not pass, nil for none, and whether it was told.
func (u undoneUpdate) last() (f *update.Failed, told bool, err error) {
	r, err := update.ReadRecord(u.dir)
	if err != nil {
		return nil, false, err
	}
	if f, err = r.LastFailed(); err != nil || f == nil {
		return nil, false, err
	}
	// One that cannot be read is told again.
	id, _ := os.ReadFile(filepath.Join(u.stateDir, undoneFile))
	return f, string(id) == f.ID(), nil
}

// tell audits a return and notes that f was told, once its notification is published.
func (u undoneUpdate) tell(ctx context.Context, f *update.Failed) error {
	if f.Reverted {
		if err := u.audit(ctx, f); err != nil {
			return err
		}
	}
	return errors.Join(writeFileAtomic(filepath.Join(u.stateDir, undoneFile), []byte(f.ID()), 0o600), syncStateDir(u.stateDir))
}

func (u undoneUpdate) audit(ctx context.Context, f *update.Failed) error {
	event := audit.Event{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: audit.ActionUpdateReverted,
		Target: f.Name(), Result: audit.ResultSuccess, Category: audit.CategoryProtected}
	if !audit.ValidTarget(event.Action, event.Target) {
		event.Target = ""
	}
	if at := update.Time(f.At); at != nil {
		event.At = *at
		latest, err := u.audits.ListEventsBefore(ctx, 0, undoneEvents)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(latest, func(e audit.Event) bool { return e.Action == event.Action && e.At.Equal(*at) }) {
			return nil
		}
	}
	return recordAt(ctx, event, u.audits.Append)
}

// undoneNotice is critical, but for a trial that somebody may have ended on purpose.
func undoneNotice(f *update.Failed) notify.Raise {
	version := map[string]any{"version": f.Name()}
	r := notify.Raise{Key: undoneKey, Severity: notify.Critical, Link: "/system/updates", Requires: string(authz.StatusRead),
		Subject: msg.New(noticeUpdateStaysSubject).With(version), Detail: msg.New(noticeUpdateStaysDetail)}
	if f.Reverted {
		r.Subject, r.Detail = msg.New(noticeUpdateUndoneSubject).With(version), msg.New(noticeUpdateUndoneDetail)
		if f.Why == update.WhyLeft {
			r.Severity = notify.Warning
		}
	}
	r.Subject = notify.Clip(r.Subject)
	r.Lines = []*msg.Error{notify.Clip(f.Reason())}
	if found := f.Found(); len(found) > 0 {
		r.Lines = append(r.Lines, msg.New(noticeUpdateFound))
		for _, m := range found[:min(len(found), notify.LinesMax-3)] { // the page it links to has all
			r.Lines = append(r.Lines, notify.Clip(m))
		}
	}
	if at := update.Time(f.Booted); at != nil {
		r.Lines = append(r.Lines, msg.New(noticeUpdateLogs).With(map[string]any{"time": at.UTC().Format(time.DateTime) + " UTC"}))
	}
	return r
}
