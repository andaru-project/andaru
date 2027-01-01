package engine

import (
	"context"
	"log/slog"
	"time"
)

// scheduleSwitch turns the Schedules of the live packet filter on and off as time passes. A load of the filter sets them
// as they are then.
type scheduleSwitch struct {
	now func() time.Time
	// state names the live generation and its Schedules active at a time, "" without one; realize runs andaru realize schedules.
	state   func(time.Time) (string, error)
	realize func(context.Context) error
	// done is the state that was last loaded, "" when that is not known.
	done string
}

// run looks at the start and at each full minute, when a Schedule can start or end.
func (s *scheduleSwitch) run(ctx context.Context) {
	for {
		s.look(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(time.Now().Truncate(time.Minute).Add(time.Minute))):
		}
	}
}

// look loads the Schedules when their state is not the one last loaded.
func (s *scheduleSwitch) look(ctx context.Context) {
	start := s.now()
	state, err := s.state(start)
	if err != nil {
		slog.Warn("read the Schedules of the live packet filter", "error", err)
		return
	}
	if state == s.done {
		return
	}
	s.done = ""
	if state == "" {
		return
	}
	if err := s.realize(ctx); err != nil {
		if ctx.Err() == nil {
			slog.Warn("the Schedules are not switched yet; tried again in a minute", "error", err)
		}
		return
	}
	// The load took the time once more, maybe after it waited for another: in the same minute the same Schedules are active.
	if start.Truncate(time.Minute).Equal(s.now().Truncate(time.Minute)) {
		s.done = state
	}
}
