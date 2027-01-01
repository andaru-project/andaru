package engine

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The sets are loaded at the start and when what is active changes, and a load that failed is tried again.
func TestScheduleSwitch(t *testing.T) {
	state, loads, fail := "5", 0, false
	s := &scheduleSwitch{now: func() time.Time { return time.Time{} }, state: func(time.Time) (string, error) { return state, nil }, realize: func(context.Context) error {
		loads++
		if fail {
			return errors.New("nft")
		}
		return nil
	}}
	for i, step := range []struct {
		state string
		fail  bool
		loads int
	}{
		{"5 sch_a", false, 1}, {"5 sch_a", false, 1}, {"5", true, 2}, {"5", false, 3}, {"5", false, 3}, {"6", false, 4},
		{"6 sch_a", true, 5}, {"6", false, 6}, // a load that failed may have been made
		{"", false, 6},  // no live filter with Schedules
		{"6", false, 7}, // the same generation as before, loaded again
	} {
		state, fail = step.state, step.fail
		s.look(t.Context())
		if loads != step.loads {
			t.Fatalf("step %d: %d loads, want %d", i, loads, step.loads)
		}
	}
}

// When a minute passes during the load, it is not known which state was loaded.
func TestScheduleSwitchDuringLoad(t *testing.T) {
	now, loads, took := time.Date(2027, 1, 1, 12, 0, 50, 0, time.UTC), 0, 20*time.Second
	s := &scheduleSwitch{now: func() time.Time { return now }, state: func(at time.Time) (string, error) {
		if !at.Equal(now) {
			t.Errorf("the state at %s is asked, want %s", at, now)
		}
		return "5 sch_a", nil
	}}
	s.realize = func(context.Context) error {
		loads++
		now = now.Add(took)
		return nil
	}
	s.look(t.Context()) // from 12:00:50 to 12:01:10
	s.look(t.Context()) // from 12:01:10 to 12:01:30, in one minute
	s.look(t.Context())
	if loads != 2 {
		t.Fatalf("%d loads, want 2: one again, as a minute began during the first", loads)
	}
}
