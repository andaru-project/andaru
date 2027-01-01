package engine

import (
	"context"
	"errors"
	"testing"
)

// The sets are loaded at the start and when what is active changes, and a load that failed is tried again.
func TestScheduleSwitch(t *testing.T) {
	state, loads, fail := "5", 0, false
	s := &scheduleSwitch{state: func() (string, error) { return state, nil }, realize: func(context.Context) error {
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
		{"", false, 4},  // no live filter with Schedules
		{"6", false, 5}, // the same generation as before, loaded again
	} {
		state, fail = step.state, step.fail
		s.look(t.Context())
		if loads != step.loads {
			t.Fatalf("step %d: %d loads, want %d", i, loads, step.loads)
		}
	}
}

// When a Schedule starts while the load waits, it is not known which state was loaded: it is loaded again.
func TestScheduleSwitchDuringLoad(t *testing.T) {
	state, loads := "5", 0
	s := &scheduleSwitch{state: func() (string, error) { return state, nil }}
	s.realize = func(context.Context) error {
		if loads++; loads == 1 {
			state = "5 sch_a"
		}
		return nil
	}
	s.look(t.Context())
	state = "5"
	s.look(t.Context())
	if loads != 2 {
		t.Fatalf("%d loads, want 2", loads)
	}
}
