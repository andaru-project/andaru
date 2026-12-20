package engine

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The lists are tried at once, then with a growing wait, until they load; a nudge does not shorten the wait. Then a
// look that finds them empty again, at a nudge or a minute later, starts anew.
func TestListsLoadUntilTheyAreBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failures, loaded := 8, 0
		var empty atomic.Bool // also orders the test's reads and the loader's writes, where only the clock wakes it
		empty.Store(true)
		start := time.Now()
		var tries []time.Duration
		l := &listsLoad{poke: make(chan struct{}, 1), empty: empty.Load, loaded: func() { loaded++ },
			realize: func(context.Context) error {
				tries = append(tries, time.Since(start))
				if failures--; failures >= 0 {
					return errors.New("nft was killed")
				}
				empty.Store(false)
				return nil
			}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); l.run(ctx) }()
		synctest.Wait()
		l.nudge()
		time.Sleep(2 * time.Hour) // the bubble's clock
		synctest.Wait()
		want := []time.Duration{0}
		for _, wait := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute} {
			want = append(want, want[len(want)-1]+wait)
		}
		if !slices.Equal(tries, want) || loaded != 1 {
			t.Fatalf("tried at %v, want %v; %d loaded", tries, want, loaded)
		}
		l.nudge()
		synctest.Wait()
		if len(tries) != len(want) {
			t.Fatal("tried with the lists loaded")
		}
		empty.Store(true)
		l.nudge()
		synctest.Wait()
		if len(tries) != len(want)+1 || loaded != 2 {
			t.Fatalf("a rollback's empty lists: %d tries, %d loaded", len(tries), loaded)
		}
		empty.Store(true) // and one the engine did not hear of
		time.Sleep(listsLook)
		synctest.Wait()
		if len(tries) != len(want)+2 || loaded != 3 {
			t.Fatalf("a rollback nobody told of: %d tries, %d loaded", len(tries), loaded)
		}
		cancel()
		<-done
	})
}

// An Update that may have written the file again ends the wait, and the next one starts short.
func TestListsLoadAfterAnUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now() // the bubble's clock
		var tries []time.Duration
		l := &listsLoad{poke: make(chan struct{}, 1), again: make(chan struct{}, 1), empty: func() bool { return true },
			realize: func(context.Context) error { tries = append(tries, time.Since(start)); return errors.New("damaged") }}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); l.run(ctx) }()
		time.Sleep(100 * time.Second)
		synctest.Wait()
		l.retry()
		synctest.Wait()
		time.Sleep(listsFirstWait)
		synctest.Wait()
		if want := []time.Duration{0, 30 * time.Second, 90 * time.Second, 100 * time.Second, 130 * time.Second}; !slices.Equal(tries, want) {
			t.Fatalf("tried at %v, want %v", tries, want)
		}
		cancel()
		<-done
	})
}

// The engine's stop ends a wait between two tries.
func TestListsLoadStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &listsLoad{poke: make(chan struct{}, 1), empty: func() bool { return true }, realize: func(context.Context) error { return nil }}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); l.run(ctx) }()
		synctest.Wait()
		cancel()
		<-done
	})
}
