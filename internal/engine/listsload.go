package engine

import (
	"context"
	"log/slog"
	"time"
)

// The wait between two tries to load pfBlockerNG's lists, doubled after each: one can take a minute and hundreds of
// megabytes.
const (
	listsFirstWait = 30 * time.Second
	listsMostWait  = 15 * time.Minute
	// listsLook is how often the marker is looked for without a nudge: a rollback's word over the bus may be lost.
	listsLook = time.Minute
)

// listsLoad loads the packet filter in full again after a boot or a rollback loaded it with pfBlockerNG's lists empty.
// Nothing else would: the Outpost leaves a set alone whose file has not changed.
type listsLoad struct {
	// empty says the loaded filter's lists are empty; realize runs andaru realize lists.
	empty   func() bool
	realize func(context.Context) error
	// loaded hears that the lists are back.
	loaded func()
	poke   chan struct{}
	// again ends the wait between two tries.
	again chan struct{}
}

// nudge asks for a look: a rollback may have left the lists empty.
func (l *listsLoad) nudge() {
	select {
	case l.poke <- struct{}{}:
	default:
	}
}

// retry tries at once: pfBlockerNG may have written a file anew.
func (l *listsLoad) retry() {
	select {
	case l.again <- struct{}{}:
	default:
	}
}

// run looks at start, at each nudge and every minute, and while the lists are empty tries until they are loaded.
func (l *listsLoad) run(ctx context.Context) {
	for {
		for wait := listsFirstWait; l.empty() && ctx.Err() == nil; wait = min(2*wait, listsMostWait) {
			err := l.realize(ctx)
			if !l.empty() {
				slog.Info("pfBlockerNG's lists are loaded again")
				l.loaded()
				break
			}
			slog.Warn("pfBlockerNG's lists are not loaded yet", "next", wait, "error", err)
			select {
			case <-ctx.Done():
			case <-l.again:
				wait = listsFirstWait / 2
			case <-time.After(wait):
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-l.poke:
		case <-time.After(listsLook):
		}
	}
}
