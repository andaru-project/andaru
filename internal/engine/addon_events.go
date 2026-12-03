package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/generation"
)

const (
	// addonEventQueue is how many events wait for one add-on's handler; more are dropped, and logged.
	addonEventQueue = 64
	// addonEventTimeout is longer than realize's RuntimeMaxSec, so an event's realize unit has ended when the next starts.
	addonEventTimeout = 200 * time.Second
)

// syncEventsLocked subscribes the live generation's event handlers on the bus: for each add-on whose bundle has an
// on_event for a topic the administrator granted it, a subscription whose events one worker per add-on hands, in
// order, to realize, which runs the handler and carries out its actions. A new generation's worker starts once the
// replaced one's has finished. Caller holds s.mu.
func (s *addonBusSync) syncEventsLocked(ctx context.Context, target *int) error {
	id := int64(0)
	if target != nil {
		id = int64(*target)
	}
	if s.eventsSynced && id == s.eventsLive {
		return nil
	}
	handlers := map[string][]string{} // the filters each add-on handles and was granted
	if target != nil {
		dir := generation.Dir(s.stateDir)
		g, err := generation.Read(dir, *target)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return strings.HasPrefix(f.Path, addonscript.BundleDir) }) {
			grants, _, _, err := s.desiredGrants(ctx, dir, target)
			if err != nil {
				return err
			}
			files, err := generation.Contents(dir, g)
			if err != nil {
				return err
			}
			for slug, gr := range grants {
				var b addonscript.Bundle
				if raw, ok := files[addonscript.BundlePath(slug)]; ok && json.Unmarshal(raw, &b) == nil {
					for filter := range b.Scripts.Events {
						if slices.Contains(gr.Subscribe, filter) {
							handlers[slug] = append(handlers[slug], filter)
						}
					}
				}
			}
		}
	}
	for _, stop := range s.eventStops {
		stop()
	}
	s.eventStops = nil
	if s.eventsDone == nil {
		s.eventsDone = map[string]chan struct{}{}
	}
	for slug, filters := range handlers {
		s.eventStops = append(s.eventStops, s.handleEvents(slug, filters))
	}
	s.eventsSynced, s.eventsLive = true, id
	return nil
}

// handleEvents subscribes slug's handler to filters, and returns what ends the subscription. Its worker starts once
// the add-on's previous worker has finished, so one add-on's events never run side by side.
func (s *addonBusSync) handleEvents(slug string, filters []string) func() {
	queue := make(chan generation.AddonEvent, addonEventQueue)
	done, finished := make(chan struct{}), make(chan struct{})
	previous := s.eventsDone[slug]
	s.eventsDone[slug] = finished
	// One subscription, so the add-on sees its events in the order they were published: an event matching several
	// filters is handled once for each, as each names its filter.
	unsubscribe, err := s.events.SubscribeAll(filters, func(topic string, payload []byte) {
		for _, filter := range filters {
			if !bus.Match(filter, topic) {
				continue
			}
			select {
			case queue <- generation.AddonEvent{Slug: slug, Filter: filter, Topic: topic, Event: payload}:
			default:
				slog.Warn("add-on event dropped: its handler is behind", "addon", slug, "topic", topic)
			}
		}
	})
	if err != nil {
		slog.Error("add-on event handler not subscribed", "addon", slug, "filters", filters, "error", err)
		unsubscribe = func() {}
	}
	go func() {
		defer close(finished)
		if previous != nil {
			<-previous
		}
		dropped := func(n int) {
			if n > 0 {
				slog.Warn("add-on events dropped: a new generation replaced their handler", "addon", slug, "events", n)
			}
		}
		for {
			select {
			case <-done:
				dropped(len(queue))
				return
			case ev := <-queue:
				// Both may have been ready: a replaced worker handles nothing more.
				select {
				case <-done:
					dropped(len(queue) + 1)
					return
				default:
				}
				s.handleEvent(ev)
			}
		}
	}()
	return func() {
		unsubscribe()
		close(done)
	}
}

// handleEvent has realize run the add-on's handler for ev. A failure is the add-on's, and is logged.
func (s *addonBusSync) handleEvent(ev generation.AddonEvent) {
	ctx, cancel := context.WithTimeout(context.Background(), addonEventTimeout)
	defer cancel()
	err := s.stageAndRealize(ctx, addonEventTempGlob, ev, s.realizeEvent)
	if err != nil {
		slog.Error("add-on event handler failed", "addon", ev.Slug, "topic", ev.Topic, "error", err)
	}
}

// renderScripts runs add-on render scripts for previews and applies, in the sandboxed helper.
var renderScripts = &scriptCache{run: addonscript.Sandboxed, answers: map[[32]byte]addonscript.Answer{}}

// scriptCache keeps recent render answers by their request: an answer depends only on its request, so an apply
// renders what its preview just did without running the script again.
type scriptCache struct {
	run     func(ctx context.Context, slug string, req addonscript.Request) (addonscript.Answer, error)
	mu      sync.Mutex
	answers map[[32]byte]addonscript.Answer
}

const scriptCacheSize = 64

func (c *scriptCache) render(slug string, req addonscript.Request) (addonscript.Answer, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return addonscript.Answer{}, err
	}
	key := sha256.Sum256(append([]byte(slug+"\x00"), raw...))
	c.mu.Lock()
	a, ok := c.answers[key]
	c.mu.Unlock()
	if ok {
		return a, nil
	}
	if a, err = c.run(context.Background(), slug, req); err != nil {
		return a, err
	}
	c.mu.Lock()
	if len(c.answers) >= scriptCacheSize {
		clear(c.answers)
	}
	c.answers[key] = a
	c.mu.Unlock()
	return a, nil
}
