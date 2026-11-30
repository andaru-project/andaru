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
	"github.com/andaru-project/andaru/internal/generation"
)

const (
	// addonEventQueue is how many events wait for one add-on's handler; more are dropped, and logged.
	addonEventQueue = 64
	// addonEventTimeout bounds one event: the handler and its actions.
	addonEventTimeout = 2 * time.Minute
)

// addonEvent is one bus event for a handler, with the filter the add-on subscribed it by.
type addonEvent struct {
	filter, topic string
	payload       []byte
}

// syncEventsLocked subscribes the live generation's event handlers on the bus: for each add-on whose bundle has an
// on_event for a topic the administrator granted it, a subscription whose events one worker per add-on hands, in
// order, to the handler, with the context of the add-on's last render. Caller holds s.mu.
func (s *addonBusSync) syncEventsLocked(ctx context.Context, target *int) error {
	id := int64(0)
	if target != nil {
		id = int64(*target)
	}
	if s.eventsSynced && id == s.eventsLive {
		return nil
	}
	handlers := map[string]addonscript.Bundle{}
	granted := map[string][]string{}
	if target != nil {
		dir := generation.Dir(s.stateDir)
		g, err := generation.Read(dir, *target)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(g.Files, func(f generation.FileEntry) bool { return strings.HasPrefix(f.Path, addonscript.BundleDir) }) {
			grants, err := s.desiredGrants(ctx, dir, target)
			if err != nil {
				return err
			}
			files, err := generation.Contents(dir, g)
			if err != nil {
				return err
			}
			for slug, gr := range grants {
				var b addonscript.Bundle
				if raw, ok := files[addonscript.BundlePath(slug)]; ok && json.Unmarshal(raw, &b) == nil && len(b.Scripts.Events) > 0 {
					handlers[slug], granted[slug] = b, gr.Subscribe
				}
			}
		}
	}
	for _, stop := range s.eventStops {
		stop()
	}
	s.eventStops = nil
	for slug, b := range handlers {
		s.eventStops = append(s.eventStops, s.handleEvents(slug, b, granted[slug]))
	}
	s.eventsSynced, s.eventsLive = true, id
	return nil
}

// handleEvents subscribes slug's handlers to the topics it was granted, and returns what ends them.
func (s *addonBusSync) handleEvents(slug string, b addonscript.Bundle, granted []string) func() {
	queue := make(chan addonEvent, addonEventQueue)
	done := make(chan struct{})
	var unsubscribe []func()
	for filter := range b.Scripts.Events {
		if !slices.Contains(granted, filter) {
			continue
		}
		unsub, err := s.events.Subscribe(filter, func(topic string, payload []byte) {
			select {
			case queue <- addonEvent{filter, topic, payload}:
			default:
				slog.Warn("add-on event dropped: its handler is behind", "addon", slug, "topic", topic)
			}
		})
		if err != nil {
			slog.Error("add-on event handler not subscribed", "addon", slug, "topic", filter, "error", err)
			continue
		}
		unsubscribe = append(unsubscribe, unsub)
	}
	go func() {
		for {
			select {
			case <-done:
				return
			case ev := <-queue:
				s.handleEvent(slug, b, ev)
			}
		}
	}()
	return func() {
		for _, unsub := range unsubscribe {
			unsub()
		}
		close(done)
	}
}

// handleEvent runs the add-on's on_event for ev and carries out the actions it returns. A failure is the add-on's,
// and is logged.
func (s *addonBusSync) handleEvent(slug string, b addonscript.Bundle, ev addonEvent) {
	ctx, cancel := context.WithTimeout(context.Background(), addonEventTimeout)
	defer cancel()
	script := s.script
	if script == nil {
		script = addonscript.Sandboxed
	}
	answer, err := script(ctx, slug, addonscript.Request{Job: addonscript.JobEvent, Entry: b.Scripts.Events[ev.filter], Files: b.Files,
		Context: b.Context, Topic: ev.topic, Event: ev.payload})
	if err == nil {
		err = s.host.Act(ctx, slug, b.Sockets, answer.Actions)
	}
	if err != nil {
		slog.Error("add-on event handler failed", "addon", slug, "topic", ev.topic, "error", err)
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
