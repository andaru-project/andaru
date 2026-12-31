// SPDX-License-Identifier: AGPL-3.0-or-later
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the event stream's errors.
const (
	eventsBusUnavailable    msg.Key = "netplane.events.busUnavailable"
	eventsStreamUnsupported msg.Key = "netplane.events.streamUnsupported"
)

// AnswerTimeout is how long an answer may take to be written, for the server's WriteTimeout.
const AnswerTimeout = 3 * time.Minute

// streamWriteTimeout is how long each write of an event stream may take.
const streamWriteTimeout = time.Minute

func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request) {
	if s.opts.Bus == nil {
		writeKeyed(w, http.StatusServiceUnavailable, "BUS_UNAVAILABLE", msg.New(eventsBusUnavailable))
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeKeyed(w, http.StatusInternalServerError, "STREAM_UNSUPPORTED", msg.New(eventsStreamUnsupported))
		return
	}
	// Each write has this long, in place of the server's limit on a whole answer. A client that stops reading loses its
	// stream once the buffers on the way to it are full.
	extend := func() { _ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(streamWriteTimeout)) }

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	// Subscribe before the acknowledgement so no event published after it is missed.
	ch, unsub := s.opts.Bus.Subscribe(64)
	defer unsub()

	extend()
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			extend()
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			extend()
			_, _ = fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, data)
			flusher.Flush()
		}
	}
}
