package bus

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The protocol on a listener: one JSON object per line, each way. A client says hello first, with its user name
// and token. Then it may publish, subscribe (live events on a filter, from now on), consume (a durable consumer of
// its own, by name) and ack (it is done with a consumer's events, or its gap, up to a sequence number). The server
// answers each request that carries an ID with ok or error, and sends event, gap and detached frames: detached
// when another connection took a consumer over.
//
// An add-on, on the token listener, neither subscribes nor consumes: it listens to a filter it was granted, or
// unlistens, and acks its queue's events (with no consumer name). Its first listen or unlisten has the connection
// read its queue, taking it over from any other: a connection that only publishes never does. An event that is not
// durable comes with no seq, and is not acked.
type frame struct {
	Op       string          `json:"op"`
	ID       int64           `json:"id,omitempty"`
	User     string          `json:"user,omitempty"`
	Token    string          `json:"token,omitempty"`
	Topic    string          `json:"topic,omitempty"`
	Filter   string          `json:"filter,omitempty"`
	Consumer string          `json:"consumer,omitempty"`
	Payload  json.RawMessage `json:"payload,omitempty"`
	Durable  bool            `json:"durable,omitempty"`
	Seq      int64           `json:"seq,omitempty"`
	Message  string          `json:"message,omitempty"`
}

const (
	maxFrame     = 1 << 20 // a payload is at most MaxPayload, half of it
	queued       = 256     // frames waiting for a client; a client this far behind is disconnected
	window       = 64      // events a consumer is sent before it acks
	helloTimeout = 10 * time.Second
	maxReads     = 64  // consumers a connection reads
	maxSubs      = 256 // subscriptions a connection holds
	maxName      = 128 // bytes of a consumer's name
)

// writeTimeout is how long a write to the other side may take: a peer that stops reading loses its connection. A
// variable only so that tests need not wait for it.
var writeTimeout = 10 * time.Second

type conn struct {
	b      *Bus
	nc     net.Conn
	kind   listenerKind
	grants Grants
	user   string // set once under b.mu during hello authentication
	out    chan []byte
	gone   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	reads  map[string]*reading // the consumers this connection reads, by the client's name; its queue's is ""
	stops  []func()            // its subscriptions
	queue  *listens            // its queue's topics, nil without a queue
}

// reading is a consumer a connection reads: acks for it are noted here and never block the connection. Events have
// positive sequence numbers; a gap frame carries a negative token of its own, and only an ack of that token is
// the gap's.
type reading struct {
	a        *attachment
	mu       sync.Mutex
	acked    int64
	gapToken int64 // the token of the gap frame sent last; 0 while none is pending
	gapAcked bool
	signal   chan struct{}
}

func (r *reading) ack(seq int64) {
	r.mu.Lock()
	if seq < 0 {
		// Only the pending gap's own token counts: an old one can neither clear it nor undo its ack.
		if seq == r.gapToken {
			r.gapAcked = true
		}
	} else {
		r.acked = max(r.acked, seq)
	}
	r.mu.Unlock()
	select {
	case r.signal <- struct{}{}:
	default:
	}
}

func (r *reading) latest() (int64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.acked, r.gapAcked
}

// expectGap records the token of the gap frame about to be sent; an ack of any other token is not this gap's.
func (r *reading) expectGap(token int64) {
	r.mu.Lock()
	r.gapToken, r.gapAcked = token, false
	r.mu.Unlock()
}

func (b *Bus) serve(l net.Listener, kind listenerKind) {
	defer b.done.Done()
	for {
		nc, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			b.log.Warn("bus accept failed", "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		c := &conn{b: b, nc: nc, kind: kind, out: make(chan []byte, queued), gone: make(chan struct{}), reads: map[string]*reading{}}
		b.mu.Lock()
		select {
		case <-b.closed:
			b.mu.Unlock()
			_ = nc.Close()
			return
		default:
		}
		b.conns[c] = struct{}{}
		b.done.Add(2)
		b.mu.Unlock()
		go c.write()
		go c.read()
	}
}

func (c *conn) close() {
	c.once.Do(func() {
		close(c.gone)
		_ = c.nc.Close()
		c.mu.Lock()
		stops := c.stops
		reads := make([]*reading, 0, len(c.reads))
		for _, r := range c.reads {
			reads = append(reads, r)
		}
		c.mu.Unlock()
		for _, stop := range stops {
			stop()
		}
		for _, r := range reads {
			c.b.release(r.a)
		}
		c.b.mu.Lock()
		delete(c.b.conns, c)
		c.b.mu.Unlock()
	})
}

func (c *conn) write() {
	defer c.b.done.Done()
	for {
		select {
		case line := <-c.out:
			_ = c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
			if _, err := c.nc.Write(line); err != nil {
				c.close()
				return
			}
		case <-c.gone:
			return
		}
	}
}

// send queues f for the client; a client too far behind is disconnected rather than holding up the bus.
func (c *conn) send(f frame) bool {
	line, err := encode(f)
	if err != nil {
		return false
	}
	select {
	case c.out <- line:
		return true
	case <-c.gone:
		return false
	default:
		c.b.log.Warn("bus client too slow; disconnected", "user", c.user)
		c.close()
		return false
	}
}

func (c *conn) reply(id int64, err error) {
	if id == 0 {
		return
	}
	if err != nil {
		c.send(frame{Op: "error", ID: id, Message: err.Error()})
		return
	}
	c.send(frame{Op: "ok", ID: id})
}

// authenticate verifies hello against this listener's isolated credential source and records c.user and c.grants
// under b.mu so concurrent SetClient/RemoveClient calls observe c.user without races or TOCTOU gaps.
func (c *conn) authenticate(hello frame) bool {
	switch c.kind {
	case listenerToken:
		c.b.mu.Lock()
		defer c.b.mu.Unlock()
		dc, ok := c.b.clients[hello.User]
		if !ok || dc.token == "" || subtle.ConstantTimeCompare([]byte(hello.Token), []byte(dc.token)) != 1 {
			return false
		}
		c.user, c.grants = hello.User, dc.grants
		return true
	case listenerAuth:
		grants, known := c.b.opt.Grants[hello.User]
		if !known || c.b.opt.Authenticate == nil || !c.b.opt.Authenticate(hello.User, hello.Token) {
			return false
		}
		c.b.mu.Lock()
		c.user, c.grants = hello.User, grants
		c.b.mu.Unlock()
		return true
	case listenerPeer:
		grants, known := c.b.opt.Grants[hello.User]
		if !known || c.b.opt.PeerUser == nil {
			return false
		}
		uid, err := PeerUID(c.nc)
		if err != nil {
			c.b.log.Warn("bus peer credentials", "error", err)
			return false
		}
		name, err := c.b.opt.PeerUser(uid)
		if err != nil || name != hello.User {
			c.b.log.Warn("bus client refused: its user name is not its peer's", "user", hello.User, "uid", uid, "error", err)
			return false
		}
		c.b.mu.Lock()
		c.user, c.grants = hello.User, grants
		c.b.mu.Unlock()
		return true
	default:
		return false
	}
}

func (c *conn) read() {
	defer c.b.done.Done()
	defer c.close()
	scanner := bufio.NewScanner(c.nc)
	scanner.Buffer(make([]byte, 4096), maxFrame)
	_ = c.nc.SetReadDeadline(time.Now().Add(helloTimeout))
	var hello frame
	if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &hello) != nil || hello.Op != "hello" {
		return
	}
	if !c.authenticate(hello) {
		// Written here, not queued: the connection closes next, and the client is owed the reason.
		if line, err := json.Marshal(frame{Op: "error", ID: hello.ID, Message: "not authorized"}); err == nil {
			_ = c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
			_, _ = c.nc.Write(append(line, '\n'))
		}
		return
	}
	_ = c.nc.SetReadDeadline(time.Time{})
	c.reply(hello.ID, nil)
	for scanner.Scan() {
		select {
		case <-c.gone:
			return
		default:
		}
		var f frame
		if err := json.Unmarshal(scanner.Bytes(), &f); err != nil {
			c.send(frame{Op: "error", Message: "not a frame"})
			return
		}
		switch f.Op {
		case "publish":
			c.reply(f.ID, c.publish(f))
		case "subscribe", "consume":
			if c.kind == listenerToken {
				c.reply(f.ID, errors.New("an add-on listens on its queue"))
			} else if f.Op == "subscribe" {
				c.reply(f.ID, c.subscribe(f.Filter))
			} else {
				c.reply(f.ID, c.consume(f))
			}
		case "listen", "unlisten":
			c.reply(f.ID, c.listen(f.Op == "listen", f.Filter))
		case "ack":
			c.mu.Lock()
			r := c.reads[f.Consumer]
			c.mu.Unlock()
			if r != nil {
				r.ack(f.Seq)
			}
		default:
			c.reply(f.ID, errors.New("unknown op"))
		}
	}
	if errors.Is(scanner.Err(), bufio.ErrTooLong) {
		// Written here, not queued: the connection closes next, and the client is owed the reason.
		if line, err := encode(frame{Op: "error", Message: "frame larger than 1 MiB"}); err == nil {
			_ = c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
			_, _ = c.nc.Write(line)
		}
	}
}

// encode writes f as a line, without escaping <, > and &: a payload then takes its own size in the frame.
func encode(f frame) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(f)
	return buf.Bytes(), err
}

var errNotGranted = errors.New("not granted")

func (c *conn) publish(f frame) error {
	if !validTopic(f.Topic) || !Allowed(c.grants.Publish, f.Topic) {
		return errNotGranted
	}
	return c.b.Publish(f.Topic, f.Payload, f.Durable)
}

func (c *conn) subscribe(filter string) error {
	if !validFilter(filter) || !Allowed(c.grants.Subscribe, filter) {
		return errNotGranted
	}
	c.mu.Lock()
	full := len(c.stops) >= maxSubs
	c.mu.Unlock()
	if full {
		return errors.New("too many subscriptions")
	}
	stop, err := c.b.subscribe([]string{filter}, func(m Message) {
		c.send(frame{Op: "event", Topic: m.Topic, Payload: m.Payload, Seq: m.Seq})
	}, nil, nil)
	if err == nil {
		c.mu.Lock()
		select {
		case <-c.gone: // closed while registering: close took its snapshot of the stops without this one
			c.mu.Unlock()
			stop()
			return nil
		default:
		}
		c.stops = append(c.stops, stop)
		c.mu.Unlock()
	}
	return err
}

// consume attaches the client's consumer f.Consumer and starts sending it what is pending: its gap, if one is,
// then the durable events after its cursor, at most window of them before an ack.
func (c *conn) consume(f frame) error {
	if f.Consumer == "" || len(f.Consumer) > maxName || strings.ContainsRune(f.Consumer, 0) || !validFilter(f.Filter) ||
		!Allowed(c.grants.Subscribe, f.Filter) {
		return errNotGranted
	}
	c.mu.Lock()
	_, already := c.reads[f.Consumer]
	full := len(c.reads) >= maxReads
	c.mu.Unlock()
	if already {
		return errors.New("already consuming")
	}
	if full {
		return errors.New("too many consumers")
	}
	if !c.b.track() {
		return errors.New("bus: closed")
	}
	a, cursor, gap, err := c.b.attach(clientConsumer(c.user, f.Consumer), f.Filter)
	if err != nil {
		c.b.done.Done()
		return err
	}
	r := &reading{a: a, signal: make(chan struct{}, 1)}
	c.mu.Lock()
	select {
	case <-c.gone:
		c.mu.Unlock()
		c.b.release(a)
		c.b.done.Done()
		return errors.New("bus: connection closed")
	default:
	}
	c.reads[f.Consumer] = r
	c.mu.Unlock()
	go c.deliver(r, f.Consumer, func(_ int64, topic string) bool { return Match(f.Filter, topic) }, nil, nil, cursor, gap)
	return nil
}

// openQueue starts sending the client its queue, if it has one: what is pending, then what comes. The events that
// are not durable wait in memory, at most subscriberQueue of them; more are dropped.
func (c *conn) openQueue() error {
	if !c.b.track() {
		return errors.New("closed")
	}
	name := queueName(c.user)
	a, cursor, gap, err := c.b.attach(name, "")
	if err == nil {
		// A topic no longer granted stops at once, though its row goes only when the engine confirms the change.
		granted := func(filter string) bool { return Allowed(c.grants.Subscribe, filter) }
		if c.queue, err = c.b.loadListens(c.b.db, name, granted); err != nil {
			c.b.release(a)
		}
	}
	if err != nil {
		c.b.done.Done()
		if !errors.Is(err, errNoQueue) {
			c.b.log.Error("bus queue not opened", "queue", name, "error", err)
		}
		return err
	}
	l, mem := c.queue, make(chan Message, subscriberQueue)
	var dropping atomic.Bool
	stopLive, err := c.b.subscribe([]string{"#"}, func(m Message) {
		if m.Seq != 0 || !l.live(m.Topic) {
			return // a durable event is read from the log
		}
		select {
		case mem <- m:
			dropping.Store(false)
		default:
			if !dropping.Swap(true) {
				c.b.log.Warn("bus queue not keeping up; its events that are not durable are dropped until it is", "queue", name)
			}
		}
	}, nil, nil)
	if err != nil {
		c.b.release(a)
		c.b.done.Done()
		return err
	}
	r := &reading{a: a, signal: make(chan struct{}, 1)}
	c.mu.Lock()
	c.reads[""] = r
	c.mu.Unlock()
	go c.deliver(r, "", l.durable, mem, stopLive, cursor, gap)
	return nil
}

// listen has the client's queue take filter's events from now on, or no more of them.
// The connection reads the queue from then on, unless it does already.
func (c *conn) listen(on bool, filter string) error {
	if !validFilter(filter) || !Allowed(c.grants.Subscribe, filter) {
		return errNotGranted
	}
	c.mu.Lock()
	r := c.reads[""]
	c.mu.Unlock()
	reading := r != nil
	if reading {
		c.b.mu.Lock()
		reading = !r.a.taken // another connection reads it now, with its own copy of its topics
		c.b.mu.Unlock()
	}
	// shortcut: a takeover between this check and the write leaves the new reader without this change until it
	// reconnects; close it if add-ons come to share a queue across connections.
	if !reading {
		if err := c.openQueue(); err != nil {
			return err
		}
	}
	if on {
		return c.b.listenTo(queueName(c.user), c.queue, filter)
	}
	return c.b.stopListening(queueName(c.user), c.queue, filter)
}

// deliver sends a consumer its gap and its events: the durable ones match takes, and with them, in order, those
// from mem, which are not durable, need no ack and are dropped while a gap is pending. stop, if any, runs as it
// ends. The client acks a gap with the gap frame's seq.
// readerStopped, set by tests before the bus opens, learns that a consumer's reader has stopped for good: a detached
// reader may still finish a pass, and move its cursor, until then.
var readerStopped func(consumer string)

func (c *conn) deliver(r *reading, name string, match func(seq int64, topic string) bool, mem <-chan Message, stop func(), cursor int64, gap bool) {
	b, a := c.b, r.a
	defer b.done.Done()
	if stop != nil {
		defer stop()
	}
	var held []Message // events from mem, waiting for the durable events published before them
	// flush sends the held events published before the durable event limit.
	flush := func(limit int64) bool {
		for len(held) > 0 && held[0].after < limit {
			if !c.send(frame{Op: "event", Consumer: name, Topic: held[0].Topic, Payload: held[0].Payload}) {
				return false
			}
			held = held[1:]
		}
		return true
	}
	defer func() {
		b.mu.Lock()
		takenOver := a.taken
		b.mu.Unlock()
		b.release(a)
		c.mu.Lock()
		if c.reads[name] == r {
			delete(c.reads, name)
		}
		c.mu.Unlock()
		if takenOver {
			c.send(frame{Op: "detached", Consumer: name}) // the client may consume the name again
		}
		if readerStopped != nil {
			readerStopped(a.name)
		}
	}()
	sent := cursor
	var inflight []int64
	gapSent := false
	for {
		wake, upTo := b.waitFor()
		var pause <-chan time.Time
		switch {
		case gap:
			if !gapSent {
				gapToken := -b.gaps.Add(1)
				r.expectGap(gapToken)
				if !c.send(frame{Op: "gap", Consumer: name, Seq: gapToken}) {
					return
				}
				gapSent = true
			}
		case len(inflight) < window:
			msgs, gapTo, err := b.read(sent)
			// Read after the log: an event not durable published before one read is in mem by now, so it goes first.
		drain:
			for {
				select {
				case m := <-mem:
					if len(held) < subscriberQueue {
						held = append(held, m)
					}
				default:
					break drain
				}
			}
			switch {
			case err != nil:
				b.log.Error("bus consumer read failed", "consumer", a.name, "error", err)
				pause = time.After(readRetry)
			case gapTo > 0:
				// Events after the last one sent are gone. What was sent and not acked is sent again after the gap.
				b.markGap(a, gapTo)
				cursor, sent, inflight, gap, gapSent, held = gapTo, gapTo, nil, true, false, nil
				continue
			}
			read := 0
			for _, m := range msgs {
				if len(inflight) >= window {
					break
				}
				read++
				if !flush(m.Seq) {
					return
				}
				if match(m.Seq, m.Topic) {
					if !c.send(frame{Op: "event", Consumer: name, Topic: m.Topic, Payload: m.Payload, Seq: m.Seq}) {
						return
					}
					inflight = append(inflight, m.Seq)
				}
				sent = m.Seq
			}
			if err == nil && len(msgs) < batch && read == len(msgs) {
				// The rest up to upTo were pruned unread, none of them this consumer's: a cut past the cap is a gap.
				sent = max(sent, upTo)
			}
			if !flush(sent + 1) {
				return
			}
			if len(inflight) == 0 && sent > cursor {
				cursor = sent // nothing waits for an ack: the events read were not this consumer's
				b.saveCursor(a, cursor)
			}
			if len(msgs) == batch && len(inflight) < window {
				continue
			}
		}
		select {
		case <-r.signal:
			seq, gapAcked := r.latest()
			if gap {
				if gapSent && gapAcked {
					if !b.retry(a, func() error { return b.clearGap(a) }) {
						return
					}
					r.expectGap(0)
					gap = false
				}
				continue
			}
			for len(inflight) > 0 && inflight[0] <= seq {
				inflight = inflight[1:]
			}
			if len(inflight) == 0 {
				seq = sent
			}
			if seq > cursor && seq <= sent {
				cursor = seq
				b.saveCursor(a, cursor)
			}
		case m := <-mem:
			if gap {
				continue // what follows a gap is read from the log, once the client is done with it
			}
			if len(held) < subscriberQueue {
				held = append(held, m)
			}
		case <-wake:
		case <-pause:
		case <-a.stop:
			return
		case <-c.gone:
			return
		case <-b.closed:
			return
		}
	}
}
