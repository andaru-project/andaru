// Package bus is Andaru's event bus: a log of events kept in SQLite, with live subscribers in memory and durable
// consumers that read the log from a cursor.
//
// A durable event is written to the log before Publish returns. Each durable consumer reads the log after its
// cursor and moves the cursor when it has handled an event, so it gets every durable event at least once, across
// restarts of the bus and of the consumer. A non-durable event is only handed to the live subscribers, and is
// lost if a process dies. An event stays in the log until every consumer has read it, unless the log outgrows its
// cap: a consumer behind what the cap keeps is told it missed events (a gap) and carries on from the oldest event
// kept.
package bus

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"

	"github.com/andaru-project/andaru/internal/redact"
)

// Grants are the topic filters a client may publish to and subscribe to.
type Grants struct {
	Publish   []string
	Subscribe []string
}

type Options struct {
	// Path is the SQLite file holding the log and the consumers' cursors.
	Path string
	// Grants by user name. A client whose user name has no grants cannot connect.
	Grants map[string]Grants
	// Authenticate checks a client's user name and token on Listeners. Nil refuses every client.
	Authenticate func(user, token string) bool
	// Listeners by ID, for clients outside the engine.
	Listeners map[string]net.Listener
	// PeerListeners by ID, for Andaru's unprivileged services: a client there must give the user name PeerUser maps
	// its peer user ID to, whatever token it sends. Grants stay per user name.
	PeerListeners map[string]net.Listener
	// PeerUser names the user a peer user ID belongs to. Nil refuses every client on PeerListeners.
	PeerUser func(uid uint32) (string, error)
	// TokenListeners by ID, for dynamically registered add-on clients (SetClient/RemoveClient): isolated from
	// Listeners and PeerListeners, accepting only addon.* principals authenticated by per-client runtime tokens.
	TokenListeners map[string]net.Listener
	// MaxLog caps the bytes of payload the log keeps. An event stays until every consumer has read it, or until the
	// log outgrows MaxLog: then the oldest events go, with a warning, and a consumer that had not read them is told
	// of the gap. Zero means 64 MiB.
	MaxLog int64
	// LostHistory says the store at Path replaces one that was lost: every consumer that comes back within
	// lostHistoryFor is told of a gap.
	LostHistory bool
	Logger      *slog.Logger
}

// Message is an event as a subscriber or consumer gets it. Seq orders durable events; it is 0 for an event a
// live subscriber got that was not durable. Gap is a message of its own: events this consumer should have had
// were pruned before it read them. A gap's Seq is the consumer's new cursor in the engine; over the socket it is a
// negative token, not a position, to pass back to Ack as it is.
type Message struct {
	Seq     int64
	Topic   string
	Payload json.RawMessage
	Gap     bool
	after   int64 // for an event that is not durable, the last durable event published before it
}

// MaxPayload and MaxTopic, in bytes, bound an event, so that every frame that carries one fits a line of the protocol: frames
// are encoded without escaping, so a payload takes its own size in a frame.
const (
	MaxPayload = 512 << 10
	MaxTopic   = 1 << 10
)

// pruneInterval is how often the store is pruned; a variable only so that tests need not wait an hour.
var pruneInterval = time.Hour

// lostHistoryFor is how long after a lost store a consumer that comes back is told of a gap.
const lostHistoryFor = 70 * 24 * time.Hour

// ErrStore wraps a failure to open the store at Options.Path: a damaged file, or a disk that fails while it is
// opened.
var ErrStore = errors.New("bus store unusable")

type Bus struct {
	db  *sql.DB
	opt Options
	log *slog.Logger

	attachMu  sync.Mutex // one attach at a time, from its transaction to its registration
	mu        sync.Mutex
	subs      map[int]*subscriber
	nextSub   int
	lastSeq   int64                  // the last durable event published, under mu: what a later event that is not durable follows
	attached  map[string]*attachment // durable consumers being read, by name
	owners    atomic.Int64           // numbers attachments, from the time the bus opened so as not to repeat after a restart
	gaps      atomic.Int64           // numbers gap frames from 1: a token any JSON client holds exactly
	wake      chan struct{}          // closed and replaced at each durable event
	logBytes  atomic.Int64           // the log's payload bytes, as the last prune left them plus what was published since
	pruneNow  chan struct{}          // asks for a prune when the log outgrows MaxLog
	listeners []net.Listener
	conns     map[*conn]struct{}
	clients   map[string]dynamicClient // dynamic addon.* clients, guarded by mu

	closed   chan struct{}
	done     sync.WaitGroup
	handlers sync.WaitGroup // the goroutines of Subscribe
}

type subscriber struct {
	filters []string
	deliver func(Message) // must not block
	// queue and gone are a Subscribe's, which Settle fences; nil for a client's, which its connection writes.
	queue chan pending
	gone  chan struct{}
}

// Open opens the store, prunes it and starts serving Listeners.
func Open(o Options) (*Bus, error) {
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.MaxLog < 0 {
		return nil, errors.New("bus: negative log cap")
	}
	if o.MaxLog == 0 {
		o.MaxLog = 64 << 20
	}
	for user, g := range o.Grants {
		if user == "" || strings.ContainsAny(user, "/\x00") {
			return nil, fmt.Errorf("bus: user name %q is empty or holds a slash", user)
		}
		for _, filter := range append(slices.Clone(g.Publish), g.Subscribe...) {
			if !validFilter(filter) {
				return nil, fmt.Errorf("bus: %s's grant %q is not a filter", user, filter)
			}
		}
	}
	db, err := openStore(o.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStore, err)
	}
	b := &Bus{db: db, opt: o, log: o.Logger, subs: map[int]*subscriber{}, attached: map[string]*attachment{},
		wake: make(chan struct{}), conns: map[*conn]struct{}{}, clients: map[string]dynamicClient{}, closed: make(chan struct{}), pruneNow: make(chan struct{}, 1)}
	b.owners.Store(time.Now().UnixNano())
	if o.LostHistory {
		if _, err = db.Exec(`INSERT INTO meta (key, value) VALUES ('lost_until', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
			time.Now().Add(lostHistoryFor).Unix()); err != nil {
			db.Close()
			return nil, fmt.Errorf("%w: %w", ErrStore, err)
		}
	}
	if b.lastSeq, err = lastSeq(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("%w: %w", ErrStore, err)
	}
	// A store that opened is kept: a prune that fails now is tried again within the hour.
	if err = b.prune(); err != nil {
		b.log.Error("bus prune failed", "error", err)
	}
	b.done.Add(1)
	go b.pruneEvery(pruneInterval)
	for _, l := range o.Listeners {
		b.listen(l, listenerAuth)
	}
	for _, l := range o.PeerListeners {
		b.listen(l, listenerPeer)
	}
	for _, l := range o.TokenListeners {
		b.listen(l, listenerToken)
	}
	return b, nil
}

func (b *Bus) listen(l net.Listener, kind listenerKind) {
	b.listeners = append(b.listeners, l)
	b.done.Add(1)
	go b.serve(l, kind)
}

func openStore(path string) (*sql.DB, error) {
	// The path is escaped, so a ? or # in it is part of the file's name and not of the URI's options.
	db, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: path}).EscapedPath()+"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)&_txlock=deferred")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS events (
			seq INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL, payload BLOB NOT NULL, time INTEGER NOT NULL);
		CREATE INDEX IF NOT EXISTS events_time ON events (time);
		CREATE TABLE IF NOT EXISTS consumers (
			name TEXT PRIMARY KEY, filter TEXT NOT NULL, cursor INTEGER NOT NULL, gap INTEGER NOT NULL DEFAULT 0,
			owner INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
		CREATE TABLE IF NOT EXISTS listens (
			queue TEXT NOT NULL, filter TEXT NOT NULL, since INTEGER NOT NULL, until INTEGER NOT NULL DEFAULT -1);
		CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID`); err != nil {
		db.Close()
		return nil, err
	}
	for _, column := range []string{"gap", "owner"} {
		var has bool
		if err = db.QueryRow(`SELECT count(*) > 0 FROM pragma_table_info('consumers') WHERE name = ?`, column).Scan(&has); err == nil && !has {
			_, err = db.Exec(`ALTER TABLE consumers ADD COLUMN ` + column + ` INTEGER NOT NULL DEFAULT 0`)
		}
		if err != nil {
			break
		}
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// Close stops the listeners and the clients' connections, waits for them, and closes the store.
func (b *Bus) Close() error {
	b.mu.Lock()
	select {
	case <-b.closed:
		b.mu.Unlock()
		return nil
	default:
	}
	close(b.closed)
	for _, l := range b.listeners {
		_ = l.Close()
	}
	conns := make([]*conn, 0, len(b.conns))
	for c := range b.conns {
		conns = append(conns, c)
	}
	b.mu.Unlock()
	for _, c := range conns {
		c.close()
	}
	b.done.Wait()
	b.handlers.Wait()
	return b.db.Close()
}

// Publish sends an event from the engine. A durable event is in the log when Publish returns; the payload must be
// JSON. Its strings are scrubbed of the secrets the engine knows first (redact.JSON, of redact.KnownData), in the log
// and to a subscriber.
func (b *Bus) Publish(topic string, payload []byte, durable bool) error {
	if !validTopic(topic) || len(topic) > MaxTopic {
		return fmt.Errorf("bus: invalid topic %q", topic)
	}
	payload = redact.JSON(payload, redact.KnownData())
	if len(payload) > MaxPayload || !json.Valid(payload) {
		return errors.New("bus: the payload is not JSON, or larger than 512 KiB")
	}
	if !b.track() { // held to the end, so Close waits for the store write and the handlers
		return errors.New("bus: closed")
	}
	defer b.done.Done()
	m := Message{Topic: topic, Payload: payload}
	if durable {
		res, err := b.db.Exec(`INSERT INTO events (topic, payload, time) VALUES (?, ?, ?)`, topic, payload, time.Now().Unix())
		if err != nil {
			return err
		}
		if m.Seq, err = res.LastInsertId(); err != nil {
			return err
		}
		if b.logBytes.Add(int64(len(payload))) > b.opt.MaxLog {
			select {
			case b.pruneNow <- struct{}{}:
			default:
			}
		}
	}
	b.mu.Lock()
	b.lastSeq = max(b.lastSeq, m.Seq)
	m.after = b.lastSeq
	targets := make([]*subscriber, 0, len(b.subs))
	for _, s := range b.subs {
		if slices.ContainsFunc(s.filters, func(f string) bool { return Match(f, topic) }) {
			targets = append(targets, s)
		}
	}
	if durable {
		close(b.wake)
		b.wake = make(chan struct{})
	}
	b.mu.Unlock()
	for _, s := range targets {
		s.deliver(m)
	}
	return nil
}

// subscriberQueue is how many events a subscriber that is not keeping up may have waiting.
const subscriberQueue = 256

// pending is an event waiting for a subscription's handler, or a fence that Settle waits on.
type pending struct {
	m     Message
	fence chan struct{}
}

// Subscribe calls handler for every event on filter published from now on, durable or not, once each, in
// order, in a goroutine of the subscription's own: a publisher never waits for it, nor one subscriber for another.
// A sink that must see the events of several filters in the order they were published uses SubscribeAll. While handler
// is slower than the events, they wait in a queue of subscriberQueue; one that does not fit is dropped for this
// subscriber, which a durable consumer reads again from the log. The returned function ends the subscription and drops
// its queue; Close waits for a handler running.
func (b *Bus) Subscribe(filter string, handler func(topic string, payload []byte)) (func(), error) {
	return b.SubscribeAll([]string{filter}, handler)
}

// SubscribeAll is Subscribe to several filters through one queue, each event once whichever filters it matches.
func (b *Bus) SubscribeAll(filters []string, handler func(topic string, payload []byte)) (func(), error) {
	queue, gone := make(chan pending, subscriberQueue), make(chan struct{})
	var dropping atomic.Bool
	stop, err := b.subscribe(filters, func(m Message) {
		select {
		case queue <- pending{m: m}:
			dropping.Store(false)
		case <-gone:
		default:
			if !dropping.Swap(true) {
				b.log.Warn("bus subscriber not keeping up; its events are dropped until it is", "filters", filters)
			}
		}
	}, queue, gone)
	if err != nil {
		return nil, err
	}
	go func() {
		defer b.handlers.Done()
		for {
			select {
			case q := <-queue:
				select { // both may have been ready: an ended subscription handles nothing more
				case <-gone:
					return
				case <-b.closed:
					return
				default:
				}
				if q.fence != nil {
					close(q.fence)
				} else {
					handler(q.m.Topic, q.m.Payload)
				}
			case <-gone:
				return
			case <-b.closed:
				return
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { stop(); close(gone) }) }, nil
}

// Settle returns once every Subscribe has handled the events published before it was called, or has ended. It
// waits for a full queue to take its fence, so it is for tests and for nothing that must not wait; a handler that
// calls it waits for itself.
func (b *Bus) Settle() {
	b.mu.Lock()
	subs := make([]*subscriber, 0, len(b.subs))
	for _, s := range b.subs {
		if s.queue != nil {
			subs = append(subs, s)
		}
	}
	b.mu.Unlock()
	for _, s := range subs {
		fence := make(chan struct{})
		select {
		case s.queue <- pending{fence: fence}:
		case <-s.gone:
			continue
		case <-b.closed:
			return
		}
		select {
		case <-fence:
		case <-s.gone:
		case <-b.closed:
			return
		}
	}
}

func (b *Bus) subscribe(filters []string, deliver func(Message), queue chan pending, gone chan struct{}) (func(), error) {
	if len(filters) == 0 {
		return nil, errors.New("bus: no filter")
	}
	for _, f := range filters {
		if !validFilter(f) {
			return nil, fmt.Errorf("bus: invalid filter %q", f)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-b.closed:
		return nil, errors.New("bus: closed")
	default:
	}
	if queue != nil { // counted under b.mu, so never while Close waits on a count of zero
		b.handlers.Add(1)
	}
	b.nextSub++
	id := b.nextSub
	b.subs[id] = &subscriber{filters: filters, deliver: deliver, queue: queue, gone: gone}
	return func() {
		b.mu.Lock()
		delete(b.subs, id)
		b.mu.Unlock()
	}, nil
}

// waitFor returns a channel that is closed at the next durable event, and the last durable event so far: every one
// up to it is in the log, or pruned.
func (b *Bus) waitFor() (<-chan struct{}, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.wake, b.lastSeq
}
