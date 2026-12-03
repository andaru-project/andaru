package bus

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"
)

// A durable consumer has a name, a filter, a cursor (the sequence number of the last durable event it is done
// with) and maybe a pending gap. It reads the log after its cursor. A new consumer starts at the end of the log: it
// reads the state it follows when it starts, and needs only what changes after.
//
// A gap is pending when events the consumer should have had are gone: the log outgrew its cap and dropped them, or the
// store was replaced. The gap is stored with the consumer and delivered before
// anything else, and stays pending until the consumer is done with it, as an event would.

// attachment is a consumer being read, in the engine or by a client. One name is read by one attachment at a time;
// a new one takes the name over.
type attachment struct {
	name   string
	owner  int64 // stored with the consumer: only this attachment writes its cursor and gap
	stop   chan struct{}
	closed bool
	taken  bool // another attachment took the name over; under b.mu
}

const batch = 100

// readRetry is how long a consumer waits after the log could not be read.
const readRetry = time.Second

// attach loads or creates the consumer name with filter, and returns its cursor and whether a gap is pending. It
// takes the name over from any earlier attachment. A queue, which has no filter, is never created here: errNoQueue.
func (b *Bus) attach(name, filter string) (*attachment, int64, bool, error) {
	if !isQueue(name) && !validFilter(filter) {
		return nil, 0, false, fmt.Errorf("bus: invalid filter %q", filter)
	}
	b.attachMu.Lock()
	defer b.attachMu.Unlock()
	now := time.Now().Unix()
	owner := b.owners.Add(1)
	var cursor int64
	var gap bool
	// One transaction: the store has one connection, so a prune cannot run between the reads and the writes.
	tx, err := b.db.Begin()
	if err != nil {
		return nil, 0, false, err
	}
	defer tx.Rollback()
	var stored string
	err = tx.QueryRow(`SELECT cursor, gap, filter FROM consumers WHERE name = ?`, name).Scan(&cursor, &gap, &stored)
	if errors.Is(err, sql.ErrNoRows) && isQueue(name) {
		err = errNoQueue
	} else if errors.Is(err, sql.ErrNoRows) {
		cursor, gap, err = create(tx, name, filter, now, owner)
	} else if err == nil {
		// Events the old filter skipped may match the new one: they are not coming back.
		gap = gap || stored != filter
		_, err = tx.Exec(`UPDATE consumers SET filter = ?, gap = ?, owner = ? WHERE name = ?`, filter, gap, owner, name)
	}
	var pruned int64
	if err == nil {
		err = tx.QueryRow(`SELECT coalesce((SELECT value FROM meta WHERE key = 'pruned'), 0)`).Scan(&pruned)
	}
	if err == nil && cursor < pruned {
		cursor, gap = pruned, true
		_, err = tx.Exec(`UPDATE consumers SET gap = 1, cursor = ? WHERE name = ?`, cursor, name)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return nil, 0, false, err
	}
	a := &attachment{name: name, owner: owner, stop: make(chan struct{})}
	b.mu.Lock()
	if old := b.attached[name]; old != nil {
		old.taken = true
		old.detach()
	}
	b.attached[name] = a
	b.mu.Unlock()
	return a, cursor, gap, nil
}

// create adds the consumer name. One the store lost when it was replaced comes back to a gap; a new one starts at
// the end of the log.
func create(tx *sql.Tx, name, filter string, now, owner int64) (cursor int64, gap bool, err error) {
	var lostUntil int64
	if err = tx.QueryRow(`SELECT coalesce((SELECT value FROM meta WHERE key = 'lost_until'), 0)`).Scan(&lostUntil); err == nil {
		if gap = now < lostUntil; !gap {
			cursor, err = lastSeq(tx)
		}
	}
	if err == nil {
		_, err = tx.Exec(`INSERT INTO consumers (name, filter, cursor, gap, owner) VALUES (?, ?, ?, ?, ?)`, name, filter, cursor, gap, owner)
	}
	return cursor, gap, err
}

// Declare creates the client consumer name of user with filter, as its first attach would, unless it exists. The
// client then reads every event published after Declare, though it attaches later.
func (b *Bus) Declare(user, name, filter string) error {
	if !validFilter(filter) {
		return fmt.Errorf("bus: invalid filter %q", filter)
	}
	b.attachMu.Lock()
	defer b.attachMu.Unlock()
	tx, err := b.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	name = clientConsumer(user, name)
	if err = tx.QueryRow(`SELECT count(*) > 0 FROM consumers WHERE name = ?`, name).Scan(&exists); err != nil || exists {
		return err
	}
	if _, _, err = create(tx, name, filter, time.Now().Unix(), 0); err != nil {
		return err
	}
	return tx.Commit()
}

// detach ends the attachment; b.mu is held.
func (a *attachment) detach() {
	if !a.closed {
		a.closed = true
		close(a.stop)
	}
}

func (b *Bus) release(a *attachment) {
	b.mu.Lock()
	a.detach()
	if b.attached[a.name] == a {
		delete(b.attached, a.name)
	}
	b.mu.Unlock()
}

// The consumer's row is written only by the attachment that owns it: one taken over may still be finishing a
// pass, and must not move the new reader's cursor or touch its gap.

func (b *Bus) saveCursor(a *attachment, cursor int64) {
	if _, err := b.db.Exec(`UPDATE consumers SET cursor = ? WHERE name = ? AND owner = ? AND cursor < ?`,
		cursor, a.name, a.owner, cursor); err != nil {
		b.log.Error("bus consumer cursor not saved", "consumer", a.name, "error", err)
	}
}

// markGap stores a pending gap, with the cursor moved past the events that are gone.
func (b *Bus) markGap(a *attachment, to int64) {
	if _, err := b.db.Exec(`UPDATE consumers SET gap = 1, cursor = max(cursor, ?) WHERE name = ? AND owner = ?`,
		to, a.name, a.owner); err != nil {
		b.log.Error("bus consumer gap not stored", "consumer", a.name, "error", err)
	}
}

// clearGap stores that the consumer is done with its gap. Its caller retries a failure: a gap left stored would be
// delivered again after a restart, though it was handled.
func (b *Bus) clearGap(a *attachment) error {
	_, err := b.db.Exec(`UPDATE consumers SET gap = 0 WHERE name = ? AND owner = ?`, a.name, a.owner)
	return err
}

// read returns the durable events after seq, oldest first, or the point the log was pruned to when events after
// seq are gone.
func (b *Bus) read(after int64) ([]Message, int64, error) {
	// One transaction, so the prune mark and the events are of the same moment: a prune between the two would
	// otherwise hide the events it removed.
	tx, err := b.db.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var pruned int64
	if err = tx.QueryRow(`SELECT coalesce((SELECT value FROM meta WHERE key = 'pruned'), 0)`).Scan(&pruned); err != nil {
		return nil, 0, err
	}
	if after < pruned {
		return nil, pruned, nil
	}
	rows, err := tx.Query(`SELECT seq, topic, payload FROM events WHERE seq > ? ORDER BY seq LIMIT ?`, after, batch)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Message
	for rows.Next() {
		var m Message
		if err = rows.Scan(&m.Seq, &m.Topic, &m.Payload); err != nil {
			return nil, 0, err
		}
		out = append(out, m)
	}
	if err = rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, 0, nil
}

// Consume reads the durable consumer name in the engine: handler gets a Gap message first if one is pending, then
// each durable event on filter after the consumer's cursor, in order. A message is done with once handler returns
// nil; an error retries it after a pause. The returned function stops reading and returns once handler will not
// be called again; it must not be called from handler. The bus closes only once handler has returned.
func (b *Bus) Consume(name, filter string, handler func(Message) error) (func(), error) {
	if !b.track() {
		return nil, errors.New("bus: closed")
	}
	a, cursor, gap, err := b.attach(engineConsumer(name), filter)
	if err != nil {
		b.done.Done()
		return nil, err
	}
	exited := make(chan struct{})
	go func() {
		defer b.done.Done()
		defer close(exited)
		defer b.release(a)
		for {
			if gap {
				if !b.retry(a, func() error { return handler(Message{Gap: true, Seq: cursor}) }) {
					return
				}
				if !b.retry(a, func() error { return b.clearGap(a) }) {
					return
				}
				gap = false
			}
			wake, _ := b.waitFor()
			msgs, gapTo, err := b.read(cursor)
			var pause <-chan time.Time
			switch {
			case err != nil:
				b.log.Error("bus consumer read failed", "consumer", a.name, "error", err)
				pause = time.After(readRetry)
			case gapTo > 0:
				b.markGap(a, gapTo)
				cursor, gap = gapTo, true
				continue
			}
			for _, m := range msgs {
				select {
				case <-a.stop:
					return
				default:
				}
				if Match(filter, m.Topic) {
					if !b.retry(a, func() error { return handler(m) }) {
						return
					}
					b.saveCursor(a, m.Seq)
				}
				cursor = m.Seq
			}
			if len(msgs) > 0 {
				b.saveCursor(a, cursor) // past the events that were not this consumer's
			}
			if len(msgs) == batch {
				continue
			}
			select {
			case <-wake:
			case <-pause:
			case <-a.stop:
				return
			case <-b.closed:
				return
			}
		}
	}()
	return func() {
		b.release(a)
		<-exited
	}, nil
}

// engineConsumer and clientConsumer name consumers so that the engine's and each user's never meet: user names
// hold no slash.
func engineConsumer(name string) string       { return "engine/" + name }
func clientConsumer(user, name string) string { return "client/" + user + "/" + name }

// track counts a goroutine Close waits for, unless the bus is closing.
func (b *Bus) track() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-b.closed:
		return false
	default:
		b.done.Add(1)
		return true
	}
}

// retry calls f until it returns nil, pausing between tries; false when the attachment ends first.
func (b *Bus) retry(a *attachment, f func() error) bool {
	for pause := 100 * time.Millisecond; ; pause = min(2*pause, 30*time.Second) {
		err := f()
		if err == nil {
			return true
		}
		b.log.Warn("bus consumer will retry", "consumer", a.name, "error", err)
		select {
		case <-time.After(pause):
		case <-a.stop:
			return false
		case <-b.closed:
			return false
		}
	}
}

// prune removes the events every consumer is done with. Past MaxLog it removes the oldest of the rest too, down to
// three quarters of it, and records how far it went, so a consumer behind it learns of the gap.
func (b *Bus) prune() error {
	if err := b.skipUntaken(); err != nil {
		return err
	}
	tx, err := b.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM events WHERE seq <= (SELECT coalesce(min(cursor), (SELECT coalesce(max(seq), 0) FROM events)) FROM consumers)`); err != nil {
		return err
	}
	// A topic a queue stopped listening to is done with once the queue has read past the events it still takes.
	if _, err := tx.Exec(`DELETE FROM listens WHERE until >= 0 AND until <= coalesce((SELECT cursor FROM consumers WHERE name = listens.queue), until)`); err != nil {
		return err
	}
	var size int64
	if err := tx.QueryRow(`SELECT coalesce(sum(length(payload)), 0) FROM events`).Scan(&size); err != nil {
		return err
	}
	if size > b.opt.MaxLog {
		// The newest event whose later events alone fill three quarters of the cap, and every one before it, go.
		var last, dropped int64
		if err := tx.QueryRow(`SELECT coalesce(max(seq), 0), count(*) FROM (
			SELECT seq, sum(length(payload)) OVER (ORDER BY seq DESC ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS kept FROM events)
			WHERE kept > ?`, b.opt.MaxLog/4*3).Scan(&last, &dropped); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM events WHERE seq <= ?`, last); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('pruned', ?) ON CONFLICT (key) DO UPDATE SET value = max(value, excluded.value)`, last); err != nil {
			return err
		}
		if err := tx.QueryRow(`SELECT coalesce(sum(length(payload)), 0) FROM events`).Scan(&size); err != nil {
			return err
		}
		b.log.Warn("bus log over its cap: its oldest events were dropped before every consumer read them", "events", dropped, "cap", b.opt.MaxLog)
	}
	// Before the commit: a publish waits for it to insert, so its own count lands after this one.
	b.logBytes.Store(size)
	return tx.Commit()
}

func (b *Bus) pruneEvery(every time.Duration) {
	defer b.done.Done()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-b.pruneNow:
		case <-b.closed:
			return
		}
		if err := b.prune(); err != nil {
			b.log.Error("bus prune failed", "error", err)
		}
	}
}

// firstTaken returns the first event after cursor, up to upTo and published before before, that the consumer name
// takes: on its filter, or a queue's on a topic it listened to; 0 if none.
func (b *Bus) firstTaken(name, filter string, cursor, upTo, before int64) (int64, error) {
	match := func(_ int64, topic string) bool { return Match(filter, topic) }
	if isQueue(name) {
		l, err := b.loadListens(b.db, name, func(string) bool { return true })
		if err != nil {
			return 0, err
		}
		match = l.durable
	}
	rows, err := b.db.Query(`SELECT seq, topic FROM events WHERE seq > ? AND seq <= ? AND time < ? ORDER BY seq`, cursor, upTo, before)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var seq int64
		var topic string
		if err := rows.Scan(&seq, &topic); err != nil {
			return 0, err
		}
		if match(seq, topic) {
			return seq, nil
		}
	}
	return 0, rows.Err()
}

// skipUntaken moves each queue's cursor past the events it does not take, up to the first it does: a queue whose
// add-on is away holds in the log only what it listens to.
func (b *Bus) skipUntaken() error {
	upTo, err := lastSeq(b.db) // read first: a later event, which a new listen may take, is not passed over
	if err != nil {
		return err
	}
	// A queue behind the cap's cut is left to learn of its gap first.
	rows, err := b.db.Query(`SELECT name, cursor FROM consumers WHERE substr(name, 1, ?) = ? AND cursor < ?
		AND cursor >= coalesce((SELECT value FROM meta WHERE key = 'pruned'), 0)`, len(queuePrefix), queuePrefix, upTo)
	if err != nil {
		return err
	}
	type queue struct {
		name   string
		cursor int64
	}
	var queues []queue
	for rows.Next() {
		var q queue
		if err = rows.Scan(&q.name, &q.cursor); err != nil {
			break
		}
		queues = append(queues, q)
	}
	rows.Close()
	if err == nil {
		err = rows.Err()
	}
	for _, q := range queues {
		if err != nil {
			break
		}
		var first int64
		if first, err = b.firstTaken(q.name, "", q.cursor, upTo, math.MaxInt64); err == nil {
			to := upTo
			if first > 0 {
				to = first - 1
			}
			_, err = b.db.Exec(`UPDATE consumers SET cursor = max(cursor, ?) WHERE name = ?`, to, q.name)
		}
	}
	return err
}

// Behind names the durable consumers, in order, with an event on their filter (a queue's, on a topic it listened to)
// that they have not read and that was published more than age ago: one that is away or failing holds its events in
// the log until it reads them.
func (b *Bus) Behind(age time.Duration) ([]string, error) {
	type consumer struct {
		name, filter string
		cursor       int64
	}
	var all []consumer
	rows, err := b.db.Query(`SELECT name, filter, cursor FROM consumers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c consumer
		if err = rows.Scan(&c.name, &c.filter, &c.cursor); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, c)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	before := time.Now().Add(-age).Unix()
	var behind []string
	for _, c := range all {
		seq, err := b.firstTaken(c.name, c.filter, c.cursor, math.MaxInt64, before)
		if err != nil {
			return nil, err
		}
		if seq > 0 {
			behind = append(behind, c.name)
		}
	}
	return behind, nil
}
