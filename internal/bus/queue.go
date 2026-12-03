package bus

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A queue is an add-on's one way to receive events: the engine creates it while the add-on is enabled and its
// manifest declares topics to subscribe to, and deletes it when the add-on is disabled or removed; the add-on never
// creates or deletes one. Over its connection the add-on only listens to the topics it was granted, or stops. The
// queue holds an event when its topic was listened to as it was published: a durable one in the log, until the
// add-on acks it, as for any durable consumer; one that is not durable only while the add-on is connected, in memory,
// in order with the durable ones.

var (
	errNoQueue = errors.New("no queue")
	errTooMany = errors.New("too many topics listened to")
)

// queuePrefix names queues apart from the consumers clients name, which are under "client/".
const queuePrefix = "queue/"

func queueName(user string) string { return queuePrefix + user }
func isQueue(name string) bool     { return strings.HasPrefix(name, queuePrefix) }

// listen is a topic a queue listened to: it takes the events published after since and, once it stopped, up to
// until; until is -1 while it listens.
type listen struct {
	filter       string
	since, until int64
}

// listens are a queue's topics, as its connection keeps them: it alone changes them. mu is held through each change's
// write, so its consumer matches no durable event after since without it; a publish reads active, which never waits
// on the store.
type listens struct {
	mu     sync.Mutex
	rows   []listen
	keep   func(filter string) bool // the topics this copy takes of those stored
	active atomic.Pointer[[]string] // the filters of rows still listening
}

// maxListens is how many topics a queue may have listened to that it still takes events of.
const maxListens = 256

// changed publishes the active filters of rows, under mu.
func (l *listens) changed() {
	var active []string
	for _, r := range l.rows {
		if r.until < 0 {
			active = append(active, r.filter)
		}
	}
	l.active.Store(&active)
}

// durable reports whether the durable event seq on topic is the queue's.
func (l *listens) durable(seq int64, topic string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.rows {
		if seq > r.since && (r.until < 0 || seq <= r.until) && Match(r.filter, topic) {
			return true
		}
	}
	return false
}

// live reports whether an event on topic published now is the queue's.
func (l *listens) live(topic string) bool {
	active := l.active.Load()
	return active != nil && slices.ContainsFunc(*active, func(f string) bool { return Match(f, topic) })
}

// querier is the store, or a transaction in it.
type querier interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

func lastSeq(q querier) (seq int64, err error) {
	err = q.QueryRow(`SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'events'), 0)`).Scan(&seq)
	return seq, err
}

// loadListens reads queue's topics, those keep takes.
func (b *Bus) loadListens(q querier, queue string, keep func(filter string) bool) (*listens, error) {
	rows, err := q.Query(`SELECT filter, since, until FROM listens WHERE queue = ? ORDER BY rowid`, queue)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	l := &listens{keep: keep}
	for rows.Next() {
		var r listen
		if err := rows.Scan(&r.filter, &r.since, &r.until); err != nil {
			return nil, err
		}
		if keep(r.filter) {
			l.rows = append(l.rows, r)
		}
	}
	l.changed()
	return l, rows.Err()
}

// listenTo has queue take filter's events from now on, unless it already does. It forgets the topics the queue
// stopped listening to whose events it read, and refuses past maxListens.
func (b *Bus) listenTo(queue string, l *listens, filter string) error {
	l.mu.Lock() // held through the write, so no event after since is matched without it
	defer l.mu.Unlock()
	for _, r := range l.rows {
		if r.filter == filter && r.until < 0 {
			return nil
		}
	}
	tx, err := b.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	_, err = tx.Exec(`DELETE FROM listens WHERE queue = ? AND until >= 0 AND until <= (SELECT cursor FROM consumers WHERE name = ?)`, queue, queue)
	if err == nil {
		err = tx.QueryRow(`SELECT count(*) FROM listens WHERE queue = ?`, queue).Scan(&n)
	}
	if err == nil && n >= maxListens {
		err = errTooMany
	}
	var since int64
	if err == nil {
		since, err = lastSeq(tx)
	}
	if err == nil {
		_, err = tx.Exec(`INSERT INTO listens (queue, filter, since) VALUES (?, ?, ?)`, queue, filter, since)
	}
	var fresh *listens
	if err == nil {
		fresh, err = b.loadListens(tx, queue, l.keep)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err == nil {
		l.rows = fresh.rows
		l.changed()
	}
	return err
}

// stopListening has queue take no more of filter's events than those already published.
func (b *Bus) stopListening(queue string, l *listens, filter string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	tx, err := b.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	until, err := lastSeq(tx)
	if err == nil {
		_, err = tx.Exec(`UPDATE listens SET until = ? WHERE queue = ? AND filter = ? AND until < 0`, until, queue, filter)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err == nil {
		for i := range l.rows {
			if l.rows[i].filter == filter && l.rows[i].until < 0 {
				l.rows[i].until = until
			}
		}
		l.changed()
	}
	return err
}

// EnsureQueue creates the queue of client user, which then takes, from the end of the log, the topics it listens to.
func (b *Bus) EnsureQueue(user string) error {
	b.attachMu.Lock()
	defer b.attachMu.Unlock()
	tx, err := b.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err = tx.QueryRow(`SELECT count(*) > 0 FROM consumers WHERE name = ?`, queueName(user)).Scan(&exists); err != nil || exists {
		return err
	}
	if _, _, err = create(tx, queueName(user), "", time.Now().Unix(), 0); err != nil {
		return err
	}
	return tx.Commit()
}

// KeepQueues deletes every queue but those of the users in keep, and the topics each listens to that its grants in
// keep no longer cover. Their connections must be closed first (RemoveClient), so none uses them again.
func (b *Bus) KeepQueues(keep map[string][]string) error {
	b.attachMu.Lock()
	defer b.attachMu.Unlock()
	rows, err := b.db.Query(`SELECT queue, filter FROM listens UNION SELECT name, '' FROM consumers WHERE substr(name, 1, ?) = ?`, len(queuePrefix), queuePrefix)
	if err != nil {
		return err
	}
	type pair struct{ queue, filter string }
	var gone []pair
	for rows.Next() {
		var p pair
		if err = rows.Scan(&p.queue, &p.filter); err != nil {
			break
		}
		granted, ok := keep[strings.TrimPrefix(p.queue, queuePrefix)]
		if !ok || p.filter != "" && !Allowed(granted, p.filter) {
			gone = append(gone, p)
		}
	}
	rows.Close()
	if err == nil {
		err = rows.Err()
	}
	for _, p := range gone {
		if err != nil {
			break
		}
		if p.filter == "" {
			if _, err = b.db.Exec(`DELETE FROM consumers WHERE name = ?`, p.queue); err == nil {
				_, err = b.db.Exec(`DELETE FROM listens WHERE queue = ?`, p.queue)
			}
		} else {
			_, err = b.db.Exec(`DELETE FROM listens WHERE queue = ? AND filter = ?`, p.queue, p.filter)
		}
	}
	return err
}
