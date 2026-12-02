// Package notify keeps the notifications an administrator must hear about without looking for them. Notifications
// are durable events on the bus, on notification/<source>; the layer is their only reader. It keeps the active ones
// in its own store, ends one when its source clears it or someone dismisses it, and tells the web UI of each change
// with a non-durable notifications/changed event.
package notify

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	_ "github.com/ncruces/go-sqlite3/driver"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the notifications layer.
const (
	missedSubject msg.Key = "notify.missed.subject"
	missedDetail  msg.Key = "notify.missed.detail"
)

// Topics, event types and the consumer the layer reads.
const (
	Filter       = "notification/#"
	ChangedTopic = "notifications/changed"
	ChangedType  = "notifications.changed"
	RaisedType   = "notification.raised.v1"
	ClearedType  = "notification.cleared.v1"
	consumer     = "notifications"
)

// Severities, from the least to the most urgent.
const (
	Info     = "info"
	Warning  = "warning"
	Critical = "critical"
)

// The history keeps ended notifications for this long, and at most this many.
const (
	historyAge  = 30 * 24 * time.Hour
	historySize = 500
)

// detailMax is the longest {detail} of a detail message, in bytes; linesMax the most lines a detail may add.
const (
	detailMax = 4096
	linesMax  = 32
)

// Raise is what a source says about one of its notifications: data of a notification.raised.v1 event. Subject and
// Detail are messages the web UI renders in the user's language, and a channel with no web UI in its own; Lines add
// one message each after the detail, such as each name's reason an alias failed. A source that sends plain text has it
// read as the {detail} of common.detail. An add-on sends plain text or its own messages (addonTexts).
type Raise struct {
	Key      string       `json:"key"`
	Severity string       `json:"severity"`
	Subject  *msg.Error   `json:"subject,omitempty"`
	Detail   *msg.Error   `json:"detail,omitempty"`
	Lines    []*msg.Error `json:"lines,omitempty"`
	Link     string       `json:"link,omitempty"`
	Requires string       `json:"requires,omitempty"`
}

// Body is the detail and its lines in locale, one per line: what a channel with no web UI sends under the subject.
func (r Raise) Body(locale string) string {
	var parts []string
	for _, m := range append([]*msg.Error{r.Detail}, r.Lines...) {
		if m != nil {
			parts = append(parts, m.In(locale))
		}
	}
	return strings.Join(parts, "\n")
}

// Notification is an active notification.
type Notification struct {
	ID     int64     `json:"id"`
	Source string    `json:"source"`
	Raised time.Time `json:"raised"`
	// Updated is when it was raised or last changed.
	Updated time.Time `json:"updated"`
	Raise
}

// Layer is the notifications' reader and store.
type Layer struct {
	db      *sql.DB
	events  *bus.Bus
	stop    func()
	log     *slog.Logger
	deliver Deliver
	addons  Addons
	secrets Secrets
	// tried counts the tries of the event at seq whose add-on catalogs or secrets could not be read (addonTries).
	seq   int64
	tried map[string]int // by stage
}

// addonTries bounds the tries of an event whose add-on catalogs or secrets cannot be read, about 50 seconds of the bus's pauses:
// the bus hands events on in order, so retrying it for ever would hold up every notification after it.
var addonTries = 10

// Deliver hands a raise on to the channels that send it: e is its event, and payload that event as the bus carried
// it. It is called once the raise is recorded, and again for an event delivered again, so what it publishes must be
// known by e.ID. An error retries the event.
type Deliver func(e bus.Event, r Raise, payload []byte) error

// Open opens the store at path and starts reading notifications from events, handing each raise to deliver, if not
// nil. The messages an add-on's notifications name are read from its catalogs, as addons gives them. Every raise is
// scrubbed of the values secrets gives (Scrub) before it is recorded or handed on. It attaches its consumer before it
// returns, so a list read after Open never misses a notification published after it.
func Open(path string, events *bus.Bus, log *slog.Logger, deliver Deliver, addons Addons, secrets Secrets) (*Layer, error) {
	db, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: path}).EscapedPath()+"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)&_txlock=deferred")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS active (
			id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL,
			subject TEXT NOT NULL, detail TEXT NOT NULL, link TEXT NOT NULL, requires TEXT NOT NULL,
			raised INTEGER NOT NULL, updated INTEGER NOT NULL, UNIQUE (source, key));
		CREATE TABLE IF NOT EXISTS history (
			id INTEGER PRIMARY KEY, source TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL,
			subject TEXT NOT NULL, raised INTEGER NOT NULL, ended INTEGER NOT NULL, dismissed_by TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS seen (
			source TEXT NOT NULL, event TEXT NOT NULL, time INTEGER NOT NULL, PRIMARY KEY (source, event)) WITHOUT ROWID;
		CREATE INDEX IF NOT EXISTS seen_time ON seen (time);
		CREATE INDEX IF NOT EXISTS history_ended ON history (ended)`); err == nil {
		err = expire(db)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	l := &Layer{db: db, events: events, log: log, deliver: deliver, addons: addons, secrets: secrets}
	if l.stop, err = events.Consume(consumer, Filter, l.handle); err != nil {
		db.Close()
		return nil, err
	}
	return l, nil
}

// Close stops reading and closes the store.
func (l *Layer) Close() error {
	l.stop()
	return l.db.Close()
}

// Active lists the active notifications, the newest first.
func (l *Layer) Active() ([]Notification, error) {
	rows, err := l.db.Query(`SELECT id, source, key, severity, subject, detail, link, requires, raised, updated
		FROM active ORDER BY updated DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Notification{}
	for rows.Next() {
		var n Notification
		var raised, updated int64
		var subject, detail string
		if err = rows.Scan(&n.ID, &n.Source, &n.Key, &n.Severity, &subject, &detail, &n.Link, &n.Requires, &raised, &updated); err != nil {
			return nil, err
		}
		n.Subject, n.Detail, n.Lines = load(subject, detail)
		n.Raised, n.Updated = time.UnixMilli(raised).UTC(), time.UnixMilli(updated).UTC()
		list = append(list, n)
	}
	return list, rows.Err()
}

// Times in the store are Unix milliseconds. What is kept of ended notifications and of events seen expires with
// age at each start and each event, besides the history's limit in size at each end.
// Each DELETE is its own call: the driver binds arguments to a single statement only.
func expire(db interface {
	Exec(string, ...any) (sql.Result, error)
}) error {
	before := time.Now().Add(-historyAge).UnixMilli()
	if _, err := db.Exec(`DELETE FROM history WHERE ended < ?`, before); err != nil {
		return err
	}
	_, err := db.Exec(`DELETE FROM seen WHERE time < ?`, before)
	return err
}

// Dismiss ends the active notification id on behalf of by, if sees says by may see what it requires. It comes back
// if its source raises it again. False when there is no such notification by may see.
func (l *Layer) Dismiss(id int64, by string, sees func(requires string) bool) (bool, error) {
	tx, err := l.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// Read in the transaction that ends it: a raise in between may have changed what it requires.
	var requires string
	if err = tx.QueryRow(`SELECT requires FROM active WHERE id = ?`, id).Scan(&requires); errors.Is(err, sql.ErrNoRows) || err == nil && !sees(requires) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	ended, err := end(tx, `id = ?`, []any{id}, by)
	if err != nil || !ended {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	l.changed()
	return true, nil
}

// Publish raises or clears a notification of source: r with an empty Severity is a clear of r.Key. The event is
// durable, and in the bus's log when Publish returns.
func Publish(events *bus.Bus, source string, r Raise) error {
	topic, payload, err := Event(source, r)
	if err != nil {
		return err
	}
	return events.Publish(topic, payload, true)
}

// Event is the topic and payload that raise or clear a notification of source, as Publish sends them, for a process
// that publishes through a bus.Client.
func Event(source string, r Raise) (topic string, payload []byte, err error) {
	typ, data := RaisedType, any(r)
	if r.Severity == "" {
		typ, data = ClearedType, map[string]string{"key": r.Key}
	}
	payload, err = bus.NewEvent(typ, source, data)
	return "notification/" + source, payload, err
}

func (l *Layer) handle(m bus.Message) error {
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var change, send bool
	var r Raise
	e := bus.Event{Data: &r}
	payload := m.Payload
	if m.Gap {
		// Notifications aged out of the bus, or its store was replaced: some may never have reached the layer.
		l.log.Warn("notifications may have been missed")
		r = Raise{Key: "missed", Severity: Warning, Subject: msg.New(missedSubject), Detail: msg.New(missedDetail)}
		e = bus.Event{ID: uuid.NewString(), Type: RaisedType, Time: time.Now().UTC(), Source: "notifications", Data: r}
		if change, err = raise(tx, e.Source, r, e.Time); err == nil && change {
			payload, err = json.Marshal(e)
			send = err == nil
		}
	} else if change, send, err = l.apply(tx, m, &e); send && err == nil {
		// The channels get the event as the layer read it, so a webhook gets every text as a message, plain text an
		// add-on or an older engine sent included.
		payload, err = json.Marshal(e)
	}
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if change {
		l.changed()
	}
	// The channels hear of the raise once it is recorded, and again if it comes again: their jobs keep its ID. A
	// failure is logged, not retried: retrying the event would hold up every notification after it.
	if send && l.deliver != nil {
		if err := l.deliver(e, r, payload); err != nil {
			l.log.Error("notification not handed on to its channels", "source", e.Source, "key", r.Key, "error", err)
		}
	}
	return nil
}

// apply records the event in m, decoded into e, and says whether the list changed and whether the event is a raise
// the channels should hear of: one that changed the list, or one seen before. An event it cannot read is logged and
// skipped: retrying it would hold up every notification after it.
func (l *Layer) apply(tx *sql.Tx, m bus.Message, e *bus.Event) (change, send bool, err error) {
	r := e.Data.(*Raise)
	err = json.Unmarshal(m.Payload, e)
	if r.Detail != nil && r.Detail.Key == msg.Detail && r.Detail.Error() == "" {
		r.Detail = nil // plain text's empty detail is none
	}
	if slug, isAddon := strings.CutPrefix(e.Source, "addon."); err == nil && isAddon && e.Type == RaisedType && addon.ValidSlug(slug) && m.Topic == "notification/"+e.Source {
		// An add-on's texts are its own: plain, or its catalogs' messages, never the engine's keys.
		var data struct{ Data json.RawMessage }
		if err = json.Unmarshal(m.Payload, &data); err == nil {
			var retry error
			if err, retry = addonTexts(data.Data, slug, l.addons, r); retry != nil {
				if l.again(m.Seq, "catalogs") {
					return false, false, retry
				}
				err = fmt.Errorf("add-on catalogs unread after %d tries: %w", l.tried["catalogs"], retry)
			}
		}
	}
	if err == nil {
		err = validate(m.Topic, *e, *r)
	}
	if err != nil {
		l.log.Error("notification skipped", "topic", m.Topic, "seq", m.Seq, "error", err)
		return false, false, nil
	}
	raised := e.Type == RaisedType
	if raised && l.secrets != nil {
		// Before anything is recorded or sent: an event seen before is sent again, as it reads now.
		values, err := l.secrets()
		if err != nil && l.again(m.Seq, "secrets") {
			return false, false, fmt.Errorf("read the secrets to keep out of a notification: %w", err)
		} else if err != nil {
			// Skipped, not passed on: its texts may hold a secret.
			l.log.Error("notification skipped: secrets unread", "topic", m.Topic, "seq", m.Seq, "tries", l.tried["secrets"], "error", err)
			return false, false, nil
		}
		if !Scrub(r, values) {
			l.log.Error("notification skipped: its key holds a secret", "topic", m.Topic, "seq", m.Seq)
			return false, false, nil
		}
	}
	// An event seen before is one delivered again after a crash: it changes nothing twice.
	res, err := tx.Exec(`INSERT INTO seen (source, event, time) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, e.Source, e.ID, time.Now().UnixMilli())
	if err != nil {
		return false, false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, raised, err
	}
	if err = expire(tx); err != nil {
		return false, false, err
	}
	if !raised {
		l.log.Info("notification", "type", e.Type, "source", e.Source, "key", r.Key)
		change, err = end(tx, `source = ? AND key = ?`, []any{e.Source, r.Key}, "")
		return change, false, err
	}
	l.log.Info("notification", "type", e.Type, "source", e.Source, "key", r.Key, "severity", r.Severity, "subject", r.Subject.Error())
	// An event from the future is dated now: a source does not keep its notification on top by its clock. One read
	// late, from a backlog, keeps the time it happened.
	at := time.Now()
	if e.Time.Before(at) {
		at = e.Time
	}
	change, err = raise(tx, e.Source, *r, at)
	return change, change, err
}

// again counts a try of the event at seq that could not read what it needs (stage), and says whether to try it again.
// Each stage has its own tries, kept until the next event.
func (l *Layer) again(seq int64, stage string) bool {
	if l.seq != seq || l.tried == nil {
		l.seq, l.tried = seq, map[string]int{}
	}
	l.tried[stage]++
	return l.tried[stage] < addonTries
}

// text is valid UTF-8 of at most max bytes with no control character but the line breaks lines allows, and no
// invisible one that hides, reorders or breaks what is shown: format characters (bidi controls, zero-width spaces,
// tags) and the line and paragraph separators. The zero-width joiner and non-joiner stay: emoji and many scripts
// need them.
func text(s string, max int, lines bool) bool {
	return utf8.ValidString(s) && len(s) <= max && !strings.ContainsFunc(s, func(c rune) bool { return banned(c, lines) })
}

// banned reports whether text may not hold c: control characters (but a new line where lines may break), invisible
// format characters other than the zero-width joiner and non-joiner, and line and paragraph separators.
func banned(c rune, lines bool) bool {
	return unicode.IsControl(c) && !(lines && c == '\n') || unicode.Is(unicode.Cf, c) && c != '\u200c' && c != '\u200d' ||
		c == '\u2028' || c == '\u2029'
}

// Detail makes s, such as an error a tool wrote, a detail the layer accepts: what text may not hold becomes a space,
// and it is cut to the detail's limit, ending in an ellipsis that says so (Scrub looks there for a secret cut short).
func Detail(s string) string { return clean(s, detailMax, true) }

// Subject makes s a subject the layer accepts, as Detail does a detail: one line of at most 256 bytes.
func Subject(s string) string { return clean(s, 256, false) }

func clean(s string, max int, lines bool) string {
	s = strings.Map(func(c rune) rune {
		if banned(c, lines) {
			return ' '
		}
		return c
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max-len(ellipsis)], "") + ellipsis // drops a character the cut split
	}
	return s
}

// message reports whether m is a message the layer accepts: a key, and params that are numbers, booleans, text as a
// subject holds, or a message such as the reason in "{name}: {reason}" (once, not within another). In a detail
// (lines), its {detail}, text from elsewhere, may be as long as a detail and break lines. An add-on's message holds
// its texts by locale and its arguments, each as its {detail} may be (addonTexts drops a locale's text over it).
func message(m *msg.Error, lines bool) bool {
	return m.Key != "" && text(string(m.Key), 256, false) && text(m.Error(), 2*detailMax, lines) && params(m.Params, lines, true)
}

func params(p map[string]any, lines, nest bool) bool {
	for k, v := range p {
		if strs, ok := v.(map[string]any); ok && nest && (k == "texts" || k == "args") { // an add-on's message
			for _, s := range strs {
				if s, ok := s.(string); !ok || lines && !text(s, detailMax, true) || !lines && !text(s, 256, false) {
					return false
				}
			}
			continue
		}
		switch v := v.(type) {
		case string:
			if long := lines && k == "detail"; long && !text(v, detailMax, true) || !long && !text(v, 256, false) {
				return false
			}
		case float64, bool: // as JSON decodes them
		case map[string]any: // a message, as JSON decodes it
			key, ok := v["key"].(string)
			inner, isMap := v["params"].(map[string]any)
			if !nest || !ok || key == "" || !text(key, 256, false) || v["params"] != nil && !isMap || !params(inner, lines, false) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// Clip is m with its string params, text from elsewhere, made what the layer accepts: its {detail} as Detail makes it,
// any other as Subject does, and a message's as Clip does. A message within that one, or a param that is no text,
// number, boolean or message, becomes its English.
func Clip(m *msg.Error) *msg.Error { return clip(m, true) }

func clip(m *msg.Error, nest bool) *msg.Error {
	if m == nil {
		return nil
	}
	p := maps.Clone(m.Params)
	for k, v := range p {
		if j, ok := v.(map[string]any); ok { // a message, as JSON decodes it
			var m msg.Error
			b, _ := json.Marshal(j)
			if text, _ := j["message"].(string); json.Unmarshal(b, &m) != nil || m.Key == "" {
				v = text
			} else {
				v = &m
			}
			p[k] = v
		}
		switch v := v.(type) {
		case string:
			if k == "detail" {
				p[k] = Detail(v)
			} else {
				p[k] = Subject(v)
			}
		case *msg.Error:
			if nest && v != nil {
				p[k] = clip(v, false)
			} else {
				p[k] = Subject(v.Error())
			}
		case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		default:
			p[k] = Subject(fmt.Sprint(v))
		}
	}
	return m.With(p)
}

// stored is a message as the store keeps it: its key and params, not its English, which a new catalog may change.
type stored struct {
	Key    msg.Key        `json:"key"`
	Params map[string]any `json:"params,omitempty"`
}

func keep(m *msg.Error) *stored {
	if m == nil {
		return nil
	}
	p := maps.Clone(m.Params)
	for k, v := range p {
		switch v := v.(type) {
		case *msg.Error:
			p[k] = keep(v)
		case map[string]any: // a message as JSON decodes it, or an add-on message's texts or arguments, kept whole
			if k != "texts" && k != "args" {
				v = maps.Clone(v)
				delete(v, "message")
				p[k] = v
			}
		}
	}
	return &stored{m.Key, p}
}

// save is r's subject and detail as the store keeps them, JSON, so a raise that changes a key or a param changes them.
func save(r Raise) (subject, detail string, err error) {
	b, err := json.Marshal(keep(r.Subject))
	if err != nil || r.Detail == nil && len(r.Lines) == 0 {
		return string(b), "", err
	}
	d := struct {
		Detail *stored   `json:"detail,omitempty"`
		Lines  []*stored `json:"lines,omitempty"`
	}{Detail: keep(r.Detail)}
	for _, l := range r.Lines {
		d.Lines = append(d.Lines, keep(l))
	}
	db, err := json.Marshal(d)
	return string(b), string(db), err
}

// load reads what save wrote, or the plain text a store held before notifications had keys, as common.detail.
func load(subject, detail string) (s, d *msg.Error, lines []*msg.Error) {
	read := func(text string, into any) bool {
		return strings.HasPrefix(text, "{") && json.Unmarshal([]byte(text), into) == nil
	}
	plain := func(text string) *msg.Error { return msg.New(msg.Detail).With(map[string]any{"detail": text}) }
	if !read(subject, &s) || s == nil || s.Key == "" { // plain text that only looks like JSON stays text
		s = plain(subject)
	}
	var sd struct {
		Detail *msg.Error   `json:"detail"`
		Lines  []*msg.Error `json:"lines"`
	}
	switch {
	case read(detail, &sd) && (sd.Detail != nil && sd.Detail.Key != "" || len(sd.Lines) > 0):
		return s, sd.Detail, sd.Lines
	case detail != "":
		return s, plain(detail), nil
	}
	return s, nil, nil
}

// path reports whether link is a path in the web UI: one a browser cannot read as another site's (//host, /\host).
func path(link string) bool {
	u, err := url.Parse(link)
	return err == nil && u.Scheme == "" && u.Host == "" && strings.HasPrefix(link, "/") && !strings.HasPrefix(link, "//") &&
		!strings.Contains(link, "\\") && text(link, 1024, false)
}

func validate(topic string, e bus.Event, r Raise) error {
	slug, isAddon := strings.CutPrefix(e.Source, "addon.")
	switch {
	case e.ID == "" || len(e.ID) > 64:
		return errors.New("invalid event ID")
	case e.Time.Before(time.Unix(0, 0)): // none, or one JSON cannot write back
		return errors.New("no time, or one before 1970")
	case topic != "notification/"+e.Source:
		return fmt.Errorf("source %q does not match the topic", e.Source)
	case isAddon && !addon.ValidSlug(slug):
		return fmt.Errorf("invalid add-on source %q", e.Source)
	case r.Key == "" || !text(r.Key, 256, false):
		return errors.New("invalid key")
	case e.Type == ClearedType:
		return nil
	case e.Type != RaisedType:
		return fmt.Errorf("unknown type %q", e.Type)
	case r.Severity != Info && r.Severity != Warning && r.Severity != Critical:
		return fmt.Errorf("unknown severity %q", r.Severity)
	case r.Subject == nil || r.Subject.Error() == "" || !message(r.Subject, false):
		return errors.New("invalid subject")
	case r.Detail != nil && !message(r.Detail, true) || len(r.Lines) > linesMax || slices.ContainsFunc(r.Lines, func(m *msg.Error) bool { return m == nil || !message(m, true) }):
		return errors.New("invalid detail")
	case isAddon && slices.ContainsFunc(append([]*msg.Error{r.Subject, r.Detail}, r.Lines...), func(m *msg.Error) bool { return m != nil && m.Key != msg.Detail }):
		return errors.New("an add-on's texts are plain text or its own messages") // as addonTexts reads them
	case r.Link != "" && !path(r.Link):
		return errors.New("a link must be a path in the web UI")
	case r.Requires != "" && !slices.Contains(authz.Catalog(), authz.Capability(r.Requires)):
		return fmt.Errorf("unknown capability %q", r.Requires)
	case isAddon && r.Link != "" && r.Link != "/system/addons" && r.Link != "/system/addons/"+slug:
		return fmt.Errorf("add-on link %q must be /system/addons or /system/addons/%s", r.Link, slug)
	case isAddon && r.Requires != string(authz.AddonsRead):
		return fmt.Errorf("add-on notifications must require %s", authz.AddonsRead)
	}
	return nil
}

// raise adds or updates the notification; false when it is already active as raised.
func raise(tx *sql.Tx, source string, r Raise, at time.Time) (bool, error) {
	subject, detail, err := save(r)
	if err != nil {
		return false, err
	}
	// A row from before notifications had keys holds their English: the same English is the same notification, which
	// is rewritten keyed, not sent again.
	var was struct{ severity, subject, detail, link, requires string }
	err = tx.QueryRow(`SELECT severity, subject, detail, link, requires FROM active WHERE source = ? AND key = ?`, source, r.Key).
		Scan(&was.severity, &was.subject, &was.detail, &was.link, &was.requires)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	legacy := err == nil && !strings.HasPrefix(was.subject, "{") && was.severity == r.Severity && was.link == r.Link &&
		was.requires == r.Requires && was.subject == r.Subject.Error() && was.detail == r.Body("en")
	res, err := tx.Exec(`INSERT INTO active (source, key, severity, subject, detail, link, requires, raised, updated)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (source, key) DO UPDATE SET severity = excluded.severity, subject = excluded.subject,
			detail = excluded.detail, link = excluded.link, requires = excluded.requires, updated = max(updated, excluded.updated)
		WHERE (severity, subject, detail, link, requires) IS NOT (excluded.severity, excluded.subject, excluded.detail, excluded.link, excluded.requires)`,
		source, r.Key, r.Severity, subject, detail, r.Link, r.Requires, at.UnixMilli(), at.UnixMilli())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0 && !legacy, err
}

// end moves the active notifications matching where to the history; false when none matched.
func end(tx *sql.Tx, where string, args []any, dismissedBy string) (bool, error) {
	now := time.Now()
	res, err := tx.Exec(`INSERT INTO history (source, key, severity, subject, raised, ended, dismissed_by)
		SELECT source, key, severity, subject, raised, ?, ? FROM active WHERE `+where, append([]any{now.UnixMilli(), dismissedBy}, args...)...)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	if _, err = tx.Exec(`DELETE FROM active WHERE `+where, args...); err != nil {
		return false, err
	}
	_, err = tx.Exec(`DELETE FROM history WHERE id <= (SELECT max(id) FROM history) - ?`, historySize)
	return err == nil, err
}

// changed tells subscribers, the web UI's event streams, that the list changed. It is not durable: a stream reads
// the list again whenever it opens.
func (l *Layer) changed() {
	payload, err := bus.NewEvent(ChangedType, "engine", struct{}{})
	if err == nil {
		err = l.events.Publish(ChangedTopic, payload, false)
	}
	if err != nil {
		l.log.Warn("publish notifications changed", "error", err)
	}
}
