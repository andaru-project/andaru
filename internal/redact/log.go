package redact

import (
	"context"
	"encoding"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"syscall"
	"unicode"
)

// Stderr is the process's standard error, scrubbed (Writer), and makes the default loggers, slog's and the log
// package's, write to it through Handler. Every Andaru program's main starts with it, which a test checks: what a
// program writes to standard error reaches the journal, and from there a remote syslog server. When standard error
// is the journal (journalStream), each record carries its level as the journal's priority (leveled), and what the
// program writes to the returned writer itself, a failure it reports, an error's.
func Stderr() io.Writer {
	w := Writer(os.Stderr)
	var h slog.Handler = slog.NewTextHandler(w, nil)
	if journalStream(os.Getenv("JOURNAL_STREAM"), os.Stderr) {
		h = leveled(w)
		w = prefixed{w, "<3>"}
	}
	slog.SetDefault(slog.New(Handler(h)))
	return w
}

// journalStream reports whether f is the journal stream systemd names in stream, the value of $JOURNAL_STREAM:
// "<device>:<inode>" of the stream it connected the service's standard output or error to. A child whose standard
// error is a pipe inherits the variable but not the stream, so the variable alone does not say it (systemd.exec(5)).
func journalStream(stream string, f *os.File) bool {
	if stream == "" {
		return false
	}
	fi, err := f.Stat() // not f.Fd(), which would set the descriptor blocking
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && stream == fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}

// leveled is a text handler writing each record to w behind the sd-daemon prefix of its level's syslog priority:
// "<3>" for an error, "<4>" a warning, "<6>" information and "<7>" debugging (sd-daemon(3)). The journal reads the
// prefix of a line on a service's standard output or error as the line's priority (SyslogLevelPrefix=, on by
// default) and strips it; without it, every line is information.
func leveled(w io.Writer) slog.Handler {
	var l leveledHandler
	for i, p := range []string{"<7>", "<6>", "<4>", "<3>"} {
		l[i] = slog.NewTextHandler(prefixed{w, p}, nil)
	}
	return l
}

// leveledHandler holds a handler per priority: debug, info, warn and error.
type leveledHandler [4]slog.Handler

func (l leveledHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return l[0].Enabled(ctx, level)
}

func (l leveledHandler) Handle(ctx context.Context, r slog.Record) error {
	i := 0
	switch {
	case r.Level >= slog.LevelError:
		i = 3
	case r.Level >= slog.LevelWarn:
		i = 2
	case r.Level >= slog.LevelInfo:
		i = 1
	}
	return l[i].Handle(ctx, r)
}

func (l leveledHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	for i := range l {
		l[i] = l[i].WithAttrs(attrs)
	}
	return l
}

func (l leveledHandler) WithGroup(name string) slog.Handler {
	for i := range l {
		l[i] = l[i].WithGroup(name)
	}
	return l
}

// prefixed is w with each line of a write behind prefix; a text handler writes a record at a time, and fmt's Fprintln
// a line. A write that ends inside a line is taken to end it.
type prefixed struct {
	w      io.Writer
	prefix string
}

func (p prefixed) Write(b []byte) (int, error) {
	text, end := strings.CutSuffix(string(b), "\n")
	text = p.prefix + strings.ReplaceAll(text, "\n", "\n"+p.prefix)
	if end {
		text += "\n"
	}
	if _, err := io.WriteString(p.w, text); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Writer is w with each write scrubbed of the secrets this process knows (Known), as Text scrubs text. Each write is
// scrubbed on its own: fmt's and slog's write a line at a time.
func Writer(w io.Writer) io.Writer { return writer{w} }

type writer struct{ w io.Writer }

func (w writer) Write(p []byte) (int, error) {
	if _, err := io.WriteString(w.w, Text(string(p), Known())); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Handler is h with each record scrubbed before h writes it: its message and attributes' texts, of the secrets this
// process knows (Known); and the value of an attribute, or of a key in a map an attribute holds (masked), whose name
// says it holds a secret (Secret), whatever it is.
// An attribute added to a logger (WithAttrs) is scrubbed of the secrets known then.
// A record about cancelled work (cancelled) is logged at debug level: cancelling is what someone asked for, not a
// failure.
func Handler(h slog.Handler) slog.Handler { return handler{h} }

type handler struct{ next slog.Handler }

func (h handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h handler) Handle(ctx context.Context, r slog.Record) error {
	level := r.Level
	if level > slog.LevelDebug && cancelled(ctx, r) {
		level = slog.LevelDebug
		if !h.next.Enabled(ctx, level) {
			return nil
		}
	}
	forms := Known()
	c := slog.NewRecord(r.Time, level, Text(r.Message, forms), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		c.AddAttrs(attr(a, forms))
		return true
	})
	return h.next.Handle(ctx, c)
}

// cancelled reports whether r is about work that was cancelled: logged with a context cancelled for no failure (a
// request its client left, or a program's work when it stops; not work a failure ended, such as storage's), or with
// an error that is a cancellation (such as a helper the engine's stop ended). A deadline that passed is not one.
func cancelled(ctx context.Context, r slog.Record) bool {
	if errors.Is(context.Cause(ctx), context.Canceled) {
		return true
	}
	found := false
	r.Attrs(func(a slog.Attr) bool {
		err, ok := a.Value.Any().(error)
		// A typed nil's Unwrap may dereference it.
		if v := reflect.ValueOf(err); ok && !(v.Kind() == reflect.Pointer && v.IsNil()) {
			found = errors.Is(err, context.Canceled)
		}
		return !found
	})
	return found
}

func (h handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	forms, c := Known(), make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		c[i] = attr(a, forms)
	}
	return handler{h.next.WithAttrs(c)}
}

func (h handler) WithGroup(name string) slog.Handler { return handler{h.next.WithGroup(name)} }

func attr(a slog.Attr, forms []string) slog.Attr {
	if Secret(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, Text(v.String(), forms))
	case slog.KindGroup:
		group := v.Group()
		c := make([]any, len(group))
		for i, g := range group {
			c[i] = attr(g, forms)
		}
		return slog.Group(a.Key, c...)
	case slog.KindAny:
		if m, ok := masked(v.Any()); ok {
			v = slog.AnyValue(m)
		}
		if len(forms) == 0 {
			break
		}
		s, ok := printed(v.Any())
		if !ok {
			return slog.String(a.Key, Redacted) // its error, which may hold the value
		}
		if t := Text(s, forms); t != s {
			return slog.String(a.Key, t)
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}

// masked is x, a map keyed by text, with the value of each key that names a secret (Secret) Redacted, in the maps
// that are its values too, printed as a plain map even when its type prints itself; false when x is no such map or
// none of its keys names one. A map within a slice, a pointer or a struct is not looked into.
func masked(x any) (any, bool) {
	v := reflect.ValueOf(x)
	if v.Kind() != reflect.Map || v.Type().Key().Kind() != reflect.String {
		return x, false
	}
	c, changed := make(map[string]any, v.Len()), false
	for it := v.MapRange(); it.Next(); {
		k := it.Key().String()
		if Secret(k) {
			c[k], changed = Redacted, true
			continue
		}
		m, inner := masked(it.Value().Interface())
		c[k], changed = m, changed || inner
	}
	if !changed {
		return x, false
	}
	return c, true
}

// printed is x as slog's text handler prints it: a nil pointer as <nil>, through MarshalText, a byte slice as text,
// else as %+v; false when MarshalText fails or panics.
func printed(x any) (s string, ok bool) {
	v := reflect.ValueOf(x)
	if v.Kind() == reflect.Pointer && v.IsNil() {
		return "<nil>", true
	}
	if t, is := x.(encoding.TextMarshaler); is {
		defer func() {
			if recover() != nil {
				s, ok = "", false
			}
		}()
		b, err := t.MarshalText()
		return string(b), err == nil
	}
	if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		return string(v.Bytes()), true
	}
	return fmt.Sprintf("%+v", x), true
}

// secretParts are the name parts that say an attribute holds a secret; publicNames, names with one that do not.
var (
	secretParts = map[string]bool{"password": true, "passwd": true, "passphrase": true, "secret": true, "secrets": true,
		"token": true, "tokens": true, "key": true, "keys": true, "apikey": true, "auth": true, "authorization": true,
		"credential": true, "credentials": true, "psk": true, "private": true}
	publicNames = map[string]bool{"publickey": true, "keyid": true, "tokenexpiry": true}
)

// Secret reports whether an attribute named name holds a secret: one of its parts, split at case changes, digits and
// punctuation, is a word such as password, token or key (apiKey, auth_token, PSK); keyboard and monkey are not. A few
// names with such a part that hold none (publicKey, keyId, tokenExpiry) are allowed.
func Secret(name string) bool {
	joined := strings.ToLower(strings.Map(func(c rune) rune {
		if unicode.IsLetter(c) || unicode.IsDigit(c) {
			return c
		}
		return -1
	}, name))
	if publicNames[joined] {
		return false
	}
	var part []rune
	runes := []rune(name)
	for i, c := range runes {
		if !unicode.IsLetter(c) {
			if secretParts[strings.ToLower(string(part))] {
				return true
			}
			part = part[:0]
			continue
		}
		// A part ends before an upper-case letter that follows a lower-case one, or that starts a word after an
		// acronym (the K in "APIKey").
		if len(part) > 0 && unicode.IsUpper(c) && (unicode.IsLower(runes[i-1]) || i+1 < len(runes) && unicode.IsLower(runes[i+1])) {
			if secretParts[strings.ToLower(string(part))] {
				return true
			}
			part = part[:0]
		}
		part = append(part, c)
	}
	return secretParts[strings.ToLower(string(part))]
}
