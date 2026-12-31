package redact

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/secret"
)

// testSecrets are a secret store's values, by a name that says what each is for.
var testSecrets = map[string]secret.SecretValue{
	"hookURL":   "https://hooks.example/T0KEN/abc?x=1&y=2",
	"apiToken":  "s3cr3t-T0ken+/=",
	"password":  "hunter2!x",
	"quoted":    `pa"ss\word`,
	"pin":       "12345", // too short to look for
	"overlapA":  "abcdefgh",
	"overlapB":  "efghijkl",
	"tlsKey":    "-----BEGIN KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END KEY-----",
	"sameValue": "hunter2!x", // the same value under another name
	"html":      `p"ss<w0rd&x/y`,
	"userURL":   "https://bob:pw-secret@hooks.example/T0KEN-abcdef",
	"lanURL":    "http://webhook:9000/hook-path",
	"idnURL":    "https://Bücher.example/hook",
	"argKey":    "sk-live-abcdef123",
	"tabbed":    "abc\tdefgh",
	"crlfKey":   "-----BEGIN KEY-----\r\nZZBVQIBADANBgkqhkiG9w0BAQEFAAZZ\r\n-----END KEY-----",
}

var testValues = slices.Collect(maps.Values(testSecrets))

func TestScrubText(t *testing.T) {
	forms := Forms(testValues)
	for _, c := range []struct{ in, want string }{
		{`Post "https://hooks.example/T0KEN/abc?x=1&y=2": dial tcp: refused`, `Post "***": dial tcp: refused`},
		{"token=" + url.QueryEscape("s3cr3t-T0ken+/=") + "&a=b", "token=***&a=b"},
		{"/bot" + url.PathEscape("s3cr3t-T0ken+/=") + "/send", "/bot***/send"},
		{`{"password":"pa\"ss\\word"}`, `{"password":"***"}`},
		{"auth " + base64.StdEncoding.EncodeToString([]byte("hunter2!x")), "auth ***"},
		{"failed: https://hooks.example/T0K…", "failed: ***…"},           // cut short
		{"failed: https://hooks.example/T0K", "failed: https://***/T0K"}, // not cut: only its host is found
		{"no secret here, hunter…", "no secret here, ***…"},
		{"xxabcdefghijklyy", "xx***yy"},
		{"pin 12345 in 12345 items", "pin 12345 in 12345 items"}, // too short: left as it is
		{"no secret here, hunter", "no secret here, hunter"},
		{"ends in https", "ends in https"}, // a start shorter than MinSecret
		{"bad line MIIBVQIBADANBgkqhkiG9w0BAQEFAASC in key", "bad line *** in key"},
		{"dial tcp: lookup hooks.example: no such host", "dial tcp: lookup ***: no such host"},
		{fmt.Sprintf("bad password %q", `p"ss<w0rd&x/y`), "bad password \"***\""},
		{`{"p":"p\"ss<w0rd&x\/y"}`, `{"p":"***"}`}, // JSON without HTML escaping, slashes escaped
		{`{"p":"p\"ss\u003cw0rd\u0026x/y"}`, `{"p":"***"}`},
		{"Post https://bob:***@hooks.example/T0KEN-abcdef: EOF", "Post ***: EOF"},
		{"GET /T0KEN-abcdef failed", "GET *** failed"},
		{"the webhook answered 503", "the webhook answered 503"}, // a lone host name is not looked for alone
		{"lookup xn--bcher-kva.example: no such host", "lookup ***: no such host"},
		{"token=s3cr3t-T0k… (HTTP 400)", "token=***… (HTTP 400)"},
		{"key abc defgh", "key ***"}, // as Clip leaves a tab
		{"line ZZBVQIBADANBgkqhkiG9w0BAQEFAAZZ", "line ***"},
		{"", ""},
	} {
		if got := Text(c.in, forms); got != c.want {
			t.Errorf("Text(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A password sent in base64 after a user name (Basic, SMTP PLAIN) is found at any alignment: no more is left of it
// than the groups it shares with the bytes around it, two bytes of it at each end at most.
func TestScrubBasicCredentials(t *testing.T) {
	for _, password := range []string{"correct-horse-battery", "hunter", "hunter7"} { // short ones share most groups
		forms := Forms([]secret.SecretValue{secret.SecretValue(password)})
		for _, user := range []string{"u", "us", "use", "user", "\x00admin\x00"} {
			enc := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
			got := Text("Authorization: Basic "+enc, forms)
			before, after, found := strings.Cut(strings.TrimPrefix(got, "Authorization: Basic "), "***")
			if !found || len(before) > len(user)/3*4+4 || len(after) > 4 {
				t.Errorf("%q after user %q: %q", password, user, got)
			}
		}
	}
}

// A JSON document's strings are scrubbed, and its keys and numbers kept as they were; one with no form is b itself.
func TestJSON(t *testing.T) {
	forms := DataForms(testValues)
	in := []byte(`{"n":12345678901234567890,"detail":"Post \"https://hooks.example/T0KEN/abc?x=1&y=2\": EOF","hunter2!x":[1,"a<b"],"key":"k"}`)
	if got := string(JSON(in, forms)); got != `{"detail":"Post \"***\": EOF","hunter2!x":[1,"a<b"],"key":"k","n":12345678901234567890}` {
		t.Errorf("JSON = %s", got)
	}
	// The base64 groups a short value shares with its neighbours are data's as often as not: left as they are.
	short := DataForms([]secret.SecretValue{"hunter"})
	group := base64.StdEncoding.EncodeToString([]byte("xhunter"))[4:8]
	if got := string(JSON([]byte(`{"pem":"AAAA`+group+`AAAA","n":"hunter"}`), short)); got != `{"n":"***","pem":"AAAA`+group+`AAAA"}` {
		t.Errorf("JSON with a short value = %s", got)
	}
	// A secret URL's host is a machine's name in data, and a form's start before a cut is what a publisher that reads
	// its event back could learn a secret from a character at a time: both stay.
	data := `{"domains":["hooks.example","xn--bcher-kva.example"],"detail":"https://hooks.example/T0K…"}`
	if got := string(JSON([]byte(`{"d":"lookup en1abc2def3.m.example: no such host"}`), DataForms([]secret.SecretValue{"https://en1abc2def3.m.example/"}))); got != `{"d":"lookup ***: no such host"}` {
		t.Errorf("a host that is all its URL says: %s", got)
	}
	if got := string(JSON([]byte(`{"d":"mail.example.com"}`), DataForms([]secret.SecretValue{"smtp://u:pw-secret@mail.example.com:587"}))); got != `{"d":"mail.example.com"}` {
		t.Errorf("the host of a URL with a password: %s", got)
	}
	if got := string(JSON([]byte(data), forms)); got != data {
		t.Errorf("JSON(%s) = %s", data, got)
	}
	// A string that is JSON or quoted text itself: b holds the value escaped twice.
	escaped := []secret.SecretValue{`abc/def+ghi/jkl`, `pass"word\1`}
	for _, said := range []string{`{"key":"abc\/def+ghi\/jkl"}`, strconv.Quote(string(escaped[1]))} {
		in, err := json.Marshal(map[string]string{"said": said})
		if err != nil {
			t.Fatal(err)
		}
		if got := string(JSON(in, DataForms(escaped))); !strings.Contains(got, Redacted) || strings.Contains(got, "def") || strings.Contains(got, "word") {
			t.Errorf("JSON(%s) = %s", in, got)
		}
	}
	plain := []byte(`{"a":"no secret here"}`)
	if got := JSON(plain, forms); &got[0] != &plain[0] {
		t.Errorf("JSON with no form = %s, a copy", got)
	}
	for _, in := range []string{`{"a":"hunter2!x"} {"b":1}`, `not JSON hunter2!x`} {
		if got := string(JSON([]byte(in), forms)); strings.Contains(got, "hunter2") {
			t.Errorf("JSON(%q) = %q", in, got)
		}
	}
}

func TestSecretName(t *testing.T) {
	for name, want := range map[string]bool{
		"password": true, "passwd": true, "apiKey": true, "APIKey": true, "auth_token": true, "PSK": true,
		"private-key": true, "ddns.secret": true, "Authorization": true, "tokens": true, "key": true, "key2": true,
		"SSHKey": true, "keyboard": false, "monkey": false, "publicKey": false, "keyId": false, "tokenExpiry": false, "error": false,
		"notification": false, "authority": false, "": false,
	} {
		if got := Secret(name); got != want {
			t.Errorf("Secret(%q) = %v, want %v", name, got, want)
		}
	}
}

// A log record's message and texts are scrubbed of the known secrets, and an attribute that names a secret is hidden.
func TestHandler(t *testing.T) {
	defer Learn(nil)
	var out strings.Builder
	log := slog.New(Handler(slog.NewTextHandler(&out, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		}})))
	before := log.With("early", "hunter2!x") // known only later: left as it was
	// A map's secret-named keys are hidden, in a map within it too, before anything is learnt.
	log.Info("settings", "settings", map[string]any{"user": "bob", "inner": map[string]string{"apiKey": "k-1"}, "password": "pw"})
	Learn(testValues)
	log.With("url", "https://hooks.example/T0KEN/abc?x=1&y=2").Info("sent with hunter2!x",
		"error", errors.New("bad token s3cr3t-T0ken+/="), "apiKey", 42, "count", 3,
		slog.Group("g", "auth", "plain", "list", []string{"hunter2!x"}), "ok", errors.New("fine"), "out", []byte("got hunter2!x"),
		"raw", json.RawMessage(`"hunter2!x"`), "at", (*time.Time)(nil))
	before.Info("x")
	log.WithGroup("w").Info("in a group", "a", "hunter2!x")
	want := `level=INFO msg=settings settings="map[inner:map[apiKey:***] password:*** user:bob]"` + "\n" +
		`level=INFO msg="sent with ***" url=*** error="bad token ***" apiKey=*** count=3 g.auth=*** g.list=[***] ok=fine out="got ***" raw="\"***\"" at=<nil>` + "\n" +
		`level=INFO msg=x early=hunter2!x` + "\n" + `level=INFO msg="in a group" w.a=***` + "\n"
	if out.String() != want {
		t.Errorf("logged\n%s\nwant\n%s", out.String(), want)
	}
}

// Standard error is scrubbed of the secrets the process knows, and the default loggers write to it through Handler.
func TestStderr(t *testing.T) {
	defer func(l *slog.Logger, w io.Writer, flags int) { // SetDefault also sends the log package's output to it
		slog.SetDefault(l)
		log.SetOutput(w)
		log.SetFlags(flags)
	}(slog.Default(), log.Writer(), log.Flags())
	defer Learn(nil)
	t.Setenv("JOURNAL_STREAM", "") // whatever runs the tests
	Stderr()
	if h, ok := slog.Default().Handler().(handler); !ok {
		t.Fatalf("default handler %T", slog.Default().Handler())
	} else if _, journal := h.next.(leveledHandler); journal {
		t.Fatal("prefixed priorities on a standard error that is not the journal")
	}
	// The journal's stream: records carry their priorities.
	t.Setenv("JOURNAL_STREAM", deviceInode(t, os.Stderr))
	Stderr()
	if h, ok := slog.Default().Handler().(handler); !ok {
		t.Fatalf("default handler %T", slog.Default().Handler())
	} else if _, journal := h.next.(leveledHandler); !journal {
		t.Fatalf("journal handler %T", h.next)
	}
	Learn([]secret.SecretValue{"hunter2!x"})
	var out strings.Builder
	if n, err := Writer(&out).Write([]byte("failed: hunter2!x\n")); n != 18 || err != nil || out.String() != "failed: ***\n" {
		t.Fatalf("wrote %d %v %q", n, err, out.String())
	}
}

// Add learns values beside those known before, once each; Learn replaces them all.
func TestAdd(t *testing.T) {
	defer Learn(nil)
	Add("hunter2!x")
	Add("s3cr3t-T0ken")
	Add("hunter2!x")
	if got := Text("hunter2!x s3cr3t-T0ken", Known()); got != "*** ***" || len(added) != 2 {
		t.Fatalf("scrubbed %q, added %d", got, len(added))
	}
	Learn([]secret.SecretValue{"other-value"})
	if Add("third-value"); Text("hunter2!x third-value other-value", Known()) != "hunter2!x *** ***" {
		t.Fatal("Learn kept what Add learnt, or Add forgot what Learn learnt")
	}
}

// Each record reaches the journal behind the sd-daemon prefix of its level's priority, through what scrubs it.
func TestLeveled(t *testing.T) {
	defer Learn(nil)
	Learn([]secret.SecretValue{"hunter2!x"})
	var out strings.Builder
	l := slog.New(Handler(leveled(&out))).With("unit", "engine").WithGroup("g")
	l.Debug("hidden")
	l.Info("started")
	l.Warn("slow")
	l.Error("failed", "err", "bad hunter2!x")
	l.Log(context.Background(), slog.LevelError+4, "worse")
	var got []string
	for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
		_, rest, _ := strings.Cut(line, " ") // the time
		got = append(got, line[:3]+" "+rest)
	}
	want := []string{
		`<6> level=INFO msg=started unit=engine`,
		`<4> level=WARN msg=slow unit=engine`,
		`<3> level=ERROR msg=failed unit=engine g.err="bad ***"`,
		`<3> level=ERROR+4 msg=worse unit=engine`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("logged\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Each line of a write carries the prefix: the journal reads it at a line's start only.
	out.Reset()
	if n, err := (prefixed{&out, "<3>"}).Write([]byte("failed:\n  disk full\n")); n != 20 || err != nil || out.String() != "<3>failed:\n<3>  disk full\n" {
		t.Fatalf("wrote %d %v %q", n, err, out.String())
	}
	if !leveled(io.Discard).Enabled(context.Background(), slog.LevelInfo) || leveled(io.Discard).Enabled(context.Background(), slog.LevelDebug) {
		t.Error("Leveled enables what the text handler does not")
	}
}

// Standard error is the journal only when it is the stream $JOURNAL_STREAM names, not a pipe that inherited it.
func TestJournalStream(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "stream"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	stream := deviceInode(t, f)
	if !journalStream(stream, f) {
		t.Error("its own stream")
	}
	if journalStream(stream+"1", f) || journalStream("", f) {
		t.Error("another stream or none")
	}
}

// deviceInode is f's "<device>:<inode>", as $JOURNAL_STREAM names a stream.
func deviceInode(t *testing.T, f *os.File) string {
	t.Helper()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}

// A record whose error is a cancellation is logged at debug level; any other, under a cancelled context too, keeps its
// level. A deadline that passed is still a failure.
func TestHandlerQuietsCancelledWork(t *testing.T) {
	var out strings.Builder
	debug := slog.New(Handler(slog.NewTextHandler(&out, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		}})))
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()
	stopping := fmt.Errorf("helper: signal: terminated: %w", context.Canceled)
	debug.ErrorContext(cancelled, "left", "error", fmt.Errorf("signal: killed: %w", context.Canceled))
	// A failure of its own, logged under a cancelled context, is still one.
	debug.ErrorContext(cancelled, "corrupt", "error", errors.New("record damaged"))
	debug.Warn("stopped", "error", stopping)
	debug.ErrorContext(expired, "slow", "error", context.DeadlineExceeded)
	debug.Error("failed", "error", errors.New("disk full"), "count", 3)
	// A typed nil error, whose Unwrap would dereference it, is no cancellation.
	debug.Warn("odd", "error", (*os.PathError)(nil))
	want := `level=DEBUG msg=left error="signal: killed: context canceled"` + "\n" +
		`level=ERROR msg=corrupt error="record damaged"` + "\n" +
		`level=DEBUG msg=stopped error="helper: signal: terminated: context canceled"` + "\n" +
		`level=ERROR msg=slow error="context deadline exceeded"` + "\n" +
		`level=ERROR msg=failed error="disk full" count=3` + "\n" +
		`level=WARN msg=odd error=<nil>` + "\n"
	if out.String() != want {
		t.Errorf("logged\n%s\nwant\n%s", out.String(), want)
	}
	// Where debugging is off, as it is in the journal, a cancelled one is not logged at all.
	out.Reset()
	quiet := slog.New(Handler(leveled(&out)))
	quiet.ErrorContext(cancelled, "left", "error", context.Canceled)
	quiet.Warn("stopped", "error", stopping)
	if out.Len() != 0 {
		t.Errorf("logged %q", out.String())
	}
}

// On the journal, what a program writes to standard error itself carries an error's priority on each line, and is
// scrubbed before the prefixes go in: a secret over several lines, each under the scrub's 6 bytes, is still found.
func TestJournalStderrScrubsBeforePrefixing(t *testing.T) {
	defer func(l *slog.Logger, w io.Writer, flags int, stderr *os.File) {
		slog.SetDefault(l)
		log.SetOutput(w)
		log.SetFlags(flags)
		os.Stderr = stderr
	}(slog.Default(), log.Writer(), log.Flags(), os.Stderr)
	defer Learn(nil)
	journal, err := os.Create(filepath.Join(t.TempDir(), "journal"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	os.Stderr = journal
	t.Setenv("JOURNAL_STREAM", deviceInode(t, journal))
	w := Stderr()
	Learn([]secret.SecretValue{"abc\ndef"})
	fmt.Fprintln(w, "failed: abc\ndef here")
	slog.Warn("retrying abc\ndef", "detail", "abc\ndef")
	got, err := os.ReadFile(journal.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(got), "\n"), "\n")
	if len(lines) != 2 || lines[0] != "<3>failed: *** here" || !strings.HasPrefix(lines[1], "<4>time=") ||
		!strings.HasSuffix(lines[1], `level=WARN msg="retrying ***" detail=***`) {
		t.Fatalf("journal got %q", got)
	}
}
