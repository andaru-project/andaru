package notify

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/msg"
)

// testSecrets are a secret store's values, by name.
var testSecrets = map[string]string{
	"hookURL":   "https://hooks.example/T0KEN/abc?x=1&y=2",
	"apiToken":  "s3cr3t-T0ken+/=",
	"password":  "hunter2!x",
	"quoted":    `pa"ss\word`,
	"pin":       "12345", // too short to look for
	"overlapA":  "abcdefgh",
	"overlapB":  "efghijkl",
	"tlsKey":    "-----BEGIN KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END KEY-----",
	"sameValue": "hunter2!x", // the same value under another name: shown under the first name
	"html":      `p"ss<w0rd&x/y`,
	"userURL":   "https://bob:pw-secret@hooks.example/T0KEN-abcdef",
	"lanURL":    "http://webhook:9000/hook-path",
	"idnURL":    "https://Bücher.example/hook",
	"argKey":    "sk-live-abcdef123",
	"tabbed":    "abc\tdefgh",
	"crlfKey":   "-----BEGIN KEY-----\r\nZZBVQIBADANBgkqhkiG9w0BAQEFAAZZ\r\n-----END KEY-----",
}

func TestScrubText(t *testing.T) {
	forms := secretForms(testSecrets)
	for _, c := range []struct{ in, want string }{
		{`Post "https://hooks.example/T0KEN/abc?x=1&y=2": dial tcp: refused`, `Post "[secrets.hookURL]": dial tcp: refused`},
		{"token=" + url.QueryEscape("s3cr3t-T0ken+/=") + "&a=b", "token=[secrets.apiToken]&a=b"},
		{"/bot" + url.PathEscape("s3cr3t-T0ken+/=") + "/send", "/bot[secrets.apiToken]/send"},
		{`{"password":"pa\"ss\\word"}`, `{"password":"[secrets.quoted]"}`},
		{"auth " + base64.StdEncoding.EncodeToString([]byte("hunter2!x")), "auth [secrets.password]"},
		{"failed: https://hooks.example/T0K…", "failed: [secrets.hookURL]…"},           // cut short
		{"failed: https://hooks.example/T0K", "failed: https://[secrets.hookURL]/T0K"}, // not cut: only its host is found
		{"no secret here, hunter…", "no secret here, [secrets.password]…"},
		{"xxabcdefghijklyy", "xx[secrets.overlapA][secrets.overlapB]yy"},
		{"pin 12345 in 12345 items", "pin 12345 in 12345 items"}, // too short: left as it is
		{"no secret here, hunter", "no secret here, hunter"},
		{"ends in https", "ends in https"}, // a start shorter than minSecret
		{"bad line MIIBVQIBADANBgkqhkiG9w0BAQEFAASC in key", "bad line [secrets.tlsKey] in key"},
		{"dial tcp: lookup hooks.example: no such host", "dial tcp: lookup [secrets.hookURL]: no such host"},
		{fmt.Sprintf("bad password %q", `p"ss<w0rd&x/y`), "bad password \"[secrets.html]\""},
		{`{"p":"p\"ss<w0rd&x\/y"}`, `{"p":"[secrets.html]"}`}, // JSON without HTML escaping, slashes escaped
		{`{"p":"p\"ss\u003cw0rd\u0026x/y"}`, `{"p":"[secrets.html]"}`},
		{"Post https://bob:***@hooks.example/T0KEN-abcdef: EOF", "Post [secrets.userURL]: EOF"},
		{"GET /T0KEN-abcdef failed", "GET [secrets.userURL] failed"},
		{"the webhook answered 503", "the webhook answered 503"}, // a lone host name is not looked for alone
		{"lookup xn--bcher-kva.example: no such host", "lookup [secrets.idnURL]: no such host"},
		{"token=s3cr3t-T0k… (HTTP 400)", "token=[secrets.apiToken]… (HTTP 400)"},
		{"key abc defgh", "key [secrets.tabbed]"}, // as Clip leaves a tab
		{"line ZZBVQIBADANBgkqhkiG9w0BAQEFAAZZ", "line [secrets.crlfKey]"},
		{"", ""},
	} {
		if got := scrubText(c.in, forms); got != c.want {
			t.Errorf("scrubText(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A password sent in base64 after a user name (Basic, SMTP PLAIN) is found at any alignment: no more is left of it
// than the groups it shares with the bytes around it, two bytes of it at each end at most.
func TestScrubBasicCredentials(t *testing.T) {
	for _, password := range []string{"correct-horse-battery", "hunter", "hunter7"} { // short ones share most groups
		forms := secretForms(map[string]string{"password": password})
		for _, user := range []string{"u", "us", "use", "user", "\x00admin\x00"} {
			enc := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
			got := scrubText("Authorization: Basic "+enc, forms)
			before, after, found := strings.Cut(strings.TrimPrefix(got, "Authorization: Basic "), "[secrets.password]")
			if !found || len(before) > len(user)/3*4+4 || len(after) > 4 {
				t.Errorf("%q after user %q: %q", password, user, got)
			}
		}
	}
}

func TestScrubRaise(t *testing.T) {
	r := Raise{Key: "k", Severity: Warning,
		Subject: msg.New("outbound.channel.subject").With(map[string]any{"channel": "hunter2!x"}),
		Detail: msg.New("outbound.channel.detail").With(map[string]any{"count": 3, "detail": map[string]any{
			"key": "aliases.fetchFailed", "message": "s3cr3t-T0ken+/=", "params": map[string]any{"detail": "s3cr3t-T0ken+/="}}}),
		Lines: []*msg.Error{
			msg.New(msg.Detail).With(map[string]any{"detail": "-", "list": []any{"hunter2!x", 3}, "args": map[string]any{"key": "sk-live-abcdef123", "message": "401"}}),
			msg.New(msg.Detail).With(map[string]any{"detail": "hunter2!x", "texts": map[string]any{"en": "{name}"}, "args": map[string]any{"name": "hunter2!x"}}),
			msg.New(msg.Detail).With(map[string]any{"detail": msg.New(msg.Detail).With(map[string]any{"detail": "x hunter2!x"})}),
			msg.New("notify.missed.subject"),
		}}
	Scrub(&r, testSecrets)
	b, _ := json.Marshal(r)
	if s := string(b); strings.Contains(s, "hunter2") || strings.Contains(s, "sk-live") || strings.Contains(s, "s3cr3t") || !strings.Contains(s, "[secrets.password]") {
		t.Fatalf("scrubbed %s", s)
	}
	if r.Detail.Params["detail"].(map[string]any)["key"] != "aliases.fetchFailed" {
		t.Errorf("a nested message's key changed: %v", r.Detail.Params)
	}
	if r.Lines[3].Params != nil {
		t.Errorf("a message without params got %v", r.Lines[3].Params)
	}
	Scrub(&Raise{}, testSecrets) // nothing to scrub
	r = Raise{Subject: plain("hunter2!x")}
	if Scrub(&r, nil); r.Subject.Error() != "hunter2!x" {
		t.Errorf("no secrets changed %q", r.Subject.Error())
	}
}

// Whatever its source, a secret an upstream error carries reaches neither the list nor the channels.
func TestNoSecretReachesANotification(t *testing.T) {
	const token = "s3cr3t-T0ken+/="
	m := textsAddon(t)
	b := &bench{t: t, dir: t.TempDir(), changes: make(chan struct{}, 64), sent: make(chan sent, 64), secrets: testSecrets}
	b.addons = func(slug string) (*addon.Manifest, error) { return m, nil }
	b.open(false)
	t.Cleanup(b.close)
	paths := []struct {
		name, source string
		raise        any
	}{
		{"a channel's failed delivery", "delivery", Raise{Key: "channel/c1", Severity: Warning, Link: "/system/notifications",
			Subject: msg.New("outbound.channel.subject").With(map[string]any{"channel": "Ops"}),
			Detail:  msg.New("outbound.channel.detail").With(map[string]any{"count": 3, "detail": `Post "https://hooks.example/T0KEN/abc?x=1&y=2": EOF`})}},
		{"a failed apply", "engine", Raise{Key: "apply/7", Severity: Warning, Subject: msg.New("notify.apply.failed").With(map[string]any{"id": 7}),
			Detail: plain("wg: invalid key MIIBVQIBADANBgkqhkiG9w0BAQEFAASC")}},
		{"a dynamic DNS entry failing", "ddns", Raise{Key: "ddns/e1", Severity: Warning, Subject: msg.New("notify.ddns.subject").With(map[string]any{"name": "h"}),
			Detail: msg.New("notify.ddns.failing").With(map[string]any{"reason": msg.New("ddns.outcome.checkFailed").With(map[string]any{"detail": "bad token=" + url.QueryEscape(token)})})}},
		{"an alias list's fetch", "alias", Raise{Key: "alias/a1", Severity: Warning, Subject: plain("list"),
			Lines: []*msg.Error{msg.New("aliases.fetchFailed").With(map[string]any{"detail": "GET /bot" + url.PathEscape(token)})}}},
		{"a certificate order", "acme", Raise{Key: "acme/o1", Severity: Warning, Subject: plain("order"),
			Detail: msg.New("acme.issueFailed").With(map[string]any{"detail": `acme-dns answered {"password":"pa\"ss\\word"}`})}},
		{"the settings repository", "sync", Raise{Key: "sync/unreachable", Severity: Warning, Subject: msg.New("notify.sync.unreachable.subject"),
			Lines: []*msg.Error{plain("auth " + base64.StdEncoding.EncodeToString([]byte("git:hunter2!x")))}}},
		{"an add-on's plain text", "addon.tailscale", addonRaise("plain", map[string]any{"subject": "down", "detail": "token " + token})},
		{"an add-on's message arguments", "addon.tailscale", addonRaise("keyed", map[string]any{
			"subject": map[string]any{"i18n": "messages.down", "args": map[string]any{"name": token}}})},
	}
	for _, p := range paths {
		b.publishData(p.source, p.raise)
		got := receiveSent(t, b.sent)
		if strings.Contains(got.payload, "T0KEN") || strings.Contains(got.payload, "T0ken") || strings.Contains(got.payload, "hunter2") ||
			strings.Contains(got.payload, "MIIB") || strings.Contains(got.payload, `ss\\\\word`) || !strings.Contains(got.payload, "[secrets.") {
			t.Errorf("%s: sent %s", p.name, got.payload)
		}
	}
	// A key that holds a secret is the notification's identity: the raise is refused, not recorded under another key.
	b.publishData("addon.tailscale", addonRaise("x-"+token, map[string]any{"subject": "down"}))
	b.publishData("addon.tailscale", addonRaise("after", map[string]any{"subject": "down"}))
	if got := receiveSent(t, b.sent); got.raise.Key != "after" {
		t.Errorf("sent %s, want only the raise after the refused one", got.payload)
	}
	paths = append(paths, paths[0]) // the one after
	list, _ := json.Marshal(b.active())
	if s := string(list); len(b.active()) != len(paths) || strings.Contains(s, "T0KEN") || strings.Contains(s, "T0ken") || strings.Contains(s, "hunter2") || strings.Contains(s, "MIIB") {
		t.Errorf("active %s", s)
	}
}

// Clip marks a cut, so Scrub can find a secret the cut ended.
func TestDetailMarksACut(t *testing.T) {
	if d := Detail(strings.Repeat("a", detailMax+10)); len(d) > detailMax || !strings.HasSuffix(d, "…") {
		t.Fatalf("detail of %d bytes ends %q", len(d), d[len(d)-5:])
	}
}

// A secret store that cannot be read holds its event back, then gives it up rather than pass on what may hold one.
func TestUnreadSecretsSkipTheEvent(t *testing.T) {
	defer func(n int) { addonTries = n }(addonTries)
	addonTries = 2
	b := newBench(t)
	layer, err := Open(filepath.Join(b.dir, "other.db"), b.events, slog.New(slog.DiscardHandler), nil, nil,
		func() (map[string]string, error) { return nil, errors.New("store locked") })
	if err != nil {
		t.Fatal(err)
	}
	defer layer.Close()
	payload, _ := json.Marshal(map[string]any{"id": "e1", "type": RaisedType, "source": "disk", "time": "2026-12-01T00:00:00Z",
		"data": Raise{Key: "k", Severity: Warning, Subject: plain("hunter2!x")}})
	m := bus.Message{Seq: 99, Topic: "notification/disk", Payload: payload}
	if err := layer.handle(m); err == nil {
		t.Fatal("first try: want an error to try again")
	}
	if err := layer.handle(m); err != nil {
		t.Fatalf("last try: %v", err)
	}
	if list, err := layer.Active(); err != nil || len(list) != 0 {
		t.Fatalf("active %v %v", list, err)
	}
}

// Tries alternating between stages still run out: each stage keeps its count until the next event.
func TestTriesCountPerStage(t *testing.T) {
	defer func(n int) { addonTries = n }(addonTries)
	addonTries = 2
	l := &Layer{}
	if !l.again(1, "catalogs") || !l.again(1, "secrets") || l.again(1, "catalogs") || l.again(1, "secrets") {
		t.Fatal("alternating stages kept trying")
	}
	if !l.again(2, "catalogs") {
		t.Fatal("the next event starts its tries again")
	}
}
