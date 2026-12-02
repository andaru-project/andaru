package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/msg"
)

// textsAddon is the catalog fixture's tailscale add-on with notification messages in English and Portuguese.
func textsAddon(t *testing.T) *addon.Manifest {
	t.Helper()
	src, dir := "../addon/testdata/catalog/tailscale", filepath.Join(t.TempDir(), "tailscale")
	manifest, err := os.ReadFile(filepath.Join(src, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var en map[string]string
	raw, err := os.ReadFile(filepath.Join(src, "i18n", "en.json"))
	if err == nil {
		err = json.Unmarshal(raw, &en)
	}
	if err != nil {
		t.Fatal(err)
	}
	en["messages.down"] = "{name} is down"
	en["messages.why"] = "It stopped after {count} tries."
	en["messages.said"] = "{message} happened"
	en["messages.short"] = "short"
	en["messages.grow"] = "{v}"
	en["messages.many"] = ""
	for i := range addonArgsMax + 1 {
		en["messages.many"] += fmt.Sprintf("{a%d}", i)
	}
	pt, _ := json.Marshal(map[string]string{
		"messages.down": "{name} está fora", "messages.said": "{message} aconteceu",
		"messages.short": strings.Repeat("x", 257), "messages.grow": "{v}{v}{v}",
	})
	raw, _ = json.Marshal(en)
	for name, body := range map[string]string{"manifest.json": string(manifest), "i18n/en.json": string(raw), "i18n/pt.json": string(pt)} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cat, err := addon.LoadCatalog(filepath.Dir(dir))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := cat.BySlug("tailscale")
	return m
}

func (b *bench) publishData(source string, data any) {
	b.t.Helper()
	payload, err := bus.NewEvent(RaisedType, source, data)
	if err == nil {
		err = b.events.Publish("notification/"+source, payload, true)
	}
	if err != nil {
		b.t.Fatal(err)
	}
}

func addonRaise(key string, texts map[string]any) map[string]any {
	r := map[string]any{"key": key, "severity": Warning, "link": "/system/addons/tailscale", "requires": string(authz.AddonsRead)}
	for k, v := range texts {
		r[k] = v
	}
	return r
}

// An add-on's notification names its own messages: the layer resolves them against its catalogs, for the UI and
// each channel to show in their language; plain text still reads as common.detail.
func TestAddonMessagesAreResolved(t *testing.T) {
	m := textsAddon(t)
	b := &bench{t: t, dir: t.TempDir(), changes: make(chan struct{}, 64), sent: make(chan sent, 64)}
	b.addons = func(slug string) (*addon.Manifest, error) {
		if slug == "tailscale" {
			return m, nil
		}
		return nil, nil
	}
	b.open(false)
	t.Cleanup(b.close)

	down := map[string]any{"i18n": "messages.down", "args": map[string]any{"name": "node1"}}
	for _, refused := range []map[string]any{
		{"subject": map[string]any{"i18n": "messages.nope"}},                                         // not in its catalogs
		{"subject": map[string]any{"i18n": "description"}},                                           // not one of its messages
		{"subject": map[string]any{"i18n": "messages.down"}},                                         // an argument missing
		{"subject": map[string]any{"i18n": "messages.down", "args": map[string]any{"name": 1.5}}},    // not a string or an integer
		{"subject": map[string]any{"i18n": "messages.down", "args": map[string]any{"name": "a\nb"}}}, // a subject is one line
		{"subject": map[string]any{"i18n": "messages.down", "args": map[string]any{"name": "a"}, "key": "common.detail"}},
		{"subject": map[string]any{"key": "notify.missed.subject"}},                                                                                                // an engine key
		{"subject": map[string]any{"key": "common.detail", "params": map[string]any{"detail": "s", "texts": map[string]any{"en": "x"}, "args": map[string]any{}}}}, // forged texts
		{"subject": "s", "detail": map[string]any{"key": "notify.missed.detail"}},
		{"subject": "s", "lines": []any{map[string]any{"i18n": "messages.nope"}}},
	} {
		b.publishData("addon.tailscale", addonRaise("refused", refused))
	}
	b.publishData("addon.other", map[string]any{"key": "other", "severity": Warning, "requires": string(authz.AddonsRead), "subject": down}) // no add-on runs as other

	b.publishData("addon.tailscale", addonRaise("keyed", map[string]any{
		"subject": down, "detail": "plain detail",
		"lines": []any{map[string]any{"i18n": "messages.why", "args": map[string]any{"count": 3}}, "plain line"},
	}))
	b.changed()
	got := b.active()
	if len(got) != 1 || got[0].Key != "keyed" {
		t.Fatalf("active %+v", got)
	}
	r := got[0].Raise
	for locale, want := range map[string]string{"en": "node1 is down", "pt-BR": "node1 está fora", "de": "node1 is down"} {
		if s := r.Subject.In(locale); s != want {
			t.Errorf("subject in %s = %q, want %q", locale, s, want)
		}
	}
	if body := r.Body("pt"); body != "plain detail\nIt stopped after 3 tries.\nplain line" {
		t.Errorf("body %q", body)
	}
	if r.Subject.Error() != "node1 is down" || r.Subject.Params["detail"] != "node1 is down" {
		t.Errorf("English %q, params %v", r.Subject.Error(), r.Subject.Params)
	}
	// The channels get the event as the layer read it: texts and arguments beside the English.
	s := receiveSent(t, b.sent)
	if !strings.Contains(s.payload, `"texts":{"en":"{name} is down","pt":"{name} está fora"}`) || !strings.Contains(s.payload, `"args":{"name":"node1"}`) {
		t.Errorf("payload %s", s.payload)
	}
	if s.raise.Subject.In("pt") != "node1 está fora" {
		t.Errorf("sent %+v", s.raise.Subject)
	}
}

// A failure to read an add-on's catalogs is tried again, not taken for a refusal.
func TestAddonMessagesRetry(t *testing.T) {
	m, fails := textsAddon(t), 1
	b := &bench{t: t, dir: t.TempDir(), changes: make(chan struct{}, 64), sent: make(chan sent, 64)}
	b.addons = func(string) (*addon.Manifest, error) {
		if fails > 0 {
			fails--
			return nil, errors.New("store busy")
		}
		return m, nil
	}
	b.open(false)
	t.Cleanup(b.close)
	b.publishData("addon.tailscale", addonRaise("k", map[string]any{"subject": map[string]any{"i18n": "messages.down", "args": map[string]any{"name": "n"}}}))
	b.changed()
	if got := b.active(); len(got) != 1 || got[0].Subject.Error() != "n is down" {
		t.Fatalf("active %+v", got)
	}
}

// An add-on's message holds only the arguments its texts name, at most addonArgsMax of them, each no longer than a
// text where it appears; a translation too long to show is dropped, not the event.
func TestAddonMessageLimits(t *testing.T) {
	m := textsAddon(t)
	b := &bench{t: t, dir: t.TempDir(), changes: make(chan struct{}, 64), sent: make(chan sent, 64)}
	b.addons = func(string) (*addon.Manifest, error) { return m, nil }
	b.open(false)
	t.Cleanup(b.close)

	many := map[string]any{}
	for i := range addonArgsMax + 1 {
		many[fmt.Sprintf("a%d", i)] = "v"
	}
	grow := func(v string) map[string]any {
		return map[string]any{"i18n": "messages.grow", "args": map[string]any{"v": v}}
	}
	for _, refused := range []map[string]any{
		{"subject": map[string]any{"i18n": "messages.down", "args": map[string]any{"name": "n", "extra": "x"}}}, // named by no text
		{"subject": map[string]any{"i18n": "messages.many", "args": many}},                                      // too many
		{"subject": "s", "lines": []any{grow(strings.Repeat("a", detailMax+1))}},                                // longer than a detail
	} {
		b.publishData("addon.tailscale", addonRaise("refused", refused))
	}
	long := strings.Repeat("v", 4000)
	b.publishData("addon.tailscale", addonRaise("short", map[string]any{"subject": map[string]any{"i18n": "messages.short"}}))
	b.publishData("addon.tailscale", addonRaise("grow", map[string]any{"subject": "s", "detail": grow(long)}))
	b.publishData("addon.tailscale", addonRaise("said", map[string]any{"subject": map[string]any{"i18n": "messages.said", "args": map[string]any{"message": "boom"}}}))
	for range 3 {
		b.changed()
	}
	got := map[string]Raise{}
	for _, n := range b.active() {
		got[n.Key] = n.Raise
	}
	if len(got) != 3 {
		t.Fatalf("active %+v", got)
	}
	// Portuguese over a subject's 256 bytes, and over 8,192 filled, is dropped; English is shown.
	if s := got["short"].Subject; s.In("pt") != "short" || s.Params["texts"].(map[string]any)["pt"] != nil {
		t.Errorf("short %+v", s.Params)
	}
	if d := got["grow"].Detail; d.In("pt") != long || d.Params["texts"].(map[string]any)["pt"] != nil {
		t.Errorf("grow %v", d.Params["texts"])
	}
	// An argument named message is kept: only a nested message's English is dropped from the store.
	if s := got["said"].Subject; s.In("pt") != "boom aconteceu" {
		t.Errorf("said %+v", s.Params)
	}
}

// An add-on's catalogs that stay unreadable give its event up after addonTries: the notifications after it go on.
func TestAddonMessagesGiveUp(t *testing.T) {
	defer func(n int) { addonTries = n }(addonTries)
	addonTries = 2
	tries := 0
	b := &bench{t: t, dir: t.TempDir(), changes: make(chan struct{}, 64), sent: make(chan sent, 64)}
	b.addons = func(string) (*addon.Manifest, error) {
		tries++
		return nil, errors.New("store broken")
	}
	b.open(false)
	t.Cleanup(b.close)
	b.publishData("addon.tailscale", addonRaise("k", map[string]any{"subject": map[string]any{"i18n": "messages.down", "args": map[string]any{"name": "n"}}}))
	b.publish("disk", full)
	b.changed()
	if got := b.active(); len(got) != 1 || got[0].Key != "var" || tries != 2 {
		t.Fatalf("active %+v after %d tries", got, tries)
	}
}

// An add-on message's texts and arguments are held to the limits of the text they sit in, whatever its English: one
// in a detail or a line may break lines and run to a detail's length, one in a subject is one short line.
func TestAddonMessageParams(t *testing.T) {
	m := func(texts, args map[string]any) *msg.Error {
		return msg.New(msg.Detail).With(map[string]any{"detail": "d", "texts": texts, "args": args})
	}
	long, line := strings.Repeat("a", detailMax), "a\nb"
	for _, c := range []struct {
		m       *msg.Error
		subject bool
		detail  bool
	}{
		{m(map[string]any{"en": line}, map[string]any{"v": long}), false, true},
		{m(map[string]any{"en": long + "a"}, nil), false, false},
		{m(nil, map[string]any{"v": "a\x07b"}), false, false},
		{m(map[string]any{"en": 1.0}, nil), false, false},
		{m(map[string]any{"en": "{v}"}, map[string]any{"v": "short"}), true, true},
	} {
		if message(c.m, false) != c.subject || message(c.m, true) != c.detail {
			t.Errorf("%v: subject %v, detail %v", c.m.Params, message(c.m, false), message(c.m, true))
		}
	}
}
