package outbound

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/idna"

	"github.com/andaru-project/andaru/internal/aliasfeed"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/ddns"
	"github.com/andaru-project/andaru/internal/delivery"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
	scrub "github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/secret"
	"github.com/andaru-project/andaru/web/src/locales"
)

type raised struct{ typ, key, detail, payload string }

type bench struct {
	t       *testing.T
	dir     string
	bus     *bus.Bus
	socket  string
	cache   string
	raised  chan raised // what andaru-outbound publishes about itself
	cancel  context.CancelFunc
	stopped chan struct{}
	secrets delivery.Secrets // the secrets file, by channel
}

func newBench(t *testing.T) *bench {
	dir, err := os.MkdirTemp("", "ob") // a Unix socket path must stay short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// The service learns its secrets file's values, which the bus, in this process too, then scrubs from events.
	t.Cleanup(forget)
	b := &bench{t: t, dir: dir, cache: filepath.Join(dir, "cache"), raised: make(chan raised, 256), secrets: delivery.Secrets{}}
	if err := os.Mkdir(b.cache, 0o700); err != nil {
		t.Fatal(err)
	}
	b.open(false)
	return b
}

func (b *bench) open(lost bool) {
	b.t.Helper()
	b.socket = filepath.Join(b.dir, "bus.sock")
	_ = os.Remove(b.socket)
	l, err := net.Listen("unix", b.socket)
	if err != nil {
		b.t.Fatal(err)
	}
	b.bus, err = bus.Open(bus.Options{
		Path: filepath.Join(b.dir, "bus.db"),
		Grants: map[string]bus.Grants{User: {Publish: []string{"notification/delivery", "alias-result/+", "acme-result/+", "ddns-result/+", gitsync.ResultTopic, gitsync.ProbeResultTopic, gitsync.FetchResultTopic},
			Subscribe: []string{delivery.Filter, aliasfeed.Filter, "acme-order/#", ddns.Filter, gitsync.PushTopic, gitsync.ProbeTopic, gitsync.FetchTopic}}},
		Authenticate: func(_, _ string) bool { return true },
		Listeners:    map[string]net.Listener{"test": l},
		LostHistory:  lost,
	})
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { b.bus.Close() })
	if _, err := b.bus.Subscribe("notification/#", func(_ string, payload []byte) {
		var e struct {
			Type string
			Data notify.Raise
		}
		_ = json.Unmarshal(payload, &e)
		b.raised <- raised{e.Type, e.Data.Key, e.Data.Body("en"), string(payload)}
	}); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) run(s *Service) {
	ctx, cancel := context.WithCancel(context.Background())
	b.cancel, b.stopped = cancel, make(chan struct{})
	s.Socket, s.CacheDir, s.SecretsFile = b.socket, b.cache, filepath.Join(b.dir, "secrets.json")
	if s.Backoff == nil {
		s.Backoff = func(int) time.Duration { return time.Millisecond }
	}
	// A new consumer starts at the end of the log: publish only once it is attached.
	ready := make(chan struct{}, 1)
	s.Ready = func() {
		select {
		case ready <- struct{}{}:
		default:
		}
	}
	go func() {
		defer close(b.stopped)
		if err := s.Run(ctx); err != nil {
			b.t.Error(err)
		}
	}()
	b.t.Cleanup(b.stop)
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		b.t.Fatal("andaru-outbound did not attach")
	}
}

func (b *bench) stop() {
	if b.cancel != nil {
		b.cancel()
		<-b.stopped
		b.cancel = nil
	}
}

func (b *bench) publish(job delivery.Job) {
	b.t.Helper()
	b.publishNaming(job, true)
}

// publishNaming publishes job as the engine does: the credentials job.Secrets holds by place, as a test's job does
// until it is published, go to the secrets file (unless write is false), and the job names them instead, so the bus
// carries no value.
func (b *bench) publishNaming(job delivery.Job, write bool) {
	b.t.Helper()
	creds := job.Secrets
	job.Secrets = map[string]string{}
	saved := b.secrets[job.Channel]
	if saved.Values == nil {
		saved.Values = map[string]string{}
	}
	for path, v := range creds {
		if v != "" {
			job.Secrets[path] = job.Channel + path // a channel's secrets, as the engine names them
			if write {
				saved.Values[job.Channel+path] = v
			}
		}
	}
	saved.Destination = job.Destination()
	b.secrets[job.Channel] = saved
	b.writeSecrets()
	payload, err := bus.NewEvent(delivery.JobType, "notifications", job)
	if err != nil {
		b.t.Fatal(err)
	}
	if err := b.bus.Publish(delivery.Topic(job.Channel), payload, true); err != nil {
		b.t.Fatal(err)
	}
}

// writeSecrets replaces the secrets file, as the engine does, with b.secrets.
func (b *bench) writeSecrets() {
	b.t.Helper()
	raw, _ := json.Marshal(b.secrets)
	file := filepath.Join(b.dir, "secrets.json")
	if err := os.WriteFile(file+".tmp", raw, 0o600); err != nil {
		b.t.Fatal(err)
	}
	if err := os.Rename(file+".tmp", file); err != nil {
		b.t.Fatal(err)
	}
}

// wantRaised waits for andaru-outbound to publish typ for key, skipping anything else, and returns it.
func (b *bench) wantRaised(typ, key string) raised {
	b.t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case r := <-b.raised:
			if r.typ == typ && r.key == key {
				return r
			}
		case <-deadline:
			b.t.Fatalf("no %s for %q", typ, key)
		}
	}
}

// noRaise checks nothing raised key so far.
func (b *bench) noRaise(key string) {
	b.t.Helper()
	for {
		select {
		case r := <-b.raised:
			if r.typ == notify.RaisedType && r.key == key {
				b.t.Fatalf("%q raised too early", key)
			}
		default:
			return
		}
	}
}

// waitSent waits until andaru-outbound has recorded id as sent.
func (b *bench) waitSent(id string) {
	b.t.Helper()
	for range 1000 {
		if data, err := os.ReadFile(filepath.Join(b.cache, "sent.json")); err == nil && strings.Contains(string(data), `"`+id+`"`) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	b.t.Fatalf("%s was not recorded as sent", id)
}

func (b *bench) sentHas(id string) bool {
	data, _ := os.ReadFile(filepath.Join(b.cache, "sent.json"))
	return strings.Contains(string(data), `"`+id+`"`)
}

// queued is how many jobs wait in the retry queue.
func (b *bench) queued() int {
	entries, _ := os.ReadDir(filepath.Join(b.cache, "retry"))
	return len(entries)
}

func (b *bench) waitQueued(n int) {
	b.t.Helper()
	for range 1000 {
		if b.queued() == n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	b.t.Fatalf("%d jobs queued, want %d", b.queued(), n)
}

// caughtUp waits until andaru-outbound has acked every delivery job and alias request on the bus: each one is
// handled, and what handling it published is on the bus.
func (b *bench) caughtUp() {
	b.t.Helper()
	eventually(b.t, "andaru-outbound did not ack everything", func() bool {
		behind, err := b.bus.Behind(-time.Second) // every event, however recent
		return err == nil && len(behind) == 0
	})
}

// hook is a webhook receiver that answers each request with the next status in its list, then 204.
type hook struct {
	mu       sync.Mutex
	statuses []int
	subjects []string
	headers  []string
	got      chan struct{}
}

func newHook(t *testing.T, statuses ...int) (*hook, string) {
	h := &hook{statuses: statuses, got: make(chan struct{}, 256)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		status := http.StatusNoContent
		if len(h.statuses) > 0 {
			status, h.statuses = h.statuses[0], h.statuses[1:]
		}
		if status/100 == 2 {
			h.subjects = append(h.subjects, subjectOf(r))
			h.headers = append(h.headers, r.Header.Get("Authorization"))
		}
		h.mu.Unlock()
		w.WriteHeader(status)
		h.got <- struct{}{}
	}))
	t.Cleanup(srv.Close)
	return h, srv.URL
}

// subjectOf reads the subject from a webhook's body: the notification's event as the bus carries it.
func subjectOf(r *http.Request) string {
	var e struct {
		Type string
		Data notify.Raise
	}
	_ = json.NewDecoder(r.Body).Decode(&e)
	if e.Type != notify.RaisedType {
		return "not a notification event"
	}
	if e.Data.Subject == nil {
		return ""
	}
	return e.Data.Subject.Error()
}

func (h *hook) wait(t *testing.T, n int) {
	t.Helper()
	for range n {
		select {
		case <-h.got:
		case <-time.After(10 * time.Second):
			t.Fatal("the webhook was not called")
		}
	}
}

func (h *hook) sent() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.subjects)
}

func job(id, channel, url string) delivery.Job {
	r := notify.Raise{Key: "k", Severity: notify.Warning, Subject: plainMsg("subject " + id)}
	event, _ := bus.NewEvent(notify.RaisedType, "apply", r)
	return delivery.Job{ID: id, Channel: channel, Name: "Ops", Kind: delivery.Webhook, Event: event,
		Message: delivery.Message{Source: "apply", Key: r.Key, Severity: r.Severity, Subject: r.Subject, Raised: time.Unix(1, 0).UTC()},
		Webhook: &delivery.WebhookTarget{}, Secrets: map[string]string{"/webhook/url": url, "/webhook/authorization": "Bearer t"}}
}

func TestWebhookJobIsSentOnce(t *testing.T) {
	b := newBench(t)
	h, url := newHook(t)
	b.run(&Service{})
	b.publish(job("e1:ch", "ch", url))
	h.wait(t, 1)
	// The same job again, as after a crash of the layer between publishing and its ack, is not sent twice; a new one is.
	b.publish(job("e1:ch", "ch", url))
	b.publish(job("e2:ch", "ch", url))
	b.waitSent("e2:ch")
	if got := h.sent(); !slices.Equal(got, []string{"subject e1:ch", "subject e2:ch"}) || h.headers[0] != "Bearer t" {
		t.Fatalf("sent %q with %q", got, h.headers)
	}
}

// A job names its secrets; their values are read from the secrets file when it is sent, so a job published before
// the file holds them is sent once it does.
func TestDeliveryReadsSecretsWhenItSends(t *testing.T) {
	b := newBench(t)
	h, url := newHook(t)
	b.run(&Service{})
	j := job("e1:ch", "ch", url)
	b.publishNaming(j, false)
	b.waitQueued(1) // tried without its secrets, it waits for a retry
	b.secrets["ch"].Values["ch/webhook/url"], b.secrets["ch"].Values["ch/webhook/authorization"] = url, "Bearer t"
	b.writeSecrets()
	h.wait(t, 1)
	if h.headers[0] != "Bearer t" {
		t.Fatalf("headers %q", h.headers)
	}
}

// isMessage says whether err is the message key.
func isMessage(err error, key msg.Key) bool {
	m, ok := errors.AsType[*msg.Error](err)
	return ok && m.Key == key
}

// A job's credentials are read, by their places, from the secrets its paths name, while the job's destination is its
// channel's; a job that names none has none.
func TestResolveReadsEachPlace(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secrets.json")
	s := &Service{SecretsFile: file}
	save := func(destination string) {
		raw, _ := json.Marshal(delivery.Secrets{"ch": {Destination: destination, Values: map[string]string{"A": "a", "B": "b"}}})
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		job  delivery.Job
		want creds
	}{
		{delivery.Job{Webhook: &delivery.WebhookTarget{}, Secrets: map[string]string{"/webhook/url": "A", "/webhook/authorization": "B"}},
			creds{"/webhook/url": "a", "/webhook/authorization": "b"}},
		{delivery.Job{Ntfy: &delivery.NtfyTarget{Topic: "t"}, Secrets: map[string]string{"/ntfy/token": "A"}}, creds{"/ntfy/token": "a"}},
		{delivery.Job{Email: &delivery.EmailTarget{Host: "h"}, Secrets: map[string]string{"/email/password": "B"}}, creds{"/email/password": "b"}},
		{delivery.Job{Ntfy: &delivery.NtfyTarget{Topic: "t"}}, nil},
	} {
		c.job.Channel = "ch"
		save(c.job.Destination())
		if got, err := s.resolve(c.job); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("resolve %+v: %+v %v", c.job.Secrets, got, err)
		}
	}
	ntfy := delivery.Job{Channel: "ch", Ntfy: &delivery.NtfyTarget{Server: "https://old.example"}, Secrets: map[string]string{"/ntfy/token": "A"}}
	save(ntfy.Destination())
	lacking := delivery.Job{Channel: "ch", Ntfy: ntfy.Ntfy, Secrets: map[string]string{"/ntfy/token": "C"}}
	save(lacking.Destination())
	if _, err := s.resolve(lacking); !isMessage(err, "outbound.secrets.missing") {
		t.Errorf("resolved a secret the file lacks: %v", err)
	}
	save(ntfy.Destination())
	if _, err := s.resolve(delivery.Job{Channel: "other", Ntfy: ntfy.Ntfy, Secrets: ntfy.Secrets}); !isMessage(err, "outbound.secrets.otherDestination") {
		t.Errorf("resolved the secrets of another channel: %v", err)
	}
	if _, err := (&Service{SecretsFile: file + ".missing"}).resolve(ntfy); !isMessage(err, "outbound.secrets.unreadable") {
		t.Errorf("no secrets file: %v", err)
	}
	// A webhook whose secrets changed places: an old job does not send one in the other's place.
	hook := delivery.Job{Channel: "ch", Webhook: &delivery.WebhookTarget{}, Secrets: map[string]string{"/webhook/url": "A", "/webhook/authorization": "B"}}
	save(delivery.Job{Webhook: hook.Webhook, Secrets: map[string]string{"/webhook/url": "B", "/webhook/authorization": "A"}}.Destination())
	if _, err := s.resolve(hook); err == nil {
		t.Error("resolved a secret saved for another place")
	}
	// The channel now sends elsewhere, its secrets the same: a job for its old server or SMTP host is not given the
	// value saved for the new one.
	moved := func(old, saved delivery.Job) {
		t.Helper()
		save(saved.Destination())
		if _, err := s.resolve(old); err == nil {
			t.Errorf("resolved a value saved for %s", saved.Destination())
		}
	}
	moved(ntfy, delivery.Job{Ntfy: &delivery.NtfyTarget{Server: "https://new.example"}, Secrets: ntfy.Secrets})
	mail := delivery.Job{Channel: "ch", Email: &delivery.EmailTarget{Host: "old.example", Port: 465, Security: "tls", To: []string{"a@example.com"}},
		Secrets: map[string]string{"/email/password": "A"}}
	newHost := *mail.Email
	newHost.Host = "new.example"
	moved(mail, delivery.Job{Email: &newHost, Secrets: mail.Secrets})
}

func TestSentJobsSurviveARestart(t *testing.T) {
	b := newBench(t)
	h, url := newHook(t)
	b.run(&Service{})
	b.publish(job("e1:ch", "ch", url))
	b.waitSent("e1:ch")
	b.stop()
	b.run(&Service{})
	b.publish(job("e1:ch", "ch", url))
	b.publish(job("e2:ch", "ch", url))
	b.waitSent("e2:ch")
	if got := h.sent(); !slices.Equal(got, []string{"subject e1:ch", "subject e2:ch"}) {
		t.Fatalf("sent %q", got)
	}
}

func TestFailedSendIsRetried(t *testing.T) {
	b := newBench(t)
	h, url := newHook(t, 500, 503)
	b.run(&Service{})
	b.publish(job("e1:ch", "ch", url))
	b.waitSent("e1:ch")
	b.waitQueued(0)
	if got := h.sent(); !slices.Equal(got, []string{"subject e1:ch"}) {
		t.Fatalf("sent %q", got)
	}
}

// A queued job is retried after a restart, from the queue: the bus has its ack already.
func TestQueuedJobSurvivesARestart(t *testing.T) {
	b := newBench(t)
	var down atomic.Bool
	down.Store(true)
	var subjects []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(503)
			return
		}
		mu.Lock()
		subjects = append(subjects, subjectOf(r))
		mu.Unlock()
	}))
	defer srv.Close()
	b.run(&Service{Backoff: func(int) time.Duration { return time.Hour }})
	b.publish(job("e1:ch", "ch", srv.URL))
	b.waitQueued(1)
	b.stop()
	down.Store(false)
	b.run(&Service{})
	b.waitSent("e1:ch")
	b.waitQueued(0)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(subjects, []string{"subject e1:ch"}) {
		t.Fatalf("sent %q", subjects)
	}
}

// One dead channel holds up no other: more jobs than the bus's window go through while it fails.
func TestDeadChannelDoesNotHoldUpOthers(t *testing.T) {
	b := newBench(t)
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer dead.Close()
	h, url := newHook(t)
	b.run(&Service{Backoff: func(int) time.Duration { return time.Hour }})
	b.publish(job("a1:a", "a", dead.URL))
	for i := range 100 {
		b.publish(job("b"+strings.Repeat("x", i)+":b", "b", url))
	}
	h.wait(t, 100)
}

// Three jobs given up in a row raise the channel's notification, not fewer; the next success clears it. The error
// in the notification does not show the webhook's URL, which is often its secret.
func TestFailingChannelRaisesItsNotification(t *testing.T) {
	b := newBench(t)
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL + "/hooks/SECRETTOKEN?k=QSECRET"
	dead.Close() // refused connections: Go's error names the URL
	h, url := newHook(t)
	b.run(&Service{RetryFor: 100 * time.Millisecond, Backoff: func(int) time.Duration { return 20 * time.Millisecond }})
	for _, id := range []string{"e1", "e2"} {
		b.publish(job(id+":ch", "ch", deadURL))
		b.caughtUp() // queued by now, or given up already
		b.waitQueued(0)
	}
	b.bus.Settle() // a job is given up, and raises what it raises, before it leaves the queue
	b.noRaise("channel/ch")
	b.publish(job("e3:ch", "ch", deadURL))
	r := b.wantRaised(notify.RaisedType, "channel/ch")
	if strings.Contains(r.detail, "SECRET") || !strings.Contains(r.detail, "connection refused") {
		t.Fatalf("detail %q", r.detail)
	}
	b.publish(job("e4:ch", "ch", url))
	h.wait(t, 1)
	b.wantRaised(notify.ClearedType, "channel/ch")
}

// A job whose secrets cannot be read is given up with a message the web UI renders in the user's language: the
// channel's notification carries its key, not English.
func TestSecretsFailureReachesTheChannelNoticeAsAMessage(t *testing.T) {
	b := newBench(t)
	b.run(&Service{RetryFor: 100 * time.Millisecond, Backoff: func(int) time.Duration { return 20 * time.Millisecond }})
	for _, id := range []string{"e1", "e2", "e3"} {
		b.publishNaming(job(id+":ch", "ch", "https://hooks.example/"), false)
		b.caughtUp() // queued by now, or given up already
		b.waitQueued(0)
	}
	r := b.wantRaised(notify.RaisedType, "channel/ch")
	if !strings.Contains(r.payload, `"key":"outbound.secrets.missing"`) {
		t.Fatalf("notification %s", r.payload)
	}
}

// After a restart nothing remembers the channel's notification: its first success clears it anyway.
func TestFirstSuccessClearsAChannelNotification(t *testing.T) {
	b := newBench(t)
	_, url := newHook(t)
	b.run(&Service{})
	b.publish(job("e1:ch", "ch", url))
	b.wantRaised(notify.ClearedType, "channel/ch")
}

func TestUnusableJobIsGivenUpAtOnce(t *testing.T) {
	b := newBench(t)
	h, url := newHook(t)
	b.run(&Service{RetryFor: time.Hour})
	b.publish(job("e1:bad", "bad", "ftp://example.invalid/")) // its own channel: a channel has one URL
	b.publish(job("e2:ch", "ch", url))
	b.waitSent("e2:ch")
	b.caughtUp() // e1 too
	if got := h.sent(); !slices.Equal(got, []string{"subject e2:ch"}) || b.queued() != 0 {
		t.Fatalf("sent %q, %d queued", got, b.queued())
	}
}

// A redirect is not followed: the job's headers stay with the host it names, and a 3xx is no delivery.
func TestRedirectIsNotFollowed(t *testing.T) {
	b := newBench(t)
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	b.run(&Service{Backoff: func(int) time.Duration { return time.Hour }})
	// A 3xx comes back the same on a retry: each job is given up at once, so three raise the channel's notification.
	for _, id := range []string{"e1", "e2", "e3"} {
		b.publish(job(id+":ch", "ch", srv.URL))
	}
	b.wantRaised(notify.RaisedType, "channel/ch")
	if n := elsewhere.Load(); n != 0 || b.queued() != 0 || b.sentHas("e1:ch") {
		t.Fatalf("the redirect target was called %d times, %d queued, e1 sent %v", n, b.queued(), b.sentHas("e1:ch"))
	}
}

// Jobs the bus lost before andaru-outbound read them raise a notification of their own, and the consumer goes on.
func TestGapRaisesMissedDeliveries(t *testing.T) {
	b := newBench(t)
	h, url := newHook(t)
	b.run(&Service{})
	b.publish(job("e1:ch", "ch", url))
	b.waitSent("e1:ch")
	b.stop()
	b.bus.Close()
	// The store is lost and replaced: the consumer comes back to an empty log.
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(filepath.Join(b.dir, "bus.db"+suffix))
	}
	b.open(true)
	b.run(&Service{})
	b.wantRaised(notify.RaisedType, "missed")
	b.publish(job("e2:ch", "ch", url))
	b.waitSent("e2:ch")
	if got := h.sent(); !slices.Equal(got, []string{"subject e1:ch", "subject e2:ch"}) {
		t.Fatalf("sent %q", got)
	}
}

// A slow job does not hold up the next, and the cursor waits for it: stopped then, the slow job comes back.
func TestSlowJobIsNotSkipped(t *testing.T) {
	b := newBench(t)
	var slowCalls atomic.Int32
	fastDone := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subjectOf(r) == "subject slow:ch" {
			if slowCalls.Add(1) == 1 {
				<-r.Context().Done() // the first attempt never finishes
			}
			return
		}
		fastDone <- struct{}{}
	}))
	defer srv.Close()
	b.run(&Service{})
	b.publish(job("slow:ch", "ch", srv.URL))
	b.publish(job("fast:ch", "ch", srv.URL))
	<-fastDone
	b.waitSent("fast:ch")
	b.stop() // the slow job is unfinished and unacked
	b.run(&Service{})
	b.waitSent("slow:ch")
	if n := slowCalls.Load(); n != 2 {
		t.Fatalf("the slow job was tried %d times, want once more after the restart", n)
	}
}

// A copy of a job delivered while the first is still being sent is not sent again.
func TestCopyInFlightIsNotSentTwice(t *testing.T) {
	b := newBench(t)
	var calls atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		<-release
	}))
	t.Cleanup(srv.Close)
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free) // before srv.Close, which waits for the held request
	handled := make(chan struct{}, 2)
	b.run(&Service{handled: func() { handled <- struct{}{} }})
	b.publish(job("e1:ch", "ch", srv.URL))
	b.publish(job("e1:ch", "ch", srv.URL))
	select {
	case <-handled: // the copy, while the other is held at the webhook
	case <-time.After(10 * time.Second):
		t.Fatal("neither copy was handled")
	}
	free()
	b.waitSent("e1:ch")
	if n := calls.Load(); n != 1 {
		t.Fatalf("sent %d times", n)
	}
}

func TestOrderAcksOnlyAPrefix(t *testing.T) {
	var o order
	for _, seq := range []int64{1, 2, 3} {
		o.start(seq)
	}
	if !o.has(2) || o.has(4) {
		t.Fatal("has")
	}
	for _, s := range []struct{ finish, want int64 }{{2, 0}, {1, 2}, {3, 3}} {
		if got := o.finish(s.finish); got != s.want {
			t.Fatalf("finish(%d) = %d, want %d", s.finish, got, s.want)
		}
	}
}

// A queue write that fails loses nothing while the service runs: the job is retried from memory, and the other jobs
// go through.
func TestFailedQueueWriteIsRetriedFromMemory(t *testing.T) {
	b := newBench(t)
	var tries atomic.Int32
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if tries.Add(1) <= 2 {
			w.WriteHeader(503)
		}
	}))
	defer flaky.Close()
	h, url := newHook(t)
	b.run(&Service{Backoff: func(int) time.Duration { return time.Millisecond }})
	// The queue file's temporary name is taken by a directory: every write of this job fails.
	q := &retries{dir: filepath.Join(b.cache, "retry")}
	if err := os.MkdirAll(filepath.Join(q.file("a1:a")+".tmp", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	b.publish(job("a1:a", "a", flaky.URL))
	b.wantRaised(notify.RaisedType, "queue")
	for i := range 100 {
		b.publish(job("b"+strings.Repeat("x", i)+":b", "b", url))
	}
	h.wait(t, 100)
	b.waitSent("a1:a")
	// Sent, a1 is no longer held in memory only.
	b.wantRaised(notify.ClearedType, "queue")
}

// A crash between recording a retried job as sent and taking it out of the queue does not send it again.
func TestSentJobLeftInTheQueueIsNotSentAgain(t *testing.T) {
	b := newBench(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer srv.Close()
	q, err := openRetries(b.cache)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.save(&retry{Job: job("e1:ch", "ch", srv.URL), First: time.Now()}); err != nil {
		t.Fatal(err)
	}
	sent, _ := openSent(b.cache)
	if err := sent.add("e1:ch", time.Now()); err != nil {
		t.Fatal(err)
	}
	b.run(&Service{})
	b.waitQueued(0)
	if n := calls.Load(); n != 0 {
		t.Fatalf("sent %d times", n)
	}
}

// A job the bus delivers again while it waits in the queue is not sent from the bus a second time.
func TestQueuedJobIsNotSentAgainFromTheBus(t *testing.T) {
	b := newBench(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	b.run(&Service{Backoff: func(int) time.Duration { return time.Hour }})
	b.publish(job("e1:ch", "ch", srv.URL))
	b.waitQueued(1)
	b.publish(job("e1:ch", "ch", srv.URL))
	b.caughtUp()
	if n := calls.Load(); n != 1 {
		t.Fatalf("tried %d times", n)
	}
}

// What a crash leaves in the queue: a damaged entry and a temporary file are removed, not sent.
func TestDamagedQueueEntriesAreRemoved(t *testing.T) {
	dir := t.TempDir()
	q, err := openRetries(dir)
	if err != nil {
		t.Fatal(err)
	}
	good := &retry{Job: job("e1:ch", "ch", "http://example.invalid/")}
	if err := q.save(good); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(q.file("e1:ch"))
	for name, body := range map[string][]byte{"bad.json": []byte("{"), q.file("e2:ch")[len(q.dir)+1:] + ".tmp": data} {
		if err := os.WriteFile(filepath.Join(q.dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if q, err = openRetries(dir); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(q.dir)
	if len(q.items) != 1 || !q.has("e1:ch") || len(entries) != 1 {
		t.Fatalf("%d kept, %d files", len(q.items), len(entries))
	}
}

func TestBusyRetryIsNotDueTwice(t *testing.T) {
	q, err := openRetries(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := q.save(&retry{Job: job("e1:ch", "ch", "http://example.invalid/")}); err != nil {
		t.Fatal(err)
	}
	if first, second := q.due(time.Now()), q.due(time.Now()); len(first) != 1 || len(second) != 0 {
		t.Fatalf("due %d then %d", len(first), len(second))
	}
}

// A queued job whose hour ran out while the service was down is given up, not sent late.
func TestExpiredQueuedJobIsGivenUp(t *testing.T) {
	b := newBench(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer srv.Close()
	q, err := openRetries(b.cache)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"e1:ch", "e2:ch", "e3:ch"} {
		if err := q.save(&retry{Job: job(id, "ch", srv.URL), First: time.Now().Add(-2 * time.Hour), Attempts: 3}); err != nil {
			t.Fatal(err)
		}
	}
	b.run(&Service{RetryFor: time.Hour})
	b.waitQueued(0)
	if n := calls.Load(); n != 0 || b.sentHas("e1:ch") {
		t.Fatalf("sent %d times", n)
	}
	// The channel's notification says why, as a message the web UI renders in the user's language.
	if r := b.wantRaised(notify.RaisedType, "channel/ch"); !strings.Contains(r.payload, `"key":"outbound.retryWindowOver"`) {
		t.Fatalf("notification %s", r.payload)
	}
}

// After a restart, a failure does not clear a warning a previous run raised: only a success does.
func TestRestartedFailureKeepsTheChannelWarning(t *testing.T) {
	b := newBench(t)
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }))
	defer dead.Close()
	b.run(&Service{})
	b.publish(job("e1:ch", "ch", dead.URL)) // a 404 is given up at once
	b.publish(job("e2:ch", "ch", dead.URL))
	b.caughtUp()
	b.bus.Settle()
	for {
		select {
		case r := <-b.raised:
			if r.key == "channel/ch" {
				t.Fatalf("a failure published %s for the channel", r.typ)
			}
			continue
		default:
		}
		break
	}
}

// TestDDNSJobs runs dynamic DNS jobs through a real bus: each result comes back on its entry's result topic with its
// job's ID and no secret, and an expired job gets none. Jobs are not durable, so a new session gets none of them
// again: a subscription takes only what is published from then on (the bus's TestSubscribe).
func TestDDNSJobs(t *testing.T) {
	b := newBench(t)
	results := make(chan bus.Message, 16)
	if _, err := b.bus.Subscribe(ddns.ResultFilter, func(topic string, payload []byte) {
		results <- bus.Message{Topic: topic, Payload: payload}
	}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Query().Get("ip") == "8.8.4.4" {
			http.Error(w, "badauth k3y-value", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("good"))
	}))
	t.Cleanup(srv.Close)
	b.run(&Service{Log: slog.New(slog.DiscardHandler), DDNS: &ddns.Net{HTTP: func(string, string, bool) *http.Client { return srv.Client() }}})
	send := func(entry string, job ddns.Job) {
		t.Helper()
		job.Entry, job.Provider = entry, "custom"
		job.Settings, _ = json.Marshal(ddns.CustomSettings{URL: srv.URL + "/u?k={secret.k}&ip={ip}"})
		job.SecretNames = map[string]string{"k": "DDNS_K"}
		if _, saved := b.secrets[entry]; !saved {
			b.secrets[entry] = delivery.SavedSecrets{Destination: job.Destination(), Values: map[string]string{"DDNS_K": "k3y-value"}}
			b.writeSecrets()
		}
		payload, err := bus.NewEvent(ddns.JobType, "engine", job)
		if err != nil || strings.Contains(string(payload), "k3y-value") {
			t.Fatalf("job %s %v", payload, err)
		}
		if err := b.bus.Publish(ddns.Topic(entry), payload, false); err != nil {
			t.Fatal(err)
		}
	}
	next := func() (string, ddns.Result) {
		t.Helper()
		select {
		case m := <-results:
			var r ddns.Result
			if e := (bus.Event{Data: &r}); json.Unmarshal(m.Payload, &e) != nil || e.Type != ddns.ResultType {
				t.Fatalf("not a result: %s", m.Payload)
			}
			if strings.Contains(string(m.Payload), "k3y-value") {
				t.Fatalf("a secret in the result: %s", m.Payload)
			}
			return m.Topic, r
		case <-time.After(10 * time.Second):
			t.Fatal("no result")
		}
		return "", ddns.Result{}
	}
	later := time.Now().Add(time.Minute)
	// A job that cannot be read is skipped, and the next one runs.
	if err := b.bus.Publish(ddns.Topic("ddn_x"), []byte(`{"type":"something else","data":{}}`), false); err != nil {
		t.Fatal(err)
	}
	send("ddn_a", ddns.Job{ID: "j1", Expires: later, IPv4: &ddns.Target{Address: "8.8.8.8", Due: true}})
	topic, r := next()
	if topic != ddns.ResultTopic("ddn_a") || r.Request != "j1" || r.IPv4 == nil || !r.IPv4.OK || r.IPv4.Address != "8.8.8.8" {
		t.Fatalf("%s: %+v", topic, r)
	}
	send("ddn_b", ddns.Job{ID: "j2", Expires: time.Now().Add(-time.Second), IPv4: &ddns.Target{Address: "8.8.8.8", Due: true}})
	send("ddn_b", ddns.Job{ID: "j3", Expires: later, IPv4: &ddns.Target{Address: "8.8.4.4", Due: true}})
	topic, r = next()
	if topic != ddns.ResultTopic("ddn_b") || r.Request != "j3" || r.IPv4 == nil || r.IPv4.OK || r.IPv4.Error.Error() != "The provider answered with status 401: badauth [redacted]." {
		t.Fatalf("%s: %+v", topic, r.IPv4)
	}
	mu.Lock()
	if want := []string{"/u?k=k3y-value&ip=8.8.8.8", "/u?k=k3y-value&ip=8.8.4.4"}; !slices.Equal(got, want) {
		t.Fatalf("requests %q, want %q", got, want)
	}
	mu.Unlock()
	// An entry whose secrets were saved for another destination, here only another URL, is not sent them: it fails,
	// and the engine retries.
	elsewhere := ddns.Job{Provider: "custom", SecretNames: map[string]string{"k": "DDNS_K"}}
	elsewhere.Settings, _ = json.Marshal(ddns.CustomSettings{URL: "https://elsewhere.example/u?k={secret.k}&ip={ip}"})
	b.secrets["ddn_c"] = delivery.SavedSecrets{Destination: elsewhere.Destination(), Values: map[string]string{"DDNS_K": "k3y-value"}}
	b.writeSecrets()
	send("ddn_c", ddns.Job{ID: "j4", Expires: later, IPv4: &ddns.Target{Address: "8.8.8.8", Due: true}})
	topic, r = next()
	if topic != ddns.ResultTopic("ddn_c") || r.IPv4 == nil || r.IPv4.OK || r.IPv4.Stop || r.IPv4.Error.Key != "ddns.outcome.secretsUnavailable" {
		t.Fatalf("%s: %+v", topic, r.IPv4)
	}
	mu.Lock()
	if len(got) != 2 {
		t.Fatalf("requests %q", got)
	}
	mu.Unlock()
	// Restarted, the service runs only jobs published since: the jobs before are not delivered again.
	b.stop()
	b.run(&Service{Log: slog.New(slog.DiscardHandler), DDNS: &ddns.Net{HTTP: func(string, string, bool) *http.Client { return srv.Client() }}})
	send("ddn_a", ddns.Job{ID: "j5", Expires: later, IPv4: &ddns.Target{Address: "8.8.8.8", Due: true}})
	if topic, r = next(); r.Request != "j5" {
		t.Fatalf("%s: %+v", topic, r)
	}
	// The expired job published nothing: stopped, the service has handled every job it read.
	b.stop()
	b.bus.Settle()
	select {
	case m := <-results:
		t.Fatalf("an unexpected result: %s", m.Payload)
	default:
	}
}

// At most maxUpdates jobs run at once.
func TestDDNSJobsRunFourAtOnce(t *testing.T) {
	b := newBench(t)
	results := make(chan struct{}, 16)
	if _, err := b.bus.Subscribe(ddns.ResultFilter, func(string, []byte) { results <- struct{}{} }); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	running, most := 0, 0
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		running++
		most = max(most, running)
		mu.Unlock()
		<-release
		mu.Lock()
		running--
		mu.Unlock()
		_, _ = w.Write([]byte("good"))
	}))
	t.Cleanup(srv.Close)
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free) // before srv.Close, which waits for the handlers
	waits := make(chan struct{}, maxUpdates+2)
	b.run(&Service{Log: slog.New(slog.DiscardHandler), DDNS: &ddns.Net{HTTP: func(string, string, bool) *http.Client { return srv.Client() }},
		ddnsWaits: func() { waits <- struct{}{} }})
	settings, _ := json.Marshal(ddns.CustomSettings{URL: srv.URL + "/u?ip={ip}"})
	for i := range maxUpdates + 2 {
		entry := fmt.Sprintf("ddn_%d", i)
		payload, _ := bus.NewEvent(ddns.JobType, "engine", ddns.Job{ID: entry, Entry: entry, Provider: "custom", Settings: settings,
			Expires: time.Now().Add(time.Minute), IPv4: &ddns.Target{Address: "8.8.8.8", Due: true}})
		if err := b.bus.Publish(ddns.Topic(entry), payload, false); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the slots did not fill", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return running == maxUpdates
	})
	for range 2 { // the fifth and the sixth wait for a slot
		select {
		case <-waits:
		case <-time.After(10 * time.Second):
			t.Fatal("a job did not wait for a slot")
		}
	}
	free()
	for range maxUpdates + 2 {
		select {
		case <-results:
		case <-time.After(10 * time.Second):
			t.Fatal("not every job answered")
		}
	}
	if most != maxUpdates {
		t.Fatalf("%d ran at once, want %d", most, maxUpdates)
	}
}

func TestDDNSClientDialsTheFamily(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// A real server on an IPv4-only listener: one that answered before reading the request raced the client.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	url := srv.URL + "/"
	if _, err := ddnsClient(ddns.IPv4, "127.0.0.1", true).Get(url); err != nil {
		t.Fatalf("tcp4 from loopback: %v", err)
	}
	if _, err := ddnsClient(ddns.IPv6, "", true).Get(url); err == nil {
		t.Fatal("an IPv6 client reached an IPv4 address")
	}
	if _, err := ddnsClient(ddns.IPv4, "", false).Get(url); err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("a public-only client reached loopback: %v", err)
	}
}

// The client binds the uplink's address, refuses a redirect, and uses no proxy.
func TestDDNSClientBindsRefusesRedirectsAndUsesNoProxy(t *testing.T) {
	from := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		from <- host
	}))
	t.Cleanup(srv.Close)
	t.Setenv("HTTP_PROXY", "http://192.0.2.1:3128")
	c := ddnsClient(ddns.IPv4, "127.0.0.2", true)
	if tr := c.Transport.(*http.Transport); tr.Proxy != nil {
		t.Fatal("the client uses a proxy")
	}
	resp, err := c.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := <-from; got != "127.0.0.2" {
		t.Fatalf("request from %s, want 127.0.0.2", got)
	}
	if _, err := c.Get(srv.URL + "/moved"); err == nil || !strings.Contains(err.Error(), "redirects are not followed") {
		t.Fatalf("redirect: %v", err)
	}
}

// An IPv6 check's client dials over tcp6 from the uplink's IPv6 address, and no IPv4 address.
func TestDDNSClientIPv6BindsTheUplinkAddress(t *testing.T) {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	from := make(chan string, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		from <- host
	}))
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	resp, err := ddnsClient(ddns.IPv6, "::1", true).Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := <-from; got != "::1" {
		t.Fatalf("request from %s, want ::1", got)
	}
	if _, err := ddnsClient(ddns.IPv6, "127.0.0.1", true).Get(srv.URL + "/"); err == nil {
		t.Fatal("an IPv6 client dialed from an IPv4 address")
	}
}

// A retry queued before notifications had keys holds plain text: it still loads, as common.detail.
func TestPlainQueuedJobLoads(t *testing.T) {
	dir := t.TempDir()
	q, err := openRetries(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := `{"job":{"id":"e1:ch","channel":"ch","name":"ops","kind":"telegram","message":{"source":"apply","key":"k",` +
		`"severity":"warning","subject":"Disk full","detail":"Only 1% left.","raised":"2026-01-02T03:04:05Z"},` +
		`"event":{},"telegram":{"token":"1:x","chatId":"-1"}},"first":"2026-01-02T03:04:05Z","attempts":1}`
	if err := os.WriteFile(q.file("e1:ch"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if q, err = openRetries(dir); err != nil {
		t.Fatal(err)
	}
	j := q.items["e1:ch"].Job
	if j.Language != "" || subject(j) != "Disk full" || text(j) != "Only 1% left." || j.Message.Subject.Key != msg.Detail {
		t.Fatalf("job %+v", j)
	}
}

// A channel with no web UI is sent the message in its language, the footer included, and English for a text its
// language does not have.
func TestJobIsRenderedInItsLanguage(t *testing.T) {
	locales.Catalogs()["xx"] = map[string]string{"engine.outbound.channel.subject": "Kanal {channel} kaputt", "engine.outbound.sentBy": "Von Andaru"}
	defer delete(locales.Catalogs(), "xx")
	j := delivery.Job{ID: "e1:ch", Language: "xx", Message: delivery.Message{
		Subject: msg.New(notifyChannelSubject).With(map[string]any{"channel": "ops"}),
		Detail:  msg.New(notifyQueueDetail).With(map[string]any{"detail": "disk full"}),
		Lines:   []*msg.Error{plainMsg("one")}}}
	if got := telegramText(j, ""); got != "<b>Kanal ops kaputt</b>\n\nNotifications waiting for a retry are kept in memory only, and a restart loses them. The error: disk full\none" {
		t.Fatalf("telegram %q", got)
	}
	from, _ := mail.ParseAddress("a@example.com")
	e := string(emailMessage(j, from, []*mail.Address{from}, time.Unix(0, 0)))
	if !strings.Contains(e, "Von Andaru") || !strings.Contains(e, "Subject: Kanal ops kaputt\r\n") {
		t.Fatalf("email %s", e)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A webhook's URL is a secret, its host too: an error that names the host, as a failed lookup does, comes back
// without it, and is still one to retry.
func TestWebhookErrorHidesTheHost(t *testing.T) {
	// The error names the host as a dial does: in punycode, and an address as netip prints it.
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		h := r.URL.Hostname()
		if ip, err := netip.ParseAddr(h); err == nil {
			return nil, errors.New("dial tcp " + netip.AddrPortFrom(ip, 80).String() + ": connect: connection refused")
		}
		ascii, _ := idna.Lookup.ToASCII(h)
		return nil, errors.New("dial tcp: lookup " + ascii + ": no such host")
	})}
	for target, hidden := range map[string]string{
		"https://hook-secret.example/T0KEN":    "hook-secret",
		"https://Bücher.example/T0KEN":         "xn--bcher-kva", // dialled, and named, in lower-case punycode
		"http://[2001:0db8:0:0:0:0:0:1]/T0KEN": "2001:db8::1",   // spelt in full, named compressed
	} {
		err := sendWebhook(context.Background(), client, delivery.Job{Event: []byte(`{}`), Webhook: &delivery.WebhookTarget{}}, creds{"/webhook/url": secret.SecretValue(target)})
		if err == nil || strings.Contains(err.Error(), hidden) || strings.Contains(err.Error(), "T0KEN") || isPermanent(err) {
			t.Errorf("%s: error %v", target, err)
		}
	}
	// A lone name is a word of the error's own text: it stays whole.
	err := sendWebhook(context.Background(), client, delivery.Job{Event: []byte(`{}`), Webhook: &delivery.WebhookTarget{}}, creds{"/webhook/url": "http://webhook:9000/x"})
	if err == nil || !strings.Contains(err.Error(), "lookup webhook: no such host") {
		t.Errorf("lone name: error %v", err)
	}
}

// An answer's status is told by its code: the text a server sends with it may be anything, the webhook's URL included.
func TestWebhookStatusTextIsStandard(t *testing.T) {
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 400, Status: "400 " + r.URL.String(), Body: http.NoBody}, nil
	})}
	err := sendWebhook(context.Background(), client, delivery.Job{Event: []byte(`{}`), Webhook: &delivery.WebhookTarget{}}, creds{"/webhook/url": "https://hook-secret.example/T0KEN"})
	if err == nil || !isPermanent(err) || err.Error() != "the webhook answered 400 Bad Request" {
		t.Fatalf("error %v", err)
	}
}

// A secrets file that is not JSON fails without quoting what it holds: the character a syntax error names may be a
// secret's.
func TestUnreadableSecretsQuoteNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.json")
	if err := os.WriteFile(path, []byte(`{"ch": Zsecret}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := (&Service{SecretsFile: path}).secrets("ch", "d", map[string]string{"/webhook/url": "hook"})
	if err == nil || strings.Contains(err.Error(), "Z") || !strings.Contains(err.Error(), "byte 8") {
		t.Fatalf("error %v", err)
	}
}

// forget drops what the service learnt, which the bus, in this process too, would scrub from later tests' events.
func forget() { scrub.Learn(nil) }

// Reading the secrets file teaches the logs every value in it, another channel's too, even for a job it refuses; and
// a value the file replaced stays learnt, as a job may still hold it.
func TestSecretsFileTeachesTheLogs(t *testing.T) {
	defer forget()
	file := filepath.Join(t.TempDir(), "secrets.json")
	read := func(values map[string]string) {
		t.Helper()
		raw, _ := json.Marshal(delivery.Secrets{"ch": {Destination: "d", Values: values},
			"other": {Destination: "e", Values: map[string]string{"B": "s3cr3t-T0ken"}}})
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := (&Service{SecretsFile: file}).secrets("ch", "elsewhere", nil); !isMessage(err, "outbound.secrets.otherDestination") {
			t.Fatalf("secrets: %v", err)
		}
	}
	read(map[string]string{"A": "hunter2!x"})
	read(map[string]string{"A": "replaced-1"})
	if got := scrub.Text("hunter2!x, replaced-1 and s3cr3t-T0ken", scrub.Known()); got != "***, *** and ***" {
		t.Fatalf("scrubbed %q", got)
	}
}
