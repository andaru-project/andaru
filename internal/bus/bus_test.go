package bus

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/secret"
)

var testGrants = map[string]Grants{
	"web":   {Subscribe: []string{"config/#"}},
	"addon": {Publish: []string{"alias/+"}, Subscribe: []string{"alias/#"}},
}

type harness struct {
	t      *testing.T
	dir    string
	bus    *Bus
	socket string
	inMem  bool         // clients connect through mem instead of the socket, for a synctest bubble
	mem    *memListener // made anew at each start: the bus closes its listeners
	opt    Options
}

func newHarness(t *testing.T, o Options) *harness { return openHarness(t, o, false) }

// newMemHarness is newHarness with its clients connected in memory, for a test in a synctest bubble.
func newMemHarness(t *testing.T, o Options) *harness { return openHarness(t, o, true) }

func openHarness(t *testing.T, o Options, mem bool) *harness {
	dir, err := os.MkdirTemp("", "bus") // a Unix socket path must stay short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	h := &harness{t: t, dir: dir, opt: o, inMem: mem}
	h.start()
	t.Cleanup(func() { h.bus.Close() })
	return h
}

func (h *harness) start() {
	h.t.Helper()
	var l net.Listener
	if h.inMem {
		h.mem = newMemListener()
		l = h.mem
	} else {
		h.socket = filepath.Join(h.dir, "bus.sock")
		_ = os.Remove(h.socket)
		var err error
		if l, err = net.Listen("unix", h.socket); err != nil {
			h.t.Fatal(err)
		}
	}
	o := h.opt
	o.Path = filepath.Join(h.dir, "bus.db")
	if o.Grants == nil {
		o.Grants = testGrants
	}
	o.Authenticate = func(_, token string) bool { return token == "secret" }
	o.Listeners = map[string]net.Listener{"test": l}
	var err error
	if h.bus, err = Open(o); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) restart() {
	h.t.Helper()
	if err := h.bus.Close(); err != nil {
		h.t.Fatal(err)
	}
	h.start()
}

func (h *harness) dial(user string) *Client {
	h.t.Helper()
	c, err := h.dialAs(user, "secret")
	if err != nil {
		h.t.Fatalf("dial %s: %v", user, err)
	}
	h.t.Cleanup(func() { c.Close() })
	return c
}

// dialAs connects as user with token, over the socket or in memory.
func (h *harness) dialAs(user, token string) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if h.inMem {
		return h.mem.dial(ctx, user, token)
	}
	return Dial(ctx, h.socket, user, token)
}

// memListener hands out connections in memory: in a synctest bubble, their waits are durably blocking, as a Unix
// socket's are not, so synctest.Wait returns once the bus and its clients are idle.
type memListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newMemListener() *memListener {
	return &memListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *memListener) Addr() net.Addr { return &net.UnixAddr{Name: "mem", Net: "unix"} }

// dial connects a client as user with token.
func (l *memListener) dial(ctx context.Context, user, token string) (*Client, error) {
	client, server := net.Pipe()
	var err error
	select {
	case l.conns <- server:
		return hello(ctx, client, user, token)
	case <-l.done:
		err = net.ErrClosed
	case <-ctx.Done():
		err = ctx.Err()
	}
	client.Close()
	server.Close()
	return nil, err
}

func (h *harness) publish(topic, payload string, durable bool) {
	h.t.Helper()
	if err := h.bus.Publish(topic, []byte(payload), durable); err != nil {
		h.t.Fatal(err)
	}
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatal("closed")
		}
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("nothing received")
	}
	var zero T
	return zero
}

// nothing checks that ch holds nothing once every goroutine of the test's synctest bubble waits, and still waits after
// a minute of the bubble's clock, past every retry the bus makes: what the bus or a client sends by then is in ch, or
// waits to be taken from it.
func nothing[T any](t *testing.T, ch <-chan T) {
	t.Helper()
	time.Sleep(time.Minute)
	synctest.Wait()
	select {
	case v := <-ch:
		t.Fatalf("unexpected %+v", v)
	default:
	}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestTopics(t *testing.T) {
	for _, c := range []struct {
		filter, topic string
		want          bool
	}{
		{"config/#", "config/head", true}, {"config/#", "config", true}, {"config/+", "config/head", true},
		{"config/+", "config/head/x", false}, {"alias/+", "config/head", false}, {"#", "a/b", true},
	} {
		if got := Match(c.filter, c.topic); got != c.want {
			t.Errorf("match(%q, %q) = %v", c.filter, c.topic, got)
		}
	}
	for _, c := range []struct {
		grant, filter string
		want          bool
	}{
		{"alias/#", "alias/+", true}, {"alias/+", "alias/#", false}, {"alias/+", "alias/lan", true}, {"#", "anything/#", true},
	} {
		if got := covers(c.grant, c.filter); got != c.want {
			t.Errorf("covers(%q, %q) = %v", c.grant, c.filter, got)
		}
	}
	for topic, want := range map[string]bool{"config/head": true, "config/+": false, "config//head": false, "": false} {
		if validTopic(topic) != want {
			t.Errorf("validTopic(%q) != %v", topic, want)
		}
	}
	for filter, want := range map[string]bool{"config/#": true, "#/x": false, "a+/b": false, "+/b": true} {
		if validFilter(filter) != want {
			t.Errorf("validFilter(%q) != %v", filter, want)
		}
	}
}

func TestPublishRefusesWhatIsNotAnEvent(t *testing.T) {
	h := newHarness(t, Options{})
	if h.bus.Publish("config/head", []byte("not json"), true) == nil {
		t.Error("a payload that is not JSON was published")
	}
	if h.bus.Publish("config/+", []byte("{}"), true) == nil {
		t.Error("a wildcard topic was published")
	}
}

// An event holds no secret the engine knows: not to a subscriber, nor in the log.
func TestPublishScrubsSecrets(t *testing.T) {
	defer redact.Learn(nil)
	redact.Learn([]secret.SecretValue{"hunter2!x"})
	h := newHarness(t, Options{})
	got := make(chan string, 1)
	if _, err := h.bus.Subscribe("delivery/#", func(_ string, payload []byte) { got <- string(payload) }); err != nil {
		t.Fatal(err)
	}
	if err := h.bus.Publish("delivery/c1", []byte(`{"detail":"login hunter2!x refused","count":3}`), true); err != nil {
		t.Fatal(err)
	}
	want := `{"count":3,"detail":"login *** refused"}`
	if g := receive(t, got); g != want {
		t.Fatalf("delivered %s", g)
	}
	var logged string
	if err := h.bus.db.QueryRow(`SELECT payload FROM events`).Scan(&logged); err != nil || logged != want {
		t.Fatalf("logged %s %v", logged, err)
	}
}

// A live subscription gets durable and non-durable events from now on, and nothing once it ends.
func TestSubscribe(t *testing.T) { synctest.Test(t, testSubscribe) }

func testSubscribe(t *testing.T) {
	h := newMemHarness(t, Options{})
	got := make(chan string, 4)
	stop, err := h.bus.Subscribe("config/#", func(topic string, payload []byte) { got <- topic + " " + string(payload) })
	if err != nil {
		t.Fatal(err)
	}
	h.publish("config/head", "1", false)
	h.publish("config/head", "2", true)
	h.publish("alias/lan", "3", true)
	if g := receive(t, got); g != "config/head 1" {
		t.Fatal(g)
	}
	if g := receive(t, got); g != "config/head 2" {
		t.Fatal(g)
	}
	nothing(t, got)
	stop()
	h.publish("config/head", "4", false)
	nothing(t, got)
}

// A durable consumer gets each durable event after its cursor once handled, in order, across restarts; a new one
// starts at the end of the log; a handler's error retries the event.
func TestConsume(t *testing.T) { synctest.Test(t, testConsume) }

func testConsume(t *testing.T) {
	h := newMemHarness(t, Options{})
	h.publish("config/head", "0", true) // before the consumer exists: not its
	got := make(chan string, 8)
	fail := true
	stop, err := h.bus.Consume("notify", "config/#", func(m Message) error {
		if string(m.Payload) == "2" && fail {
			fail = false
			return errors.New("not now")
		}
		got <- string(m.Payload)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	h.publish("config/head", "1", true)
	h.publish("config/head", "9", false) // not durable: not a consumer's
	h.publish("alias/lan", "8", true)    // not its filter
	h.publish("config/head", "2", true)
	for _, want := range []string{"1", "2"} {
		if g := receive(t, got); g != want {
			t.Fatalf("got %s, want %s", g, want)
		}
	}
	nothing(t, got)
	stop()

	h.publish("config/head", "3", true) // while nobody reads
	h.restart()
	if _, err = h.bus.Consume("notify", "config/#", func(m Message) error { got <- string(m.Payload); return nil }); err != nil {
		t.Fatal(err)
	}
	if g := receive(t, got); g != "3" {
		t.Fatalf("after a restart got %s, want 3", g)
	}
	nothing(t, got)
}

// A consumer behind what the log's cap keeps is told of the gap, then reads on from what is kept.
func TestGap(t *testing.T) {
	h := newHarness(t, Options{MaxLog: 4})
	stop, err := h.bus.Consume("notify", "config/#", func(Message) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	stop()
	h.publish("config/head", "10", true)
	h.publish("config/head", "11", true)
	h.publish("config/head", "12", true)
	if err = h.bus.prune(); err != nil {
		t.Fatal(err)
	}
	got := make(chan Message, 4)
	if _, err = h.bus.Consume("notify", "config/#", func(m Message) error { got <- m; return nil }); err != nil {
		t.Fatal(err)
	}
	if m := receive(t, got); !m.Gap {
		t.Fatalf("got %+v, want the gap first", m)
	}
	if m := receive(t, got); string(m.Payload) != "12" {
		t.Fatalf("got %+v", m)
	}
}

// Pruning keeps what a consumer has not read, however old and however long the consumer is away, and drops what
// every consumer is done with.
func TestPrune(t *testing.T) {
	h := newHarness(t, Options{})
	done := make(chan string, 4)
	stop, err := h.bus.Consume("fast", "config/#", func(Message) error { done <- "fast"; return nil })
	if err != nil {
		t.Fatal(err)
	}
	unblock := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(unblock) }) }
	t.Cleanup(release) // runs before the harness closes the bus, which waits for the handler
	slow, err := h.bus.Consume("slow", "config/#", func(Message) error { <-unblock; done <- "slow"; return nil })
	if err != nil {
		t.Fatal(err)
	}
	h.publish("config/head", "1", true)
	receive(t, done)
	if _, err = h.bus.db.Exec(`UPDATE events SET time = 0`); err != nil {
		t.Fatal(err)
	}
	if err = h.bus.prune(); err != nil {
		t.Fatal(err)
	}
	if n := rows(t, h, "events"); n != 1 {
		t.Fatalf("%d events kept, want 1: slow has not read it", n)
	}
	release()
	receive(t, done)
	h.eventually(func() bool { return h.bus.prune() == nil && rows(t, h, "events") == 0 })
	slow()
	stop()
	if n := rows(t, h, "consumers"); n != 2 {
		t.Fatalf("%d consumers kept, want both", n)
	}
}

// A log past its cap drops its oldest events as a publish outgrows it, down to three quarters of the cap.
func TestLogCap(t *testing.T) {
	h := newHarness(t, Options{MaxLog: 40})
	stop, err := h.bus.Consume("notify", "config/#", func(Message) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	stop()
	for i := range 8 {
		h.publish("config/head", `"`+strconv.Itoa(i)+`.."`, true) // 5 bytes each
	}
	if n := rows(t, h, "events"); n != 8 {
		t.Fatalf("%d events, want all 8 at the cap", n)
	}
	h.publish("config/head", `"8.."`, true)
	h.eventually(func() bool { return rows(t, h, "events") == 6 })
	if h.bus.logBytes.Load() != 30 {
		t.Fatalf("log bytes %d, want 30", h.bus.logBytes.Load())
	}
}

func (h *harness) eventually(done func() bool) {
	h.t.Helper()
	for start := time.Now(); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			h.t.Fatal("waited in vain")
		}
	}
}

func rows(t *testing.T, h *harness, table string) int {
	t.Helper()
	var n int
	if err := h.bus.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A client authenticates, publishes and subscribes within its grants only.
func TestClientGrants(t *testing.T) { synctest.Test(t, testClientGrants) }

func testClientGrants(t *testing.T) {
	h := newMemHarness(t, Options{})
	if _, err := h.dialAs("web", "wrong"); err == nil {
		t.Error("a wrong token was accepted")
	}
	if _, err := h.dialAs("stranger", "secret"); err == nil {
		t.Error("a user without grants was accepted")
	}
	web, addon := h.dial("web"), h.dial("addon")
	if err := web.Subscribe(ctx(t), "config/#"); err != nil {
		t.Fatal(err)
	}
	if web.Subscribe(ctx(t), "alias/#") == nil {
		t.Error("web subscribed to alias/#")
	}
	if addon.Subscribe(ctx(t), "alias/lan/#") != nil || addon.Subscribe(ctx(t), "#") == nil {
		t.Error("the addon's subscribe grants were not applied")
	}
	if addon.Publish(ctx(t), "config/head", []byte("{}"), false) == nil {
		t.Error("addon published to config/head")
	}
	if err := addon.Publish(ctx(t), "alias/lan", []byte(`{"v":1}`), true); err != nil {
		t.Fatal(err)
	}
	if web.Consume(ctx(t), "mine", "alias/#") == nil {
		t.Error("web consumed alias/#")
	}
	h.publish("config/head", "1", false)
	if d := receive(t, web.Messages()); d.Topic != "config/head" || string(d.Payload) != "1" {
		t.Fatalf("got %+v", d)
	}
	nothing(t, web.Messages())
}

// A client's durable consumer gets what it has not acked again when it reconnects, and not what it acked.
func TestClientConsume(t *testing.T) { synctest.Test(t, testClientConsume) }

func testClientConsume(t *testing.T) {
	h := newMemHarness(t, Options{})
	web := h.dial("web")
	if err := web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		h.publish("config/head", strconv.Itoa(i), true)
	}
	var last Delivery
	for range 3 {
		last = receive(t, web.Messages())
		if last.Consumer != "ui" {
			t.Fatalf("got %+v", last)
		}
	}
	if err := web.Ack("ui", last.Seq-1); err != nil { // the first two
		t.Fatal(err)
	}
	h.eventually(func() bool {
		var cursor int64
		return h.bus.db.QueryRow(`SELECT cursor FROM consumers WHERE name = 'client/web/ui'`).Scan(&cursor) == nil && cursor == last.Seq-1
	})
	web.Close()
	h.restart()
	web = h.dial("web")
	if err := web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	if d := receive(t, web.Messages()); string(d.Payload) != "2" {
		t.Fatalf("got %+v, want only the unacked 2", d)
	}
	nothing(t, web.Messages())
}

// A declared consumer reads what was published before its first attach; declaring it again moves nothing.
func TestDeclaredConsumerKeepsEarlyEvents(t *testing.T) {
	synctest.Test(t, testDeclaredConsumerKeepsEarlyEvents)
}

func testDeclaredConsumerKeepsEarlyEvents(t *testing.T) {
	h := newMemHarness(t, Options{})
	h.publish("config/head", `"before"`, true)
	if err := h.bus.Declare("web", "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	h.publish("config/head", "1", true)
	if err := h.bus.Declare("web", "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	h.publish("config/head", "2", true)
	if err := h.bus.Declare("web", "ui", "config/#/x"); err == nil {
		t.Fatal("declared an invalid filter")
	}
	web := h.dial("web")
	if err := web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1", "2"} {
		if d := receive(t, web.Messages()); string(d.Payload) != want || d.Gap {
			t.Fatalf("got %+v, want %s", d, want)
		}
	}
	nothing(t, web.Messages())
}

// A consumer gets at most window events before it acks.
func TestClientConsumeWindow(t *testing.T) { synctest.Test(t, testClientConsumeWindow) }

func testClientConsumeWindow(t *testing.T) {
	h := newMemHarness(t, Options{})
	web := h.dial("web")
	if err := web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	for i := range window + 10 {
		h.publish("config/head", strconv.Itoa(i), true)
	}
	var last Delivery
	for range window {
		last = receive(t, web.Messages())
	}
	nothing(t, web.Messages())
	if err := web.Ack("ui", last.Seq); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		receive(t, web.Messages())
	}
}

// A consumer's name is read by one attachment at a time: a new one takes it over, and the old connection is told,
// keeps working, and may take the name back.
func TestConsumerTakeover(t *testing.T) { synctest.Test(t, testConsumerTakeover) }

func testConsumerTakeover(t *testing.T) {
	h := newMemHarness(t, Options{})
	first, second := h.dial("web"), h.dial("web")
	if err := first.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	if err := second.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	if d := receive(t, first.Messages()); !d.Detached || d.Consumer != "ui" {
		t.Fatalf("got %+v, want ui detached", d)
	}
	h.publish("config/head", "1", true)
	receive(t, second.Messages())
	nothing(t, first.Messages())
	if err := first.Ack("ui", 1); err != nil {
		t.Fatal(err)
	}
	if err := first.Subscribe(ctx(t), "config/#"); err != nil {
		t.Fatalf("the old connection stopped answering after an ack: %v", err)
	}
	if err := first.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatalf("the old connection could not take the name back: %v", err)
	}
}

// A gap stays pending until the consumer is done with it, across restarts: in the engine, until its handler
// returns nil; over the socket, until the client acks it.
func TestGapUntilDone(t *testing.T) { synctest.Test(t, testGapUntilDone) }

func testGapUntilDone(t *testing.T) {
	h := newMemHarness(t, Options{LostHistory: true})
	got := make(chan Message, 4)
	stop, err := h.bus.Consume("notify", "config/#", func(m Message) error { got <- m; return errors.New("not yet") })
	if err != nil {
		t.Fatal(err)
	}
	if m := receive(t, got); !m.Gap {
		t.Fatalf("got %+v", m)
	}
	stop()
	h.restart()
	if _, err = h.bus.Consume("notify", "config/#", func(m Message) error { got <- m; return nil }); err != nil {
		t.Fatal(err)
	}
	if m := receive(t, got); !m.Gap {
		t.Fatalf("after a restart got %+v, want the gap still pending", m)
	}

	web := h.dial("web")
	if err = web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	gap := receive(t, web.Messages())
	if !gap.Gap {
		t.Fatalf("got %+v", gap)
	}
	web.Close()
	web = h.dial("web")
	if err = web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	again := receive(t, web.Messages())
	if !again.Gap {
		t.Fatalf("got %+v, want the unacked gap again", again)
	}
	if err = web.Ack("ui", gap.Seq); err != nil { // the first connection's gap: not this one
		t.Fatal(err)
	}
	h.publish("config/head", "1", true)
	nothing(t, web.Messages()) // the gap is still pending, so the event waits
	if err = web.Ack("ui", again.Seq); err != nil {
		t.Fatal(err)
	}
	if d := receive(t, web.Messages()); d.Gap || string(d.Payload) != "1" {
		t.Fatalf("got %+v, want the event after the acked gap", d)
	}
}

// Events pruned while a consumer is attached and behind are a gap too.
func TestPrunedWhileAttached(t *testing.T) {
	h := newHarness(t, Options{MaxLog: 1})
	got := make(chan Message, 4)
	blocked, unblock := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(unblock) }) }
	t.Cleanup(release)
	if _, err := h.bus.Consume("notify", "config/#", func(m Message) error {
		if string(m.Payload) == "1" {
			blocked <- struct{}{}
			<-unblock
		}
		got <- m
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.publish("config/head", "1", true)
	receive(t, blocked) // the consumer holds 1; 2 is still only in the log
	h.publish("config/head", "2", true)
	if err := h.bus.prune(); err != nil {
		t.Fatal(err)
	}
	h.publish("config/head", "3", true)
	release()
	for _, want := range []string{"1", "gap", "3"} {
		m := receive(t, got)
		if g := map[bool]string{true: "gap", false: string(m.Payload)}[m.Gap]; g != want {
			t.Fatalf("got %s, want %s", g, want)
		}
	}
}

// More than a batch of events waiting is read to the end, without a new event to wake the reader.
func TestBacklog(t *testing.T) {
	h := newHarness(t, Options{})
	stop, err := h.bus.Consume("notify", "config/#", func(Message) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	stop()
	web := h.dial("web")
	if err = web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	for i := range 3 * batch {
		h.publish("config/head", strconv.Itoa(i), true)
	}
	got := make(chan Message, 3*batch)
	if _, err = h.bus.Consume("notify", "config/#", func(m Message) error { got <- m; return nil }); err != nil {
		t.Fatal(err)
	}
	for i := range 3 * batch {
		if m := receive(t, got); string(m.Payload) != strconv.Itoa(i) {
			t.Fatalf("got %s, want %d", m.Payload, i)
		}
	}
	for i := range 3 * batch {
		d := receive(t, web.Messages())
		if string(d.Payload) != strconv.Itoa(i) {
			t.Fatalf("client got %s, want %d", d.Payload, i)
		}
		if err = web.Ack("ui", d.Seq); err != nil {
			t.Fatal(err)
		}
	}
}

// A new consumer starts at the end of the log, and stays there across a restart.
func TestNewConsumerStartsAtTheEnd(t *testing.T) { synctest.Test(t, testNewConsumerStartsAtTheEnd) }

func testNewConsumerStartsAtTheEnd(t *testing.T) {
	h := newMemHarness(t, Options{})
	h.publish("config/head", "1", true)
	stop, err := h.bus.Consume("notify", "config/#", func(Message) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	stop()
	h.restart()
	got := make(chan Message, 2)
	if _, err = h.bus.Consume("notify", "config/#", func(m Message) error { got <- m; return nil }); err != nil {
		t.Fatal(err)
	}
	nothing(t, got)
}

// User names cannot reach another's consumers: none may hold a slash.
func TestUserNamesHoldNoSlash(t *testing.T) {
	if _, err := Open(Options{Path: filepath.Join(t.TempDir(), "bus.db"), Grants: map[string]Grants{"engine/x": {}}}); err == nil {
		t.Fatal("a user name with a slash was accepted")
	}
}

// A store the bus cannot open is ErrStore, so the engine can set it aside.
func TestUnusableStoreIsErrStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bus.db")
	if err := os.WriteFile(path, []byte("not a database, not even close to one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Path: path}); !errors.Is(err, ErrStore) {
		t.Fatalf("Open: %v", err)
	}
}

// A client's ack of anything before its gap does not clear the gap.
func TestStaleAckLeavesTheGap(t *testing.T) {
	h := newHarness(t, Options{MaxLog: 1})
	web := h.dial("web")
	if err := web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	web.Close()
	h.publish("config/head", "12", true)
	if err := h.bus.prune(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		web = h.dial("web")
		if err := web.Consume(ctx(t), "ui", "config/#"); err != nil {
			t.Fatal(err)
		}
		gap := receive(t, web.Messages())
		if !gap.Gap || gap.Seq == 0 {
			t.Fatalf("got %+v, want a gap past event 1", gap)
		}
		h.ackHandled(web, "ui", gap.Seq-1)
		web.Close()
	}
}

// ackHandled acks seq for c's consumer name and waits until the bus has acted on the ack.
func (h *harness) ackHandled(c *Client, name string, seq int64) {
	h.t.Helper()
	var r *reading
	h.eventually(func() bool {
		h.bus.mu.Lock()
		defer h.bus.mu.Unlock()
		for conn := range h.bus.conns {
			conn.mu.Lock()
			if x := conn.reads[name]; x != nil && !x.a.taken && !x.a.closed {
				r = x
			}
			conn.mu.Unlock()
		}
		return r != nil
	})
	// The second ack wakes the delivery only once it is done with the first.
	for range 2 {
		if err := c.Ack(name, seq); err != nil {
			h.t.Fatal(err)
		}
		// Refused once the connection has read the ack before it.
		if err := c.Publish(ctx(h.t), "not/granted", []byte("{}"), false); !errors.As(err, new(*RefusedError)) {
			h.t.Fatalf("the barrier publish: %v", err)
		}
		h.eventually(func() bool { return len(r.signal) == 0 })
	}
}

// Consumers of the same name are each user's own.
func TestConsumersAreEachUsersOwn(t *testing.T) {
	h := newHarness(t, Options{Grants: map[string]Grants{"web": {Subscribe: []string{"config/#"}}, "cli": {Subscribe: []string{"config/#"}}}})
	web, cli := h.dial("web"), h.dial("cli")
	for _, c := range []*Client{web, cli} {
		if err := c.Consume(ctx(t), "ui", "config/#"); err != nil {
			t.Fatal(err)
		}
	}
	h.publish("config/head", "1", true)
	for _, c := range []*Client{web, cli} {
		if d := receive(t, c.Messages()); string(d.Payload) != "1" || d.Detached {
			t.Fatalf("got %+v", d)
		}
	}
}

// A consumer whose filter changes is told of a gap: what the old filter skipped is not coming back.
func TestFilterChangeIsAGap(t *testing.T) {
	h := newHarness(t, Options{})
	stop, err := h.bus.Consume("notify", "config/head", func(Message) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	stop()
	got := make(chan Message, 1)
	if _, err = h.bus.Consume("notify", "config/#", func(m Message) error { got <- m; return nil }); err != nil {
		t.Fatal(err)
	}
	if m := receive(t, got); !m.Gap {
		t.Fatalf("got %+v, want a gap", m)
	}
}

// A refused client is told why, as a RefusedError.
func TestRefusalSaysWhy(t *testing.T) {
	h := newHarness(t, Options{})
	for range 20 {
		_, err := Dial(ctx(t), h.socket, "web", "wrong")
		var refused *RefusedError
		if !errors.As(err, &refused) || refused.Message != "not authorized" {
			t.Fatalf("refused with %v", err)
		}
	}
}

// A gap handled once stays handled: after a restart in the engine, after a reconnection over the socket.
func TestHandledGapStaysHandled(t *testing.T) { synctest.Test(t, testHandledGapStaysHandled) }

func testHandledGapStaysHandled(t *testing.T) {
	h := newMemHarness(t, Options{LostHistory: true})
	got := make(chan Message, 2)
	stop, err := h.bus.Consume("notify", "config/#", func(m Message) error { got <- m; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if m := receive(t, got); !m.Gap {
		t.Fatalf("got %+v", m)
	}
	web := h.dial("web")
	if err = web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	gap := receive(t, web.Messages())
	if !gap.Gap || gap.Seq >= 0 || gap.Seq < -(1<<53) {
		t.Fatalf("got %+v, want a gap whose token a JSON client holds exactly", gap)
	}
	if err = web.Ack("ui", gap.Seq); err != nil {
		t.Fatal(err)
	}
	h.eventually(func() bool {
		var pending int64
		err := h.bus.db.QueryRow(`SELECT gap FROM consumers WHERE name = 'client/web/ui'`).Scan(&pending)
		return err == nil && pending == 0
	})
	stop()
	web.Close()
	h.restart()
	if _, err = h.bus.Consume("notify", "config/#", func(m Message) error { got <- m; return nil }); err != nil {
		t.Fatal(err)
	}
	nothing(t, got)
	web = h.dial("web")
	if err = web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	nothing(t, web.Messages())
}

// A backlog of events a client's consumer does not want is read through to the one it does.
func TestClientBacklogOfOthers(t *testing.T) {
	h := newHarness(t, Options{})
	web := h.dial("web")
	if err := web.Consume(ctx(t), "ui", "config/head"); err != nil {
		t.Fatal(err)
	}
	web.Close()
	for i := range 3 * batch {
		h.publish("config/other", strconv.Itoa(i), true)
	}
	h.publish("config/head", `"wanted"`, true)
	web = h.dial("web")
	if err := web.Consume(ctx(t), "ui", "config/head"); err != nil {
		t.Fatal(err)
	}
	if d := receive(t, web.Messages()); string(d.Payload) != `"wanted"` {
		t.Fatalf("got %+v", d)
	}
}

func TestPayloadLimit(t *testing.T) {
	h := newHarness(t, Options{})
	big := []byte(`"` + strings.Repeat("x", MaxPayload) + `"`)
	if h.bus.Publish("config/head", big, true) == nil {
		t.Fatal("a payload over the limit was published")
	}
}

// An attachment that was taken over writes nothing of the consumer's: not its cursor, not its gap.
func TestTakenOverAttachmentWritesNothing(t *testing.T) {
	h := newHarness(t, Options{})
	old, _, _, err := h.bus.attach("engine/x", "config/head")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, gap, err := h.bus.attach("engine/x", "config/#"); err != nil || !gap {
		t.Fatalf("taking over with another filter: gap %v, %v", gap, err)
	}
	h.bus.saveCursor(old, 99)
	h.bus.clearGap(old)
	var cursor int64
	var gap bool
	if err = h.bus.db.QueryRow(`SELECT cursor, gap FROM consumers WHERE name = 'engine/x'`).Scan(&cursor, &gap); err != nil {
		t.Fatal(err)
	}
	if cursor == 99 || !gap {
		t.Fatalf("the old attachment wrote the row: cursor %d, gap %v", cursor, gap)
	}
}

// A store path holding ? or # names that file.
func TestStorePathIsLiteral(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a?b#c.db")
	b, err := Open(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	if _, err = os.Stat(path); err != nil {
		t.Fatalf("the store is not at its path: %v", err)
	}
}

// A payload the JSON encoder would escape reaches a client at its own size.
func TestUnescapedFrames(t *testing.T) {
	h := newHarness(t, Options{})
	web := h.dial("web")
	if err := web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	payload := `"` + strings.Repeat("<", MaxPayload-2) + `"`
	h.publish("config/head", payload, true)
	if d := receive(t, web.Messages()); string(d.Payload) != payload {
		t.Fatalf("got %d bytes", len(d.Payload))
	}
}

func TestGrantsAreFilters(t *testing.T) {
	if _, err := Open(Options{Path: filepath.Join(t.TempDir(), "bus.db"), Grants: map[string]Grants{"web": {Subscribe: []string{"config/#/head"}}}}); err == nil {
		t.Fatal("a grant that is not a filter was accepted")
	}
}

func TestOpenRefusesANegativeLogCap(t *testing.T) {
	if _, err := Open(Options{Path: filepath.Join(t.TempDir(), "bus.db"), MaxLog: -1}); err == nil {
		t.Fatal("a negative log cap was accepted")
	}
}

// A closed bus takes no event and calls no handler.
func TestPublishAfterClose(t *testing.T) {
	h := newHarness(t, Options{})
	called := false
	if _, err := h.bus.Subscribe("config/#", func(string, []byte) { called = true }); err != nil {
		t.Fatal(err)
	}
	h.bus.Close()
	if h.bus.Publish("config/head", []byte("1"), false) == nil || called {
		t.Fatal("a closed bus took a live event")
	}
}

// A stale gap token sent after the valid one does not undo the gap's ack.
func TestStaleTokenAfterTheGapAck(t *testing.T) {
	h := newHarness(t, Options{LostHistory: true})
	web := h.dial("web")
	if err := web.Consume(ctx(t), "ui", "config/#"); err != nil {
		t.Fatal(err)
	}
	gap := receive(t, web.Messages())
	if !gap.Gap {
		t.Fatalf("got %+v", gap)
	}
	if err := web.Ack("ui", gap.Seq); err != nil {
		t.Fatal(err)
	}
	if err := web.Ack("ui", gap.Seq-1); err != nil {
		t.Fatal(err)
	}
	h.publish("config/head", "1", true)
	if d := receive(t, web.Messages()); string(d.Payload) != "1" {
		t.Fatalf("got %+v, want the event after the acked gap", d)
	}
}

// A client keeps what reached it before the connection ended, and Messages closes after it.
func TestClientKeepsWhatCameBeforeTheEnd(t *testing.T) {
	h := newHarness(t, Options{})
	web := h.dial("web")
	if err := web.Subscribe(ctx(t), "config/#"); err != nil {
		t.Fatal(err)
	}
	h.publish("config/head", `1`, false)
	h.publish("config/head", `2`, false)
	h.eventually(func() bool { // the pump holds 1, waiting for a reader; 2 is queued
		web.mu.Lock()
		defer web.mu.Unlock()
		return len(web.queue) == 1
	})
	if err := h.bus.Close(); err != nil {
		t.Fatal(err)
	}
	<-web.done
	for _, want := range []string{`1`, `2`} {
		if d := receive(t, web.Messages()); string(d.Payload) != want {
			t.Fatalf("got %+v, want %s", d, want)
		}
	}
	if _, open := <-web.Messages(); open {
		t.Fatal("Messages still open")
	}
}

// A frame larger than the bus reads is refused with a reason.
func TestOversizedFrameSaysWhy(t *testing.T) {
	h := newHarness(t, Options{})
	nc, err := net.Dial("unix", h.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		_, _ = nc.Write([]byte(`{"op":"hello","id":1,"user":"web","token":"secret"}` + "\n"))
		_, _ = nc.Write([]byte(`{"op":"publish","topic":"config/head","payload":"` + strings.Repeat("x", maxFrame) + `"}` + "\n"))
	}()
	all, _ := io.ReadAll(nc)
	if !strings.Contains(string(all), "larger than 1 MiB") {
		t.Fatalf("got %q", all)
	}
}

// A subscriber that does not keep up holds up neither the publisher nor another subscriber; it gets its events in
// order, loses those beyond its queue, and its queue goes with it when it ends.
func TestSubscribersNeverBlock(t *testing.T) { synctest.Test(t, testSubscribersNeverBlock) }

func testSubscribersNeverBlock(t *testing.T) {
	b, err := Open(Options{Path: filepath.Join(t.TempDir(), "bus.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	const total = subscriberQueue + 10
	release := make(chan struct{})
	var released sync.Once
	defer released.Do(func() { close(release) }) // before Close, which waits for the handler
	var slow []int
	stopSlow, err := b.Subscribe("t/#", func(topic string, _ []byte) {
		<-release
		n, _ := strconv.Atoi(strings.TrimPrefix(topic, "t/"))
		slow = append(slow, n)
	})
	if err != nil {
		t.Fatal(err)
	}
	fast := make(chan string, total)
	if _, err = b.Subscribe("t/#", func(topic string, _ []byte) { fast <- topic }); err != nil {
		t.Fatal(err)
	}
	published := make(chan struct{})
	go func() {
		defer close(published)
		for i := range total {
			if err := b.Publish("t/"+strconv.Itoa(i), []byte(`{}`), i%2 == 0); err != nil {
				t.Error(err)
			}
		}
	}()
	// Once every goroutine of the bubble waits, the slow handler still holds its first event: the publisher has
	// finished, however long its writes took, and the fast subscriber has its first event.
	synctest.Wait()
	select {
	case <-published:
	default:
		t.Fatal("a slow subscriber held up the publisher")
	}
	select {
	case topic := <-fast:
		if topic != "t/0" {
			t.Fatalf("fast subscriber's first event is %s", topic)
		}
	default:
		t.Fatal("a slow subscriber held up another")
	}
	released.Do(func() { close(release) })
	b.Settle()
	// The fast one had the rest in order (a busy machine may have dropped some of them).
	last := 0
	for len(fast) > 0 {
		n, _ := strconv.Atoi(strings.TrimPrefix(<-fast, "t/"))
		if n <= last {
			t.Fatalf("fast subscriber got event %d after %d", n, last)
		}
		last = n
	}
	// The slow one had the first, its queue's worth after it in order, and lost the rest.
	if len(slow) < subscriberQueue || len(slow) > subscriberQueue+1 || slow[0] != 0 || !slices.IsSorted(slow) {
		t.Fatalf("slow subscriber got %v", slow)
	}
	stopSlow()
	got := len(slow)
	if err := b.Publish("t/after", []byte(`{}`), false); err != nil {
		t.Fatal(err)
	}
	b.Settle()
	if len(slow) != got {
		t.Fatal("an ended subscription was handed an event")
	}
}

// An ended subscription handles none of the events still in its queue, and Close waits for a handler running.
func TestSubscriptionEndsAndCloseWaits(t *testing.T) {
	synctest.Test(t, testSubscriptionEndsAndCloseWaits)
}

func testSubscriptionEndsAndCloseWaits(t *testing.T) {
	b, err := Open(Options{Path: filepath.Join(t.TempDir(), "bus.db")})
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}, 1), make(chan struct{})
	var handled atomic.Int32
	stop, err := b.Subscribe("t/#", func(string, []byte) {
		handled.Add(1)
		started <- struct{}{}
		<-release
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := b.Publish("t/x", []byte(`{}`), false); err != nil {
			t.Fatal(err)
		}
	}
	<-started
	stop()
	closed := make(chan struct{})
	go func() { defer close(closed); _ = b.Close() }()
	synctest.Wait() // Close and the handler both wait now
	select {
	case <-closed:
		close(release)
		t.Fatal("Close returned while a handler ran")
	default:
	}
	close(release)
	<-closed
	if n := handled.Load(); n != 1 {
		t.Fatalf("handled %d events, want 1", n)
	}
	if _, err := b.Subscribe("t/#", func(string, []byte) {}); err == nil {
		t.Fatal("a closed bus took a subscription")
	}
}

// SubscribeAll hands its handler the events of all its filters in the order they were published, each once.
func TestSubscribeAllKeepsOrder(t *testing.T) {
	b, err := Open(Options{Path: filepath.Join(t.TempDir(), "bus.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var got []string
	if _, err := b.SubscribeAll([]string{"a/#", "b/#", "a/+"}, func(topic string, _ []byte) { got = append(got, topic) }); err != nil {
		t.Fatal(err)
	}
	want := []string{"a/1", "b/1", "c/1", "a/2", "b/2"}
	for _, topic := range want {
		if err := b.Publish(topic, []byte(`{}`), false); err != nil {
			t.Fatal(err)
		}
	}
	b.Settle()
	if want = slices.DeleteFunc(want, func(t string) bool { return t == "c/1" }); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// Behind names the consumers with an event on their filter older than the age that they have not read.
func TestBehind(t *testing.T) {
	h := newHarness(t, Options{})
	for _, c := range []struct{ name, filter string }{{"config", "config/#"}, {"apply", "apply/+"}} {
		stop, err := h.bus.Consume(c.name, c.filter, func(Message) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		stop()
	}
	h.publish("config/head", "1", true)
	h.publish("apply/1", "1", true)
	if names, err := h.bus.Behind(time.Hour); err != nil || len(names) != 0 {
		t.Fatalf("behind %v, %v: nothing is an hour old", names, err)
	}
	if _, err := h.bus.db.Exec(`UPDATE events SET time = time - 7200 WHERE topic = 'config/head'`); err != nil {
		t.Fatal(err)
	}
	if names, err := h.bus.Behind(time.Hour); err != nil || !slices.Equal(names, []string{"engine/config"}) {
		t.Fatalf("behind %v, %v", names, err)
	}
	got := make(chan Message, 1)
	if _, err := h.bus.Consume("config", "config/#", func(m Message) error { got <- m; return nil }); err != nil {
		t.Fatal(err)
	}
	receive(t, got)
	h.eventually(func() bool { names, err := h.bus.Behind(time.Hour); return err == nil && len(names) == 0 })
}
