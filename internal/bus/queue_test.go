package bus

import (
	"errors"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

const renewed = "certificate/renewed"

// openQueueBus serves add-ons in memory, for a test in a synctest bubble.
func openQueueBus(t *testing.T) (*Bus, *memListener) {
	t.Helper()
	l := newMemListener()
	b, err := Open(Options{Path: filepath.Join(t.TempDir(), "bus.db"), TokenListeners: map[string]net.Listener{"addons": l}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b, l
}

// queueClient registers addon.sample, granted renewed, with a queue unless noQueue, and dials it.
func queueClient(t *testing.T, b *Bus, addons *memListener, noQueue bool) *Client {
	t.Helper()
	if err := b.SetClient("addon.sample", "tok", Grants{Subscribe: []string{renewed}, Publish: []string{"notification/addon.sample"}}); err != nil {
		t.Fatal(err)
	}
	if !noQueue {
		if err := b.EnsureQueue("addon.sample"); err != nil {
			t.Fatal(err)
		}
	}
	return dialQueue(t, addons)
}

func dialQueue(t *testing.T, addons *memListener) *Client {
	t.Helper()
	c, err := addons.dial(ctx(t), "addon.sample", "tok")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func publish(t *testing.T, b *Bus, payload string, durable bool) {
	t.Helper()
	if err := b.Publish(renewed, []byte(payload), durable); err != nil {
		t.Fatal(err)
	}
}

// A queue takes what is published on the topics it listens to from then on, durable or not, in the order it was
// published; a durable event waits for its ack.
func TestQueueTakesWhatItListensTo(t *testing.T) { synctest.Test(t, testQueueTakesWhatItListensTo) }

func testQueueTakesWhatItListensTo(t *testing.T) {
	b, addons := openQueueBus(t)
	c := queueClient(t, b, addons, false)
	publish(t, b, `"before"`, true)
	if err := c.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	if err := b.Publish("other/topic", []byte(`"not listened to"`), false); err != nil {
		t.Fatal(err)
	}
	for i, p := range []string{`"d1"`, `"n1"`, `"d2"`, `"n2"`} {
		publish(t, b, p, i%2 == 0)
	}
	for i, want := range []string{`"d1"`, `"n1"`, `"d2"`, `"n2"`} {
		d := receive(t, c.Messages())
		if string(d.Payload) != want || (d.Seq != 0) != (i%2 == 0) || d.Consumer != "" {
			t.Fatalf("got %+v, want %s", d, want)
		}
	}
	nothing(t, c.Messages())
}

// While its add-on is away, a queue keeps the durable events it listens to, and none that is not durable; one it
// stopped listening to it keeps up to then. Unacked events come again.
func TestQueueWhileAway(t *testing.T) { synctest.Test(t, testQueueWhileAway) }

func testQueueWhileAway(t *testing.T) {
	b, addons := openQueueBus(t)
	c := queueClient(t, b, addons, false)
	if err := c.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	c.Close()
	publish(t, b, `"kept"`, true)
	publish(t, b, `"lost"`, false)
	c = dialQueue(t, addons)
	nothing(t, c.Messages()) // a connection that does not listen does not read the queue
	if err := c.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	d := receive(t, c.Messages())
	if string(d.Payload) != `"kept"` {
		t.Fatalf("got %+v", d)
	}
	nothing(t, c.Messages())
	if err := c.Unlisten(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	publish(t, b, `"after"`, true)
	c.Close()
	c = dialQueue(t, addons)
	if err := c.Unlisten(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	if again := receive(t, c.Messages()); string(again.Payload) != `"kept"` {
		t.Fatalf("the unacked event did not come again: %+v", again)
	}
	if err := c.Ack("", d.Seq); err != nil {
		t.Fatal(err)
	}
	nothing(t, c.Messages())
	if err := b.prune(); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, b, "listens"); n != 0 {
		t.Fatalf("%d listens kept after the queue read past them", n)
	}
}

// An add-on without a queue cannot make one, nor listen; KeepQueues deletes a queue gone, and the topics a kept one
// is no longer granted.
func TestQueueIsTheEngines(t *testing.T) {
	b, addons := openQueueBus(t)
	c := queueClient(t, b, addons, true)
	var refused *RefusedError
	if err := c.Listen(ctx(t), renewed); !errors.As(err, &refused) {
		t.Fatalf("listen without a queue: %v", err)
	}
	if err := c.Consume(ctx(t), "mine", renewed); !errors.As(err, &refused) {
		t.Fatalf("consume: %v", err)
	}
	if n := countRows(t, b, "consumers"); n != 0 {
		t.Fatalf("%d consumers made", n)
	}
	if err := b.EnsureQueue("addon.sample"); err != nil {
		t.Fatal(err)
	}
	c = dialQueue(t, addons)
	if err := c.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	if err := b.KeepQueues(map[string][]string{"addon.sample": nil}); err != nil {
		t.Fatal(err)
	}
	if countRows(t, b, "listens") != 0 || countRows(t, b, "consumers") != 1 {
		t.Fatal("the revoked topic was kept, or the queue was not")
	}
	if err := b.KeepQueues(nil); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, b, "consumers"); n != 0 {
		t.Fatal("the queue of an add-on gone was kept")
	}
}

// A queue whose add-on is away holds in the log only the events it takes, and is behind only on those; a topic no
// longer granted cannot be listened to.
func TestQueueHoldsOnlyWhatItTakes(t *testing.T) { synctest.Test(t, testQueueHoldsOnlyWhatItTakes) }

func testQueueHoldsOnlyWhatItTakes(t *testing.T) {
	b, addons := openQueueBus(t)
	c := queueClient(t, b, addons, false)
	if err := c.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	c.Close()
	for range 3 {
		if err := b.Publish("other/topic", []byte(`{}`), true); err != nil {
			t.Fatal(err)
		}
	}
	if behind, err := b.Behind(-time.Second); err != nil || len(behind) != 0 {
		t.Fatalf("behind %v, %v", behind, err)
	}
	if err := b.prune(); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, b, "events"); n != 0 {
		t.Fatalf("%d events kept for a queue that does not take them", n)
	}
	publish(t, b, `"taken"`, true)
	if behind, err := b.Behind(-time.Second); err != nil || !slices.Equal(behind, []string{"queue/addon.sample"}) {
		t.Fatalf("behind %v, %v", behind, err)
	}
	if err := b.SetClient("addon.sample", "tok", Grants{}); err != nil {
		t.Fatal(err)
	}
	c = dialQueue(t, addons)
	var refused *RefusedError
	if err := c.Listen(ctx(t), renewed); !errors.As(err, &refused) {
		t.Fatalf("listen to a revoked topic: %v", err)
	}
	nothing(t, c.Messages())
}

// The connection that listened last reads the queue; one that only publishes never takes it.
func TestQueueTakenOver(t *testing.T) { synctest.Test(t, testQueueTakenOver) }

func testQueueTakenOver(t *testing.T) {
	b, addons := openQueueBus(t)
	c1 := queueClient(t, b, addons, false)
	if err := c1.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	helper := dialQueue(t, addons)
	if err := helper.Publish(ctx(t), "notification/addon.sample", []byte(`{}`), false); err != nil {
		t.Fatal(err)
	}
	publish(t, b, `"one"`, false)
	if d := receive(t, c1.Messages()); string(d.Payload) != `"one"` {
		t.Fatalf("got %+v", d)
	}
	c2 := dialQueue(t, addons)
	if err := c2.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	if d := receive(t, c1.Messages()); !d.Detached {
		t.Fatalf("got %+v, want detached", d)
	}
	publish(t, b, `"two"`, false)
	if d := receive(t, c2.Messages()); string(d.Payload) != `"two"` {
		t.Fatalf("got %+v", d)
	}
	nothing(t, c1.Messages())
}

// A queue listens to at most maxListens topics it still takes events of; those it read past are forgotten.
func TestQueueListensBounded(t *testing.T) {
	b, addons := openQueueBus(t)
	c := queueClient(t, b, addons, false)
	for range maxListens + 10 {
		if err := c.Listen(ctx(t), renewed); err != nil {
			t.Fatal(err)
		}
		if err := c.Unlisten(ctx(t), renewed); err != nil {
			t.Fatal(err)
		}
	}
	if n := countRows(t, b, "listens"); n > 1 {
		t.Fatalf("%d listens kept", n)
	}
	var refused *RefusedError
	for i := range maxListens + 1 {
		err := c.Listen(ctx(t), renewed)
		if errors.As(err, &refused) && i > 0 {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		publish(t, b, `{}`, true) // unacked, so the queue still takes the events of each topic it stopped
		if err := c.Unlisten(ctx(t), renewed); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("no limit")
}

func countRows(t *testing.T, b *Bus, table string) int {
	t.Helper()
	var n int
	if err := b.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A queue behind the cap's cut keeps its cursor, so it learns of its gap.
func TestQueueBehindTheCutHasItsGap(t *testing.T) {
	stopped := make(chan string, 16)
	readerStopped = func(consumer string) {
		select {
		case stopped <- consumer:
		default: // never hold up the bus
		}
	}
	t.Cleanup(func() { readerStopped = nil }) // after the bus closes, which waits for its readers
	b, addons := openQueueBus(t)
	c := queueClient(t, b, addons, false)
	if err := c.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	c.Close()
	// A reader still running would read past the event below, which the queue does not take, before the cut. It is
	// released as its connection closes, before its last pass ends, so wait for the reader itself.
	for name := ""; name != queueName("addon.sample"); {
		select {
		case name = <-stopped:
		case <-time.After(10 * time.Second):
			t.Fatal("the queue's reader outlived its connection")
		}
	}
	if err := b.Publish("other/topic", []byte(`{}`), true); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`INSERT INTO meta (key, value) VALUES ('pruned', (SELECT max(seq) FROM events))`); err != nil {
		t.Fatal(err)
	}
	if err := b.prune(); err != nil {
		t.Fatal(err)
	}
	c = dialQueue(t, addons)
	if err := c.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	if d := receive(t, c.Messages()); !d.Gap {
		t.Fatalf("got %+v, want a gap", d)
	}
}

// An event a reading queue does not take, pruned before it read it, does not hold back what follows it.
func TestQueuePastPrunedEvents(t *testing.T) {
	b, addons := openQueueBus(t)
	c := queueClient(t, b, addons, false)
	if err := c.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	// Written as a publish would, but without waking the reader, so the prune takes it first.
	res, err := b.db.Exec(`INSERT INTO events (topic, payload, time) VALUES ('other/topic', '{}', 0)`)
	if err != nil {
		t.Fatal(err)
	}
	seq, _ := res.LastInsertId()
	b.mu.Lock()
	b.lastSeq = seq
	b.mu.Unlock()
	if err := b.prune(); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, b, "events"); n != 0 {
		t.Fatalf("%d events kept", n)
	}
	publish(t, b, `"live"`, false)
	if d := receive(t, c.Messages()); string(d.Payload) != `"live"` {
		t.Fatalf("got %+v", d)
	}
}
