package bus

import (
	"errors"
	"testing"
)

const renewed = "certificate/renewed"

// queueClient registers addon.sample, granted renewed, with a queue unless noQueue, and dials it.
func queueClient(t *testing.T, b *Bus, addonSock string, noQueue bool) *Client {
	t.Helper()
	if err := b.SetClient("addon.sample", "tok", Grants{Subscribe: []string{renewed}}); err != nil {
		t.Fatal(err)
	}
	if !noQueue {
		if err := b.EnsureQueue("addon.sample"); err != nil {
			t.Fatal(err)
		}
	}
	return dialQueue(t, addonSock)
}

func dialQueue(t *testing.T, addonSock string) *Client {
	t.Helper()
	c, err := Dial(ctx(t), addonSock, "addon.sample", "tok")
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
func TestQueueTakesWhatItListensTo(t *testing.T) {
	b, _, addonSock := openTokenBus(t)
	c := queueClient(t, b, addonSock, false)
	publish(t, b, `"before"`, true)
	if err := c.Listen(ctx(t), renewed); err != nil {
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
func TestQueueWhileAway(t *testing.T) {
	b, _, addonSock := openTokenBus(t)
	c := queueClient(t, b, addonSock, false)
	if err := c.Listen(ctx(t), renewed); err != nil {
		t.Fatal(err)
	}
	c.Close()
	publish(t, b, `"kept"`, true)
	publish(t, b, `"lost"`, false)
	c = dialQueue(t, addonSock)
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
	c = dialQueue(t, addonSock)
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
	b, _, addonSock := openTokenBus(t)
	c := queueClient(t, b, addonSock, true)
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
	c = dialQueue(t, addonSock)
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

func countRows(t *testing.T, b *Bus, table string) int {
	t.Helper()
	var n int
	if err := b.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
