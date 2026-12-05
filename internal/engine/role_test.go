package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
)

// A standby observes its entries and serves their status, but publishes no job and refuses Update now; switched to
// active and nudged, it publishes the pending update at once.
func TestDDNSStandbyPublishesNoJob(t *testing.T) { synctest.Test(t, testDDNSStandbyPublishesNoJob) }

func testDDNSStandbyPublishesNoJob(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].ID = "ddn_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	c := b.coordinator()
	var standby atomic.Bool
	standby.Store(true)
	c.standby = standby.Load
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); c.run(ctx) }()
	defer func() { cancel(); <-done }()

	synctest.Wait() // the first schedule ran: the loop waits for a nudge or its timer
	if jobs := b.take(); len(jobs) != 0 {
		t.Fatalf("a standby published %d jobs", len(jobs))
	}
	if s, err := c.status(ctx); err != nil || len(s.Entries) != 1 || s.Entries[0].IPv4 == nil || s.Entries[0].IPv4.Current != "8.8.8.8" {
		t.Fatalf("a standby's status: %+v %v", s, err)
	}
	w := httptest.NewRecorder()
	(&ddnsAPI{ddns: c}).ServeHTTP(w, withActor(httptest.NewRequest(http.MethodPost, ddnsAPIPrefix+b.entries[0].ID+"/update", nil), authz.ConfigurationWrite))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"key":"`+string(ddnsStandby)+`"`) {
		t.Fatalf("Update now on a standby: %d %s", w.Code, w.Body)
	}
	synctest.Wait()
	if jobs := b.take(); len(jobs) != 0 {
		t.Fatalf("Update now on a standby published %d jobs", len(jobs))
	}

	standby.Store(false)
	c.nudge() // as a role change does
	synctest.Wait()
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv4 == nil || jobs[0].IPv4.Address != "8.8.8.8" {
		t.Fatalf("switched to active: jobs %+v", jobs)
	}
}

// A standby places no renewal and refuses an order, staging included; once active, the check renews.
func TestACMEStandbyPlacesNoOrder(t *testing.T) {
	b := newACMEBench(t, dnsTestOrder())
	standby := true
	b.c.standby = func() bool { return standby }
	b.c.check(t.Context())
	for _, staging := range []bool{false, true} {
		var refused *acmeNotReady
		if err := b.c.trigger(t.Context(), testOrderID, staging); !errors.As(err, &refused) || refused.reason.Key != acmeStandby {
			t.Fatalf("trigger on a standby, staging %v: %v", staging, err)
		}
	}
	b.c.wg.Wait()
	b.events.Settle()
	if len(b.jobs) != 0 {
		t.Fatalf("a standby placed %d orders", len(b.jobs))
	}
	standby = false
	b.c.check(t.Context())
	b.c.wg.Wait()
	b.events.Settle()
	if len(b.jobs) != 1 || b.jobs[0].OrderID != testOrderID {
		t.Fatalf("active: jobs %+v", b.jobs)
	}
}

// countedACMEStore counts the reads of the orders: each check reads them once, after its gates.
type countedACMEStore struct {
	*fakeACMEStore
	reads atomic.Int32
}

func (s *countedACMEStore) ACME(ctx context.Context) (config.ACMESettings, error) {
	s.reads.Add(1)
	return s.fakeACMEStore.ACME(ctx)
}

// A nudge runs the check at once, without waiting for the daily one; a standby's check reads no order.
func TestACMENudgeChecksAtOnce(t *testing.T) { synctest.Test(t, testACMENudgeChecksAtOnce) }

func testACMENudgeChecksAtOnce(t *testing.T) {
	store := &countedACMEStore{fakeACMEStore: &fakeACMEStore{}}
	c := newACMECoordinator(store, t.TempDir(), t.TempDir(), nil, nil, nil, nil)
	var standby atomic.Bool
	standby.Store(true)
	c.standby = standby.Load
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); c.run(ctx) }()
	defer func() { cancel(); <-done }()

	synctest.Wait() // the loop waits for its first check
	c.nudge()
	synctest.Wait()
	if n := store.reads.Load(); n != 0 {
		t.Fatalf("a standby's check read the orders %d times", n)
	}
	standby.Store(false)
	c.nudge()
	synctest.Wait()
	if n := store.reads.Load(); n != 1 {
		t.Fatalf("an active node's nudged check read the orders %d times, want 1", n)
	}
}
