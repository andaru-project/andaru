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
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/ddns"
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

// A standby places no renewal and refuses an order, staging included, but warns of an expiring certificate; once
// active, the check renews.
func TestACMEStandbyPlacesNoOrder(t *testing.T) {
	order := dnsTestOrder()
	order.CertificateID, order.CertificateNotAfter = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", time.Now().Add(10*24*time.Hour)
	b := newACMEBench(t, order)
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
	if len(b.jobs) != 0 || len(b.notices) != 1 || !strings.Contains(b.notices[0].Subject.Error(), "expires") {
		t.Fatalf("a standby placed %d orders; notices %+v", len(b.jobs), b.notices)
	}
	standby = false
	b.c.check(t.Context())
	b.c.wg.Wait()
	b.events.Settle()
	if len(b.jobs) != 1 || b.jobs[0].OrderID != testOrderID {
		t.Fatalf("active: jobs %+v", b.jobs)
	}
}

// countedACMEStore counts the reads of the orders: each check reads them once.
type countedACMEStore struct {
	*fakeACMEStore
	reads atomic.Int32
}

func (s *countedACMEStore) ACME(ctx context.Context) (config.ACMESettings, error) {
	s.reads.Add(1)
	return s.fakeACMEStore.ACME(ctx)
}

// A nudge runs the check at once, without waiting for the first or the daily one.
func TestACMENudgeChecksAtOnce(t *testing.T) { synctest.Test(t, testACMENudgeChecksAtOnce) }

func testACMENudgeChecksAtOnce(t *testing.T) {
	store := &countedACMEStore{fakeACMEStore: &fakeACMEStore{}}
	c := newACMECoordinator(store, t.TempDir(), t.TempDir(), nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); c.run(ctx) }()
	defer func() { cancel(); <-done }()

	synctest.Wait() // the loop waits for its first check
	if n := store.reads.Load(); n != 0 {
		t.Fatalf("checked %d times before the first check is due", n)
	}
	c.nudge()
	synctest.Wait()
	if n := store.reads.Load(); n != 1 {
		t.Fatalf("a nudge checked %d times, want 1", n)
	}
}

// A failure notice raised while active is cleared once the node is a standby, which tries nothing more.
func TestDDNSStandbyClearsItsNotice(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	standby := false
	c.standby = func() bool { return standby }
	for range 3 {
		c.schedule(context.Background())
		b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("status 500")})
		b.now = b.now.Add(time.Minute)
	}
	if len(b.notices) != 1 {
		t.Fatalf("notices %+v", b.notices)
	}
	standby, b.cleared = true, nil
	c.schedule(context.Background())
	if len(b.cleared) != 1 || b.cleared[0] != "ddns/ddn_a" || len(b.take()) != 0 {
		t.Fatalf("cleared %v", b.cleared)
	}
}

// followRole hands the coordinators the node's role, which a value this version does not know makes a standby, and
// a change of it nudges both.
func TestFollowRole(t *testing.T) {
	s := newSyncCoordinator(t.TempDir(), nil, nil, nil)
	d := newDDNSCoordinator(t.TempDir(), nil, nil)
	a := newACMECoordinator(nil, t.TempDir(), t.TempDir(), nil, nil, nil, nil)
	followRole(s, d, a)
	if d.standby() || a.standby() {
		t.Fatal("a node without a role is not active")
	}
	if err := s.setRole(syncRoleStandby); err != nil {
		t.Fatal(err)
	}
	if !d.standby() || !a.standby() || len(d.poke) != 1 || len(a.poke) != 1 {
		t.Fatalf("standby %v %v, nudged %d %d", d.standby(), a.standby(), len(d.poke), len(a.poke))
	}
	if err := s.save(syncSettings{Role: "leader"}); err != nil || !s.standby() {
		t.Fatalf("an unknown role is not a standby: %v", err)
	}
}
