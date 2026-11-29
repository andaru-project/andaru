package engine

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/ddns"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/notify"
)

const ddnsLink = "lnk_00000000-0000-4000-8000-0000000000aa"

type ddnsBench struct {
	t       *testing.T
	dir     string
	now     time.Time
	entries []config.DDNSEntry
	v4      string // the PPPoE uplink's address
	v6      []host.AddressStatus
	jobs    []ddns.Job
	notices []notify.Raise
	cleared []string
}

func newDDNSBench(t *testing.T) *ddnsBench {
	return &ddnsBench{t: t, dir: t.TempDir(), now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), v4: "8.8.8.8",
		entries: []config.DDNSEntry{{ID: "ddn_a", Name: "home", Provider: "cloudflare", Hostname: "home.example.com", Enabled: true, Hash: "h1",
			Secrets: map[string]string{"apiToken": "tok"},
			IPv4:    config.DDNSFamily{Publish: true, Source: "interface", LinkID: ddnsLink, LinkKind: "pppoe"}}}}
}

// coordinator is a fresh coordinator over the bench's state directory, as after a restart.
func (b *ddnsBench) coordinator() *ddnsCoordinator {
	c := &ddnsCoordinator{path: b.dir + "/ddns-state.json", now: func() time.Time { return b.now },
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), poke: make(chan struct{}, 1),
		forced: map[string]bool{}, asked: map[string]time.Time{}, told: map[string]bool{},
		entries: func(context.Context) ([]config.DDNSEntry, error) { return b.entries, nil },
		links: func(context.Context) ([]host.LinkStatus, error) {
			addrs := append([]host.AddressStatus{{Family: "ipv4", Address: b.v4, PrefixLength: 32, Scope: "global"}}, b.v6...)
			return []host.LinkStatus{{Name: "pp000000000000", Addresses: addrs}}, nil
		},
		prefixes: func() (generation.PrefixView, error) { return generation.PrefixView{}, nil },
		publish: func(topic string, payload []byte, _ bool) error {
			var e struct {
				Type string          `json:"type"`
				Data json.RawMessage `json:"data"`
			}
			if err := json.Unmarshal(payload, &e); err != nil {
				b.t.Fatal(err)
			}
			switch e.Type {
			case ddns.JobType:
				var j ddns.Job
				_ = json.Unmarshal(e.Data, &j)
				if topic != ddns.Topic(j.Entry) {
					b.t.Fatalf("job on %s", topic)
				}
				b.jobs = append(b.jobs, j)
			case notify.RaisedType:
				var r notify.Raise
				_ = json.Unmarshal(e.Data, &r)
				b.notices = append(b.notices, r)
			case notify.ClearedType:
				var r struct{ Key string }
				_ = json.Unmarshal(e.Data, &r)
				b.cleared = append(b.cleared, r.Key)
			}
			return nil
		}}
	return c
}

// take returns the jobs published since the last take.
func (b *ddnsBench) take() []ddns.Job {
	j := b.jobs
	b.jobs = nil
	return j
}

func (b *ddnsBench) answer(c *ddnsCoordinator, j ddns.Job, v4 *ddns.Outcome, v6 ...*ddns.Outcome) {
	b.t.Helper()
	r := ddns.Result{Request: j.ID, IPv4: v4, At: b.now}
	if len(v6) > 0 {
		r.IPv6 = v6[0]
	}
	payload, err := bus.NewEvent(ddns.ResultType, "andaru-outbound", r)
	if err != nil {
		b.t.Fatal(err)
	}
	if err := c.handle(bus.Message{Topic: ddns.ResultTopic(j.Entry), Payload: payload}); err != nil {
		b.t.Fatal(err)
	}
}

func TestDDNSSendsAChangeAndNothingAfterARestart(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || jobs[0].IPv4 == nil || jobs[0].IPv4.Address != "8.8.8.8" || !jobs[0].IPv4.Due || jobs[0].IPv4.Local != "8.8.8.8" ||
		jobs[0].IPv6 != nil || jobs[0].Secrets["apiToken"] != "tok" || jobs[0].Expires != b.now.Add(ddnsJobFor) {
		t.Fatalf("jobs %+v", jobs)
	}
	// Waiting for the answer, nothing more is sent.
	b.now = b.now.Add(time.Minute)
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("asked again while a job waits")
	}
	b.answer(c, jobs[0], &ddns.Outcome{Address: "8.8.8.8", OK: true})
	b.now = b.now.Add(time.Minute)
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("an unchanged address was sent again")
	}
	// A restart remembers what was published: still nothing to send.
	c = b.coordinator()
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("sent after a restart")
	}
	// The address changes: it is sent.
	b.v4 = "8.8.4.4"
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv4.Address != "8.8.4.4" || jobs[0].IPv4.Last != "8.8.8.8" {
		t.Fatalf("jobs %+v", jobs)
	}
	st, err := c.status(context.Background())
	if err != nil || len(st.Entries) != 1 || !st.Entries[0].Updating || st.Entries[0].IPv4.Published != "8.8.8.8" || st.Entries[0].IPv4.Current != "8.8.4.4" {
		t.Fatalf("status %+v %v", st, err)
	}
}

func TestDDNSForceAfter(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].ForceAfterDays = 25
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", OK: true})
	b.now = b.now.Add(24 * 24 * time.Hour)
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("sent before forceAfter")
	}
	b.now = b.now.Add(24 * time.Hour)
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || !jobs[0].IPv4.Due || jobs[0].IPv4.Address != "8.8.8.8" {
		t.Fatalf("jobs %+v", jobs)
	}
}

func TestDDNSBacksOffAndRaisesTheNotice(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	wantWaits := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second}
	for i, wait := range wantWaits {
		c.schedule(context.Background())
		jobs := b.take()
		if len(jobs) != 1 {
			t.Fatalf("try %d: %d jobs", i, len(jobs))
		}
		b.answer(c, jobs[0], &ddns.Outcome{Address: "8.8.8.8", Error: "cloudflare: update the record: status 500"})
		if got := c.schedule(context.Background()); got != wait || len(b.take()) != 0 {
			t.Fatalf("try %d: next in %s, want %s", i, got, wait)
		}
		if i < 2 && len(b.notices) != 0 {
			t.Fatalf("a notice after %d failures", i+1)
		}
		b.now = b.now.Add(wait)
	}
	if len(b.notices) != 1 || b.notices[0].Key != "ddns/ddn_a" || b.notices[0].Link != ddnsPage || b.notices[0].Requires != "configuration.read" ||
		!strings.Contains(b.notices[0].Detail, "status 500") {
		t.Fatalf("notices %+v", b.notices)
	}
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", OK: true})
	if len(b.cleared) != 1 || b.cleared[0] != "ddns/ddn_a" {
		t.Fatalf("cleared %v", b.cleared)
	}
}

func TestDDNSStopAnswerHoldsUntilTheEntryChanges(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: "cloudflare: find the zone: status 403", Stop: true})
	if len(b.notices) != 1 || !strings.Contains(b.notices[0].Detail, "not tried again") {
		t.Fatalf("notices %+v", b.notices)
	}
	b.now = b.now.Add(time.Hour)
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("a held entry was tried again")
	}
	c = b.coordinator() // the hold outlives a restart
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("a held entry was tried again after a restart")
	}
	b.entries[0].Hash = "h2"
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 {
		t.Fatalf("a changed entry was not tried: %+v", jobs)
	}
}

func TestDDNSUpdateNow(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", OK: true})
	if ok, err := c.updateNow(context.Background(), "ddn_nope"); ok || err != nil {
		t.Fatalf("unknown entry: %v %v", ok, err)
	}
	if ok, _ := c.updateNow(context.Background(), "ddn_a"); !ok {
		t.Fatal("update now refused")
	}
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || !jobs[0].IPv4.Due {
		t.Fatalf("jobs %+v", jobs)
	}
	b.answer(c, jobs[0], &ddns.Outcome{Address: "8.8.8.8", OK: true})
	// Within ten seconds, a second Update now asks for nothing.
	b.now = b.now.Add(5 * time.Second)
	_, _ = c.updateNow(context.Background(), "ddn_a")
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("update now not limited")
	}
}

func TestDDNSAnUnansweredJobCountsAsAFailure(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	first := b.take()[0]
	b.now = b.now.Add(ddnsJobFor)
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("asked again without backing off")
	}
	b.now = b.now.Add(ddnsBackoff(1))
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].ID == first.ID {
		t.Fatalf("jobs %+v", jobs)
	}
	// The late answer to the first job is dropped.
	b.answer(c, first, &ddns.Outcome{Address: "8.8.8.8", OK: true})
	if st, _ := c.status(context.Background()); st.Entries[0].IPv4.Published != "" {
		t.Fatalf("a stale answer was recorded: %+v", st.Entries[0].IPv4)
	}
}

func TestDDNSSources(t *testing.T) {
	b := newDDNSBench(t)
	b.v4 = "100.64.7.1"
	b.v6 = []host.AddressStatus{
		{Family: "ipv6", Address: "2001:4860::99", Scope: "global", Temporary: true, ValidLifetime: 9000},
		{Family: "ipv6", Address: "2001:4860::1", Scope: "global", ValidLifetime: 7000},
		{Family: "ipv6", Address: "2001:4860::2", Scope: "global", ValidLifetime: 8000},
		{Family: "ipv6", Address: "2001:4860::3", Scope: "global", Deprecated: true, ValidLifetime: 9000},
		{Family: "ipv6", Address: "fd00::1", Scope: "global", ValidLifetime: 4294967295},
	}
	e := &b.entries[0]
	e.Provider = "duckdns"
	e.IPv4 = config.DDNSFamily{Publish: true, Source: "check", LinkID: ddnsLink, LinkKind: "pppoe"}
	e.IPv6 = config.DDNSFamily{Publish: true, Source: "interface", LinkID: ddnsLink, LinkKind: "pppoe"}
	c := b.coordinator()
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || jobs[0].IPv6.Address != "2001:4860::2" || jobs[0].IPv4.Local != "100.64.7.1" ||
		strings.Join(jobs[0].IPv4.Check, " ") != strings.Join(ddns.CheckServices, " ") {
		t.Fatalf("jobs %+v %+v", jobs[0].IPv4, jobs[0].IPv6)
	}
	b.answer(c, jobs[0], &ddns.Outcome{Address: "8.8.8.8", OK: true}, &ddns.Outcome{Address: "2001:4860::2", OK: true})
	// Between checks nothing is due; once five minutes pass, the check asks again with the address it last saw.
	b.now = b.now.Add(time.Minute)
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("checked again within five minutes")
	}
	b.now = b.now.Add(4 * time.Minute)
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv4.Last != "8.8.8.8" || jobs[0].IPv4.Due {
		t.Fatalf("jobs %+v", jobs)
	}
	// A host source is the LAN segment's /64 with the interface ID.
	lan := config.DDNSFamily{Publish: true, Source: "host", InterfaceID: "::10", Static64: []netip.Prefix{netip.MustParsePrefix("fd00:1::/64"), netip.MustParsePrefix("2001:4860:1:2::/64")}}
	a := ddnsAddresses{}
	if got, why := a.host(lan); got.String() != "2001:4860:1:2::10" || why != "" {
		t.Fatalf("host %s %q", got, why)
	}
	lan = config.DDNSFamily{Publish: true, Source: "host", InterfaceID: "::1:2:3:4", Delegated: true, LinkID: "lnk_00000000-0000-4000-8000-0000000000bb", LinkKind: "bridge"}
	a = ddnsAddresses{links: []host.LinkStatus{{Name: "br000000000000"}}, delegated: map[string]netip.Prefix{"br000000000000": netip.MustParsePrefix("2001:4860:5:ab::/64")}}
	if got, why := a.host(lan); got.String() != "2001:4860:5:ab:1:2:3:4" || why != "" {
		t.Fatalf("delegated host %s %q", got, why)
	}
	a.delegated = map[string]netip.Prefix{}
	if _, why := a.host(lan); why != "the segment has no prefix yet" {
		t.Fatalf("waiting %q", why)
	}
}
