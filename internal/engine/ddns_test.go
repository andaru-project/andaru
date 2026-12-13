package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/ddns"
	"github.com/andaru-project/andaru/internal/delivery"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
)

const ddnsLink = "pp000000000000" // the uplink session's kernel name

type ddnsBench struct {
	t       *testing.T
	dir     string
	now     time.Time
	entries []config.DDNSEntry
	v4      string // the PPPoE uplink's address
	v6      []host.AddressStatus
	nics    []host.LinkStatus // more links than the PPPoE uplink
	reads   int               // how many times the links were read
	refuse  bool              // the bus refuses what is published
	jobs    []ddns.Job
	notices []notify.Raise
	cleared []string
	events  *bus.Bus // carries the answers, as the engine's bus carries andaru-outbound's
}

func newDDNSBench(t *testing.T) *ddnsBench {
	return &ddnsBench{t: t, dir: t.TempDir(), now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), v4: "8.8.8.8",
		entries: []config.DDNSEntry{{ID: "ddn_a", Name: "home", Provider: "cloudflare", Hostname: "home.example.com", Enabled: true, Hash: "h1",
			Secrets: map[string]string{"apiToken": "tok"},
			IPv4:    config.DDNSFamily{Publish: true, Source: "interface", LinkName: ddnsLink, LinkKind: "pppoe"}}}}
}

// coordinator is a fresh coordinator over the bench's state directory, as after a restart.
func (b *ddnsBench) coordinator() *ddnsCoordinator {
	c := &ddnsCoordinator{path: b.dir + "/ddns-state.json", now: func() time.Time { return b.now },
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), poke: make(chan struct{}, 1),
		forced: map[string]bool{}, asked: map[string]time.Time{}, told: map[string]ddnsTold{},
		entries: func(context.Context) ([]config.DDNSEntry, error) { return b.entries, nil },
		links: func(context.Context) ([]host.LinkStatus, error) {
			b.reads++
			addrs := append([]host.AddressStatus{{Family: "ipv4", Address: b.v4, PrefixLength: 32, Scope: "global"}}, b.v6...)
			return append([]host.LinkStatus{{Name: "pp000000000000", Kind: "ppp", Addresses: addrs}}, b.nics...), nil
		},
		prefixes: func() (generation.PrefixView, error) { return generation.PrefixView{}, nil },
		publish: func(topic string, payload []byte, durable bool) error {
			if b.refuse {
				return errors.New("refused")
			}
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
				if topic != ddns.Topic(j.Entry) || durable {
					b.t.Fatalf("job on %s, durable %v: it holds credentials", topic, durable)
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
	if b.events == nil {
		events, err := bus.Open(bus.Options{Path: filepath.Join(b.t.TempDir(), "bus.db")})
		if err != nil {
			b.t.Fatal(err)
		}
		b.t.Cleanup(func() { events.Close() })
		b.events = events
	}
	stop, err := b.events.Subscribe(ddns.ResultFilter, c.handle)
	if err != nil {
		b.t.Fatal(err)
	}
	defer stop()
	if err := b.events.Publish(ddns.ResultTopic(j.Entry), payload, false); err != nil {
		b.t.Fatal(err)
	}
	b.events.Settle()
}

func TestDDNSSendsAChangeAndNothingAfterARestart(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || jobs[0].IPv4 == nil || jobs[0].IPv4.Address != "8.8.8.8" || !jobs[0].IPv4.Due || jobs[0].IPv4.Local != "8.8.8.8" ||
		jobs[0].IPv6 != nil || jobs[0].SecretNames["apiToken"] != "tok" || jobs[0].Secrets != nil || jobs[0].Expires != b.now.Add(ddnsJobFor) {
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
		b.answer(c, jobs[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("cloudflare: update the record: status 500")})
		if got := c.schedule(context.Background()); got != wait || len(b.take()) != 0 {
			t.Fatalf("try %d: next in %s, want %s", i, got, wait)
		}
		if i < 2 && len(b.notices) != 0 {
			t.Fatalf("a notice after %d failures", i+1)
		}
		b.now = b.now.Add(wait)
	}
	if len(b.notices) != 1 || b.notices[0].Key != "ddns/ddn_a" || b.notices[0].Link != ddnsPage || b.notices[0].Requires != "configuration.read" ||
		!strings.Contains(b.notices[0].Detail.Error(), "status 500") {
		t.Fatalf("notices %+v", b.notices)
	}
	b.cleared = nil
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
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("cloudflare: find the zone: status 403"), Stop: true})
	if len(b.notices) != 1 || !strings.Contains(b.notices[0].Detail.Error(), "not tried again") {
		t.Fatalf("notices %+v", b.notices)
	}
	if st, _ := c.status(context.Background()); !st.Entries[0].Held || st.Entries[0].NextTry != nil {
		t.Fatalf("a held entry shows a next try: %+v", st.Entries[0])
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
	b.cleared = nil
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 {
		t.Fatalf("a changed entry was not tried: %+v", jobs)
	}
	if !slices.Equal(b.cleared, []string{"ddns/ddn_a"}) {
		t.Fatalf("the notice of a changed entry stays: cleared %v", b.cleared)
	}
}

func TestDDNSUpdateNow(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", OK: true})
	if ok, _, err := c.updateNow(context.Background(), "ddn_nope"); ok || err != nil {
		t.Fatalf("unknown entry: %v %v", ok, err)
	}
	if ok, _, _ := c.updateNow(context.Background(), "ddn_a"); !ok {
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
	if _, wait, _ := c.updateNow(context.Background(), "ddn_a"); wait != 5*time.Second {
		t.Fatalf("wait %s", wait)
	}
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("update now not limited")
	}
	// A clock that moves between reads still refuses an ask a moment before the ten seconds end, with a wait.
	b.now = b.now.Add(5*time.Second - time.Nanosecond)
	c.now = func() time.Time { t := b.now; b.now = b.now.Add(time.Nanosecond); return t }
	if ok, wait, _ := c.updateNow(context.Background(), "ddn_a"); !ok || wait < time.Second {
		t.Fatalf("at the boundary: %v %s", ok, wait)
	}
	b.now = b.now.Add(time.Second)
	if ok, wait, _ := c.updateNow(context.Background(), "ddn_a"); !ok || wait != 0 {
		t.Fatalf("after ten seconds: %v %s", ok, wait)
	}
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 {
		t.Fatalf("jobs after ten seconds %+v", jobs)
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
	e.IPv4 = config.DDNSFamily{Publish: true, Source: "check", LinkName: ddnsLink, LinkKind: "pppoe"}
	e.IPv6 = config.DDNSFamily{Publish: true, Source: "interface", LinkName: ddnsLink, LinkKind: "pppoe"}
	c := b.coordinator()
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || jobs[0].IPv6.Address != "2001:4860::2" || jobs[0].IPv4.Local != "100.64.7.1" ||
		jobs[0].IPv4.Check != "https://api.ipify.org" {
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
	lan := config.DDNSFamily{Publish: true, Source: "host", InterfaceID: "::1234:0:0:10", Static64: []netip.Prefix{netip.MustParsePrefix("fd00:1::/64"), netip.MustParsePrefix("2001:4860:1:2::/64")}}
	a := ddnsAddresses{}
	if got, why := a.host(lan, true); got.String() != "2001:4860:1:2:1234::10" || why != nil {
		t.Fatalf("host %s %q", got, why)
	}
	lan = config.DDNSFamily{Publish: true, Source: "host", InterfaceID: "::1:2:3:4", Delegated: true, LinkName: "br000000000000", LinkKind: "bridge"}
	a = ddnsAddresses{links: []host.LinkStatus{{Name: "br000000000000"}}, delegated: map[string]netip.Prefix{"br000000000000": netip.MustParsePrefix("2001:4860:5:ab::/64")}}
	if got, why := a.host(lan, true); got.String() != "2001:4860:5:ab:1:2:3:4" || why != nil {
		t.Fatalf("delegated host %s %q", got, why)
	}
	a.delegated = map[string]netip.Prefix{}
	if _, why := a.host(lan, true); ddnsKey(why) != ddnsWaitingNoPrefix {
		t.Fatalf("waiting %q", why)
	}
	// A delegated ULA is published when it is all the segment has, for a split-horizon zone; fc00::/8 never is.
	a.delegated = map[string]netip.Prefix{"br000000000000": netip.MustParsePrefix("fd00:1:2:3::/64")}
	if got, why := a.host(lan, true); got.String() != "fd00:1:2:3:1:2:3:4" || why != nil {
		t.Fatalf("ULA delegated host %s %q", got, why)
	}
	a.delegated = map[string]netip.Prefix{"br000000000000": netip.MustParsePrefix("fc00:1:2:3::/64")}
	if got, why := a.host(lan, true); ddnsKey(why) != ddnsWaitingNoPrefix {
		t.Fatalf("fc00::/8 delegated host %s %q", got, why)
	}
	// Beside a delegated global prefix, the entry publishes the static ULA /64 only when it asks for it.
	a.delegated = map[string]netip.Prefix{"br000000000000": netip.MustParsePrefix("2001:4860:5:ab::/64")}
	lan.Static64 = []netip.Prefix{netip.MustParsePrefix("fd00:9::/64")}
	if got, _ := a.host(lan, true); got.String() != "2001:4860:5:ab:1:2:3:4" {
		t.Fatalf("global first %s", got)
	}
	lan.ULA = true
	if got, _ := a.host(lan, true); got.String() != "fd00:9::1:2:3:4" {
		t.Fatalf("asked for the ULA %s", got)
	}
	// Asked for, the ULA is the static /64, not a delegated ULA, and a public zone gets it too.
	a.delegated = map[string]netip.Prefix{"br000000000000": netip.MustParsePrefix("fd12:3::/64")}
	if got, _ := a.host(lan, false); got.String() != "fd00:9::1:2:3:4" {
		t.Fatalf("static ULA %s", got)
	}
	// The static ULA needs no prefixes view.
	a.prefixErr = errors.New("prefixes unread")
	if got, why := a.host(lan, false); got.String() != "fd00:9::1:2:3:4" || why != nil {
		t.Fatalf("static ULA without prefixes %s %q", got, why)
	}
	a.prefixErr = nil
	// Not asked for, a public zone waits for a global prefix rather than publish a ULA.
	lan.ULA = false
	if _, why := a.host(lan, false); ddnsKey(why) != ddnsWaitingNoPrefix {
		t.Fatalf("public zone %q", why)
	}
}

// An uplink's unique local address is published only when it has no global one, and only to a private zone.
func TestDDNSUplinkULA(t *testing.T) {
	if !ddnsPrivateZone(config.DDNSEntry{Provider: "rfc2136"}) || ddnsPrivateZone(config.DDNSEntry{Provider: "cloudflare"}) ||
		ddnsPrivateZone(config.DDNSEntry{Provider: "custom", Settings: []byte(`{"url":"https://d.example/"}`)}) ||
		!ddnsPrivateZone(config.DDNSEntry{Provider: "custom", Settings: []byte(`{"url":"http://10.0.0.2/","allowPrivateAddress":true}`)}) {
		t.Fatal("private zones")
	}
	f := config.DDNSFamily{Publish: true, Source: "interface", LinkName: ddnsLink, LinkKind: "pppoe"}
	a := ddnsAddresses{links: []host.LinkStatus{{Name: ddnsLink, Addresses: []host.AddressStatus{
		{Family: "ipv6", Address: "fc00::1", Scope: "global", PrefixLength: 128, ValidLifetime: 600},
		{Family: "ipv6", Address: "fd31:ad:0:1::100", Scope: "global", PrefixLength: 128, ValidLifetime: 600},
	}}}}
	if got, why := a.own(f, ddns.IPv6, "", true); got.String() != "fd31:ad:0:1::100" || why != nil {
		t.Fatalf("ULA only %s %q", got, why)
	}
	// A public zone, or a check service's source address, takes no ULA.
	if _, why := a.own(f, ddns.IPv6, "", false); ddnsKey(why) != ddnsWaitingNoAddress {
		t.Fatalf("no ULA %q", why)
	}
	// A global address outranks the published ULA.
	a.links[0].Addresses = append(a.links[0].Addresses, host.AddressStatus{Family: "ipv6", Address: "2001:4860::5", Scope: "global", PrefixLength: 64, ManageTempAddr: true, ValidLifetime: 600})
	if got, _ := a.own(f, ddns.IPv6, "fd31:ad:0:1::100", true); got.String() != "2001:4860::5" {
		t.Fatalf("global first %s", got)
	}
}

// published answers the bench's first job as published, and returns the coordinator.
func (b *ddnsBench) published() *ddnsCoordinator {
	b.t.Helper()
	c := b.coordinator()
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 {
		b.t.Fatalf("jobs %+v", jobs)
	}
	b.answer(c, jobs[0], &ddns.Outcome{Address: jobs[0].IPv4.Address, OK: true})
	return c
}

// A forceAfter the provider answers as unchanged counts as published: it is not sent again at once.
func TestDDNSForceAfterUnchangedSendsOnce(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].ForceAfterDays = 25
	c := b.published()
	b.now = b.now.Add(25 * 24 * time.Hour)
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || !jobs[0].IPv4.Due {
		t.Fatalf("jobs %+v", jobs)
	}
	b.answer(c, jobs[0], &ddns.Outcome{Address: "8.8.8.8", OK: true, Unchanged: true})
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 0 {
		t.Fatalf("sent again: %+v", jobs)
	}
}

// From the third failure on, each raise is the same notice, so the channels send it once.
func TestDDNSNoticeStaysTheSame(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	for i := range 4 {
		c.schedule(context.Background())
		// Each try's error names another port, as a timeout does: the notice is raised once all the same.
		b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText(fmt.Sprintf("read udp 192.0.2.1:%d: i/o timeout", 40000+i))})
		b.now = b.now.Add(time.Hour)
	}
	if len(b.notices) != 2 || !reflect.DeepEqual(b.notices[0], b.notices[1]) {
		t.Fatalf("notices %+v", b.notices)
	}
}

// The published IPv6 address stays while it is stable, whatever the lifetimes do; a new one is the oldest stable.
func TestDDNSKeepsThePublishedIPv6Address(t *testing.T) {
	b := newDDNSBench(t)
	slaac := host.AddressStatus{Family: "ipv6", Address: "2001:4860::5", PrefixLength: 64, Scope: "global", ValidLifetime: 8000, ManageTempAddr: true}
	dhcp := host.AddressStatus{Family: "ipv6", Address: "2001:4860::1", PrefixLength: 128, Scope: "global", ValidLifetime: 7000}
	// Listed newest first, as the kernel does: the DHCPv6 address is the oldest.
	b.v6 = []host.AddressStatus{
		{Family: "ipv6", Address: "2001:4860::7", Scope: "global", Tentative: true, ValidLifetime: 9000},
		{Family: "ipv6", Address: "2001:4860::8", Scope: "global", DADFailed: true, ValidLifetime: 9000},
		slaac, dhcp,
		{Family: "ipv6", Address: "2001:4860::9", Scope: "global", Tentative: true, ValidLifetime: 9000},
		{Family: "ipv6", Address: "2001:4860::a", Scope: "global", DADFailed: true, ValidLifetime: 9000},
	}
	b.entries[0].IPv4.Publish = false
	b.entries[0].IPv6 = config.DDNSFamily{Publish: true, Source: "interface", LinkName: ddnsLink, LinkKind: "pppoe"}
	c := b.coordinator()
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || jobs[0].IPv6.Address != "2001:4860::1" {
		t.Fatalf("jobs %+v", jobs)
	}
	b.answer(c, jobs[0], nil, &ddns.Outcome{Address: "2001:4860::1", OK: true})
	// An RA refreshes the SLAAC address past the DHCPv6 one, and back: nothing is sent.
	b.v6[2].ValidLifetime, b.v6[3].ValidLifetime = 4294967295, 100
	b.now = b.now.Add(time.Minute)
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 0 {
		t.Fatalf("the address flipped: %+v", jobs[0].IPv6)
	}
	// The published address is deprecated: the next stable one replaces it.
	b.v6[3].Deprecated = true
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv6.Address != "2001:4860::5" {
		t.Fatalf("jobs %+v", jobs)
	}
}

// An Ethernet uplink is its NIC, by permanent MAC; with the NIC gone, the family waits.
func TestDDNSEthernetUplinkByPermanentMAC(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].IPv4 = config.DDNSFamily{Publish: true, Source: "interface", LinkKind: "ethernet", PermanentMAC: "AA:BB:CC:00:00:01"}
	b.nics = []host.LinkStatus{
		{Name: "vlan7", Kind: "vlan", PermanentAddress: "aa:bb:cc:00:00:01", Addresses: []host.AddressStatus{{Family: "ipv4", Address: "9.9.9.7", Scope: "global"}}},
		{Name: "enp1s0", PermanentAddress: "aa:bb:cc:00:00:01", Addresses: []host.AddressStatus{{Family: "ipv4", Address: "9.9.9.9", Scope: "global"}}},
	}
	c := b.coordinator()
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv4.Address != "9.9.9.9" {
		t.Fatalf("jobs %+v", jobs)
	}
	b.nics = b.nics[:1]
	c = b.coordinator()
	c.schedule(context.Background())
	if st, _ := c.status(context.Background()); ddnsKey(st.Entries[0].IPv4.Waiting) != ddnsWaitingNoHardware {
		t.Fatalf("family %+v", st.Entries[0].IPv4)
	}
}

// A job that expires unanswered sends its due families again, though their address is the published one.
func TestDDNSExpiredJobSendsItsFamiliesAgain(t *testing.T) {
	b := newDDNSBench(t)
	c := b.published()
	if ok, _, _ := c.updateNow(context.Background(), "ddn_a"); !ok {
		t.Fatal("update now refused")
	}
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 {
		t.Fatalf("jobs %+v", jobs)
	}
	b.now = b.now.Add(ddnsJobFor)
	c.schedule(context.Background())
	b.now = b.now.Add(ddnsBackoff(1))
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || !jobs[0].IPv4.Due {
		t.Fatalf("jobs %+v", jobs)
	}
}

// A failure is retried as due, though the address is the published one.
func TestDDNSRetriesAFailureAsDue(t *testing.T) {
	b := newDDNSBench(t)
	c := b.published()
	_, _, _ = c.updateNow(context.Background(), "ddn_a")
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("status 500")})
	b.now = b.now.Add(ddnsBackoff(1))
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || !jobs[0].IPv4.Due {
		t.Fatalf("jobs %+v", jobs)
	}
}

// A check is due only once its job is published, and again when the uplink's address changes.
func TestDDNSCheckTimes(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].IPv4.Source = "check"
	c := b.coordinator()
	b.refuse = true
	c.schedule(context.Background())
	b.refuse = false
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || jobs[0].IPv4.Check == "" {
		t.Fatalf("jobs %+v", jobs)
	}
	b.answer(c, jobs[0], &ddns.Outcome{Address: "8.8.8.8", OK: true})
	b.now = b.now.Add(time.Minute)
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 0 {
		t.Fatalf("checked again within five minutes: %+v", jobs)
	}
	b.v4 = "8.8.4.4"
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv4.Local != "8.8.4.4" || jobs[0].IPv4.Check == "" {
		t.Fatalf("jobs %+v", jobs)
	}
}

// An unresolved secret holds the entry; so does disabling it.
func TestDDNSHeldEntries(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].Unresolved = []string{"/ddns/ddn_a/secrets/apiToken"}
	c := b.coordinator()
	c.schedule(context.Background())
	if st, _ := c.status(context.Background()); len(b.take()) != 0 || st.Entries[0].IPv4.Waiting.Key != ddnsWaitingSecret {
		t.Fatalf("status %+v", st.Entries[0].IPv4)
	}
	b.entries[0].Unresolved, b.entries[0].Enabled = nil, false
	c.schedule(context.Background())
	if len(b.take()) != 0 {
		t.Fatal("a disabled entry was sent")
	}
}

// Update now lifts a stop answer's hold.
func TestDDNSUpdateNowLiftsAHold(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("status 403"), Stop: true})
	b.now = b.now.Add(time.Hour)
	b.cleared = nil
	_, _, _ = c.updateNow(context.Background(), "ddn_a")
	if !slices.Equal(b.cleared, []string{"ddns/ddn_a"}) {
		t.Fatalf("the hold's notice stays: cleared %v", b.cleared)
	}
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 {
		t.Fatalf("jobs %+v", jobs)
	}
	// Lifted, not skipped once: a failure that is no stop answer is retried.
	b.answer(c, jobs[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("status 500")})
	b.now = b.now.Add(ddnsBackoff(2))
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 {
		t.Fatalf("not retried: %+v", jobs)
	}
}

// An idle box reads no address and writes no state; an unchanged state is not written again.
func TestDDNSIdleAndUnchangedWriteNothing(t *testing.T) {
	b := newDDNSBench(t)
	entries := b.entries
	b.entries = nil
	c := b.coordinator()
	c.schedule(context.Background())
	if _, err := os.Stat(c.path); b.reads != 0 || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reads %d, state %v", b.reads, err)
	}
	b.entries = entries
	c = b.published()
	c.schedule(context.Background())
	if err := os.Remove(c.path); err != nil {
		t.Fatal(err)
	}
	b.now = b.now.Add(time.Minute)
	c.schedule(context.Background())
	if _, err := os.Stat(c.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an unchanged state was written: %v", err)
	}
}

// A waiting outcome is no failure: it raises nothing, keeps the record, and is asked again in a minute. A message
// shows in the status.
func TestDDNSWaitingAndMessageOutcomes(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Waiting: ddnsText("the request needs the IPv6 address, which is not known yet")})
	st, _ := c.status(context.Background())
	if f := st.Entries[0].IPv4; st.Entries[0].Failures != 0 || f.Result != "waiting" || f.Published != "" || f.Message == nil || len(b.notices) != 0 {
		t.Fatalf("status %+v %+v", st.Entries[0], f)
	}
	if wait := c.schedule(context.Background()); wait != ddnsEvery || len(b.take()) != 0 {
		t.Fatalf("asked again in %s", wait)
	}
	b.now = b.now.Add(ddnsEvery)
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", OK: true, Message: ddnsText("1 other A record left as it is")})
	if st, _ := c.status(context.Background()); st.Entries[0].IPv4.Message.Error() != "1 other A record left as it is" || st.Entries[0].IPv4.Published != "8.8.8.8" {
		t.Fatalf("status %+v", st.Entries[0].IPv4)
	}
}

// The IPv6 interface source prefers the DHCPv6 address (a /128 networkd marks no mngtmpaddr) over SLAAC ones, and
// replaces a published SLAAC address once a DHCPv6 one is there; it never swaps one DHCPv6 address for another.
func TestDDNSPrefersTheDHCPv6Address(t *testing.T) {
	b := newDDNSBench(t)
	slaac := host.AddressStatus{Family: "ipv6", Address: "2001:4860::5", PrefixLength: 64, Scope: "global", ValidLifetime: 8000, ManageTempAddr: true}
	dhcp := host.AddressStatus{Family: "ipv6", Address: "2001:4860::1", PrefixLength: 128, Scope: "global", ValidLifetime: 7000}
	b.v6 = []host.AddressStatus{slaac} // the router advertisement comes first
	b.entries[0].IPv4.Publish = false
	b.entries[0].IPv6 = config.DDNSFamily{Publish: true, Source: "interface", LinkName: ddnsLink, LinkKind: "pppoe"}
	c := b.coordinator()
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || jobs[0].IPv6.Address != "2001:4860::5" {
		t.Fatalf("jobs %+v", jobs)
	}
	b.answer(c, jobs[0], nil, &ddns.Outcome{Address: "2001:4860::5", OK: true})
	// The DHCPv6 lease arrives, listed first as the newest: it replaces the SLAAC address.
	b.v6 = []host.AddressStatus{dhcp, slaac}
	b.now = b.now.Add(time.Minute)
	c.schedule(context.Background())
	if jobs = b.take(); len(jobs) != 1 || jobs[0].IPv6.Address != "2001:4860::1" {
		t.Fatalf("jobs %+v", jobs)
	}
	b.answer(c, jobs[0], nil, &ddns.Outcome{Address: "2001:4860::1", OK: true})
	// A second DHCPv6 address does not replace the published one while it stays valid.
	b.v6 = []host.AddressStatus{{Family: "ipv6", Address: "2001:4860::2", PrefixLength: 128, Scope: "global", ValidLifetime: 7000}, dhcp, slaac}
	b.now = b.now.Add(time.Minute)
	c.schedule(context.Background())
	if jobs = b.take(); len(jobs) != 0 {
		t.Fatalf("the address flipped: %+v", jobs[0].IPv6)
	}
}

// An IPv6 check source asks its own service over IPv6 from the uplink's address, every 5 minutes and again when that
// address changes, beside an IPv4 check with another.
func TestDDNSIPv6Check(t *testing.T) {
	b := newDDNSBench(t)
	b.v6 = []host.AddressStatus{{Family: "ipv6", Address: "2001:4860::1", PrefixLength: 128, Scope: "global", ValidLifetime: 7000}}
	e := &b.entries[0]
	e.IPv4 = config.DDNSFamily{Publish: true, Source: "check", Service: "dyndns", LinkName: ddnsLink, LinkKind: "pppoe"}
	e.IPv6 = config.DDNSFamily{Publish: true, Source: "check", LinkName: ddnsLink, LinkKind: "pppoe"}
	c := b.coordinator()
	c.schedule(context.Background())
	jobs := b.take()
	if len(jobs) != 1 || jobs[0].IPv6.Local != "2001:4860::1" || jobs[0].IPv6.Check != "https://api6.ipify.org" ||
		jobs[0].IPv4.Check != "http://checkip.dyndns.org" {
		t.Fatalf("jobs %+v %+v", jobs[0].IPv4, jobs[0].IPv6)
	}
	b.answer(c, jobs[0], &ddns.Outcome{Address: "8.8.8.8", OK: true}, &ddns.Outcome{Address: "2001:4860::1", OK: true})
	b.now = b.now.Add(time.Minute)
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 0 {
		t.Fatalf("checked again within five minutes: %+v", jobs)
	}
	b.v6[0].Address = "2001:4860::2"
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv6.Local != "2001:4860::2" || jobs[0].IPv6.Check == "" || jobs[0].IPv6.Last != "2001:4860::1" {
		t.Fatalf("jobs %+v", jobs)
	}
}

// A check job lost with no answer, as one published before andaru-outbound subscribes, asks its service again with
// the retry, not five minutes later.
func TestDDNSLostCheckJobChecksAgain(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].IPv4.Source = "check"
	c := b.coordinator()
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv4.Check == "" {
		t.Fatalf("jobs %+v", jobs)
	}
	b.now = b.now.Add(ddnsJobFor)
	c.schedule(context.Background())
	b.now = b.now.Add(ddnsBackoff(1))
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv4.Check == "" {
		t.Fatalf("the lost check was not asked again: %+v", jobs)
	}
}

// A result where every family waits sent nothing: it neither counts as an update nor clears the notice.
func TestDDNSWaitingKeepsTheNotice(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	for i := range 3 {
		c.schedule(context.Background())
		b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("status 500")})
		b.now = b.now.Add(ddnsBackoff(i + 1))
	}
	b.cleared = nil
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Waiting: ddnsText("the request needs the IPv6 address, which is not known yet")})
	if st, _ := c.status(context.Background()); len(b.cleared) != 0 || st.Entries[0].Failures != 3 {
		t.Fatalf("cleared %v, failures %d", b.cleared, st.Entries[0].Failures)
	}
}

// A check source that has seen no address yet and waits asks its service again a minute later, not five.
func TestDDNSWaitingCheckAsksAgainSoon(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].IPv4.Source = "check"
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Waiting: ddnsText("the request needs the IPv6 address, which is not known yet")})
	b.now = b.now.Add(ddnsEvery)
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv4.Check == "" {
		t.Fatalf("the waiting check was not asked again: %+v", jobs)
	}
}

// ddnsKey is m's key, or none.
func ddnsKey(m *msg.Error) msg.Key {
	if m == nil {
		return ""
	}
	return m.Key
}

// ddnsText is an outcome's message from text, as a result saved before messages had keys reads.
func ddnsText(s string) *msg.Error { return msg.New(msg.Detail).With(map[string]any{"detail": s}) }

// A state file saved before messages had keys still loads, its texts read as they were.
func TestDDNSStateReadsLegacyText(t *testing.T) {
	b := newDDNSBench(t)
	old := `{"entries":{"ddn_a":{"hash":"h1","ipv4":{"waiting":"w","result":"failed","error":"status 500","message":"m"},"ipv6":{}}}}`
	if err := os.WriteFile(b.dir+"/ddns-state.json", []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := b.coordinator().status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f := st.Entries[0].IPv4; f.Waiting.Error() != "w" || f.Error.Error() != "status 500" || f.Message.Error() != "m" {
		t.Fatalf("status %+v", f)
	}
}

// A job names the entry's secrets, and the secrets file holds their values, for the job's destination, before it is
// published.
func TestDDNSJobsNameTheirSecrets(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.secrets = &secretsFile{path: filepath.Join(t.TempDir(), "secrets.json"), read: func(context.Context) (config.Outbound, error) {
		return config.Outbound{Entries: b.entries, Values: revealed(map[string]string{"tok": "T0K3N"})}, nil
	}}
	publish := c.publish
	c.publish = func(topic string, payload []byte, durable bool) error {
		if topic != ddns.Topic("ddn_a") {
			return publish(topic, payload, durable)
		}
		var e struct{ Data ddns.Job }
		var saved delivery.Secrets
		raw, err := os.ReadFile(c.secrets.path)
		if err != nil || json.Unmarshal(raw, &saved) != nil || json.Unmarshal(payload, &e) != nil || bytes.Contains(payload, []byte("T0K3N")) ||
			!reflect.DeepEqual(saved["ddn_a"], delivery.SavedSecrets{Destination: e.Data.Destination(), Values: map[string]string{"tok": "T0K3N"}}) {
			t.Errorf("job %s, secrets file %s %v", payload, raw, err)
		}
		return publish(topic, payload, durable)
	}
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 {
		t.Fatalf("jobs %+v", jobs)
	}
}

// A check source whose uplink has no address shows no current one; a link list that cannot be read is said so, a
// delegated host source too.
func TestDDNSWaitingSources(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].IPv4.Source = "check"
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", OK: true})
	b.v4 = ""
	c.schedule(context.Background())
	if st, _ := c.status(context.Background()); st.Entries[0].IPv4.Current != "" || st.Entries[0].IPv4.Waiting == nil {
		t.Fatalf("status %+v", st.Entries[0].IPv4)
	}
	b.entries[0].IPv4 = config.DDNSFamily{Publish: false}
	b.entries[0].IPv6 = config.DDNSFamily{Publish: true, Source: "host", LinkName: ddnsLink, LinkKind: "pppoe", Delegated: true, InterfaceID: "::1"}
	c.links = func(context.Context) ([]host.LinkStatus, error) { return nil, errors.New("ip failed") }
	c.schedule(context.Background())
	if st, _ := c.status(context.Background()); st.Entries[0].IPv6.Waiting == nil || st.Entries[0].IPv6.Waiting.Key != ddnsWaitingLinks {
		t.Fatalf("status %+v", st.Entries[0].IPv6)
	}
}

// A deleted entry's notice is cleared, and its state goes.
func TestDDNSDeletedEntry(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	for range ddnsFailures {
		c.schedule(context.Background())
		b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("status 500")})
		b.now = b.now.Add(time.Hour)
	}
	if len(b.notices) != 1 {
		t.Fatalf("notices %+v", b.notices)
	}
	b.entries, b.cleared = nil, nil
	c.schedule(context.Background())
	if !slices.Equal(b.cleared, []string{"ddns/ddn_a"}) || len(c.state.Entries) != 0 {
		t.Fatalf("cleared %v, state %+v", b.cleared, c.state.Entries)
	}
}

// A check whose uplink comes back asks again at once, so its address shows without waiting for the next check.
func TestDDNSCheckAsksAgainAfterAWait(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].IPv4.Source = "check"
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", OK: true})
	b.now = b.now.Add(time.Minute)
	b.v4 = ""
	c.schedule(context.Background())
	b.now = b.now.Add(time.Minute)
	b.v4 = "8.8.8.8"
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || jobs[0].IPv4.Check == "" {
		t.Fatalf("jobs %+v", jobs)
	}
}

// A dismissed notice comes back at the next failure; a new reason of the same kind, with other params, is raised.
func TestDDNSNoticeRaisedAgain(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	fail := func(reason *msg.Error) {
		c.schedule(context.Background())
		b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: reason})
		b.now = b.now.Add(time.Hour)
	}
	for range ddnsFailures + 1 {
		fail(ddnsText("status 500"))
	}
	if len(b.notices) != 2 {
		t.Fatalf("notices %+v", b.notices)
	}
	fail(msg.New(ddnsWaitingUplinkDown).With(map[string]any{"rcode": "REFUSED"}))
	fail(msg.New(ddnsWaitingUplinkDown).With(map[string]any{"rcode": "NOTZONE"}))
	if len(b.notices) != 4 || reflect.DeepEqual(b.notices[2], b.notices[3]) {
		t.Fatalf("notices %+v", b.notices)
	}
	// A stop answer for the same reason holds the entry: its notice says so.
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: msg.New(ddnsWaitingUplinkDown).With(map[string]any{"rcode": "NOTZONE"}), Stop: true})
	if len(b.notices) != 5 || !strings.Contains(b.notices[4].Detail.Error(), "not tried again") {
		t.Fatalf("notices %+v", b.notices)
	}
}

// A clear the bus refused is published again; a late check answer sets no address while its source waits.
func TestDDNSClearRetriedAndLateCheck(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	b.refuse = true
	c.schedule(context.Background())
	b.refuse = false
	c.schedule(context.Background())
	if len(b.cleared) != 1 {
		t.Fatalf("cleared %v", b.cleared)
	}
	c.schedule(context.Background())
	if len(b.cleared) != 1 {
		t.Fatalf("cleared again: %v", b.cleared)
	}
	b.take()
	b.entries[0].IPv4.Source = "check"
	b.entries[0].Hash = "h2"
	c.schedule(context.Background())
	job := b.take()[0]
	b.v4 = ""
	c.schedule(context.Background())
	b.answer(c, job, &ddns.Outcome{Address: "8.8.8.8", OK: true})
	if st, _ := c.status(context.Background()); st.Entries[0].IPv4.Current != "" || st.Entries[0].IPv4.Published != "8.8.8.8" {
		t.Fatalf("status %+v", st.Entries[0].IPv4)
	}
}

// A raise the bus refused, of a held entry, which tries nothing more, is published at the next pass; so is a refused
// clear of a hold Update now lifted.
func TestDDNSRefusedNoticeRetried(t *testing.T) {
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	job := b.take()[0]
	b.refuse = true
	b.answer(c, job, &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("status 403"), Stop: true})
	b.refuse = false
	c.schedule(context.Background())
	if len(b.notices) != 1 || !strings.Contains(b.notices[0].Detail.Error(), "not tried again") {
		t.Fatalf("notices %+v", b.notices)
	}
	b.cleared, b.refuse = nil, true
	_, _, _ = c.updateNow(context.Background(), "ddn_a")
	b.refuse = false
	c.schedule(context.Background())
	if !slices.Equal(b.cleared, []string{"ddns/ddn_a"}) {
		t.Fatalf("cleared %v", b.cleared)
	}
}

// A late failure that names the address the check saw sets no address while its source waits.
func TestDDNSLateFailureWhileWaiting(t *testing.T) {
	b := newDDNSBench(t)
	b.entries[0].IPv4.Source = "check"
	c := b.coordinator()
	c.schedule(context.Background())
	job := b.take()[0]
	b.v4 = ""
	c.schedule(context.Background())
	b.answer(c, job, &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("status 500")})
	if st, _ := c.status(context.Background()); st.Entries[0].IPv4.Current != "" || st.Entries[0].IPv4.Result != "failed" {
		t.Fatalf("status %+v", st.Entries[0].IPv4)
	}
}

// Dynamic DNS names links as the live generation's saved version does, and as the head does before the first apply
// or when the live generation does not read: never an error of its own.
func TestLiveDDNSVersion(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()
	dir := generation.Dir(stateDir)
	var asked []config.Version
	read := liveDDNS(stateDir, func(_ context.Context, v config.Version) ([]config.DDNSEntry, error) {
		asked = append(asked, v)
		return nil, nil
	})
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	step := func() {
		t.Helper()
		if _, err := read(ctx); err != nil {
			t.Fatal(err)
		}
	}
	step() // no generation yet
	write("pointers.json", `{"confirmed":1,"lastKnownGood":1,"pending":null,"live":1}`)
	write("1/manifest.json", `{"id":1,"savedVersion":"7","files":[]}`)
	step() // live at version 7
	write("1/manifest.json", `{not json`)
	step() // a live generation that does not read
	write("pointers.json", `{not json`)
	step() // pointers that do not read
	if want := []config.Version{"", "7", "", ""}; !slices.Equal(asked, want) {
		t.Fatalf("asked %q, want %q", asked, want)
	}
}
