package engine

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/ddns"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
	"github.com/andaru-project/andaru/internal/render"
)

const (
	// ddnsSource raises the notification of an entry that keeps failing, after ddnsFailures failures in a row or a
	// stop answer.
	ddnsSource   = "ddns"
	ddnsFailures = 3
	ddnsPage     = "/services/ddns"
	// ddnsEvery is how often the addresses are read; ddnsCheckEvery how often a check source asks its service.
	ddnsEvery      = time.Minute
	ddnsCheckEvery = 5 * time.Minute
	// ddnsJobFor is how long andaru-outbound has to run a job before the engine asks again.
	ddnsJobFor = 3 * time.Minute
	// ddnsNowEvery is how often Update now may ask for one entry.
	ddnsNowEvery = 10 * time.Second
)

// ddnsBackoff is the wait after the nth failure in a row: doubling from 5 s up to 5 minutes. It deliberately matches
// andaru-outbound's delivery backoff (Service.Backoff), which counts from 0.
func ddnsBackoff(n int) time.Duration { return min(5*time.Second<<min(max(n-1, 0), 6), 5*time.Minute) }

// ddnsState is what the engine keeps of the entries, in <stateDir>/ddns-state.json, by entry ID.
type ddnsState struct {
	Entries map[string]*ddnsEntryState `json:"entries"`
}

type ddnsEntryState struct {
	// Hash is the entry's as last seen: a changed entry starts over, its hold cleared.
	Hash string `json:"hash"`
	// Held says a stop answer holds the entry until it changes, or Update now asks.
	Held     bool      `json:"held,omitempty"`
	Failures int       `json:"failures,omitempty"`
	NextTry  time.Time `json:"nextTry,omitzero"`
	// Pending is the job waiting for its result, until PendingUntil.
	Pending      string          `json:"pending,omitempty"`
	PendingUntil time.Time       `json:"pendingUntil,omitzero"`
	LastCheck    time.Time       `json:"lastCheck,omitzero"`
	IPv4         ddnsFamilyState `json:"ipv4"`
	IPv6         ddnsFamilyState `json:"ipv6"`
}

type ddnsFamilyState struct {
	// Current is the address the family should publish, as last read or seen by its check; Waiting why it has none.
	Current string     `json:"current,omitempty"`
	Waiting *msg.Error `json:"waiting,omitempty"`
	// Local is a check source's uplink address when it last asked: a change asks again.
	Local       string    `json:"local,omitempty"`
	Published   string    `json:"published,omitempty"`
	PublishedAt time.Time `json:"publishedAt,omitzero"`
	// Due says the pending job sends the family whatever its address: a forceAfter, a retry or Update now.
	Due bool `json:"due,omitempty"`
	// Result is the last outcome: published, unchanged, waiting or failed, at At, with Error, or Message for what it
	// left as it was or waits for.
	Result  string     `json:"result,omitempty"`
	Error   *msg.Error `json:"error,omitempty"`
	Message *msg.Error `json:"message,omitempty"`
	At      time.Time  `json:"at,omitzero"`
}

func (s *ddnsEntryState) family(name string) *ddnsFamilyState {
	if name == ddns.IPv4 {
		return &s.IPv4
	}
	return &s.IPv6
}

// ddnsCoordinator keeps the dynamic DNS entries' records current: it reads the uplinks' addresses and the prefixes,
// decides which entries are due, publishes their jobs for andaru-outbound, and records the results.
type ddnsCoordinator struct {
	mu       sync.Mutex
	path     string
	entries  func(context.Context) ([]config.DDNSEntry, error)
	links    func(context.Context) ([]host.LinkStatus, error)
	prefixes func() (generation.PrefixView, error)
	publish  func(topic string, payload []byte, durable bool) error
	secrets  *secretsFile // written before a pass publishes its first job; a save since the pass read its entries fails the job, which is retried
	now      func() time.Time
	log      *slog.Logger
	poke     chan struct{}
	state    ddnsState
	loaded   bool
	// forced are the entries Update now asked for; asked when it last did. told is each entry's notification as this
	// run last published it. readErr is the last read's error, logged once.
	forced  map[string]bool
	asked   map[string]time.Time
	told    map[string]ddnsTold
	readErr string
	// saved is the state as last written: an unchanged state is not written again.
	saved []byte
	// standby reports whether this node is a standby, which observes its entries but asks for no update.
	standby func() bool
}

// liveDDNS returns the saved head's dynamic DNS entries, their links named as the generation that is live runs them,
// by the saved version it was applied from (entries is config.Store.DDNS): as the head names them before the first
// apply, or when the live generation does not read, which is logged.
func liveDDNS(stateDir string, entries func(context.Context, config.Version) ([]config.DDNSEntry, error)) func(context.Context) ([]config.DDNSEntry, error) {
	return func(ctx context.Context) ([]config.DDNSEntry, error) {
		dir := generation.Dir(stateDir)
		p, err := generation.ReadPointers(dir)
		if err == nil && p.Live != nil {
			var g generation.Generation
			if g, err = generation.Read(dir, *p.Live); err == nil {
				return entries(ctx, config.Version(g.SavedVersion))
			}
		}
		if err != nil {
			slog.Warn("dynamic DNS names links as saved: the live generation does not read", "component", "ddns", "error", err)
		}
		return entries(ctx, "")
	}
}

func newDDNSCoordinator(stateDir string, events *bus.Bus, entries func(context.Context) ([]config.DDNSEntry, error)) *ddnsCoordinator {
	return &ddnsCoordinator{path: filepath.Join(stateDir, "ddns-state.json"), entries: entries, links: host.ReadLinks,
		prefixes: func() (generation.PrefixView, error) { return generation.ReadPrefixView(prefixesRoot) },
		publish:  events.Publish, now: time.Now, log: slog.Default().With("component", "ddns"), poke: make(chan struct{}, 1),
		forced: map[string]bool{}, asked: map[string]time.Time{}, told: map[string]ddnsTold{}}
}

// nudge asks for a schedule soon: an entry, an address or a result changed.
func (c *ddnsCoordinator) nudge() {
	select {
	case c.poke <- struct{}{}:
	default:
	}
}

// run schedules at start, at each nudge, and when the next entry is due.
func (c *ddnsCoordinator) run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.poke:
		case <-timer.C:
		}
		timer.Reset(c.schedule(ctx))
	}
}

func (c *ddnsCoordinator) load() {
	if c.loaded {
		return
	}
	c.loaded = true
	c.state = ddnsState{Entries: map[string]*ddnsEntryState{}}
	data, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		err = json.Unmarshal(data, &c.state)
	}
	if err != nil || c.state.Entries == nil {
		c.log.Warn("read the dynamic DNS state; it starts empty", "error", err)
		c.state = ddnsState{Entries: map[string]*ddnsEntryState{}}
		return
	}
	c.saved, _ = json.Marshal(c.state)
}

func (c *ddnsCoordinator) save() {
	data, err := json.Marshal(c.state)
	if err == nil && bytes.Equal(data, c.saved) {
		return
	}
	if err == nil {
		err = writeFileAtomic(c.path, append(data, '\n'), 0o600)
	}
	if err != nil {
		c.log.Warn("write the dynamic DNS state", "error", err)
		return
	}
	c.saved = data
}

// addresses are what the box reads now: each link's addresses by kernel name, and the delegated /64s by interface.
type ddnsAddresses struct {
	links     []host.LinkStatus
	linksErr  error
	delegated map[string]netip.Prefix
	prefixErr error
}

func (c *ddnsCoordinator) read(ctx context.Context) ddnsAddresses {
	var a ddnsAddresses
	a.links, a.linksErr = c.links(ctx)
	a.delegated = map[string]netip.Prefix{}
	view, err := c.prefixes()
	a.prefixErr = err
	if why := fmt.Sprint(a.linksErr, a.prefixErr); why != c.readErr {
		c.readErr = why
		if a.linksErr != nil || a.prefixErr != nil {
			c.log.Warn("dynamic DNS cannot read the addresses", "links", a.linksErr, "prefixes", a.prefixErr)
		}
	}
	for _, w := range view.WANs {
		for _, s := range w.Segments {
			if s.Prefix == nil {
				continue
			}
			if p, err := netip.ParsePrefix(*s.Prefix); err == nil && p.Bits() == 64 {
				a.delegated[s.Interface] = p
			}
		}
	}
	return a
}

// Why a family has no address, or no result.
const (
	ddnsWaitingInterfaceID msg.Key = "ddns.waiting.interfaceIDInvalid"
	ddnsWaitingLinks       msg.Key = "ddns.waiting.linksUnreadable"
	ddnsWaitingNoAddress   msg.Key = "ddns.waiting.noAddress"
	ddnsWaitingNoHardware  msg.Key = "ddns.waiting.noHardware"
	ddnsWaitingNoPrefix    msg.Key = "ddns.waiting.noPrefix"
	ddnsWaitingPrefixes    msg.Key = "ddns.waiting.prefixesUnreadable"
	ddnsWaitingSecret      msg.Key = "ddns.waiting.secretUnresolved"
	ddnsWaitingUplinkDown  msg.Key = "ddns.waiting.uplinkDown"
	ddnsOutboundSilent     msg.Key = "ddns.outboundSilent"
)

// link is the observed link a family's segment runs on, mapped as the renderer names it: an Ethernet link by its
// permanent MAC, any other by its kernel name. why is ddnsWaitingLinks when the links cannot be read,
// ddnsWaitingNoHardware for an Ethernet link whose NIC is missing, and ddnsWaitingUplinkDown for another link not up.
func (a ddnsAddresses) link(f config.DDNSFamily) (l host.LinkStatus, why *msg.Error) {
	if a.linksErr != nil {
		return host.LinkStatus{}, msg.New(ddnsWaitingLinks)
	}
	match := func(l host.LinkStatus) bool { return l.Name == f.LinkName && l.Name != "" }
	if f.LinkKind == render.LinkEthernet {
		match = func(l host.LinkStatus) bool {
			return l.Kind == "" && f.PermanentMAC != "" && strings.EqualFold(l.PermanentAddress, strings.TrimSpace(f.PermanentMAC))
		}
	}
	if i := slices.IndexFunc(a.links, match); i >= 0 {
		return a.links[i], nil
	}
	if f.LinkKind == render.LinkEthernet {
		return host.LinkStatus{}, msg.New(ddnsWaitingNoHardware)
	}
	return host.LinkStatus{}, msg.New(ddnsWaitingUplinkDown)
}

// own is an uplink's own address of family: IPv4's first global one. IPv6's is a stable one (global, valid, not
// temporary, deprecated, tentative nor DAD-failed), a DHCPv6 one first: keep while it is one and no DHCPv6 address
// outranks it, else the oldest of the best kind. A unique local one (fd00::/8) comes only when there is no global
// one, and only with ula. Ranking by lifetime would swap addresses at each RA. ip -j shows no age, but the kernel
// lists a scope's addresses newest first, so the oldest is the last listed.
//
// A DHCPv6 (IA_NA) address is a /128 without mngtmpaddr. systemd-networkd, which configures the uplinks, adds DHCPv6
// addresses as /128 with noprefixroute only (networkd-dhcp6.c, dhcp6_request_address) and SLAAC ones with the RA's
// prefix length, noprefixroute and mngtmpaddr (networkd-ndisc.c), in systemd 257 and 258. It sets no IFA_PROTO, so
// ip's "protocol" (kernel_ra for the kernel's own SLAAC) is absent on both and tells nothing.
func (a ddnsAddresses) own(f config.DDNSFamily, family, keep string, ula bool) (netip.Addr, *msg.Error) {
	l, why := a.link(f)
	if why != nil {
		return netip.Addr{}, why
	}
	pick := func(ula bool) netip.Addr {
		var dhcp, slaac, kept netip.Addr
		keptDHCP := false
		for _, s := range l.Addresses {
			addr, err := netip.ParseAddr(s.Address)
			if err != nil || s.Family != family || s.Scope != "global" {
				continue
			}
			if family == ddns.IPv4 {
				return addr
			}
			if s.Temporary || s.Deprecated || s.Tentative || s.DADFailed || s.ValidLifetime == 0 || !ddnsOfKind(addr, ula) {
				continue
			}
			isDHCP := s.PrefixLength == 128 && !s.ManageTempAddr
			if addr.String() == keep {
				kept, keptDHCP = addr, isDHCP
			}
			if isDHCP {
				dhcp = addr
			} else {
				slaac = addr
			}
		}
		switch {
		case kept.IsValid() && (keptDHCP || !dhcp.IsValid()):
			return kept
		case dhcp.IsValid():
			return dhcp
		}
		return slaac
	}
	if addr := pick(false); addr.IsValid() {
		return addr, nil
	}
	if addr := pick(true); ula && addr.IsValid() {
		return addr, nil
	}
	return netip.Addr{}, msg.New(ddnsWaitingNoAddress)
}

// ddnsOfKind reports whether addr is a unique local address in use (fd00::/8) when ula, else a global one: neither
// half of fc00::/7, whose fc00::/8 was never assigned.
func ddnsOfKind(addr netip.Addr, ula bool) bool {
	if ula {
		return ddns.ULA.Contains(addr)
	}
	return !addr.IsPrivate()
}

// ddnsPrivateZone reports whether an entry's zone may hold a unique local address it was not asked for: a DNS
// UPDATE server, or a Custom one on the site. A public provider waits for a global address instead, so a renumbering
// gap does not publish a ULA to the world.
func ddnsPrivateZone(e config.DDNSEntry) bool {
	var s ddns.CustomSettings
	return e.Provider == "rfc2136" || e.Provider == "custom" && json.Unmarshal(e.Settings, &s) == nil && s.AllowPrivateAddress
}

// host is a host source's address: its segment's /64, static or delegated, with the interface ID ORed in.
func (a ddnsAddresses) host(f config.DDNSFamily, ula bool) (netip.Addr, *msg.Error) {
	iid, err := netip.ParseAddr(f.InterfaceID)
	if err != nil {
		return netip.Addr{}, msg.New(ddnsWaitingInterfaceID)
	}
	first := func(in []netip.Prefix, ula bool) netip.Prefix {
		if i := slices.IndexFunc(in, func(p netip.Prefix) bool { return ddnsOfKind(p.Addr(), ula) }); i >= 0 {
			return in[i]
		}
		return netip.Prefix{}
	}
	// The static unique local /64 when the entry asks for it: it needs neither the link nor the prefixes view.
	prefix := first(f.Static64, true)
	if !f.ULA {
		prefixes := f.Static64
		if f.Delegated {
			if a.prefixErr != nil {
				return netip.Addr{}, msg.New(ddnsWaitingPrefixes)
			}
			l, why := a.link(f)
			if why != nil && why.Key != ddnsWaitingUplinkDown { // a link that is down has no prefix; others say why
				return netip.Addr{}, why
			}
			if p, has := a.delegated[l.Name]; why == nil && has {
				prefixes = append([]netip.Prefix{p}, prefixes...)
			}
		}
		// A global /64 first, else a unique local one where the zone takes it.
		if prefix = first(prefixes, false); !prefix.IsValid() && ula {
			prefix = first(prefixes, true)
		}
	}
	if !prefix.IsValid() {
		return netip.Addr{}, msg.New(ddnsWaitingNoPrefix)
	}
	p, h := prefix.Addr().As16(), iid.As16()
	copy(p[8:], h[8:])
	return netip.AddrFrom16(p), nil
}

// schedule publishes the jobs of the entries that are due and returns how long until the next is.
func (c *ddnsCoordinator) schedule(ctx context.Context) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.load()
	entries, err := c.entries(ctx)
	if err != nil {
		c.log.Warn("read the dynamic DNS entries", "error", err)
		return ddnsEvery
	}
	if len(entries) == 0 && len(c.state.Entries) == 0 {
		return ddnsEvery // an idle box reads no address and writes no state
	}
	now := c.now().UTC()
	addrs := c.read(ctx)
	next := ddnsEvery
	standby := c.standby != nil && c.standby()
	known := map[string]bool{}
	written := false
	for _, e := range entries {
		known[e.ID] = true
		st := c.state.Entries[e.ID]
		if st == nil || st.Hash != e.Hash {
			// A new or changed entry starts over: what it published was another name's, or another provider's.
			st = &ddnsEntryState{Hash: e.Hash}
			c.state.Entries[e.ID] = st
		}
		switch t, ok := c.told[e.ID]; {
		case !e.Enabled || st.Failures == 0 && !st.Held:
			// No notice stands for it: cleared once a run, and again until the bus takes the clear.
			c.tell(e, st, false, nil)
		case ok && !t.published:
			c.publishTold(e.ID, t) // what the bus refused last, a raise or a clear
		}
		if !e.Enabled {
			continue
		}
		c.observe(e, st, addrs)
		if wait := c.due(e, st, now); wait > 0 {
			next = min(next, wait)
			continue
		}
		if standby {
			continue // a role change nudges the coordinator
		}
		job, ok := c.job(e, st, now)
		if !ok {
			continue
		}
		if !written {
			written = true
			if err := c.secrets.write(ctx); err != nil {
				c.log.Error("dynamic DNS updates wait for their secrets", "error", err)
			}
		}
		payload, err := bus.NewEvent(ddns.JobType, "engine", job)
		if err == nil {
			err = c.publish(ddns.Topic(e.ID), payload, false) // not durable: a lost job is asked again once it expires
		}
		if err != nil {
			c.log.Warn("ask for a dynamic DNS update", "entry", e.ID, "name", e.Name, "error", err)
			continue
		}
		delete(c.forced, e.ID)
		st.Pending, st.PendingUntil = job.ID, job.Expires
		for _, f := range []struct {
			name string
			t    *ddns.Target
		}{{ddns.IPv4, job.IPv4}, {ddns.IPv6, job.IPv6}} {
			st.family(f.name).Due = f.t != nil && f.t.Due
			if f.t != nil && f.t.Check != "" {
				st.LastCheck = now
			}
		}
		next = min(next, ddnsJobFor)
	}
	for id := range c.state.Entries {
		if known[id] {
			continue
		}
		// Deleted: its records stay as they are. Its state goes once its notification is cleared.
		c.tell(config.DDNSEntry{ID: id}, &ddnsEntryState{}, false, nil)
		if t := c.told[id]; t.published {
			delete(c.state.Entries, id)
			delete(c.told, id)
		}
	}
	c.save()
	return max(next, time.Second)
}

// observe records each published family's current address, or why it has none. A check source's current address is
// the one its check last saw.
func (c *ddnsCoordinator) observe(e config.DDNSEntry, st *ddnsEntryState, a ddnsAddresses) {
	for _, f := range []struct {
		name string
		cfg  config.DDNSFamily
	}{{ddns.IPv4, e.IPv4}, {ddns.IPv6, e.IPv6}} {
		fs := st.family(f.name)
		if !f.cfg.Publish {
			*fs = ddnsFamilyState{}
			continue
		}
		var addr netip.Addr
		var why *msg.Error
		switch f.cfg.Source {
		case "interface":
			addr, why = a.own(f.cfg, f.name, fs.Published, ddnsPrivateZone(e))
		case "host":
			addr, why = a.host(f.cfg, ddnsPrivateZone(e))
		case "check":
			local, w := a.own(f.cfg, f.name, fs.Local, false) // a check service is on the Internet, which no ULA reaches
			waited := fs.Waiting != nil
			fs.Waiting = w
			if w != nil {
				fs.Current = "" // what the check saw last is not the address now
			}
			if w == nil && (waited || fs.Local != local.String()) {
				st.LastCheck = time.Time{} // the uplink's address changed, or came back: the check asks again now
			}
			if w == nil {
				fs.Local = local.String()
			}
			continue
		}
		fs.Waiting = why
		if why == nil {
			fs.Current = addr.String()
		} else {
			fs.Current = ""
		}
	}
}

// due returns 0 when an entry is to be sent now, or how long until it may be.
func (c *ddnsCoordinator) due(e config.DDNSEntry, st *ddnsEntryState, now time.Time) time.Duration {
	if len(e.Unresolved) > 0 {
		return ddnsEvery
	}
	if st.Pending != "" {
		if now.Before(st.PendingUntil) {
			return st.PendingUntil.Sub(now)
		}
		// No answer in time: andaru-outbound is down or the job was lost. It counts as a failure, and what the job
		// sent whatever its address is sent again.
		reason := msg.New(ddnsOutboundSilent)
		st.Pending, st.LastCheck = "", time.Time{} // a check the lost job carried asks again with the retry
		for _, fs := range []*ddnsFamilyState{&st.IPv4, &st.IPv6} {
			if fs.Due {
				fs.Result, fs.Error, fs.At, fs.Due = "failed", reason, now, false
			}
		}
		c.failed(e, st, now, reason, false)
	}
	force := c.forced[e.ID]
	switch {
	case force:
		return 0
	case st.Held:
		return ddnsEvery
	case now.Before(st.NextTry):
		return st.NextTry.Sub(now)
	}
	return 0
}

// entryJob is the part of e's jobs that says where they go: its provider, hostname and settings, and the names of
// its secrets.
func entryJob(e config.DDNSEntry) ddns.Job {
	return ddns.Job{Entry: e.ID, Hostname: e.Hostname, Provider: e.Provider, Settings: e.Settings, SecretNames: e.Secrets}
}

// job is an entry's job, when any of its families is due: a changed address, a forceAfter passed, a check whose time
// came, a failure to retry, or Update now.
func (c *ddnsCoordinator) job(e config.DDNSEntry, st *ddnsEntryState, now time.Time) (ddns.Job, bool) {
	force := c.forced[e.ID]
	job := entryJob(e)
	job.ID, job.Expires = uuid.NewString(), now.Add(ddnsJobFor)
	send := false
	for _, f := range []struct {
		name string
		cfg  config.DDNSFamily
	}{{ddns.IPv4, e.IPv4}, {ddns.IPv6, e.IPv6}} {
		fs := st.family(f.name)
		if !f.cfg.Publish || fs.Waiting != nil {
			continue
		}
		stale := e.ForceAfterDays > 0 && !fs.PublishedAt.IsZero() && now.Sub(fs.PublishedAt) >= time.Duration(e.ForceAfterDays)*24*time.Hour
		t := &ddns.Target{Last: fs.Published, Due: force || stale || st.Failures > 0 && fs.Result == "failed"}
		if f.cfg.Source == "check" {
			t.Check, t.Local = ddns.CheckService(f.name, f.cfg.Service), fs.Local
			if !t.Due && now.Sub(st.LastCheck) < ddnsCheckEvery {
				t = &ddns.Target{Address: fs.Current} // between checks the last seen address stands, not sent
				if fs.Current == "" {
					continue
				}
			}
		} else {
			t.Address = fs.Current
			t.Due = t.Due || fs.Current != fs.Published
			if f.cfg.Source == "interface" {
				t.Local = fs.Current
			}
		}
		send = send || t.Due || t.Check != ""
		if f.name == ddns.IPv4 {
			job.IPv4 = t
		} else {
			job.IPv6 = t
		}
	}
	return job, send
}

// handle takes one result from andaru-outbound. One for a job the entry no longer waits for is dropped, as is one
// that cannot be decoded or matched to its entry, or arrives when the saved entries cannot be read; the entry's job
// then expires and is asked again, counted as a failure.
func (c *ddnsCoordinator) handle(topic string, payload []byte) {
	if err := c.take(topic, payload); err != nil {
		c.log.Warn("dynamic DNS result dropped", "entry", strings.TrimPrefix(topic, "ddns-result/"), "error", err)
	}
}

func (c *ddnsCoordinator) take(topic string, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.load()
	id := strings.TrimPrefix(topic, "ddns-result/")
	var r ddns.Result
	if e := (bus.Event{Data: &r}); json.Unmarshal(payload, &e) != nil || e.Type != ddns.ResultType {
		c.log.Warn("dynamic DNS result dropped: not a result", "entry", id)
		return nil
	}
	st := c.state.Entries[id]
	if st == nil || st.Pending == "" || st.Pending != r.Request {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	entries, err := c.entries(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(entries, func(e config.DDNSEntry) bool { return e.ID == id })
	if i < 0 {
		return nil
	}
	e := entries[i]
	now := c.now().UTC()
	st.Pending = ""
	var failure *msg.Error
	stop, waiting, sent := false, false, false
	for _, o := range []struct {
		name string
		o    *ddns.Outcome
	}{{ddns.IPv4, r.IPv4}, {ddns.IPv6, r.IPv6}} {
		if o.o == nil {
			continue
		}
		fs := st.family(o.name)
		fs.At, fs.Error, fs.Message = now, nil, o.o.Message
		switch {
		case o.o.Waiting != nil:
			// Nothing was sent: the record stays as it is until the address the request needs is known.
			fs.Result, fs.Message, waiting = "waiting", o.o.Waiting, true
		case o.o.OK:
			sent = true
			fs.Published = o.o.Address
			if fs.Waiting == nil {
				fs.Current = o.o.Address // a check answered late: its uplink has no address now
			}
			fs.Result = "published"
			if o.o.Unchanged {
				fs.Result = "unchanged"
			}
			// A check that saw the published address sent nothing; any other OK outcome is the provider's.
			if !o.o.Unchanged || fs.Due || fs.PublishedAt.IsZero() {
				fs.PublishedAt = now
			}
		default:
			sent = true
			fs.Result, fs.Error = "failed", o.o.Error
			failure, stop = cmp.Or(failure, o.o.Error), stop || o.o.Stop
			if o.o.Address != "" && fs.Waiting == nil {
				fs.Current = o.o.Address
			}
		}
	}
	st.IPv4.Due, st.IPv6.Due = false, false
	switch {
	case failure != nil:
		c.failed(e, st, now, failure, stop)
	case !sent:
		// Every family waits: nothing reached the provider, so failures and the notice stay as they are.
	default:
		st.Failures, st.NextTry, st.Held = 0, time.Time{}, false
		c.log.Info("dynamic DNS updated", "entry", e.ID, "name", e.Name)
		c.tell(e, st, false, nil)
	}
	if waiting && failure == nil {
		// Asked again in a minute, not at once, and a check with it: what it saw is not published yet.
		st.NextTry, st.LastCheck = now.Add(ddnsEvery), time.Time{}
	}
	c.save()
	c.nudge()
	return nil
}

// failed counts a failure: the next try backs off, a stop answer holds the entry, and the notification is raised from
// the third failure in a row, or at once for a stop answer.
func (c *ddnsCoordinator) failed(e config.DDNSEntry, st *ddnsEntryState, now time.Time, reason *msg.Error, stop bool) {
	st.Failures++
	st.NextTry = now.Add(ddnsBackoff(st.Failures))
	st.Held = st.Held || stop
	c.log.Warn("dynamic DNS not updated", "entry", e.ID, "name", e.Name, "failures", st.Failures, "held", st.Held, "reason", reason.Error())
	if st.Failures >= ddnsFailures || st.Held {
		c.tell(e, st, true, reason)
	}
}

// ddnsTold is an entry's notification as last told: its reason, "" once cleared, what was raised, and whether the bus
// took it.
type ddnsTold struct {
	reason    string
	raised    notify.Raise
	published bool
}

// tell raises or clears an entry's notification. A clear this run already published is not published again. A raise
// for the reason already raised publishes the same notice again: the notifications layer leaves it as it is, or
// brings it back once dismissed, while its detail, which may differ at each try (a timeout names its port), would be a
// new notice every channel sends.
func (c *ddnsCoordinator) tell(e config.DDNSEntry, st *ddnsEntryState, raise bool, reason *msg.Error) {
	why := ""
	if raise {
		params := maps.Clone(reason.Params)
		delete(params, "detail")
		why = fmt.Sprintf("%t/%s/%v", st.Held, reason.Key, params)
	}
	was, ok := c.told[e.ID]
	if ok && was.published && was.reason == why && !raise {
		return
	}
	r := notify.Raise{Key: "ddns/" + e.ID}
	switch {
	case ok && was.reason == why:
		r = was.raised
	case raise:
		r.Severity, r.Link, r.Requires = notify.Warning, ddnsPage, string(authz.ConfigurationRead)
		r.Subject = notify.Clip(msg.New(noticeDDNSSubject).With(map[string]any{"name": cmp.Or(e.Hostname, e.Name, e.ID)}))
		// No count: a changed detail is a new notice, which every channel would send again at each failure.
		r.Detail = notify.Clip(msg.New(noticeDDNSFailing).With(map[string]any{"reason": reason}))
		if st.Held {
			r.Detail = notify.Clip(msg.New(noticeDDNSHeld).With(map[string]any{"reason": reason}))
		}
	}
	c.publishTold(e.ID, ddnsTold{reason: why, raised: r})
}

// publishTold publishes an entry's notice, and records it with whether the bus took it.
func (c *ddnsCoordinator) publishTold(id string, t ddnsTold) {
	topic, payload, err := notify.Event(ddnsSource, t.raised)
	if err == nil {
		err = c.publish(topic, payload, true)
	}
	if err != nil {
		c.log.Warn("dynamic DNS notification not published", "entry", id, "error", err)
	}
	t.published = err == nil
	c.told[id] = t
}

// errDDNSStandby refuses Update now on a standby, which asks for no update.
var errDDNSStandby = errors.New("this node is a standby")

// updateNow asks for an entry's update now; ok is false when id is no enabled entry. One entry is asked for at most
// once in ddnsNowEvery: wait is how long until it may be asked again when it was refused. It clears a stop answer's
// hold: the operator asked. A standby refuses it with errDDNSStandby.
func (c *ddnsCoordinator) updateNow(ctx context.Context, id string) (ok bool, wait time.Duration, err error) {
	entries, err := c.entries(ctx)
	if err != nil {
		return false, 0, err
	}
	i := slices.IndexFunc(entries, func(e config.DDNSEntry) bool { return e.ID == id && e.Enabled })
	if i < 0 {
		return false, 0, nil
	}
	if c.standby != nil && c.standby() {
		return true, 0, errDDNSStandby
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.load()
	now := c.now()
	if last, ok := c.asked[id]; ok && now.Sub(last) < ddnsNowEvery {
		// At least a second, so a refusal never rounds to no wait.
		return true, max(ddnsNowEvery-now.Sub(last), time.Second), nil
	}
	c.asked[id] = now
	c.forced[id] = true
	if st := c.state.Entries[id]; st != nil {
		if st.Held {
			c.tell(entries[i], st, false, nil) // its notice says it waits for a change; it is tried again now
		}
		st.Held, st.NextTry = false, time.Time{}
	}
	c.nudge()
	return true, 0, nil
}

// ddnsStatus is GET /api/v1/status/ddns's answer.
type ddnsStatus struct {
	Entries []ddnsEntryStatus `json:"entries"`
}

type ddnsEntryStatus struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Hostname string            `json:"hostname"`
	Provider string            `json:"provider"`
	Enabled  bool              `json:"enabled"`
	Updating bool              `json:"updating"`
	Held     bool              `json:"held"`
	Failures int               `json:"failures"`
	NextTry  *time.Time        `json:"nextTry"`
	IPv4     *ddnsFamilyStatus `json:"ipv4"`
	IPv6     *ddnsFamilyStatus `json:"ipv6"`
}

type ddnsFamilyStatus struct {
	Source      string     `json:"source"`
	Current     string     `json:"current,omitempty"`
	Waiting     *msg.Error `json:"waiting,omitempty"`
	Published   string     `json:"published,omitempty"`
	PublishedAt *time.Time `json:"publishedAt,omitempty"`
	Result      string     `json:"result,omitempty"`
	Error       *msg.Error `json:"error,omitempty"`
	Message     *msg.Error `json:"message,omitempty"`
	At          *time.Time `json:"at,omitempty"`
}

// status reports each saved entry's state. Its errors are the providers' answers, with the job's secrets redacted.
func (c *ddnsCoordinator) status(ctx context.Context) (ddnsStatus, error) {
	entries, err := c.entries(ctx)
	if err != nil {
		return ddnsStatus{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.load()
	out := ddnsStatus{Entries: []ddnsEntryStatus{}}
	for _, e := range entries {
		st := c.state.Entries[e.ID]
		if st == nil || st.Hash != e.Hash {
			st = &ddnsEntryState{}
		}
		s := ddnsEntryStatus{ID: e.ID, Name: e.Name, Hostname: e.Hostname, Provider: e.Provider, Enabled: e.Enabled,
			Updating: st.Pending != "", Held: st.Held, Failures: st.Failures}
		if !st.Held {
			s.NextTry = when(st.NextTry) // a held entry is not tried again until it changes, or Update now
		}
		for _, f := range []struct {
			cfg config.DDNSFamily
			st  ddnsFamilyState
			out **ddnsFamilyStatus
		}{{e.IPv4, st.IPv4, &s.IPv4}, {e.IPv6, st.IPv6, &s.IPv6}} {
			if !f.cfg.Publish {
				continue
			}
			*f.out = &ddnsFamilyStatus{Source: f.cfg.Source, Current: f.st.Current, Waiting: f.st.Waiting, Published: f.st.Published,
				PublishedAt: when(f.st.PublishedAt), Result: f.st.Result, Error: f.st.Error, Message: f.st.Message, At: when(f.st.At)}
			if len(e.Unresolved) > 0 {
				(*f.out).Waiting = msg.New(ddnsWaitingSecret)
			}
		}
		out.Entries = append(out.Entries, s)
	}
	return out, nil
}
