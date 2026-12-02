package outbound

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/aliasfeed"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/msg"
)

// Why an alias's list was not fetched, or a name not resolved.
const (
	aliasFetchFailed     msg.Key = "aliases.fetchFailed"
	aliasHTTPStatus      msg.Key = "aliases.httpStatus"
	aliasLineInvalid     msg.Key = "aliases.lineInvalid"
	aliasListTooLarge    msg.Key = "aliases.listTooLarge"
	aliasLocationInvalid msg.Key = "aliases.locationInvalid"
	aliasLookupFailed    msg.Key = "aliases.lookupFailed"
	aliasNoAddresses     msg.Key = "aliases.noAddresses"
	// aliasNoNameResolved is a host-name alias none of whose names resolved; each name says why.
	aliasNoNameResolved    msg.Key = "aliases.noNameResolved"
	aliasNotList           msg.Key = "aliases.notList"
	aliasRedirectDowngrade msg.Key = "aliases.redirectDowngrade"
	aliasRedirectScheme    msg.Key = "aliases.redirectScheme"
	aliasResultTooLarge    msg.Key = "aliases.resultTooLarge"
	aliasTooManyRedirects  msg.Key = "aliases.tooManyRedirects"
	aliasURLInvalid        msg.Key = "aliases.urlInvalid"
)

const (
	// maxFetches is how many alias requests are fetched or resolved at once.
	maxFetches   = 8
	maxRedirects = 5
	maxList      = 1 << 20
	lookupFor    = 10 * time.Second
)

// aliasClient is the client alias lists are fetched with, over rt (nil is the default transport): certificates
// verified, at most five redirects, and none downwards.
func aliasClient(rt http.RoundTripper) *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: rt,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			from, to := via[len(via)-1].URL.Scheme, req.URL.Scheme
			switch {
			case len(via) > maxRedirects:
				return msg.New(aliasTooManyRedirects).With(map[string]any{"count": maxRedirects})
			case to != "http" && to != "https":
				return msg.New(aliasRedirectScheme).With(map[string]any{"scheme": cut(to, 32)})
			case from == "https" && to != "https":
				return msg.New(aliasRedirectDowngrade)
			}
			return nil
		}}
}

// goResolver is Go's own resolver, never the C library's. It takes a name that is an address as that address; the
// engine's validation keeps addresses out of the names.
var goResolver = &net.Resolver{PreferGo: true}

// lookupGo resolves a name's A and AAAA records with goResolver.
func lookupGo(ctx context.Context, name string) ([]netip.Addr, error) {
	return goResolver.LookupNetIP(ctx, "ip", name)
}

// fetchList fetches and parses the list at rawURL. Its error holds no URL: a query string may hold a token.
func fetchList(ctx context.Context, client *http.Client, rawURL string) ([]string, *msg.Error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, msg.New(aliasURLInvalid)
	}
	req.Header.Set("User-Agent", User)
	resp, err := client.Do(req)
	if err != nil {
		var refused *msg.Error
		switch {
		case errors.As(err, &refused): // a redirect aliasClient refused
			return nil, refused
		case strings.Contains(err.Error(), "failed to parse Location header"):
			return nil, msg.New(aliasLocationInvalid) // net/http's error quotes it
		}
		return nil, msg.Wrap(aliasFetchFailed, redact(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, msg.New(aliasHTTPStatus).With(map[string]any{"status": resp.StatusCode})
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxList+1))
	if err != nil {
		return nil, msg.Wrap(aliasFetchFailed, redact(err))
	}
	if len(body) > maxList {
		return nil, msg.New(aliasListTooLarge)
	}
	return parseList(body)
}

// parseList reads one address or network per line, after a leading UTF-8 BOM. Blank lines, lines starting with #
// or ;, and a comment after whitespace and # are ignored; any other line that does not parse fails the whole list.
// The limit counts each entry once, in the form the sets take.
func parseList(body []byte) ([]string, *msg.Error) {
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	// An HTML page (a login or error page served with 200) starts with a tag; no list line does.
	if t := bytes.TrimSpace(body); len(t) > 0 && t[0] == '<' {
		return nil, msg.New(aliasNotList)
	}
	seen := map[string]struct{}{}
	n := 0
	for line := range strings.Lines(string(body)) {
		n++
		if i := strings.IndexByte(line, '#'); i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		m, err := aliasfeed.Members([]string{line})
		if err != nil {
			return nil, msg.New(aliasLineInvalid).With(map[string]any{"line": n, "text": cut(line, 64)})
		}
		seen[m[0]] = struct{}{}
	}
	members, err := aliasfeed.Members(slices.Collect(maps.Keys(seen)))
	if err != nil {
		return nil, err.(*msg.Error)
	}
	return members, nil
}

// resolve looks up each name at once, each within lookupFor. A name with no addresses failed.
func resolve(ctx context.Context, lookup func(context.Context, string) ([]netip.Addr, error), names []string) map[string]aliasfeed.NameResult {
	out := make(map[string]aliasfeed.NameResult, len(names))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, name := range names {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, lookupFor)
			defer cancel()
			addrs, err := lookup(ctx, name)
			var r aliasfeed.NameResult
			var dns *net.DNSError
			switch {
			case errors.As(err, &dns):
				// "no such host", without the server's address
				r.Error = msg.New(aliasLookupFailed).With(map[string]any{"detail": dns.Err})
			case err != nil:
				r.Error = msg.Wrap(aliasLookupFailed, err)
			}
			for _, a := range addrs {
				if r.Error == nil && a.Zone() == "" { // a zoned address (fe80::1%eth0 in /etc/hosts) fits no set
					r.Addresses = append(r.Addresses, a.Unmap().String())
				}
			}
			if r.Error == nil && len(r.Addresses) == 0 {
				r.Error = msg.New(aliasNoAddresses)
			}
			mu.Lock()
			out[name] = r
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

// feeds collapses the requests for one source that arrive while it waits for a fetch slot: the fetch answers the
// newest only, which the engine takes as the answer to every older one, so one fetch counts once. A request that
// arrives once the fetch has started gets a fetch of its own: it is answered with data fetched after it was asked.
type feeds struct {
	mu       sync.Mutex
	inFlight map[string]*feed // by alias and hash
}

type feed struct {
	newest    string // the request ID the result carries: the one published last
	newestSeq int64
	seqs      []int64 // the bus events it answers
}

// handleAlias answers one request and returns the events it settles: none when another fetch of the same source
// answers it or the session ended first, or several. An error is a result not published on a session that ended.
func (s *Service) handleAlias(ctx context.Context, c *bus.Client, slots chan struct{}, m bus.Message) ([]int64, error) {
	alias := strings.TrimPrefix(m.Topic, "alias-fetch/")
	var req aliasfeed.Request
	e := bus.Event{Data: &req}
	err := json.Unmarshal(m.Payload, &e)
	switch {
	case err != nil:
	case !strings.HasPrefix(m.Topic, "alias-fetch/") || strings.Contains(alias, "/") ||
		len(aliasfeed.ResultTopic(alias)) > bus.MaxTopic: // the bus would refuse its results, every time
		err = fmt.Errorf("alias %q", cut(alias, 100))
	case e.Type != aliasfeed.RequestType || req.ID == "" || req.Hash == "":
		err = fmt.Errorf("type %q, request %q, hash %q", e.Type, req.ID, req.Hash)
	case req.Kind == "url" && req.URL == "", req.Kind == "hostnames" && len(req.Names) == 0:
		err = errors.New("nothing to fetch")
	case req.Kind != "url" && req.Kind != "hostnames":
		err = fmt.Errorf("kind %q", req.Kind)
	}
	if err != nil {
		s.Log.Error("alias request unreadable; skipped", "topic", m.Topic, "seq", m.Seq, "error", err)
		return []int64{m.Seq}, nil
	}
	key := alias + "\x00" + req.Hash
	s.feeds.mu.Lock()
	if f := s.feeds.inFlight[key]; f != nil {
		if m.Seq > f.newestSeq { // the requests are handled concurrently, so not in the bus's order
			f.newest, f.newestSeq = req.ID, m.Seq
		}
		f.seqs = append(f.seqs, m.Seq)
		s.feeds.mu.Unlock()
		return nil, nil
	}
	f := &feed{newest: req.ID, newestSeq: m.Seq, seqs: []int64{m.Seq}}
	s.feeds.inFlight[key] = f
	s.feeds.mu.Unlock()
	// Out of the map once the fetch starts: a request that comes after is fetched anew, not answered by this fetch.
	leave := func() {
		s.feeds.mu.Lock()
		defer s.feeds.mu.Unlock()
		if s.feeds.inFlight[key] == f {
			delete(s.feeds.inFlight, key)
		}
	}
	defer leave()
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return nil, nil
	}
	leave()
	r, entries := s.fetch(ctx, alias, req)
	r.Request = f.newest // f no longer changes
	payload, err := bus.NewEvent(aliasfeed.ResultType, User, r)
	if err == nil && len(payload) > bus.MaxPayload {
		// The bus would refuse it, or end the connection over a frame too long: the engine is told it failed instead.
		r = aliasfeed.Result{Request: r.Request, Hash: r.Hash, Error: msg.New(aliasResultTooLarge).With(map[string]any{"size": bus.MaxPayload >> 10})}
		payload, err = bus.NewEvent(aliasfeed.ResultType, User, r)
	}
	if err == nil {
		err = c.Publish(ctx, aliasfeed.ResultTopic(alias), payload, true)
	}
	if refused := (*bus.RefusedError)(nil); errors.As(err, &refused) {
		// The bus would refuse it again: the requests are acked, and the session, with the notifications it sends,
		// goes on. The engine asks again at its next refresh.
		s.Log.Error("alias result refused by the bus; the request is dropped", "alias", alias, "error", err)
		return f.seqs, nil
	}
	if err != nil {
		// The session ended. Unacked, the requests come again, but only to a new session: this one's acks would wait
		// for them.
		return nil, fmt.Errorf("publish the result for alias %s: %w", alias, err)
	}
	switch {
	case r.OK:
		s.Log.Info("alias list fetched", "alias", alias, "entries", entries)
	case req.Kind == "url":
		s.Log.Warn("alias list not fetched", "alias", alias, "reason", r.Error)
	default: // each name's reason is logged already
		s.Log.Warn("alias names not resolved", "alias", alias)
	}
	return f.seqs, nil
}

// fetch fetches a URL alias's list or resolves a host-name alias's names, and counts the entries it got.
func (s *Service) fetch(ctx context.Context, alias string, req aliasfeed.Request) (aliasfeed.Result, int) {
	r := aliasfeed.Result{Hash: req.Hash, FetchedAt: time.Now().UTC()}
	if req.Kind == "url" {
		r.Members, r.Error = fetchList(ctx, s.AliasHTTP, req.URL)
		r.OK = r.Error == nil
		return r, len(r.Members)
	}
	// The engine decides from each name's outcome; OK and Error say the same for the log and for a reader. Each
	// name's reason is its own.
	r.Names = resolve(ctx, s.Lookup, req.Names)
	failed := 0
	var all []string
	for _, name := range req.Names {
		if n := r.Names[name]; n.Error != nil {
			failed++
			s.Log.Warn("alias name not resolved", "alias", alias, "name", name, "reason", n.Error)
		} else {
			all = append(all, n.Addresses...)
		}
	}
	r.OK = failed < len(req.Names)
	if !r.OK {
		r.Error = msg.New(aliasNoNameResolved)
	}
	members, _ := aliasfeed.Members(all)
	return r, len(members)
}
