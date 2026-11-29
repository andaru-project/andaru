package outbound

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/ddns"
	"github.com/andaru-project/andaru/internal/dnsapi"
)

// maxUpdates is how many dynamic DNS jobs run at once.
const maxUpdates = 4

// ddnsClient is a dynamic DNS request's client: over family's TCP (tcp4, tcp6, or either for ""), from local when it
// is an address, and, unless private, to public addresses only. It verifies TLS and follows no redirect, which would
// send the credentials elsewhere.
//
// shortcut: binding the uplink's address sends the request out of that uplink only where routing follows the source;
// on a box with several uplinks and no source routing, a check may leave through another one. Upgrade to
// SO_BINDTODEVICE if andaru-outbound ever gains CAP_NET_RAW.
func ddnsClient(family, local string, private bool) *http.Client {
	network := map[string]string{ddns.IPv4: "tcp4", ddns.IPv6: "tcp6"}[family]
	d := &net.Dialer{Timeout: 10 * time.Second}
	if !private {
		d.Control = dnsapi.PublicOnly
	}
	if a, err := netip.ParseAddr(local); err == nil && family != "" {
		d.LocalAddr = &net.TCPAddr{IP: a.AsSlice()}
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil // a proxy would dial for us, past the check
	t.DialContext = func(ctx context.Context, nw, addr string) (net.Conn, error) {
		if network != "" {
			nw = network
		}
		return d.DialContext(ctx, nw, addr)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not followed")
	}}
}

// handleDDNS runs one job and publishes its result, durable. It reports whether the job's event may be acked: not
// when the session ended first, so the bus delivers it again. An error is a result not published on a session that
// ended.
func (s *Service) handleDDNS(ctx context.Context, c *bus.Client, slots chan struct{}, m bus.Message) (bool, error) {
	entry := strings.TrimPrefix(m.Topic, "ddns-update/")
	var job ddns.Job
	e := bus.Event{Data: &job}
	err := json.Unmarshal(m.Payload, &e)
	switch {
	case err != nil:
	case !strings.HasPrefix(m.Topic, "ddns-update/") || strings.Contains(entry, "/") || job.Entry != entry:
		err = fmt.Errorf("entry %q", cut(entry, 100))
	case e.Type != ddns.JobType || job.ID == "":
		err = fmt.Errorf("type %q, job %q", e.Type, job.ID)
	}
	if err != nil {
		s.Log.Error("dynamic DNS job unreadable; skipped", "topic", m.Topic, "seq", m.Seq, "error", err) // never the payload: it holds credentials
		return true, nil
	}
	if !time.Now().Before(job.Expires) {
		s.Log.Info("dynamic DNS job expired; skipped", "entry", entry, "job", job.ID)
		return true, nil
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return false, nil
	}
	jobCtx, cancel := context.WithDeadline(ctx, job.Expires)
	defer cancel()
	n := s.DDNS
	if n == nil {
		n = &ddns.Net{HTTP: ddnsClient}
	}
	r := ddns.Run(jobCtx, n, job)
	if ctx.Err() != nil {
		return false, nil
	}
	for _, o := range []struct {
		family string
		o      *ddns.Outcome
	}{{ddns.IPv4, r.IPv4}, {ddns.IPv6, r.IPv6}} {
		switch {
		case o.o == nil:
		case o.o.OK:
			s.Log.Info("dynamic DNS updated", "entry", entry, "family", o.family, "address", o.o.Address, "unchanged", o.o.Unchanged)
		default:
			s.Log.Warn("dynamic DNS not updated", "entry", entry, "family", o.family, "error", o.o.Error, "stop", o.o.Stop)
		}
	}
	payload, err := bus.NewEvent(ddns.ResultType, User, r)
	if err == nil {
		err = c.Publish(ctx, ddns.ResultTopic(entry), payload, true)
	}
	if refused := (*bus.RefusedError)(nil); errors.As(err, &refused) {
		// The bus would refuse it again; the engine asks again once the job expires.
		s.Log.Error("dynamic DNS result refused by the bus; the job is dropped", "entry", entry, "error", err)
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("publish the result for dynamic DNS entry %s: %w", entry, err)
	}
	return true, nil
}
