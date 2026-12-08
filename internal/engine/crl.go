package engine

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
)

const (
	crlCheckEvery   = 24 * time.Hour
	crlRenewBefore  = 60 * 24 * time.Hour // of pki.CRLValidity's 180 days: two months of daily retries before one lapses
	crlNoticeSource = "crl"
)

// crlStore is what the renewer reads and saves of the configuration.
type crlStore interface {
	CRLsDue(ctx context.Context, due time.Time) ([]config.CRLDue, error)
	RenewCRL(ctx context.Context, id string, at time.Time) (config.SaveResult, error)
}

// crlRenewer issues the CRL of each CA that can sign and has none, and issues it again before its nextUpdate: an
// OpenVPN server refuses every client once the CRL it checks against has lapsed. It checks at startup, after each save
// (a CA created) and daily; the save it makes reaches the live services through cert-sync.
type crlRenewer struct {
	store crlStore
	now   func() time.Time
	// standby reports whether this node is a standby, which takes its settings from the active node.
	standby func() bool
	wake    chan struct{}
	// notice raises or clears one of the source's notifications; raised are the CAs it raised one for.
	notice func(notify.Raise) error
	raised map[string]bool
}

func newCRLRenewer(store crlStore, events *bus.Bus) *crlRenewer {
	c := &crlRenewer{store: store, now: time.Now, wake: make(chan struct{}, 1), raised: map[string]bool{}}
	if events != nil {
		c.notice = func(r notify.Raise) error { return notify.Publish(events, crlNoticeSource, r) }
	}
	return c
}

// begin takes the notifications raised before this start as the renewer's own, so a renewal or a standby clears them.
func (c *crlRenewer) begin(active []notify.Notification) {
	for _, a := range active {
		if id, ok := strings.CutPrefix(a.Key, "crl/"); ok && a.Source == crlNoticeSource {
			c.raised[id] = true
		}
	}
}

func (c *crlRenewer) nudge() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *crlRenewer) run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-c.wake:
		}
		c.check(ctx)
		timer.Reset(crlCheckEvery)
	}
}

// check renews the due CRLs and clears the notifications of those no longer failing; a standby, which renews none,
// clears them all.
func (c *crlRenewer) check(ctx context.Context) {
	failing := map[string]bool{}
	if c.standby == nil || !c.standby() {
		var ok bool
		if failing, ok = c.renew(ctx); !ok {
			return
		}
	}
	for id := range c.raised {
		if !failing[id] {
			c.publish(id, notify.Raise{Key: "crl/" + id})
		}
	}
}

// renew issues the due CRLs again, raising a notification for each it cannot renew before it lapses; failing are
// those CAs. False when the CAs could not be read.
func (c *crlRenewer) renew(ctx context.Context) (failing map[string]bool, ok bool) {
	now := c.now()
	due, err := c.store.CRLsDue(ctx, now.Add(crlRenewBefore))
	if err != nil {
		slog.Warn("crl: read the CAs", "error", err)
		return nil, false
	}
	failing = map[string]bool{}
	for _, ca := range due {
		_, err := c.store.RenewCRL(ctx, ca.ID, now)
		if err == nil {
			continue
		}
		slog.Warn("crl: not issued; retrying tomorrow", "ca", ca.ID, "error", err)
		if ca.NextUpdate.IsZero() {
			continue // no CRL to lapse
		}
		failing[ca.ID] = true
		severity := notify.Warning
		if !now.Before(ca.NextUpdate) {
			severity = notify.Critical
		}
		c.publish(ca.ID, notify.Raise{Key: "crl/" + ca.ID, Severity: severity, Link: "/system/certificates", Requires: string(authz.CertificatesRead),
			Subject: notify.Clip(msg.New(noticeCRLSubject).With(map[string]any{"name": ca.Name})),
			Detail:  notify.Clip(msg.New(noticeCRLDetail).With(map[string]any{"date": ca.NextUpdate.UTC().Format(time.DateOnly)}))})
	}
	return failing, true
}

// publish raises or clears CA id's notification, and records which are raised.
func (c *crlRenewer) publish(id string, r notify.Raise) {
	if c.notice == nil {
		return
	}
	if err := c.notice(r); err != nil {
		slog.Warn("crl: raise or clear notification", "ca", id, "error", err)
		return
	}
	if r.Severity == "" {
		delete(c.raised, id)
	} else {
		c.raised[id] = true
	}
}
