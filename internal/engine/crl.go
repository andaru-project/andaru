package engine

import (
	"context"
	"log/slog"
	"time"

	"github.com/andaru-project/andaru/internal/config"
)

const (
	crlCheckEvery  = 24 * time.Hour
	crlRenewBefore = 60 * 24 * time.Hour // of pki.CRLValidity's 180 days: two months of daily retries before one lapses
)

// crlStore is what the renewer reads and saves of the configuration.
type crlStore interface {
	CRLsDue(ctx context.Context, due time.Time) ([]string, error)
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
}

func newCRLRenewer(store crlStore) *crlRenewer {
	return &crlRenewer{store: store, now: time.Now, wake: make(chan struct{}, 1)}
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

func (c *crlRenewer) check(ctx context.Context) {
	if c.standby != nil && c.standby() {
		return
	}
	now := c.now()
	due, err := c.store.CRLsDue(ctx, now.Add(crlRenewBefore))
	if err != nil {
		slog.Warn("crl: read the CAs", "error", err)
		return
	}
	for _, id := range due {
		if _, err := c.store.RenewCRL(ctx, id, now); err != nil {
			slog.Warn("crl: not issued; retrying tomorrow", "ca", id, "error", err)
		}
	}
}
