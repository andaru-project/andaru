package generation

import (
	"context"
	"fmt"
)

// The journald drop-ins set how long logs are kept and, for the firewall log's and the DNS log's journals, how large
// they grow; without them the image's drop-ins of the same names apply.
const (
	journaldDropIn         = "/run/systemd/journald.conf.d/50-andaru.conf"
	journaldFirewallDropIn = "/run/systemd/journald@firewall.conf.d/50-andaru.conf"
	journaldDNSDropIn      = "/run/systemd/journald@dns.conf.d/50-andaru.conf"
)

// journal makes each journald whose drop-in came, went or changed read it again. A namespace's journald has no reload:
// it is restarted if it runs, which loses nothing, as systemd holds its socket.
func (r Realizer) journal(ctx context.Context, from, to []placed) error {
	for _, j := range []struct{ dropIn, verb, unit string }{
		{journaldDropIn, "reload", "systemd-journald.service"},
		{journaldFirewallDropIn, "try-restart", "systemd-journald@firewall.service"},
		{journaldDNSDropIn, "try-restart", "systemd-journald@dns.service"},
	} {
		prev, had := find(from, j.dropIn)
		next, has := find(to, j.dropIn)
		// A file without a digest is one a recovering converge cannot vouch for: read it again.
		if had == has && (!had || placedDigest(prev) != "" && placedDigest(prev) == placedDigest(next)) {
			continue
		}
		if _, err := r.Run(ctx, "/usr/bin/systemctl", j.verb, j.unit); err != nil {
			return fmt.Errorf("%s %s: %w", j.verb, j.unit, err)
		}
	}
	return nil
}
