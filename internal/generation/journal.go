package generation

import (
	"context"
	"fmt"
)

// journaldDropIn sets the log retention; without it the image's drop-in of the same name keeps 30 days.
const journaldDropIn = "/run/systemd/journald.conf.d/50-andaru.conf"

// journal makes journald read its retention again when the drop-in came, went or changed.
func (r Realizer) journal(ctx context.Context, from, to []placed) error {
	prev, had := find(from, journaldDropIn)
	next, has := find(to, journaldDropIn)
	// A file without a digest is one the chain has otherwise (a recovering converge): reload.
	if had == has && (!had || placedDigest(prev) != "" && placedDigest(prev) == placedDigest(next)) {
		return nil
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "reload", "systemd-journald.service"); err != nil {
		return fmt.Errorf("reload journald: %w", err)
	}
	return nil
}
