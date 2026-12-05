package engine

import (
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
)

// An event shows when it last occurred only when it was repeated after its first time.
func TestAuditEventLatestAt(t *testing.T) {
	first := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		event audit.Event
		want  string
	}{
		"repeated":            {audit.Event{At: first, Count: 3, LatestAt: first.Add(90 * time.Minute)}, "2026-12-05T10:30:00Z"},
		"once":                {audit.Event{At: first, Count: 1, LatestAt: first}, ""},
		"repeated at once":    {audit.Event{At: first, Count: 2, LatestAt: first}, ""},
		"latest before first": {audit.Event{At: first, Count: 2, LatestAt: first.Add(-time.Second)}, ""},
	} {
		if got := auditLatestAt(tc.event); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
