package config

import "testing"

// Logs are kept from 1 to 90 days.
func TestLogRetention(t *testing.T) {
	with := func(days any) map[string]any {
		d := fixtureMap(t)
		d["logs"] = map[string]any{"retentionDays": days}
		return d
	}
	for _, days := range []int{1, 30, 90} {
		if got := accepted(t, with(days)); got.Logs == nil || got.Logs.RetentionDays != days {
			t.Fatalf("%d days: %+v", days, got.Logs)
		}
	}
	for _, days := range []any{0, 91, "30"} {
		refusedAt(t, with(days), "/logs/retentionDays")
	}
}
