//go:build linux

package reset

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCheckApplyIdleAsksForTheRealizers(t *testing.T) {
	for running, idle := range map[string]bool{"": true, "andaru-leases.service loaded active running\n": false} {
		var seen [][]string
		err := CheckApplyIdle(t.Context(), t.TempDir(), func(_ context.Context, _ string, args ...string) ([]byte, error) {
			seen = append(seen, slices.Clone(args))
			return []byte(running), nil
		})
		if (err == nil) != idle {
			t.Errorf("%q: %v", running, err)
		}
		for _, unit := range []string{"andaru-realize-*.service", "andaru-leases.service", "andaru-prefixes.service"} {
			if !slices.Contains(seen[0], unit) {
				t.Errorf("%s not asked for: %q", unit, seen)
			}
		}
	}
}

// An apply's reason is a message now and was plain English before: either reads as a finished apply, as does a record
// that still has its confirmation window.
func TestIdleApplicationsReadsFinishedApplies(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("reads only root-owned state files")
	}
	for _, rest := range []string{`"reason":"requested"`, `"reason":{"message":"The apply was rolled back on request.","key":"generation.requested"}`,
		`"deadline":"2026-11-11T12:02:00Z","windowEnd":{"boot":"b","since":1}`} {
		dir := filepath.Join(t.TempDir(), "generations", "1")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"state":"rolled_back","previous":null,`+rest+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckPendingApply(filepath.Dir(filepath.Dir(dir))); err != nil {
			t.Fatalf("%s: %v", rest, err)
		}
	}
}
