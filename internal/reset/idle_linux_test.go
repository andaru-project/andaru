//go:build linux

package reset

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
)

func TestCheckApplyIdleWaitsForTheRealizers(t *testing.T) {
	for name, tc := range map[string]struct {
		busy int // how many answers name a running job
		idle bool
	}{"idle": {0, true}, "a job that ends": {3, true}, "a job that does not end": {1 << 30, false}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var seen [][]string
				err := CheckApplyIdle(t.Context(), t.TempDir(), func(_ context.Context, _ string, args ...string) ([]byte, error) {
					seen = append(seen, slices.Clone(args))
					if len(seen) <= tc.busy {
						return []byte("andaru-prefixes.service loaded activating start\n"), nil
					}
					return nil, nil
				})
				if (err == nil) != tc.idle {
					t.Error(err)
				}
				for _, unit := range []string{"andaru-realize-*.service", "andaru-leases.service", "andaru-prefixes.service"} {
					if !slices.Contains(seen[0], unit) {
						t.Errorf("%s not asked for: %q", unit, seen)
					}
				}
			})
		})
	}
}

// A systemd that does not answer is no job that ends.
func TestCheckApplyIdleReportsAFailedQuestionAtOnce(t *testing.T) {
	asked := 0
	err := CheckApplyIdle(t.Context(), t.TempDir(), func(context.Context, string, ...string) ([]byte, error) {
		asked++
		return nil, os.ErrPermission
	})
	if !errors.Is(err, os.ErrPermission) || asked != 1 {
		t.Errorf("asked %d times: %v", asked, err)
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
