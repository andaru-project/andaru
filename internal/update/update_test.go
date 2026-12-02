package update

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const sampleAvailableJSON = `{
  "apiVersion": "org.containers.bootc/v1",
  "kind": "Host",
  "status": {
    "booted": {
      "image": {
        "image": {
          "image": "ghcr.io/andaru-project/andaru:stable",
          "transport": "registry",
          "signature": "containerPolicy"
        },
        "version": "0.5.0-a.4",
        "timestamp": "2026-11-23T10:00:00Z",
        "imageDigest": "sha256:1111"
      },
      "cachedUpdate": {
        "image": {
          "image": "ghcr.io/andaru-project/andaru:stable",
          "transport": "registry",
          "signature": "containerPolicy"
        },
        "version": "0.5.0-a.5",
        "timestamp": "2026-11-24T10:00:00Z",
        "imageDigest": "sha256:2222"
      }
    },
    "staged": null,
    "rollback": {
      "image": {
        "image": {
          "image": "ghcr.io/andaru-project/andaru:0.5.0-a.3",
          "transport": "registry",
          "signature": {"ostreeRemote": "fedora"}
        },
        "version": "0.5.0-a.3",
        "imageDigest": "sha256:0000"
      }
    }
  }
}`

const sampleStagedJSON = `{
  "apiVersion": "org.containers.bootc/v1",
  "kind": "Host",
  "status": {
    "booted": {
      "image": {
        "image": {
          "image": "ghcr.io/andaru-project/andaru:stable",
          "transport": "registry",
          "signature": "containerPolicy"
        },
        "version": "0.5.0-a.4",
        "imageDigest": "sha256:1111"
      }
    },
    "staged": {
      "image": {
        "image": {
          "image": "ghcr.io/andaru-project/andaru:stable",
          "transport": "registry",
          "signature": "containerPolicy"
        },
        "version": "0.5.0-a.5",
        "imageDigest": "sha256:2222"
      }
    }
  }
}`

const sampleRollbackQueuedJSON = `{
  "apiVersion": "org.containers.bootc/v1",
  "kind": "Host",
  "status": {
    "booted": {
      "image": {
        "image": {
          "image": "ghcr.io/andaru-project/andaru:stable",
          "transport": "registry",
          "signature": "containerPolicy"
        },
        "version": "0.5.0-a.4",
        "imageDigest": "sha256:1111"
      }
    },
    "rollback": {
      "image": {
        "image": {
          "image": "ghcr.io/andaru-project/andaru:0.5.0-a.3",
          "transport": "registry",
          "signature": "containerPolicy"
        },
        "version": "0.5.0-a.3",
        "imageDigest": "sha256:0000"
      }
    },
    "rollbackQueued": true
  }
}`

func TestParseBootcStatus(t *testing.T) {
	st, err := ParseBootcStatus([]byte(sampleAvailableJSON))
	if err != nil {
		t.Fatalf("ParseBootcStatus: %v", err)
	}
	if !st.Supported || st.State != StateAvailable || st.RebootNeeded {
		t.Fatalf("unexpected state: %+v", st)
	}
	if st.Booted == nil || st.Booted.Version != "0.5.0-a.4" || st.Booted.Signature != "containerPolicy" {
		t.Fatalf("unexpected booted: %+v", st.Booted)
	}
	if st.Available == nil || st.Available.Version != "0.5.0-a.5" || st.Available.Digest != "sha256:2222" {
		t.Fatalf("unexpected available: %+v", st.Available)
	}
	if st.Rollback == nil || st.Rollback.Version != "0.5.0-a.3" || st.Rollback.Signature != "ostreeRemote" {
		t.Fatalf("unexpected rollback: %+v", st.Rollback)
	}

	staged, err := ParseBootcStatus([]byte(sampleStagedJSON))
	if err != nil {
		t.Fatalf("ParseBootcStatus staged: %v", err)
	}
	if staged.State != StateStaged || !staged.RebootNeeded || staged.Staged == nil || staged.Staged.Version != "0.5.0-a.5" {
		t.Fatalf("unexpected staged status: %+v", staged)
	}

	rb, err := ParseBootcStatus([]byte(sampleRollbackQueuedJSON))
	if err != nil {
		t.Fatalf("ParseBootcStatus rollbackQueued: %v", err)
	}
	if !rb.RollbackQueued || !rb.RebootNeeded || rb.State != StateStaged {
		t.Fatalf("expected rollbackQueued + rebootNeeded, got %+v", rb)
	}

	// Same digest cachedUpdate collapses to up_to_date.
	sameDigest := strings.ReplaceAll(sampleAvailableJSON, "sha256:2222", "sha256:1111")
	upToDate, err := ParseBootcStatus([]byte(sameDigest))
	if err != nil {
		t.Fatalf("ParseBootcStatus up_to_date: %v", err)
	}
	if upToDate.State != StateUpToDate || upToDate.Available != nil {
		t.Fatalf("expected up_to_date without available, got %+v", upToDate)
	}

	// Non-bootc host reports unsupported.
	unsup, err := ParseBootcStatus([]byte(`{"status":{"booted":null}}`))
	if err != nil {
		t.Fatalf("ParseBootcStatus unsupported: %v", err)
	}
	if unsup.Supported || unsup.State != StateUnsupported {
		t.Fatalf("expected unsupported, got %+v", unsup)
	}
}

func TestManagerCheckStageRollbackAndIdleFence(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	var calls []string
	statusJSON := sampleAvailableJSON

	// Missing cache returns unchecked baseline.
	initial, err := ReadStatus(dir)
	if err != nil || !initial.Supported || initial.State != StateUnchecked {
		t.Fatalf("initial ReadStatus: err=%v st=%+v", err, initial)
	}

	mgr := Manager{
		StateDir: dir,
		Now:      func() time.Time { return now },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if len(args) >= 1 && args[0] == "status" {
				return []byte(statusJSON), nil
			}
			if len(args) >= 2 && args[0] == "upgrade" && args[1] == "--quiet" {
				statusJSON = sampleStagedJSON
			}
			if len(args) >= 1 && args[0] == "rollback" {
				statusJSON = sampleRollbackQueuedJSON
			}
			return nil, nil
		},
	}

	st, err := mgr.Check(context.Background())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if st.State != StateAvailable || st.CheckedAt == nil || !st.CheckedAt.Equal(now) {
		t.Fatalf("unexpected check status: %+v", st)
	}
	info, err := os.Stat(StatusPath(dir))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("status.json mode=%v err=%v, want 0600", info.Mode().Perm(), err)
	}

	// Busy idle check blocks Stage, Rollback, and Reboot WITHOUT calling bootc or systemctl.
	calls = nil
	busy := mgr
	busy.CheckIdle = func(context.Context) error { return errors.New("apply pending") }
	if _, err := busy.Stage(context.Background()); !errors.Is(err, ErrBusy) || ExitCode(err) != ExitBusy {
		t.Fatalf("expected busy error on Stage, got %v", err)
	}
	if _, err := busy.Rollback(context.Background()); !errors.Is(err, ErrBusy) || ExitCode(err) != ExitBusy {
		t.Fatalf("expected busy error on Rollback, got %v", err)
	}
	if err := busy.Reboot(context.Background()); !errors.Is(err, ErrBusy) || ExitCode(err) != ExitBusy {
		t.Fatalf("expected busy error on Reboot, got %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected zero commands executed when busy, got %v", calls)
	}

	// Idle Stage succeeds and persists staged state without clobbering CheckedAt.
	staged, err := mgr.Stage(context.Background())
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if staged.State != StateStaged || !staged.RebootNeeded || staged.CheckedAt == nil || !staged.CheckedAt.Equal(now) {
		t.Fatalf("expected staged with rebootNeeded + preserved CheckedAt, got %+v", staged)
	}

	// Idle Rollback sets rollbackQueued + rebootNeeded.
	rb, err := mgr.Rollback(context.Background())
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !rb.RollbackQueued || !rb.RebootNeeded {
		t.Fatalf("expected rollbackQueued + rebootNeeded, got %+v", rb)
	}

	// Missing bootc binary records unsupported without error.
	noBootc := Manager{
		StateDir: t.TempDir(),
		Now:      func() time.Time { return now },
		Run:      func(context.Context, string, ...string) ([]byte, error) { return nil, exec.ErrNotFound },
	}
	unsup, err := noBootc.Check(context.Background())
	if err != nil || unsup.Supported || unsup.State != StateUnsupported {
		t.Fatalf("expected unsupported without error, got err=%v st=%+v", err, unsup)
	}
}

// A failure is kept as a message: bootc's text is the detail of the operation's key, and a status file written
// before messages had keys still loads.
func TestStatusErrorMessage(t *testing.T) {
	dir := t.TempDir()
	mgr := Manager{StateDir: dir, Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if args[0] == "status" {
			return []byte(sampleAvailableJSON), nil
		}
		return nil, errors.New("registry timeout")
	}}
	if _, err := mgr.Stage(context.Background()); err == nil {
		t.Fatal("Stage succeeded")
	}
	st, err := ReadStatus(dir)
	if err != nil || st.Error == nil || st.Error.Key != stageFailed || st.Error.Params["detail"] != "registry timeout" {
		t.Fatalf("stage failure: %v %+v", err, st.Error)
	}
	if ExitCode(errors.New("bootc failed")) != 1 || ExitCode(ErrLocked) != ExitLocked || ExitError(ExitLocked) != ErrLocked || ExitError(1) != nil {
		t.Fatal("exit codes")
	}
	if err := os.WriteFile(StatusPath(dir), []byte(`{"supported":true,"state":"error","error":"bootc upgrade: exit status 1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := ReadStatus(dir); err != nil || st.Error == nil || st.Error.Error() != "bootc upgrade: exit status 1" {
		t.Fatalf("legacy status: %v %+v", err, st.Error)
	}
}

// A failure carries the end of the command's output, from a line start, so status.json and the API stay small.
func TestOutputTail(t *testing.T) {
	if got := outputTail([]byte("  short\n")); got != "short" {
		t.Fatalf("short: %q", got)
	}
	long := strings.Repeat("progress line\n", 400) + "error: registry timeout\n"
	got := outputTail([]byte(long))
	if len(got) > maxOutputBytes+len("…\n") || !strings.HasPrefix(got, "…\nprogress line\n") || !strings.HasSuffix(got, "error: registry timeout") {
		t.Fatalf("long: %d bytes, %q…%q", len(got), got[:20], got[len(got)-30:])
	}
	if got := outputTail([]byte(strings.Repeat("é", 2000))); !utf8.ValidString(got) || len(got) > maxOutputBytes+len("…\n") {
		t.Fatalf("one line: %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}
