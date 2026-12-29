package reset

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/generation"
)

const outputLimit = 1024 * 1024

type commandRunner func(context.Context, string, ...string) ([]byte, error)

// The address job runs every minute, mostly for about a second, and the lease job when leases change: an update waits for
// them, as long as an administrator would, and refuses only when the box stays busy.
const (
	idleWait = 15 * time.Second
	idlePoll = 250 * time.Millisecond
)

var errRealizing = errors.New("independent realization work is queued or running; retry after it completes")

// CheckApplyIdle refuses an update mutation while an apply is pending or active, or while a realize/lease/prefix job is
// queued or running and does not end within idleWait.
func CheckApplyIdle(ctx context.Context, stateDir string, run func(context.Context, string, ...string) ([]byte, error)) error {
	for end := time.Now().Add(idleWait); ; {
		if err := CheckPendingApply(stateDir); err != nil {
			return err
		}
		err := idleUnits(ctx, run, "andaru-realize-*.service", "andaru-leases.service", "andaru-prefixes.service")
		if err == nil {
			// The job that ended may have been an apply, which now waits for its confirmation.
			return CheckPendingApply(stateDir)
		}
		if !errors.Is(err, errRealizing) || !time.Now().Before(end) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(idlePoll):
		}
	}
}

func idleUnits(ctx context.Context, run commandRunner, patterns ...string) error {
	for _, args := range [][]string{
		append([]string{"list-jobs", "--no-legend", "--no-pager", "--plain"}, patterns...),
		append([]string{"list-units", "--state=active,activating,deactivating,reloading", "--no-legend", "--no-pager", "--plain"}, patterns...),
	} {
		raw, err := run(ctx, "systemctl", args...)
		if err != nil {
			return fmt.Errorf("inspect independent realization work: %w", err)
		}
		if err = textOutput(raw); err != nil {
			return err
		}
		if len(strings.TrimSpace(string(raw))) != 0 {
			return errRealizing
		}
	}
	return nil
}

// CheckPendingApply checks only generation pointers on disk (no privilege or systemctl needed).
func CheckPendingApply(stateDir string) error {
	dir := filepath.Join(stateDir, "generations")
	pointer := filepath.Join(dir, "pointers.json")
	var raw map[string]json.RawMessage
	err := readStrict(pointer, &raw)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read generation pointers: %w", err)
	}
	if err == nil {
		for _, key := range []string{"confirmed", "lastKnownGood", "pending", "live"} {
			value, ok := raw[key]
			if !ok {
				return errors.New("generation pointers are incomplete")
			}
			var id *int
			if err = json.Unmarshal(value, &id); err != nil || id != nil && *id <= 0 {
				return errors.New("invalid generation pointer")
			}
			if key == "pending" && id != nil {
				return errors.New("a connectivity apply is pending; confirm or roll it back first")
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id, e := strconv.Atoi(entry.Name())
		if e != nil || id <= 0 {
			continue
		}
		var state struct {
			State     string              `json:"state"`
			Previous  *int                `json:"previous"`
			Deadline  *time.Time          `json:"deadline,omitempty"`
			WindowEnd *generation.Instant `json:"windowEnd,omitempty"`
			Reason    json.RawMessage     `json:"reason,omitempty"` // a message, or plain English from before messages had keys
		}
		err = readStrict(filepath.Join(dir, entry.Name(), "state.json"), &state)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if state.State == generation.Activating || state.State == generation.Awaiting || state.State == "rolling_back" {
			return errors.New("a connectivity apply is active; retry after it completes")
		}
	}
	return nil
}

// readStrict decodes one root-owned JSON value and refuses unknown fields and trailing data.
func readStrict(path string, value any) error {
	data, err := readRoot(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(value); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return fmt.Errorf("%s: trailing data", path)
	}
	return nil
}

// metadataLimit bounds what reset reads from one state file; none it reads comes near it.
const metadataLimit = 1 << 20

// readRoot reads a root-owned, single-link regular file through the descriptor it checked, and at most metadataLimit
// bytes of it. It refuses a file group or others can write, not one they can read: a restore may leave 0640 or 0400.
func readRoot(path string) ([]byte, error) {
	// O_NONBLOCK: a FIFO planted at path must not hang the open; the check below refuses it.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || stat.Uid != 0 || stat.Nlink != 1 || info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is not a regular file that only root can write", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, metadataLimit+1))
	if err == nil && len(data) > metadataLimit {
		err = fmt.Errorf("%s is larger than %d bytes", path, metadataLimit)
	}
	return data, err
}

func textOutput(raw []byte) error {
	if len(raw) > outputLimit || !utf8.Valid(raw) {
		return errors.New("invalid or oversized systemd output")
	}
	for _, c := range string(raw) {
		if unicode.IsControl(c) && c != '\n' && c != '\t' {
			return errors.New("control character in systemd output")
		}
	}
	return nil
}
