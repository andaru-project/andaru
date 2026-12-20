package generation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const (
	coreUnit       = "pfblockerng-core.service"
	outpostUnit    = "pfblockerng-outpost.service"
	coreProgram    = "/usr/lib/pfblockerng/bin/pfb-core"
	outpostProgram = "/usr/lib/pfblockerng/bin/pfb_nft_outpost"
	coreSocket     = "/run/pfblockerng-core/api.sock"
	// outpostSocket takes Core's jobs, one message each.
	outpostSocket = "/run/pfblockerng-outpost/jobs.sock"
	coreGroup     = "pfb-core"
)

// stopPfBlockerNG stops Core and its Outpost when to has no settings file. It comes before the file goes: systemd does
// not look at the units' condition again when it restarts a program that ended.
func (r Realizer) stopPfBlockerNG(ctx context.Context, from, to []placed) error {
	if !has(from, pfblockerng.SettingsFile) || has(to, pfblockerng.SettingsFile) {
		return nil
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "stop", coreUnit, outpostUnit); err != nil {
		return fmt.Errorf("stop pfBlockerNG: %w", err)
	}
	return nil
}

// pfblockerng has Core and its Outpost run on the settings file: started when one does not run or its program is another
// now, and told of the file when that changed. A Core that does not answer, or does not take the file, fails the apply.
func (r Realizer) pfblockerng(ctx context.Context, from, to []placed) error {
	next, ok := find(to, pfblockerng.SettingsFile)
	if !ok {
		return nil
	}
	prev, had := find(from, pfblockerng.SettingsFile)
	same := had && placedDigest(prev) != "" && placedDigest(prev) == placedDigest(next)
	if !r.runsProgram(ctx, outpostUnit, outpostProgram) || !r.runsProgram(ctx, coreUnit, coreProgram) {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "restart", outpostUnit, coreUnit); err != nil {
			return fmt.Errorf("start pfBlockerNG: %w", err)
		}
	} else if same {
		return nil
	}
	if err := r.waitFor(ctx, func() error {
		// The Outpost talks to Core's user only: taking the connection is its answer.
		c, err := (&net.Dialer{}).DialContext(ctx, "unixpacket", r.Root+outpostSocket)
		if err != nil {
			return err
		}
		return c.Close()
	}); err != nil {
		return fmt.Errorf("pfBlockerNG's Outpost is not answering: %w", err)
	}
	if err := r.waitFor(ctx, func() error {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return r.askCore(ctx, "GetVersion")
	}); err != nil {
		return fmt.Errorf("pfBlockerNG's Core is not answering: %w", err)
	}
	// One just started has read the file; being told again changes nothing.
	if err := r.askCore(ctx, "SettingsChanged"); err != nil {
		return fmt.Errorf("pfBlockerNG's Core does not take its settings: %w", err)
	}
	return nil
}

// runsProgram says whether unit's main process runs program as it is installed now.
func (r Realizer) runsProgram(ctx context.Context, unit, program string) bool {
	out, err := r.Run(ctx, "/usr/bin/systemctl", "show", "-p", "MainPID", "--value", unit)
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || convErr != nil || pid == 0 {
		return false
	}
	running, err1 := os.Stat(filepath.Join(r.Root, "/proc", strconv.Itoa(pid), "exe"))
	installed, err2 := os.Stat(r.Root + program)
	return err1 == nil && err2 == nil && os.SameFile(running, installed)
}

// askCore calls a method of Core's API that takes nothing, and drops its answer. Of a refusal it tells the code alone: the
// text is Core's, about settings that hold credentials.
func (r Realizer) askCore(ctx context.Context, method string) error {
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", r.Root+coreSocket)
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://core/v1/"+method, strings.NewReader("{}"))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var refusal struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&refusal)
	if refusal.Error.Code == "" {
		return errors.New(resp.Status)
	}
	return errors.New(refusal.Error.Code)
}
