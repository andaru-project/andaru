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
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const (
	coreUnit    = "pfblockerng-core.service"
	outpostUnit = "pfblockerng-outpost.service"
	coreSocket  = "/run/pfblockerng-core/api.sock"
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

// pfblockerng has Core and its Outpost run on the settings file: started when one does not run, and told of the file when
// that changed. Their programs change with the image alone, which is another boot. A Core that does not answer, or does not
// take the file, fails the apply.
func (r Realizer) pfblockerng(ctx context.Context, from, to []placed) error {
	next, ok := find(to, pfblockerng.SettingsFile)
	if !ok {
		return nil
	}
	prev, had := find(from, pfblockerng.SettingsFile)
	same := had && placedDigest(prev) != "" && placedDigest(prev) == placedDigest(next)
	if !r.runs(ctx, outpostUnit) || !r.runs(ctx, coreUnit) {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "restart", outpostUnit, coreUnit); err != nil {
			return fmt.Errorf("start pfBlockerNG: %w", err)
		}
	} else if same {
		return nil
	}
	if err := r.waitFor(ctx, r.outpostListens); err != nil {
		return fmt.Errorf("pfBlockerNG's Outpost is not ready: %w", err)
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

// outpostListens asks the kernel whether the Outpost's socket takes connections. It makes none: the Outpost talks to Core's
// user only, and logs any other's as refused. The socket's file says nothing, as one that was killed leaves it behind.
func (r Realizer) outpostListens() error {
	raw, err := os.ReadFile(r.Root + "/proc/net/unix")
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(raw)) {
		// Num RefCount Protocol Flags Type St Inode Path; the flag is __SO_ACCEPTCON, of a socket that listens.
		if f := strings.Fields(line); len(f) == 8 && f[3] == "00010000" && f[7] == outpostSocket {
			return nil
		}
	}
	return errors.New("nothing listens on " + outpostSocket)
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
