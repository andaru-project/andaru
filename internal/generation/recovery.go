package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strings"
)

// RecoveryEnv holds andaru-web's listener while every card of the management path is missing. andaru-web.service
// reads it after /etc/andaru/web.conf, so its values win; the engine reads it for the recovery state.
const RecoveryEnv = "/run/andaru-web/recovery.env"

const (
	recoveryHeader = "# Andaru management recovery: every card of the management path is missing.\n"
	webPort        = "8443"
)

// recoveryComment is the renderer's recovery line: the cards of the management path and the recovery segments.
var recoveryComment = regexp.MustCompile(`(?m)^# recovery (\{.*\})$`)

// recoveryPlan is what the renderer wrote, its names already rewritten to the current ones or gone:N.
type recoveryPlan struct {
	Management []string `json:"management"`
	Segments   []struct {
		Interface string   `json:"interface"`
		Cards     []string `json:"cards"`
		Listen    string   `json:"listen"`
	} `json:"segments"`
}

// allGone says whether no card of names is present: currentNames named each absent one gone:N.
func allGone(names []string) bool {
	for _, n := range names {
		if !strings.HasPrefix(n, "gone:") {
			return false
		}
	}
	return len(names) > 0
}

// recoveryFill reads a renamed filter script: in recovery, it returns the line that fills the recovery set with the
// recovery segments that still have a card, and the address the web interface takes, that of the first of them with
// one. active is false while a card of the management path is present.
func recoveryFill(script []byte) (fill []byte, listen string, active bool) {
	m := recoveryComment.FindSubmatch(script)
	if m == nil {
		return nil, "", false
	}
	var p recoveryPlan
	if err := json.Unmarshal(m[1], &p); err != nil {
		slog.Error("read the filter's recovery line", "error", err)
		return nil, "", false
	}
	if !allGone(p.Management) {
		return nil, "", false
	}
	var names []string
	for _, s := range p.Segments {
		if allGone(s.Cards) {
			continue
		}
		names = append(names, fmt.Sprintf("%q", s.Interface))
		if listen == "" {
			listen = s.Listen
		}
	}
	if len(names) > 0 {
		fill = []byte("add element inet andaru recovery { " + strings.Join(names, ", ") + " }\n")
	}
	return fill, listen, true
}

// recoveryEnv is the file's content: none outside recovery, and the listener when a recovery segment has an address.
func recoveryEnv(active bool, listen string) []byte {
	if !active {
		return nil
	}
	out := recoveryHeader
	if listen != "" {
		hostPort := net.JoinHostPort(listen, webPort)
		out += "ANDARU_WEB_LISTEN=" + hostPort + "\nANDARU_WEB_ORIGIN=https://" + hostPort + "\n"
	}
	return []byte(out)
}

// setRecovery writes or removes the recovery file, and restarts a running andaru-web when it changed. A failure is
// logged: the filter is already loaded, and the next load tries again.
func (r Realizer) setRecovery(ctx context.Context, want []byte) {
	path := r.Root + RecoveryEnv
	have, err := os.ReadFile(path)
	switch {
	case err == nil && want != nil && bytes.Equal(have, want), errors.Is(err, fs.ErrNotExist) && want == nil:
		return
	case want == nil:
		err = os.Remove(path)
	default:
		tmp := path + ".tmp"
		if err = os.WriteFile(tmp, want, 0o644); err == nil {
			err = os.Rename(tmp, path)
		}
	}
	if err != nil {
		slog.Error("write the management recovery listener", "error", err)
		return
	}
	if want != nil {
		slog.Warn("management recovery: every card of the management path is missing; the recovery segments answer")
	} else {
		slog.Info("management recovery ended")
	}
	// Only a running andaru-web is told; one that starts later reads the file itself.
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", webUnit); err != nil {
		slog.Error("restart "+webUnit+" for management recovery", "error", err)
	}
}

// RecoveryStatus is whether the box is in management recovery, and where the web interface listens then.
type RecoveryStatus struct {
	Active bool   `json:"active"`
	Listen string `json:"listen,omitempty"`
}

// ReadRecovery reads the recovery file under root.
func ReadRecovery(root string) RecoveryStatus {
	raw, err := os.ReadFile(root + RecoveryEnv)
	if err != nil {
		return RecoveryStatus{}
	}
	s := RecoveryStatus{Active: true}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "ANDARU_WEB_LISTEN="); ok {
			s.Listen = v
		}
	}
	return s
}
