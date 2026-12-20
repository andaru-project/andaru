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
	"strconv"
	"strings"
)

// RecoveryEnv holds andaru-web's listener while every card of the management path is missing. andaru-web.service
// reads it after the generation's web.conf, so its listener and origin win; the engine reads it for the recovery state.
const RecoveryEnv = "/run/andaru-web/recovery.env"

const (
	recoveryHeader = "# Andaru management recovery: every card of the management path is missing.\n"
	webPort        = 8443 // andaru-web's port, as render gives it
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

// recoveryFill reads a renamed filter script. In recovery, it returns the line that fills the recovery set with the
// recovery segments that still have a card, and the recovery file, whose listener is the address of the first of
// them with one. Both are nil while a card of the management path is present.
func recoveryFill(script []byte) (fill, env []byte) {
	m := recoveryComment.FindSubmatch(script)
	if m == nil {
		return nil, nil
	}
	var p recoveryPlan
	if err := json.Unmarshal(m[1], &p); err != nil {
		slog.Error("read the filter's recovery line", "error", err)
		return nil, nil
	}
	if !allGone(p.Management) {
		return nil, nil
	}
	var names []string
	listen := ""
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
	env = []byte(recoveryHeader)
	if len(names) > 0 {
		env = append(env, "# recovery-interfaces ["+strings.Join(names, ",")+"]\n"...) // where SSH listens too
	}
	if listen != "" {
		hostPort := net.JoinHostPort(listen, strconv.Itoa(webPort))
		env = append(env, "ANDARU_WEB_LISTEN="+hostPort+"\nANDARU_WEB_ARGS=--listen "+hostPort+" --origin https://"+hostPort+"\n"...)
	}
	return fill, env
}

// recoveryPending marks a change to the recovery file that andaru-web has not been restarted for (#494): it holds the
// recovery file andaru-web was last told, whose address it may still listen on. The engine reports no recovery address
// meanwhile, and the next load restarts it again.
const recoveryPending = RecoveryEnv + ".pending"

// setRecovery writes or removes the recovery file, and restarts a running andaru-web when it changed or an earlier
// restart failed. A failure is logged: the filter is already loaded, and the next load tries again.
func (r Realizer) setRecovery(ctx context.Context, want []byte) {
	path, pending := r.Root+RecoveryEnv, r.Root+recoveryPending
	have, err := os.ReadFile(path)
	unchanged := (want == nil && errors.Is(err, fs.ErrNotExist)) || (want != nil && err == nil && bytes.Equal(have, want))
	_, err = os.Lstat(pending)
	told := errors.Is(err, fs.ErrNotExist)
	if unchanged && told {
		return
	}
	// Marked before the file changes, so a failure at any step leaves the restart to the next load.
	if err = nil; told {
		err = os.WriteFile(pending, have, 0o600)
	}
	if err == nil {
		if want == nil {
			if err = os.Remove(path); errors.Is(err, fs.ErrNotExist) {
				err = nil
			}
		} else {
			err = writeAtomic(path, want, 0o644)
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
		return
	}
	if err := os.Remove(pending); err != nil {
		slog.Error("record the management recovery listener", "error", err)
	}
}

// RecoveryStatus is whether the box is in management recovery, and where the web interface listens then.
type RecoveryStatus struct {
	Active bool   `json:"active"`
	Listen string `json:"listen,omitempty"`
}

// ReadRecovery reads the recovery file under root. Its address is reported only once andaru-web was told: restarted
// for it, or not running, so that it reads the file when it starts.
func ReadRecovery(root string) RecoveryStatus {
	if _, err := os.ReadFile(root + RecoveryEnv); err != nil {
		return RecoveryStatus{}
	}
	s := RecoveryStatus{Active: true}
	if _, err := os.Lstat(root + recoveryPending); errors.Is(err, fs.ErrNotExist) {
		s.Listen = RecoveryListen(root)
	}
	return s
}

// RecoveryListen is the address the recovery file gives andaru-web, whether or not it was restarted for it yet: an
// andaru-web that started on its own reads it too, and is trusted there.
func RecoveryListen(root string) string { return listenOf(root + RecoveryEnv) }

// RecoveryListenBefore is the recovery address andaru-web was last told while a restart for a change is pending: it
// may listen there until the restart succeeds.
func RecoveryListenBefore(root string) string { return listenOf(root + recoveryPending) }

func listenOf(path string) string {
	raw, _ := os.ReadFile(path)
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "ANDARU_WEB_LISTEN="); ok {
			return v
		}
	}
	return ""
}
