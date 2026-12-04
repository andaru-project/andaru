package engine

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os/exec"
	"strings"
	"sync"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the hostname API.
const (
	setupHostnameCharacters msg.Key = "api.setup.hostnameCharacters"
	setupHostnameFailed     msg.Key = "api.setup.hostnameFailed"
	setupHostnameHyphen     msg.Key = "api.setup.hostnameHyphen"
	setupHostnameLength     msg.Key = "api.setup.hostnameLength"
)

const hostnameBodyLimit = 1024

// ValidateHostname checks that name is a valid RFC 1123 single-label appliance hostname.
func ValidateHostname(name string) (string, *msg.Error) {
	trimmed := strings.ToLower(strings.TrimSpace(name))
	if len(trimmed) == 0 || len(trimmed) > 63 {
		return "", msg.New(setupHostnameLength)
	}
	if trimmed[0] == '-' || trimmed[len(trimmed)-1] == '-' {
		return "", msg.New(setupHostnameHyphen)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return "", msg.New(setupHostnameCharacters)
		}
	}
	return trimmed, nil
}

func runSetHostnameUnit(ctx context.Context, hostname string) error {
	out, err := exec.CommandContext(ctx, "/usr/bin/systemd-run",
		"--quiet", "--collect", "--wait",
		"--unit=andaru-realize-set-hostname", "-p", "RuntimeMaxSec=30",
		andaruBinary, "realize", "set-hostname", hostname,
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type hostnameRequest struct {
	Hostname string `json:"hostname"`
}

func newHostnameHandler(setHostname func(ctx context.Context, hostname string) error) http.Handler {
	if setHostname == nil {
		setHostname = runSetHostnameUnit
	}
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, "POST")
			return
		}
		if !noQuery(w, r) {
			return
		}
		_, req, ok := decodeIdentityBody[hostnameRequest](w, r, hostnameBodyLimit, "hostname")
		if !ok {
			return
		}
		normalized, refused := ValidateHostname(req.Hostname)
		if refused != nil {
			writeMessage(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", refused)
			return
		}
		mu.Lock()
		err := setHostname(r.Context(), normalized)
		mu.Unlock()
		if err != nil {
			slog.WarnContext(r.Context(), "set hostname failed", "hostname", normalized, "error", err)
			writeMessage(w, r, http.StatusBadGateway, "HOSTNAME_FAILED", msg.New(setupHostnameFailed))
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]string{"hostname": normalized})
	})
}
