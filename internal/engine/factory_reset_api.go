package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/reset"
)

// Message keys of the factory reset API.
const (
	factoryResetBusy      msg.Key = "api.factoryReset.busy"
	factoryResetFailed    msg.Key = "api.factoryReset.failed"
	factoryResetForbidden msg.Key = "api.factoryReset.forbidden"
	factoryResetLAN       msg.Key = "api.factoryReset.lanUnreadable"
)

const (
	factoryResetPath    = "/api/v1/system/factory-reset"
	factoryResetBodyMax = 4 << 10
)

// factoryResetRequest carries the caller's password, which the restore's rule asks of a session, admin's password on
// the fresh state, and the DHCP server the management LAN comes back with (#541). Neither password is kept: the
// engine hashes the new one at once and passes on its verifier.
type factoryResetRequest struct {
	Password    string                `json:"password,omitempty"`
	NewPassword string                `json:"newPassword"`
	DHCP        config.ManagementDHCP `json:"dhcp"`
}

// factoryResetOffer is what the reset dialog offers: the DHCP server the kept management LAN comes back with unless
// the caller chooses otherwise (config.KeptDHCP), or none when no LAN is kept, as on a box whose network Andaru never
// ran.
func (h *backupHandler) factoryResetOffer(w http.ResponseWriter, r *http.Request) {
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	if !h.authorizeAdministrator(w, r, actor, nil, false, msg.New(factoryResetForbidden)) {
		return
	}
	offer := struct {
		DHCP *config.ManagementDHCP `json:"dhcp"`
	}{}
	body, err := h.lastLAN()
	if err == nil {
		var dhcp config.ManagementDHCP
		dhcp, err = config.KeptDHCP(body)
		offer.DHCP = &dhcp
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.WarnContext(r.Context(), "read the kept management LAN", "error", err)
		writeMessage(w, r, http.StatusInternalServerError, "FACTORY_RESET_FAILED", msg.New(factoryResetLAN))
		return
	}
	writeJSON(w, r, http.StatusOK, offer)
}

// runFactoryResetPlan has PID 1 run andaru realize factory-reset-plan, which takes the request the engine left in its
// state tree, plans the reset and starts its unit: the engine cannot write the reset journal outside its tree. The unit
// is not an andaru-realize-* one, which the reset's idle check would wait for.
func runFactoryResetPlan(ctx context.Context, stateDir string) error {
	err := runHelper(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--unit=andaru-factory-reset-plan",
		"-p", "RuntimeMaxSec=180", andaruBinary, "realize", "--state-dir", stateDir, "factory-reset-plan")
	return factoryResetPlanError(err)
}

// factoryResetPlanError is the helper's failure err, reset.ErrBusy when it exited reset.ExitBusy.
func factoryResetPlanError(err error) error {
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == reset.ExitBusy {
		return fmt.Errorf("%w: %w", reset.ErrBusy, err)
	}
	return err
}

// factoryReset starts a factory reset from the web UI: an administrator's, by the restore's rule, as it replaces
// everything a restore does and more. admin's new password is checked and hashed here; only its hashes go on.
func (h *backupHandler) factoryReset(w http.ResponseWriter, r *http.Request) {
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	if !h.authorizeAdministrator(w, r, actor, nil, false, msg.New(factoryResetForbidden)) {
		return
	}
	_, request, ok := decodeIdentityBody[factoryResetRequest](w, r, factoryResetBodyMax, "password", "newPassword", "dhcp")
	if !ok {
		return
	}
	password, newPassword := []byte(request.Password), []byte(request.NewPassword)
	defer clear(password)
	defer clear(newPassword)
	if !h.expensive.TryLock() {
		writeMessage(w, r, http.StatusConflict, "FACTORY_RESET_BUSY", msg.New(factoryResetBusy))
		return
	}
	defer h.expensive.Unlock()
	if !h.authorizeAdministrator(w, r, actor, password, true, msg.New(factoryResetForbidden)) {
		return
	}
	// The range is checked against the copy the reset brings back, so a refusal comes before anything is erased. With no
	// copy, no LAN comes back.
	if !request.DHCP.Enabled {
		request.DHCP = config.ManagementDHCP{}
	} else if body, err := h.lastLAN(); err == nil {
		if _, err = config.KeptDeclaration(body, request.DHCP); err != nil {
			writeConfigurationError(w, r, err)
			return
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		slog.WarnContext(r.Context(), "read the kept management LAN", "error", err)
		writeMessage(w, r, http.StatusInternalServerError, "FACTORY_RESET_FAILED", msg.New(factoryResetLAN))
		return
	}
	hashes, err := identity.HashAdminPassword(r.Context(), newPassword)
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	// The intent goes into the audit store before anything changes; the reset journal carries who asked past the wipe.
	finish, err := beginAudit(r.Context(), h.security.audits, actor, audit.ActionFactoryResetStarted, "")
	if err != nil {
		writeSecurityError(w, r, err)
		return
	}
	err = reset.WriteRequest(h.stateDir, reset.Request{Admin: hashes, DHCP: request.DHCP, StartedBy: reset.Starter{Actor: actor.Actor, Source: actor.Source}})
	if err == nil {
		// A client that goes away must not cut the helper short: its unit runs on, and the answer would say otherwise.
		err = h.planReset(context.WithoutCancel(r.Context()), h.stateDir)
	}
	// The helper took the request; one it never read goes here.
	if rmErr := os.Remove(filepath.Join(h.stateDir, reset.RequestName)); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		slog.WarnContext(r.Context(), "remove the factory reset request", "error", rmErr)
	}
	if err != nil {
		finish(audit.ResultFailure)
		slog.WarnContext(r.Context(), "factory reset not started", "error", err)
		if errors.Is(err, reset.ErrBusy) {
			writeMessage(w, r, http.StatusConflict, "FACTORY_RESET_BUSY", msg.New(factoryResetBusy))
			return
		}
		writeMessage(w, r, http.StatusInternalServerError, "FACTORY_RESET_FAILED", msg.New(factoryResetFailed))
		return
	}
	finish(audit.ResultSuccess)
	writeJSON(w, r, http.StatusAccepted, map[string]string{"state": "resetting"})
}
