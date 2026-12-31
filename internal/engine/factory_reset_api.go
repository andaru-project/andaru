package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/reset"
)

// Message keys of the factory reset API.
const (
	factoryResetBusy      msg.Key = "api.factoryReset.busy"
	factoryResetForbidden msg.Key = "api.factoryReset.forbidden"
	factoryResetNoLAN     msg.Key = "api.factoryReset.noLAN"
	factoryResetOutdated  msg.Key = "api.factoryReset.outdated"
)

const (
	factoryResetPath    = "/api/v1/system/factory-reset"
	factoryResetBodyMax = 4 << 10
	// webInterfacePort is where andaru-web listens, as the renderer has it.
	webInterfacePort = "8443"
)

// factoryResetRequest carries the caller's password, which the restore's rule asks of a session, admin's password on
// the new installation, and the DHCP server the management LAN comes back with (#541). Neither password is kept: the
// engine hashes the new one at once and passes on its verifier. LAN is the offer's, which the reset refuses once the kept
// LAN is another; absent, the reset takes the LAN as it is.
type factoryResetRequest struct {
	Password    string                `json:"password,omitempty"`
	NewPassword string                `json:"newPassword"`
	DHCP        config.ManagementDHCP `json:"dhcp"`
	LAN         *string               `json:"lan,omitempty"`
}

// factoryResetOffer is what the reset dialog offers: the DHCP server the kept management LAN comes back with unless
// the caller chooses otherwise (config.KeptDHCP), or null when no LAN is kept and the reset is the console's to start;
// the kernel arguments that go, or null when they cannot be read; where the web interface answers afterwards; and which
// LAN that is, for the reset to refuse another.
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
		DHCP             *config.ManagementDHCP `json:"dhcp"`
		DroppedArguments []string               `json:"droppedKernelArguments"`
		URL              string                 `json:"url,omitempty"`
		LAN              string                 `json:"lan,omitempty"`
	}{}
	body, err := h.box.KeptLAN()
	if err == nil {
		var dhcp config.ManagementDHCP
		if dhcp, err = config.KeptDHCP(body); err == nil {
			offer.DHCP = &dhcp
			offer.URL = keptURL(body)
			offer.LAN = lanVersion(body)
		}
	}
	if err != nil {
		slog.WarnContext(r.Context(), "read the kept management LAN", "error", err)
	}
	if offer.DroppedArguments, err = h.box.DroppedArguments(r.Context()); err != nil {
		slog.WarnContext(r.Context(), "read the kernel arguments", "error", err)
	}
	writeJSON(w, r, http.StatusOK, offer)
}

// factoryReset starts a factory reset from the web UI: an administrator's, by the restore's rule, as it replaces
// everything a restore does and more. It answers once the box is about to restart, with where the web interface
// answers afterwards. admin's new password is checked and hashed here; only its hashes go on.
func (h *backupHandler) factoryReset(w http.ResponseWriter, r *http.Request) {
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	if !h.authorizeAdministrator(w, r, actor, nil, false, msg.New(factoryResetForbidden)) {
		return
	}
	_, request, ok := decodeIdentityBody[factoryResetRequest](w, r, factoryResetBodyMax, "password", "newPassword", "dhcp", "lan")
	if !ok {
		return
	}
	// A range on is the validator's to judge, beside the range; off carries none.
	if !request.DHCP.Enabled && !request.DHCP.WellFormed() {
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(identityBodyInvalid))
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
	lan, err := h.box.KeptLAN()
	if err != nil {
		slog.WarnContext(r.Context(), "read the kept management LAN", "error", err)
		writeMessage(w, r, http.StatusConflict, "FACTORY_RESET_REFUSED", msg.New(factoryResetNoLAN))
		return
	}
	// The person agreed to the address and the range of the LAN that the offer showed.
	if request.LAN != nil && *request.LAN != lanVersion(lan) {
		writeMessage(w, r, http.StatusConflict, "FACTORY_RESET_OUTDATED", msg.New(factoryResetOutdated))
		return
	}
	if err = config.CheckKeptDHCP(lan, request.DHCP); err != nil {
		writeConfigurationError(w, r, err)
		return
	}
	hashes, err := identity.HashAdminPassword(r.Context(), newPassword)
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	// The intent goes into the audit store before anything changes; the seed carries who asked into the new one.
	finish, err := beginAudit(r.Context(), h.security.audits, actor, audit.ActionFactoryResetStarted, "")
	if err != nil {
		writeSecurityError(w, r, err)
		return
	}
	seed := reset.NewSeed(hashes, request.DHCP, actor.Actor, actor.Source, false)
	seed.LAN = lan
	// A client that goes away must not cut the wait short: the unit runs on, and the audit would say otherwise.
	if refused := h.box.Start(context.WithoutCancel(r.Context()), seed); refused != nil {
		finish(audit.ResultFailure)
		slog.WarnContext(r.Context(), "factory reset not started", "error", refused)
		status, code := http.StatusConflict, "FACTORY_RESET_REFUSED"
		switch refused.Key {
		case reset.Busy:
			code = "FACTORY_RESET_BUSY"
		case reset.Failed:
			status, code = http.StatusInternalServerError, "FACTORY_RESET_FAILED"
		}
		writeMessage(w, r, status, code, refused)
		return
	}
	finish(audit.ResultSuccess)
	// The address is that of the LAN the seed carries: the kept one may have changed since the offer.
	writeJSON(w, r, http.StatusAccepted, struct {
		State string `json:"state"`
		URL   string `json:"url,omitempty"`
	}{State: "resetting", URL: keptURL(lan)})
}

// lanVersion tells one kept LAN from another.
func lanVersion(lan []byte) string {
	sum := sha256.Sum256(lan)
	return hex.EncodeToString(sum[:16])
}

// keptURL is where the web interface answers once a reset has brought the box back on the kept LAN lan, or "" when it
// has no IPv4 address.
func keptURL(lan []byte) string {
	address := config.KeptAddress(lan)
	if address == "" {
		return ""
	}
	return "https://" + net.JoinHostPort(address, webInterfacePort)
}
