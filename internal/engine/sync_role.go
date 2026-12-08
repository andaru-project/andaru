package engine

import (
	"errors"
	"net/http"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
)

// A node's role (syncSettings.Role, active when empty): only an active node sends dynamic DNS updates, places ACME
// orders, fetches the alias feeds only its saved settings name, and accepts an apply by an account or token. The role
// is host state, never committed, exported or restored.
const (
	syncRoleActive  = "active"
	syncRoleStandby = "standby"
)

const (
	syncRoleApplyPending   msg.Key = "api.sync.roleApplyPending"
	syncRoleInvalid        msg.Key = "api.sync.roleInvalid"
	syncRoleTimeoutInvalid msg.Key = "api.sync.roleTimeoutInvalid"
	syncStandbyMissing     msg.Key = "api.sync.standbyMissing"
)

// standby reports whether this node is a standby. It reads settings.json without the lock, which a commit run may hold
// for long: the file is replaced whole. One that cannot be read counts as a standby, so a node whose role is unknown
// never competes with the active one.
func (c *syncCoordinator) standby() bool {
	st, err := c.load()
	if err != nil {
		c.log.Error("the node's role cannot be read; it acts as a standby", "error", err)
		return true
	}
	return st.role() == syncRoleStandby
}

// role is the node's role; a value this version does not know counts as a standby.
func (st syncSettings) role() string {
	if st.Role == "" || st.Role == syncRoleActive {
		return syncRoleActive
	}
	return syncRoleStandby
}

// setRole sets this node's role, with sync enabled or not, and nudges the coordinators it gates, so a node switched to
// active catches up at once. Jobs published before the switch are not recalled: they run until they expire.
func (c *syncCoordinator) setRole(role string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil {
		return err
	}
	st.Role = role
	if err = c.save(st); err != nil {
		return err
	}
	if c.roleChanged != nil {
		c.roleChanged()
	}
	return nil
}

// followRole gates the coordinators and applies by the node's role, and nudges the coordinators when it changes.
func followRole(sync *syncCoordinator, dynamicDNS *ddnsCoordinator, acmeOrders *acmeCoordinator, feeds *aliasFeeds, applies *appliesHandler) {
	dynamicDNS.standby, acmeOrders.standby, feeds.standby, applies.standby = sync.standby, sync.standby, sync.standby, sync.standby
	applies.setActive = func() error { return sync.setRole(syncRoleActive) }
	sync.roleChanged = func() { dynamicDNS.nudge(); acmeOrders.nudge(); feeds.nudge() }
}

// role serves PUT /api/v1/sync/role, which takes the role and the account's password; root over the socket needs none.
// A switch to standby applies the standby configuration of the saved head (config.StandbyDeclaration), with a
// confirmation deadline confirmTimeoutSeconds away, and answers with that apply beside the status; asked again on a
// standby, it applies it again. It is audited as a change of the sync settings, with the role as its target.
func (a *syncAPI) role(w http.ResponseWriter, r *http.Request, actor requestActor) {
	_, in, ok := decodeIdentityBody[struct {
		Role                  string `json:"role"`
		Password              string `json:"password"`
		ConfirmTimeoutSeconds *int   `json:"confirmTimeoutSeconds"`
	}](w, r, syncBodyMax, "role", "password", "confirmTimeoutSeconds")
	if !ok {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	timeout := 120
	if in.ConfirmTimeoutSeconds != nil {
		timeout = *in.ConfirmTimeoutSeconds
	}
	switch {
	case in.Role != syncRoleActive && in.Role != syncRoleStandby:
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncRoleInvalid))
		return
	case timeout < 30 || timeout > 600 || in.ConfirmTimeoutSeconds != nil && in.Role != syncRoleStandby:
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncRoleTimeoutInvalid))
		return
	case !actor.Root && actor.Actor.Kind != authz.ActorAccount:
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(identityReauthNeedsBrowserSession))
		return
	}
	finish, err := beginAudit(r.Context(), a.audits, actor, audit.ActionSyncSettingsChanged, in.Role)
	if err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(msg.AuditUnavailable))
		return
	}
	set := func() error {
		return a.locked(r.Context(), func() error {
			if err := verifyExportPassword(r.Context(), a.verify, actor, password); err != nil {
				return err
			}
			return a.sync.setRole(in.Role)
		})
	}
	var applied *generation.Generation
	if in.Role == syncRoleStandby && a.toStandby != nil {
		// The applies lock is taken before the authorization lock, as an apply takes them. A switch asked for while an
		// apply runs waits for it, at most realizeLimit, and is then refused, as that apply awaits confirmation.
		if applied, err = a.toStandby(w, r, timeout, set); err == nil && applied == nil {
			finish(audit.ResultFailure) // the apply failed, and said so
			return
		}
	} else {
		err = set()
	}
	switch {
	case errors.Is(err, errApplyAwaiting):
		finish(audit.ResultFailure)
		writeMessage(w, r, http.StatusConflict, "APPLY_IN_PROGRESS", msg.New(syncRoleApplyPending))
	case errors.Is(err, config.ErrNoStandby):
		finish(audit.ResultFailure)
		writeMessage(w, r, http.StatusConflict, "STANDBY_MISSING", msg.New(syncStandbyMissing))
	case errors.Is(err, identity.ErrAuthentication):
		finish(audit.ResultFailure)
		// 403, not 401, which would sign the web session out.
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(identityPasswordAuthFailed))
	case err != nil:
		finish(audit.ResultFailure)
		a.fail(w, r, err)
	default:
		if applied != nil && applied.State.State == generation.Failed {
			finish(audit.ResultFailure) // the answer says why, as an apply's does
		} else {
			finish(audit.ResultSuccess)
		}
		status, err := a.sync.status(r.Context())
		if err != nil {
			a.fail(w, r, err)
			return
		}
		var apply *applyView
		if applied != nil {
			v := viewApply(*applied)
			apply = &v
		}
		writeJSON(w, r, http.StatusOK, struct {
			syncStatus
			Apply *applyView `json:"apply,omitempty"`
		}{status, apply})
	}
}
