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
	syncRoleApplyForbidden msg.Key = "api.sync.roleApplyForbidden"
	syncRoleApplyPending   msg.Key = "api.sync.roleApplyPending"
	syncRoleInvalid        msg.Key = "api.sync.roleInvalid"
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
	return c.changeRole(func(st *syncSettings) bool { st.Role, st.StandbyFrom = role, ""; return true })
}

// beginStandby sets the role to standby before its standby configuration is applied, keeping the role it replaces
// until endStandby.
func (c *syncCoordinator) beginStandby() error {
	return c.changeRole(func(st *syncSettings) bool { st.Role, st.StandbyFrom = syncRoleStandby, st.role(); return true })
}

// endStandby ends a switch to standby: its standby configuration started (activated), or the role it replaced comes
// back. Without a switch under way it changes nothing.
func (c *syncCoordinator) endStandby(activated bool) error {
	return c.changeRole(func(st *syncSettings) bool {
		if st.StandbyFrom == "" {
			return false
		}
		if !activated {
			st.Role = st.StandbyFrom
		}
		st.StandbyFrom = ""
		return true
	})
}

// changeRole changes the role settings with change, and unless it changed nothing saves them and nudges the
// coordinators the role gates.
func (c *syncCoordinator) changeRole(change func(*syncSettings) bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.load()
	if err != nil || !change(&st) {
		return err
	}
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
	applies.endStandby = sync.endStandby
	sync.roleChanged = func() { dynamicDNS.nudge(); acmeOrders.nudge(); feeds.nudge() }
}

// role serves PUT /api/v1/sync/role, which takes the role and the account's password; root over the socket needs none.
// Neither switch is made while an apply awaits confirmation. A switch to standby also needs configuration.apply: it
// applies the standby configuration of the saved head (config.StandbyDeclaration), with a confirmation deadline 120
// seconds away, and answers with that apply beside the status; asked again on a standby, it applies it again. It is
// audited as a change of the sync settings, with the role as its target.
func (a *syncAPI) role(w http.ResponseWriter, r *http.Request, actor requestActor) {
	_, in, ok := decodeIdentityBody[struct {
		Role     string `json:"role"`
		Password string `json:"password"`
	}](w, r, syncBodyMax, "role", "password")
	if !ok {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	switch {
	case in.Role != syncRoleActive && in.Role != syncRoleStandby:
		writeMessage(w, r, http.StatusBadRequest, "INVALID_REQUEST", msg.New(syncRoleInvalid))
		return
	case !actor.Root && actor.Actor.Kind != authz.ActorAccount:
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(identityReauthNeedsBrowserSession))
		return
	case in.Role == syncRoleStandby && !hasCapability(actor, authz.ConfigurationApply):
		// It activates a generation, as POST /api/v1/applies does.
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(syncRoleApplyForbidden))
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
			if in.Role == syncRoleStandby {
				return a.sync.beginStandby()
			}
			return a.sync.setRole(in.Role)
		})
	}
	// The applies lock is taken before the authorization lock, as an apply takes them. A switch asked for while an
	// apply runs waits for it, at most realizeLimit, and is then refused, as that apply awaits confirmation.
	var applied *generation.Generation
	switch {
	case in.Role == syncRoleStandby && a.toStandby != nil:
		if applied, err = a.toStandby(w, r, set); err == nil && applied == nil {
			finish(audit.ResultFailure) // the apply failed, and said so
			return
		}
	case a.unlessAwaiting != nil:
		err = a.unlessAwaiting(set)
	default:
		err = set()
	}
	result := audit.ResultSuccess
	if err != nil || applied != nil && applied.State.State == generation.Failed { // a failed apply's answer says why
		result = audit.ResultFailure
	}
	finish(result)
	switch {
	case errors.Is(err, errApplyAwaiting):
		writeMessage(w, r, http.StatusConflict, "APPLY_IN_PROGRESS", msg.New(syncRoleApplyPending))
	case errors.Is(err, config.ErrNoStandby):
		writeMessage(w, r, http.StatusConflict, "STANDBY_MISSING", msg.New(syncStandbyMissing))
	case errors.Is(err, identity.ErrAuthentication):
		// 403, not 401, which would sign the web session out.
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(identityPasswordAuthFailed))
	case err != nil:
		a.fail(w, r, err)
	default:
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
