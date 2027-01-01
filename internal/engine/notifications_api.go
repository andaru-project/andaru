package engine

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
)

// Message keys of the notifications API.
const (
	notificationsSecretsUnresolved msg.Key = "api.notifications.secretsUnresolved"
	notificationsUnavailable       msg.Key = "api.notifications.unavailable"
)

// Message keys of the engine's notifications.
const (
	noticeTestSubject           msg.Key = "notify.test.subject"
	noticeTestDetail            msg.Key = "notify.test.detail"
	noticeUpgradeSubject        msg.Key = "notify.upgrade.subject"
	noticeUpgradeDetail         msg.Key = "notify.upgrade.detail"
	noticeUPnPSubject           msg.Key = "notify.upnp.subject"
	noticeUPnPDetail            msg.Key = "notify.upnp.detail"
	noticeOpenVPNSubject        msg.Key = "notify.openvpn.subject"
	noticeOpenVPNDetail         msg.Key = "notify.openvpn.detail"
	noticeOpenVPNDown           msg.Key = "notify.openvpn.down"
	noticeApplyFailed           msg.Key = "notify.apply.failed"
	noticeApplyRolledBack       msg.Key = "notify.apply.rolledBack"
	noticeDiskFullSubject       msg.Key = "notify.disk.full.subject"
	noticeDiskFullDetail        msg.Key = "notify.disk.full.detail"
	noticeDiskFillingSubject    msg.Key = "notify.disk.filling.subject"
	noticeDiskFillingDetail     msg.Key = "notify.disk.filling.detail"
	noticeSystemDiskSubject     msg.Key = "notify.disk.system.subject"
	noticeSystemDiskDetail      msg.Key = "notify.disk.system.detail"
	noticeDDNSSubject           msg.Key = "notify.ddns.subject"
	noticeDDNSFailing           msg.Key = "notify.ddns.failing"
	noticeDDNSHeld              msg.Key = "notify.ddns.held"
	noticeBusBehindSubject      msg.Key = "notify.bus.behind.subject"
	noticeBusBehindDetail       msg.Key = "notify.bus.behind.detail"
	noticeBusServiceBehind      msg.Key = "notify.bus.behind.service"
	noticeAliasSubject          msg.Key = "notify.alias.subject"
	noticeAliasName             msg.Key = "notify.alias.name"
	noticeAdaptersSubject       msg.Key = "notify.adapters.subject"
	noticeAdaptersDetail        msg.Key = "notify.adapters.detail"
	noticeAdapterMissing        msg.Key = "notify.adapters.missing"
	noticeAdapterAmbiguous      msg.Key = "notify.adapters.ambiguous"
	noticeRecoverySubject       msg.Key = "notify.recovery.subject"
	noticeRecoveryDetail        msg.Key = "notify.recovery.detail"
	noticeListsSubject          msg.Key = "notify.lists.subject"
	noticeListsDetail           msg.Key = "notify.lists.detail"
	noticePfbUnitsSubject       msg.Key = "notify.pfblockerng.units.subject"
	noticePfbUnitsDetail        msg.Key = "notify.pfblockerng.units.detail"
	noticePfbDown               msg.Key = "notify.pfblockerng.units.down"
	noticePfbUpdateSubject      msg.Key = "notify.pfblockerng.update.subject"
	noticePfbUpdateDetail       msg.Key = "notify.pfblockerng.update.detail"
	noticePfbRefusedSubject     msg.Key = "notify.pfblockerng.refused.subject"
	noticePfbRefusedDetail      msg.Key = "notify.pfblockerng.refused.detail"
	noticePfbListsSubject       msg.Key = "notify.pfblockerng.lists.subject"
	noticePfbListsDetail        msg.Key = "notify.pfblockerng.lists.detail"
	noticePfbListsFeed          msg.Key = "notify.pfblockerng.lists.feed"
	noticePfbListsList          msg.Key = "notify.pfblockerng.lists.list"
	noticePfbListsCodes         msg.Key = "notify.pfblockerng.lists.countries"
	noticePfbListsCountry       msg.Key = "notify.pfblockerng.lists.countryCount"
	noticePfbListsNumbers       msg.Key = "notify.pfblockerng.lists.asns"
	noticePfbListsASN           msg.Key = "notify.pfblockerng.lists.asnCount"
	noticePfbListsCategories    msg.Key = "notify.pfblockerng.lists.categories"
	noticePfbListsCategoryCount msg.Key = "notify.pfblockerng.lists.categoryCount"
	noticePfbListsDeny          msg.Key = "notify.pfblockerng.lists.combined.deny"
	noticePfbListsMatch         msg.Key = "notify.pfblockerng.lists.combined.match"
	noticePfbListsNative        msg.Key = "notify.pfblockerng.lists.combined.native"
	noticePfbListsPermit        msg.Key = "notify.pfblockerng.lists.combined.permit"
	noticePfbListsNames         msg.Key = "notify.pfblockerng.lists.sharedDNS"
	noticePfbListsShared        msg.Key = "notify.pfblockerng.lists.shared"
	noticePfbListsMore          msg.Key = "notify.pfblockerng.lists.more"
	noticeAliasKept             msg.Key = "notify.alias.kept"
	noticeACMEExpires           msg.Key = "notify.acme.expires"
	noticeACMEExpiresDetail     msg.Key = "notify.acme.expiresDetail"
	noticeACMEFailed            msg.Key = "notify.acme.failed"
	noticeCRLSubject            msg.Key = "notify.crl.subject"
	noticeCRLDetail             msg.Key = "notify.crl.detail"

	noticeUpdateUndoneSubject msg.Key = "notify.update.undone.subject"
	noticeUpdateUndoneDetail  msg.Key = "notify.update.undone.detail"
	noticeUpdateStaysSubject  msg.Key = "notify.update.stays.subject"
	noticeUpdateStaysDetail   msg.Key = "notify.update.stays.detail"
	noticeUpdateFound         msg.Key = "notify.update.found"
	noticeUpdateFoundMore     msg.Key = "notify.update.foundMore"
	noticeUpdateLogs          msg.Key = "notify.update.logs"
)

const notificationsPath = "/api/v1/notifications"

// notificationsAPI lists the active notifications an actor may see, dismisses them, and sends a test to a channel.
// Without a layer, which did not open, a well-formed request for the list is answered as unavailable.
type notificationsAPI struct {
	layer    *notify.Layer
	channels channelReader
	secrets  *secretsFile
	events   *bus.Bus
	origin   string // the management origin a notification's link is sent from
}

func (h notificationsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
		return
	}
	if !noQuery(w, r) {
		return
	}
	// Seeing a notification takes notifications.read and the capability it requires, if any; one the actor may not
	// see is one they cannot dismiss either, and is answered as not there.
	sees := func(requires string) bool {
		return hasCapability(actor, authz.NotificationsRead) && (requires == "" || hasCapability(actor, authz.Capability(requires)))
	}
	if r.URL.Path == notificationsPath {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		if h.layer == nil {
			h.unavailable(w, r)
			return
		}
		list, err := h.layer.Active()
		if err != nil {
			slog.ErrorContext(r.Context(), "read notifications", "error", err)
			h.unavailable(w, r)
			return
		}
		shown := list[:0]
		for _, n := range list {
			if sees(n.Requires) {
				shown = append(shown, n)
			}
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"items": shown})
		return
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, notificationsPath+"/channels/"); ok {
		h.test(w, r, rest)
		return
	}
	idText, dismiss := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, notificationsPath+"/"), "/dismiss")
	id, err := strconv.ParseInt(idText, 10, 64)
	if !dismiss || err != nil || id < 1 || strconv.FormatInt(id, 10) != idText {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, "POST")
		return
	}
	if !requireNoBody(w, r) {
		return
	}
	if h.layer == nil {
		h.unavailable(w, r)
		return
	}
	by := actor.AccountID
	if by == "" {
		by = actor.Actor.ID
	}
	found, err := h.layer.Dismiss(id, by, sees)
	if err != nil {
		slog.ErrorContext(r.Context(), "dismiss notification", "id", id, "error", err)
		h.unavailable(w, r)
		return
	}
	if !found {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// test sends a test notification to the channel in path, {id}/test, enabled or not, through the same delivery path
// as any other. The notification is not recorded: it is the channel's alone.
func (h notificationsAPI) test(w http.ResponseWriter, r *http.Request, path string) {
	id, ok := strings.CutSuffix(path, "/test")
	if !ok || id == "" || strings.Contains(id, "/") {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, "POST")
		return
	}
	if !requireNoBody(w, r) {
		return
	}
	if h.channels == nil || h.events == nil {
		h.unavailable(w, r)
		return
	}
	// The file is written before the channels are read: a save between the two rewrites it with what they name. A
	// failed write holds up no job, as for any delivery: andaru-outbound retries one whose secrets it does not find.
	if err := h.secrets.write(r.Context()); err != nil {
		slog.ErrorContext(r.Context(), "notification deliveries wait for their secrets", "error", err)
	}
	list, err := h.channels(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "read notification channels", "error", err)
		h.unavailable(w, r)
		return
	}
	i := slices.IndexFunc(list, func(c config.NotificationChannel) bool { return c.ID == id })
	if i < 0 {
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return
	}
	c := list[i]
	if c.Unresolved {
		writeMessage(w, r, http.StatusConflict, "CHANNEL_SECRETS_UNRESOLVED", msg.New(notificationsSecretsUnresolved))
		return
	}
	raise := notify.Raise{Key: "test", Severity: notify.Info, Subject: msg.New(noticeTestSubject),
		Detail: notify.Clip(msg.New(noticeTestDetail).With(map[string]any{"channel": c.Name}))}
	payload, err := bus.NewEvent(notify.RaisedType, "notifications", raise)
	var e bus.Event
	if err == nil {
		err = json.Unmarshal(payload, &e)
	}
	job := "test:" + e.ID + ":" + c.ID
	if err == nil {
		err = publishJob(h.events, c, h.origin, job, e.Source, e.Time, raise, payload)
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "send a test notification", "channel", c.ID, "error", err)
		h.unavailable(w, r)
		return
	}
	writeJSON(w, r, http.StatusAccepted, map[string]string{"job": job})
}

func (notificationsAPI) unavailable(w http.ResponseWriter, r *http.Request) {
	writeMessage(w, r, http.StatusServiceUnavailable, "NOTIFICATIONS_UNAVAILABLE", msg.New(notificationsUnavailable))
}
