package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/kept"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
)

// Message keys of the configuration API.
const (
	configAcmeForbidden                   msg.Key = "api.config.acmeForbidden"
	configAliasSearchEncodingInvalid      msg.Key = "api.config.aliasSearchEncodingInvalid"
	configAliasSearchExcludeGroupsInvalid msg.Key = "api.config.aliasSearchExcludeGroupsInvalid"
	configAliasSearchExcludeInvalid       msg.Key = "api.config.aliasSearchExcludeInvalid"
	configAliasSearchFamilyInvalid        msg.Key = "api.config.aliasSearchFamilyInvalid"
	configAliasSearchInvalid              msg.Key = "api.config.aliasSearchInvalid"
	configAliasSearchKindInvalid          msg.Key = "api.config.aliasSearchKindInvalid"
	configAliasSearchLimitInvalid         msg.Key = "api.config.aliasSearchLimitInvalid"
	configAliasSearchListsInvalid         msg.Key = "api.config.aliasSearchListsInvalid"
	configAliasSearchQueryInvalid         msg.Key = "api.config.aliasSearchQueryInvalid"
	configAliasSearchTypeInvalid          msg.Key = "api.config.aliasSearchTypeInvalid"
	configBodyTooLarge                    msg.Key = "api.config.bodyTooLarge"
	configBodyUnreadable                  msg.Key = "api.config.bodyUnreadable"
	configChangedSinceRead                msg.Key = "api.config.changedSinceRead"
	configChoicesExpected                 msg.Key = "api.config.choicesExpected"
	configForbidden                       msg.Key = "api.config.forbidden"
	configHistoryCursorInvalid            msg.Key = "api.config.historyCursorInvalid"
	configHistoryLimitInvalid             msg.Key = "api.config.historyLimitInvalid"
	configHistoryQueryInvalid             msg.Key = "api.config.historyQueryInvalid"
	configIdentityAllocationFailed        msg.Key = "api.config.identityAllocationFailed"
	configNotificationsForbidden          msg.Key = "api.config.notificationsForbidden"
	configOidcForbidden                   msg.Key = "api.config.oidcForbidden"
	configOidcNotReconciled               msg.Key = "api.config.oidcNotReconciled"
	configPkiForbidden                    msg.Key = "api.config.pkiForbidden"
	configRequestTooLarge                 msg.Key = "api.config.requestTooLarge"
	configRolesForbidden                  msg.Key = "api.config.rolesForbidden"
	configSavedResponseUnavailable        msg.Key = "api.config.savedResponseUnavailable"
	configSavedVersionInvalid             msg.Key = "api.config.savedVersionInvalid"
	configSSHKeysForbidden                msg.Key = "api.config.sshKeysForbidden"
	configStorageUnavailable              msg.Key = "api.config.storageUnavailable"
	configUpgradePending                  msg.Key = "api.config.upgradePending"
	configVersionRequired                 msg.Key = "api.config.versionRequired"
)

func newConfigurationHandler(store *config.Store) http.Handler {
	return newConfigurationHandlerWithPKI(store, nil)
}

func newConfigurationHandlerWithPKI(store *config.Store, pkiHandler *pkiAPI) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
		route := ""
		var collection config.Collection
		id := ""
		var allowed []string
		switch {
		case len(parts) == 1 && parts[0] == "schema":
			route = "schema"
			allowed = []string{"GET", "HEAD"}
		case len(parts) == 1 && parts[0] == "config":
			route = "snapshot"
			allowed = []string{"GET", "HEAD"}
		case len(parts) == 2 && parts[0] == "config" && parts[1] == "changes":
			route = "changes"
			allowed = []string{"POST"}
		case len(parts) == 2 && parts[0] == "config" && parts[1] == "upgrade":
			// Finishing an upgrade: the answers saved, and below the questions with the choices given so far.
			route = "upgrade"
			allowed = []string{"POST"}
		case len(parts) == 3 && parts[0] == "config" && parts[1] == "upgrade" && parts[2] == "preview":
			route = "upgrade-preview"
			allowed = []string{"POST"}
		case len(parts) == 3 && parts[0] == "config" && (parts[1] == "nat" && parts[2] == "outbound" || parts[1] == "pfblockerng" && parts[2] == "ipSettings"),
			len(parts) == 2 && parts[0] == "config" && (parts[1] == "management" || parts[1] == "dns" || parts[1] == "upnp" || parts[1] == "metrics" || parts[1] == "logs" || parts[1] == "system" || parts[1] == "oidc"):
			// A singleton: one object without an ID, version-checked like any other.
			collection = config.Collection(strings.Join(parts[1:], "."))
			route, id = "singleton", string(collection)
			allowed = []string{"GET", "HEAD", "PUT", "DELETE"}
		case len(parts) >= 2 && parts[0] == "config" && (parts[1] == "rules" ||
			len(parts) >= 3 && parts[1] == "nat" && (parts[2] == "port-forwards" || parts[2] == "one-to-one") ||
			len(parts) >= 3 && parts[1] == "pfblockerng" && (parts[2] == "ipLists" || parts[2] == "hooks")):
			// An ordered list: its entries, and their order as a resource of its own.
			collection = config.CollectionRules
			rest := parts[2:]
			if parts[1] == "nat" {
				collection, rest = map[string]config.Collection{"port-forwards": config.CollectionPortForwards, "one-to-one": config.CollectionOneToOneNAT}[parts[2]], parts[3:]
			} else if parts[1] == "pfblockerng" {
				collection, rest = config.Collection("pfblockerng."+parts[2]), parts[3:]
			}
			switch {
			case len(rest) == 0:
				route = "collection"
				allowed = []string{"GET", "HEAD", "POST"}
			case len(rest) == 1 && rest[0] == "order":
				route, id = "order", "order"
				allowed = []string{"PUT"}
			case len(rest) == 1 && rest[0] != "":
				route, id = "object", rest[0]
				allowed = []string{"GET", "HEAD", "PUT", "DELETE"}
			}
		case len(parts) == 3 && parts[0] == "config" && parts[1] == "aliases" && parts[2] == "search":
			route = "aliases-search"
			allowed = []string{"GET", "HEAD"}
		case len(parts) >= 3 && parts[0] == "config" && (parts[1] == "aliases" && (parts[2] == "addresses" || parts[2] == "ports") ||
			parts[1] == "notifications" && parts[2] == "channels" || parts[1] == "pfblockerng" && (parts[2] == "ipFeeds" || parts[2] == "scripts" || parts[2] == "credentials")):
			collection = config.Collection(parts[1] + "." + parts[2])
			if len(parts) == 3 {
				route = "collection"
				allowed = []string{"GET", "HEAD", "POST"}
			} else if len(parts) == 4 && parts[3] != "" {
				route, id = "object", parts[3]
				allowed = []string{"GET", "HEAD", "PUT", "DELETE"}
			}
		case len(parts) >= 3 && parts[0] == "config" && parts[1] == "pki" && pkiKinds[parts[2]] != "":
			collection = pkiKinds[parts[2]]
			if len(parts) == 3 {
				route = "collection"
				allowed = []string{"GET", "HEAD", "POST"}
			} else if len(parts) == 4 && parts[3] != "" {
				route, id = "object", parts[3]
				allowed = []string{"GET", "HEAD", "PUT", "DELETE"}
			}
		case len(parts) >= 3 && parts[0] == "config" && parts[1] == "acme" && acmeKinds[parts[2]] != "":
			collection = acmeKinds[parts[2]]
			if len(parts) == 3 {
				route = "collection"
				allowed = []string{"GET", "HEAD", "POST"}
			} else if len(parts) == 4 && parts[3] != "" {
				route, id = "object", parts[3]
				allowed = []string{"GET", "HEAD", "PUT", "DELETE"}
			}
		case len(parts) >= 3 && parts[0] == "config" && parts[1] == "vpn" && (parts[2] == "wireguard" || parts[2] == "ipsec" || parts[2] == "openvpn"):
			collection = config.Collection("vpn." + parts[2])
			if len(parts) == 3 {
				route = "collection"
				allowed = []string{"GET", "HEAD", "POST"}
			} else if len(parts) == 4 && parts[3] != "" {
				route, id = "object", parts[3]
				allowed = []string{"GET", "HEAD", "PUT", "DELETE"}
			}
		case len(parts) >= 2 && parts[0] == "config" && slices.Contains([]config.Collection{config.CollectionLinks, config.CollectionSegments, config.CollectionZones, config.CollectionRoles, config.CollectionDHCP, config.CollectionDHCP6, config.CollectionVirtualAddresses, config.CollectionAddons, config.CollectionRoutes, config.CollectionDDNS}, config.Collection(parts[1])):
			collection = config.Collection(parts[1])
			if len(parts) == 2 {
				route = "collection"
				allowed = []string{"GET", "HEAD", "POST"}
			} else if len(parts) == 3 && parts[2] != "" {
				route = "object"
				id = parts[2]
				allowed = []string{"GET", "HEAD", "PUT", "DELETE"}
			}
		case len(parts) == 1 && parts[0] == "versions":
			route = "history"
			allowed = []string{"GET", "HEAD"}
		case len(parts) == 2 && parts[0] == "versions" && parts[1] != "":
			route = "version"
			id = parts[1]
			allowed = []string{"GET", "HEAD"}
		}
		if route == "" {
			writeMessage(w, r, 404, "NOT_FOUND", msg.New(msg.NotFound))
			return
		}
		if !slices.Contains(allowed, r.Method) {
			w.Header().Set("Allow", strings.Join(allowed, ", "))
			writeMessage(w, r, 405, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed))
			return
		}
		send := func(status int, value any, e error) {
			if e != nil {
				writeConfigurationError(w, r, e)
				return
			}
			writeJSON(w, r, status, value)
		}
		if route == "schema" {
			w.Header().Set("Content-Type", "application/schema+json; charset=utf-8")
			w.WriteHeader(200)
			if r.Method != "HEAD" {
				_, _ = w.Write(config.SchemaBundle)
			}
			return
		}
		if r.Method == "GET" || r.Method == "HEAD" {
			switch route {
			case "snapshot":
				v, e := store.Snapshot(r.Context())
				send(200, v, e)
			case "collection":
				v, e := store.List(r.Context(), collection)
				if e == nil && v.Version != "" {
					w.Header().Set("ETag", `"order.`+string(v.Version)+`"`)
				}
				send(200, v, e)
			case "object", "singleton":
				v, head, e := store.Get(r.Context(), collection, id)
				if e == nil {
					w.Header().Set("ETag", `"`+id+"."+string(v.Version)+`"`)
					w.Header().Set("Andaru-Saved-Version", string(head))
				}
				send(200, v, e)
			case "aliases-search":
				values, parseErr := url.ParseQuery(r.URL.RawQuery)
				if parseErr != nil {
					writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configAliasSearchEncodingInvalid))
					return
				}
				q, failure := parseAliasSearchQuery(values)
				if failure != nil {
					failure.write(w, r)
					return
				}
				v, e := store.SearchAliases(r.Context(), q)
				send(200, v, e)
			case "history":
				limit := 50
				var before *config.Version
				for key, values := range r.URL.Query() {
					if (key != "limit" && key != "before") || len(values) != 1 {
						writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configHistoryQueryInvalid))
						return
					}
				}
				if v, ok := r.URL.Query()["limit"]; ok {
					n, e := strconv.Atoi(v[0])
					if e != nil {
						writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configHistoryLimitInvalid))
						return
					}
					limit = n
				}
				if v, ok := r.URL.Query()["before"]; ok {
					n, e := config.ParseVersion(v[0])
					if e != nil {
						writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configHistoryCursorInvalid))
						return
					}
					before = &n
				}
				v, e := store.History(r.Context(), before, limit)
				send(200, v, e)
			case "version":
				version, e := config.ParseVersion(id)
				if e != nil {
					writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configSavedVersionInvalid))
					return
				}
				v, e := store.Version(r.Context(), version)
				send(200, v, e)
			}
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if e != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(e, &tooLarge) {
				writeMessage(w, r, 413, "REQUEST_TOO_LARGE", msg.New(configBodyTooLarge))
			} else {
				writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configBodyUnreadable))
			}
			return
		}
		if route == "upgrade" || route == "upgrade-preview" {
			var request struct {
				Choices              map[string]string `json:"choices"`
				ExpectedSavedVersion config.Version    `json:"expectedSavedVersion"`
			}
			if !strictJSON(raw, &request, "choices", "expectedSavedVersion") {
				writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configChoicesExpected))
				return
			}
			if route == "upgrade-preview" {
				v, e := store.UpgradePreview(r.Context(), request.Choices)
				send(200, v, e)
				return
			}
			actor, ok := actorFromRequest(r)
			if !ok {
				writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
				return
			}
			result, e := store.Upgrade(r.Context(), actor.Actor, request.ExpectedSavedVersion, request.Choices)
			if e == nil {
				w.Header().Set("Andaru-Saved-Version", string(result.SavedVersion))
			}
			send(200, result, e)
			return
		}
		var changes config.Changes
		if route == "changes" {
			changes, e = config.DecodeChanges(raw)
		} else {
			op := config.OpCreate
			var version *config.Version
			if route != "collection" {
				op = map[string]config.Op{"PUT": config.OpReplace, "DELETE": config.OpDelete}[r.Method]
				if route == "order" {
					op = config.OpOrder
				}
				version, e = objectPrecondition(id, r.Header.Values("If-Match"), route != "object")
			}
			target := id
			if route == "singleton" || route == "order" {
				target = "" // the store versions these by collection
			}
			if e == nil {
				changes, e = config.ObjectChange(op, collection, target, version, raw)
			}
			if e == nil && route == "collection" && r.URL.Query().Has("before") {
				changes, e = changes.Before(r.URL.Query().Get("before"))
			}
			// An add-on update: the replace moves the add-on to the catalog entry the client reviewed.
			if e == nil && route == "object" && collection == config.CollectionAddons && r.URL.Query().Has("manifest") {
				changes, e = changes.UpdateAddon(r.URL.Query().Get("manifest"))
			}
			// Uninstalling an add-on: the client chooses whether its settings and secrets stay, with no default.
			if e == nil && route == "object" && collection == config.CollectionAddons && r.Method == "DELETE" {
				changes, e = changes.UninstallAddon(r.URL.Query().Get("settings"))
			}
		}
		if e != nil {
			writeConfigurationError(w, r, e)
			return
		}
		actor, ok := actorFromRequest(r)
		if !ok {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired))
			return
		}
		// The channels are the notifications' settings: whichever route carries a change to them, it takes
		// notifications.manage, and configuration.read too to create or replace one, since a channel is sent the applies
		// and upgrade decisions only that capability sees. shortcut: checked when a channel is saved, not when its
		// saver later loses the capability, nor for other capabilities a notification may require; check per raise if
		// channels get owners.
		channelOp := func(o config.Operation) bool { return o.Collection == config.CollectionChannels }
		sends := func(o config.Operation) bool { return channelOp(o) && o.Op != config.OpDelete } // deleting one sends nothing
		if slices.ContainsFunc(changes.Operations, channelOp) && !hasCapability(actor, authz.NotificationsManage) ||
			slices.ContainsFunc(changes.Operations, sends) && !hasCapability(actor, authz.ConfigurationRead) {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(configNotificationsForbidden))
			return
		}
		isPKICollection := func(c config.Collection) bool {
			return c == config.CollectionCAs || c == config.CollectionCertificates || c == config.CollectionTLSCryptKeys
		}
		if slices.ContainsFunc(changes.Operations, func(o config.Operation) bool { return isPKICollection(o.Collection) }) && !hasCapability(actor, authz.CertificatesManage) {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(configPkiForbidden))
			return
		}
		if slices.ContainsFunc(changes.Operations, func(o config.Operation) bool { return strings.HasPrefix(string(o.Collection), "acme.") }) && !hasCapability(actor, authz.CertificatesManage) {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(configAcmeForbidden))
			return
		}
		// Settings that can make someone an administrator take root or a signed-in session with users.manage, never an API
		// token, which can outlive the session that issued it. configuration.write is the routes'.
		managesUsers := actor.Root || actor.Actor.Kind == authz.ActorAccount && hasCapability(actor, authz.UsersManage)
		// Whoever writes roles can give their own users.manage.
		if !managesUsers && slices.ContainsFunc(changes.Operations, func(o config.Operation) bool { return o.Collection == config.CollectionRoles }) {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(configRolesForbidden))
			return
		}
		// Whoever sets the sign-in provider or its mapping can make themselves an administrator.
		changesOIDC := slices.ContainsFunc(changes.Operations, func(o config.Operation) bool { return o.Collection == config.CollectionOIDC })
		if changesOIDC && !managesUsers {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(configOidcForbidden))
			return
		}
		// Admin's SSH keys open a shell on the box: adding one takes the same. The change must replace the very value read
		// here, which the save checks again, so a key removed meanwhile cannot come back.
		if !managesUsers &&
			slices.ContainsFunc(changes.Operations, func(o config.Operation) bool { return o.Collection == config.CollectionManagement && len(o.Value) > 0 }) {
			current, _, err := store.Get(r.Context(), config.CollectionManagement, string(config.CollectionManagement))
			if err != nil {
				writeMessage(w, r, 503, "STORE_UNAVAILABLE", msg.New(configStorageUnavailable))
				return
			}
			for _, o := range changes.Operations {
				if o.Collection == config.CollectionManagement && o.ExpectedVersion == nil {
					writeMessage(w, r, 428, "PRECONDITION_REQUIRED", msg.New(configVersionRequired))
					return
				}
				if o.Collection == config.CollectionManagement && *o.ExpectedVersion != current.Version {
					writeMessage(w, r, 412, "PRECONDITION_FAILED", msg.New(configChangedSinceRead))
					return
				}
			}
			if addsSSHKey(changes, current.Value) {
				writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(configSSHKeysForbidden))
				return
			}
		}
		var pkiFinishes []func(audit.Result)
		var replacedCertIDs []string
		var replacedCA bool
		if pkiHandler != nil {
			for i := range changes.Operations {
				op := &changes.Operations[i]
				if !isPKICollection(op.Collection) {
					continue
				}
				var action audit.Action
				target := op.ID
				switch op.Op {
				case config.OpCreate:
					action = audit.ActionCertificateCreated
					if target == "" {
						allocated, err := config.NewID(op.Collection)
						if err != nil {
							for _, fin := range pkiFinishes {
								fin(audit.ResultFailure)
							}
							writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(configIdentityAllocationFailed))
							return
						}
						if err := changes.AssignID(i, allocated); err != nil {
							for _, fin := range pkiFinishes {
								fin(audit.ResultFailure)
							}
							writeConfigurationError(w, r, err)
							return
						}
						target = allocated
					}
				case config.OpReplace:
					action = audit.ActionCertificateRenewed
					if op.Collection == config.CollectionCertificates && target != "" {
						replacedCertIDs = append(replacedCertIDs, target)
					} else if op.Collection == config.CollectionCAs && target != "" {
						replacedCA = true
					}
				case config.OpDelete:
					action = audit.ActionCertificateDeleted
				default:
					continue
				}
				if audit.ValidTarget(action, target) {
					fin, ok := pkiHandler.beginAudit(w, r, actor, action, target)
					if !ok {
						for _, prev := range pkiFinishes {
							prev(audit.ResultFailure)
						}
						return
					}
					pkiFinishes = append(pkiFinishes, fin)
				}
			}
		}
		var result config.SaveResult
		var reconcileErr error
		if changesOIDC && pkiHandler != nil {
			// One lock orders this save, and the roles it takes away, against a sign-in's last step.
			e = pkiHandler.coordinator.withAuthorizationLock(r.Context(), func() (err error) {
				if result, err = store.Save(r.Context(), actor.Actor, changes); err == nil {
					reconcileErr = pkiHandler.coordinator.reconcileProviderAccounts(r.Context(), store)
				}
				return err
			})
		} else {
			result, e = store.Save(r.Context(), actor.Actor, changes)
		}
		if e != nil {
			for _, fin := range pkiFinishes {
				fin(audit.ResultFailure)
			}
			writeConfigurationError(w, r, e)
			return
		}
		for _, fin := range pkiFinishes {
			fin(audit.ResultSuccess)
		}
		if pkiHandler != nil && (len(replacedCertIDs) > 0 || replacedCA) {
			var pending []pendingRenewal
			for _, certID := range replacedCertIDs {
				if obj, err := store.PKIObject(r.Context(), config.CollectionCertificates, certID); err == nil {
					if info, _, err := pki.Inspect([]byte(obj.CertPEM)); err == nil {
						pending = append(pending, pendingRenewal{id: certID, r: renewal{name: obj.Name, info: info, source: "manual"}})
					}
				}
			}
			if pkiHandler.certs != nil {
				for _, item := range pending {
					pkiHandler.certs.enqueueRenewal(item.id, item.r)
				}
				if err := pkiHandler.certs.sync(r.Context()); err != nil {
					slog.Warn("cert-sync after certificate replacement; renewal event deferred until retry succeeds", "error", err)
					pkiHandler.certs.nudge()
				}
			} else {
				for _, item := range pending {
					publishCertificateRenewed(pkiHandler.events, item.id, item.r)
				}
			}
		}
		if err := recordLiveLAN(r.Context(), store, actor.Actor); err != nil {
			slog.Error("record the last LAN", "error", err)
		}
		w.Header().Set("Andaru-Saved-Version", string(result.SavedVersion))
		if reconcileErr != nil {
			slog.Error("provider accounts may keep roles the saved settings took away", "error", reconcileErr)
			writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(configOidcNotReconciled))
			return
		}
		if route == "changes" {
			send(200, result, nil)
			return
		}
		if route == "order" {
			// Built from this save alone: re-reading could return a later save's list.
			var order []string
			for _, item := range result.Items {
				if item.Collection == collection && item.ID == string(collection) && json.Unmarshal(raw, &order) == nil {
					w.Header().Set("ETag", `"order.`+string(item.Version)+`"`)
					send(200, struct {
						State        string         `json:"state"`
						SavedVersion config.Version `json:"savedVersion"`
						Version      config.Version `json:"version"`
						Order        []string       `json:"order"`
					}{"saved", result.SavedVersion, item.Version, order}, nil)
					return
				}
			}
			writeMessage(w, r, 503, "STORE_UNAVAILABLE", msg.New(configSavedResponseUnavailable))
			return
		}
		if r.Method == "DELETE" {
			send(200, struct {
				State        string         `json:"state"`
				SavedVersion config.Version `json:"savedVersion"`
			}{"saved", result.SavedVersion}, nil)
			return
		}
		status := 200
		if r.Method == "POST" {
			status = 201
			id = result.Created["object"]
			// The path the client used, which for the NAT lists is not the dotted collection name.
			w.Header().Set("Location", strings.TrimSuffix(r.URL.Path, "/")+"/"+id)
		}
		for _, item := range result.Items {
			if item.Collection == collection && item.ID == id {
				send(status, config.ObjectView{Value: item.Value, Version: item.Version}, nil)
				return
			}
		}
		writeMessage(w, r, 503, "STORE_UNAVAILABLE", msg.New(configSavedResponseUnavailable))
	})
}
func objectPrecondition(id string, tags []string, whole bool) (*config.Version, error) {
	if len(tags) == 0 {
		return nil, nil
	}
	if len(tags) != 1 {
		return nil, &config.Fault{Code: "INVALID_REQUEST"}
	}
	tag := tags[0]
	if tag == "" {
		return nil, nil
	}
	if len(tag) < 3 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return nil, &config.Fault{Code: "INVALID_REQUEST"}
	}
	inner := tag[1 : len(tag)-1]
	if strings.ContainsAny(inner, "\" ,\r\n\t") {
		return nil, &config.Fault{Code: "INVALID_REQUEST"}
	}
	// Singleton tags are named after their collection, which may itself contain a dot.
	at := strings.LastIndex(inner, ".")
	identity, number, ok := inner[:max(at, 0)], inner[at+1:], at > 0
	if !ok || identity == "" {
		return nil, &config.Fault{Code: "INVALID_REQUEST"}
	}
	v, e := config.ParseVersion(number)
	if e != nil {
		return nil, &config.Fault{Code: "INVALID_REQUEST"}
	}
	if identity != id {
		if whole {
			// A singleton's or list's tag names that resource alone; another's must not pass as "unset".
			return nil, &config.Fault{Code: "PRECONDITION_FAILED"}
		}
		v = "0"
	}
	return &v, nil
}

// clientClosedRequest is nginx's status for a request its client abandoned before the response.
const clientClosedRequest = 499

// daemonKey holds, in a request's context, the server's own (serveHTTP), which ends when the engine stops.
type daemonKey struct{}

// clientLeft reports whether r, served by serveHTTP, was cancelled because its client went away while the engine
// runs: not because it is stopping, nor a request the engine makes of itself (the install seed), which has no client.
func clientLeft(r *http.Request) bool {
	daemon, ok := r.Context().Value(daemonKey{}).(context.Context)
	return ok && daemon.Err() == nil && errors.Is(r.Context().Err(), context.Canceled)
}

func writeConfigurationError(w http.ResponseWriter, r *http.Request, e error) {
	if clientLeft(r) {
		// The client gave up on the request, which is what failed, not storage: nginx's 499, which it never reads.
		w.WriteHeader(clientClosedRequest)
		return
	}
	var f *config.Fault
	if !errors.As(e, &f) {
		writeMessage(w, r, 503, "STORE_UNAVAILABLE", msg.New(configStorageUnavailable))
		return
	}
	// The status's own sentence in the UI; the details say what is wrong.
	status, m := 503, msg.New(configStorageUnavailable)
	switch f.Code {
	case "INVALID_REQUEST":
		status, m = 400, msg.New(msg.RequestInvalid)
	case "FORBIDDEN":
		status, m = 403, msg.New(configForbidden)
	case "NOT_FOUND":
		status, m = 404, msg.New(msg.NotFound)
	case "PRECONDITION_FAILED":
		status, m = 412, msg.New(configChangedSinceRead)
	case "SETTINGS_UPGRADE_PENDING":
		status, m = 409, msg.New(configUpgradePending)
	case "REQUEST_TOO_LARGE":
		status, m = 413, msg.New(configRequestTooLarge)
	case "VALIDATION_FAILED":
		status, m = 422, msg.New(msg.RequestInvalid)
	case "PRECONDITION_REQUIRED":
		status, m = 428, msg.New(configVersionRequired)
	}
	details := f.Details
	if details == nil {
		details = []config.FieldError{}
	}
	writeJSON(w, r, status, errorResponse{Error: errorBody{Code: f.Code, Message: m.Error(), Key: string(m.Key), Details: details, Current: f.Current}})
}

func recordLiveLAN(ctx context.Context, store *config.Store, actor authz.Actor) error {
	body, live, err := liveLAN(ctx, generation.Dir(store.Directory()), store)
	if !live {
		return err
	}
	return kept.RecordLiveLAN(ctx, kept.Root, store.Directory(), actor, body, err)
}

// liveLAN is the LAN closure of the live generation in dir (live), which a factory reset keeps, or why it could not be
// read; with no live generation, it is not live.
func liveLAN(ctx context.Context, dir string, store *config.Store) (body []byte, live bool, err error) {
	p, err := generation.ReadPointers(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if p.Live == nil {
		return nil, false, nil
	}
	g, err := generation.Read(dir, *p.Live)
	if err != nil {
		return nil, false, err
	}
	if g.Standby {
		// The standby configuration's LAN, at the standby address: a reset node does not take over the active node's.
		body, err = os.ReadFile(generation.LANClosurePath(dir, g.ID))
	} else {
		body, err = store.ManagementLAN(ctx, g.SavedVersion)
	}
	return body, true, err
}

// aliasSearchInvalid refuses an alias search query with m.
func aliasSearchInvalid(m *msg.Error) *apiFailure {
	return failure(http.StatusBadRequest, "INVALID_REQUEST", m)
}

func parseAliasSearchQuery(values url.Values) (config.AliasSearchQuery, *apiFailure) {
	allowed := map[string]bool{
		"type": true, "q": true, "kind": true, "family": true,
		"excludeGroups": true, "exclude": true, "limit": true, "lists": true,
	}
	for key, vals := range values {
		if !allowed[key] || len(vals) != 1 {
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchInvalid))
		}
	}
	out := config.AliasSearchQuery{
		Type:    values.Get("type"),
		Query:   values.Get("q"),
		Kind:    values.Get("kind"),
		Family:  values.Get("family"),
		Exclude: values.Get("exclude"),
		Limit:   20,
	}
	if out.Type != "addresses" && out.Type != "ports" {
		return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchTypeInvalid))
	}
	if !utf8.ValidString(out.Query) || utf8.RuneCountInString(out.Query) > 256 {
		return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchQueryInvalid))
	}
	if !utf8.ValidString(out.Exclude) || utf8.RuneCountInString(out.Exclude) > 128 {
		return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchExcludeInvalid))
	}
	if out.Kind != "" {
		validKinds := []string{"host", "network", "range", "group", "url", "hostnames"}
		if out.Type == "ports" {
			validKinds = []string{"tcp", "udp", "icmp", "icmpv6", "group"}
		}
		if !slices.Contains(validKinds, out.Kind) {
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchKindInvalid))
		}
	}
	if out.Family != "" {
		if out.Type != "addresses" || (out.Family != "ipv4" && out.Family != "ipv6") {
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchFamilyInvalid))
		}
	}
	if raw, ok := values["excludeGroups"]; ok {
		switch raw[0] {
		case "true":
			out.ExcludeGroups = true
		case "false":
			out.ExcludeGroups = false
		default:
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchExcludeGroupsInvalid))
		}
	}
	if raw, ok := values["lists"]; ok {
		if out.Type != "addresses" || (raw[0] != "true" && raw[0] != "false") {
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchListsInvalid))
		}
		out.Lists = raw[0] == "true"
	}
	if raw, ok := values["limit"]; ok {
		n, err := strconv.Atoi(raw[0])
		if err != nil || n < 1 || n > 50 {
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchLimitInvalid))
		}
		out.Limit = n
	}
	return out, nil
}

// addsSSHKey reports whether changes give management.ssh a key that current, the saved management value, lacks.
// Keys compare by their key material, so whitespace or a comment changed on a saved key adds nothing.
func addsSSHKey(changes config.Changes, current json.RawMessage) bool {
	material := func(line string) string {
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
			return string(key.Marshal())
		}
		return line
	}
	keys := func(raw json.RawMessage) []string {
		var m struct {
			SSH *struct {
				Keys []string `json:"keys"`
			} `json:"ssh"`
		}
		if json.Unmarshal(raw, &m) != nil || m.SSH == nil {
			return nil
		}
		out := make([]string, len(m.SSH.Keys))
		for i, k := range m.SSH.Keys {
			out[i] = material(k)
		}
		return out
	}
	have := keys(current)
	for _, o := range changes.Operations {
		if o.Collection == config.CollectionManagement && slices.ContainsFunc(keys(o.Value), func(k string) bool { return !slices.Contains(have, k) }) {
			return true
		}
	}
	return false
}
