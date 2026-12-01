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
	configPkiForbidden                    msg.Key = "api.config.pkiForbidden"
	configPostRequired                    msg.Key = "api.config.postRequired"
	configRecoveryNetworkNotStored        msg.Key = "api.config.recoveryNetworkNotStored"
	configRequestTooLarge                 msg.Key = "api.config.requestTooLarge"
	configSavedResponseUnavailable        msg.Key = "api.config.savedResponseUnavailable"
	configSavedVersionInvalid             msg.Key = "api.config.savedVersionInvalid"
	configStateDirectoryMissing           msg.Key = "api.config.stateDirectoryMissing"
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
		collection, id := "", ""
		var allowed []string
		switch {
		case len(parts) == 2 && parts[0] == "kept" && parts[1] == "recovery":
			if r.Method != http.MethodPost {
				writeMessage(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", msg.New(configPostRequired, "POST is required."))
				return
			}
			if _, err := os.Lstat(store.Directory()); err != nil {
				writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(configStateDirectoryMissing, "The state directory is missing."))
				return
			}
			if err := writeRecovery(r.Context(), store); errors.Is(err, config.ErrUpgradePending) {
				writeConfigurationError(w, r, err)
				return
			} else if err != nil {
				slog.Error("store the recovery network", "error", err)
				writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(configRecoveryNetworkNotStored, "The recovery network was not stored."))
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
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
		case len(parts) == 3 && parts[0] == "config" && parts[1] == "nat" && parts[2] == "outbound",
			len(parts) == 2 && parts[0] == "config" && (parts[1] == "management" || parts[1] == "dns" || parts[1] == "upnp"):
			// A singleton: one object without an ID, version-checked like any other.
			collection = strings.Join(parts[1:], ".")
			route, id = "singleton", collection
			allowed = []string{"GET", "HEAD", "PUT", "DELETE"}
		case len(parts) >= 2 && parts[0] == "config" && (parts[1] == "rules" ||
			len(parts) >= 3 && parts[1] == "nat" && (parts[2] == "port-forwards" || parts[2] == "one-to-one")):
			// An ordered list: its entries, and their order as a resource of its own.
			collection = "rules"
			rest := parts[2:]
			if parts[1] == "nat" {
				collection, rest = map[string]string{"port-forwards": "nat.portForwards", "one-to-one": "nat.oneToOne"}[parts[2]], parts[3:]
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
			parts[1] == "notifications" && parts[2] == "channels"):
			collection = parts[1] + "." + parts[2]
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
			collection = "vpn." + parts[2]
			if len(parts) == 3 {
				route = "collection"
				allowed = []string{"GET", "HEAD", "POST"}
			} else if len(parts) == 4 && parts[3] != "" {
				route, id = "object", parts[3]
				allowed = []string{"GET", "HEAD", "PUT", "DELETE"}
			}
		case len(parts) >= 2 && parts[0] == "config" && slices.Contains([]string{"links", "segments", "zones", "roles", "dhcp", "dhcp6", "virtualAddresses", "addons", "routes", "ddns"}, parts[1]):
			collection = parts[1]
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
			writeMessage(w, r, 404, "NOT_FOUND", msg.New(msg.NotFound, "Resource not found."))
			return
		}
		if !slices.Contains(allowed, r.Method) {
			w.Header().Set("Allow", strings.Join(allowed, ", "))
			writeMessage(w, r, 405, "METHOD_NOT_ALLOWED", msg.New(msg.MethodNotAllowed, "Method not allowed."))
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
					writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configAliasSearchEncodingInvalid, "Invalid alias search query encoding."))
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
						writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configHistoryQueryInvalid, "Invalid history query."))
						return
					}
				}
				if v, ok := r.URL.Query()["limit"]; ok {
					n, e := strconv.Atoi(v[0])
					if e != nil {
						writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configHistoryLimitInvalid, "Invalid history limit."))
						return
					}
					limit = n
				}
				if v, ok := r.URL.Query()["before"]; ok {
					n, e := config.ParseVersion(v[0])
					if e != nil {
						writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configHistoryCursorInvalid, "Invalid history cursor."))
						return
					}
					before = &n
				}
				v, e := store.History(r.Context(), before, limit)
				send(200, v, e)
			case "version":
				version, e := config.ParseVersion(id)
				if e != nil {
					writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configSavedVersionInvalid, "Invalid saved version."))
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
				writeMessage(w, r, 413, "REQUEST_TOO_LARGE", msg.New(configBodyTooLarge, "Request body exceeds its size limit."))
			} else {
				writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configBodyUnreadable, "Could not read request body."))
			}
			return
		}
		if route == "upgrade" || route == "upgrade-preview" {
			var request struct {
				Choices              map[string]string `json:"choices"`
				ExpectedSavedVersion config.Version    `json:"expectedSavedVersion"`
			}
			if !strictJSON(raw, &request, "choices", "expectedSavedVersion") {
				writeMessage(w, r, 400, "INVALID_REQUEST", msg.New(configChoicesExpected, "Expected choices and, to save them, expectedSavedVersion."))
				return
			}
			if route == "upgrade-preview" {
				v, e := store.UpgradePreview(r.Context(), request.Choices)
				send(200, v, e)
				return
			}
			actor, ok := actorFromRequest(r)
			if !ok {
				writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired, "A verified actor is required."))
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
			op := "create"
			var version *config.Version
			if route != "collection" {
				op = map[string]string{"PUT": "replace", "DELETE": "delete"}[r.Method]
				if route == "order" {
					op = "order"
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
			if e == nil && route == "object" && collection == "addons" && r.URL.Query().Has("manifest") {
				changes, e = changes.UpdateAddon(r.URL.Query().Get("manifest"))
			}
			// Uninstalling an add-on: the client chooses whether its settings and secrets stay, with no default.
			if e == nil && route == "object" && collection == "addons" && r.Method == "DELETE" {
				changes, e = changes.UninstallAddon(r.URL.Query().Get("settings"))
			}
		}
		if e != nil {
			writeConfigurationError(w, r, e)
			return
		}
		actor, ok := actorFromRequest(r)
		if !ok {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(msg.ActorRequired, "A verified actor is required."))
			return
		}
		// The channels are the notifications' settings: whichever route carries a change to them, it takes
		// notifications.manage, and configuration.read too to create or replace one, since a channel is sent the applies
		// and upgrade decisions only that capability sees. shortcut: checked when a channel is saved, not when its
		// saver later loses the capability, nor for other capabilities a notification may require; check per raise if
		// channels get owners.
		channelOp := func(o config.Operation) bool { return o.Collection == "notifications.channels" }
		sends := func(o config.Operation) bool { return channelOp(o) && o.Op != "delete" } // deleting one sends nothing
		if slices.ContainsFunc(changes.Operations, channelOp) && !hasCapability(actor, authz.NotificationsManage) ||
			slices.ContainsFunc(changes.Operations, sends) && !hasCapability(actor, authz.ConfigurationRead) {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(configNotificationsForbidden, "Changing notification channels requires notifications.manage, and configuration.read unless deleting."))
			return
		}
		isPKICollection := func(c string) bool {
			return c == "pki.cas" || c == "pki.certificates" || c == "pki.tlsCryptKeys"
		}
		if slices.ContainsFunc(changes.Operations, func(o config.Operation) bool { return isPKICollection(o.Collection) }) && !hasCapability(actor, authz.CertificatesManage) {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(configPkiForbidden, "Changing PKI objects requires certificates.manage."))
			return
		}
		if slices.ContainsFunc(changes.Operations, func(o config.Operation) bool { return strings.HasPrefix(o.Collection, "acme.") }) && !hasCapability(actor, authz.CertificatesManage) {
			writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(configAcmeForbidden, "Changing ACME accounts and orders requires certificates.manage."))
			return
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
				case "create":
					action = audit.ActionCertificateCreated
					if target == "" {
						allocated, err := config.NewID(op.Collection)
						if err != nil {
							for _, fin := range pkiFinishes {
								fin(audit.ResultFailure)
							}
							writeMessage(w, r, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", msg.New(configIdentityAllocationFailed, "Identity allocation failed."))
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
				case "replace":
					action = audit.ActionCertificateRenewed
					if op.Collection == "pki.certificates" && target != "" {
						replacedCertIDs = append(replacedCertIDs, target)
					} else if op.Collection == "pki.cas" && target != "" {
						replacedCA = true
					}
				case "delete":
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
		result, e := store.Save(r.Context(), actor.Actor, changes)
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
				if obj, err := store.PKIObject(r.Context(), "pki.certificates", certID); err == nil {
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
		if route == "changes" {
			send(200, result, nil)
			return
		}
		if route == "order" {
			// Built from this save alone: re-reading could return a later save's list.
			var order []string
			for _, item := range result.Items {
				if item.Collection == collection && item.ID == collection && json.Unmarshal(raw, &order) == nil {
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
			writeMessage(w, r, 503, "STORE_UNAVAILABLE", msg.New(configSavedResponseUnavailable, "Saved response is unavailable; read current state before retrying."))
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
		writeMessage(w, r, 503, "STORE_UNAVAILABLE", msg.New(configSavedResponseUnavailable, "Saved response is unavailable; read current state before retrying."))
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
func writeConfigurationError(w http.ResponseWriter, r *http.Request, e error) {
	var f *config.Fault
	if !errors.As(e, &f) {
		writeMessage(w, r, 503, "STORE_UNAVAILABLE", msg.New(configStorageUnavailable, "Configuration storage is unavailable; inspect the engine journal."))
		return
	}
	// The status's own sentence in the UI; the details say what is wrong.
	status, m := 503, msg.New(configStorageUnavailable, http.StatusText(503))
	switch f.Code {
	case "INVALID_REQUEST":
		status, m = 400, msg.New(msg.RequestInvalid, http.StatusText(400))
	case "FORBIDDEN":
		status, m = 403, msg.New(configForbidden, http.StatusText(403))
	case "NOT_FOUND":
		status, m = 404, msg.New(msg.NotFound, http.StatusText(404))
	case "PRECONDITION_FAILED":
		status, m = 412, msg.New(configChangedSinceRead, http.StatusText(412))
	case "SETTINGS_UPGRADE_PENDING":
		status, m = 409, msg.New(configUpgradePending, http.StatusText(409))
	case "REQUEST_TOO_LARGE":
		status, m = 413, msg.New(configRequestTooLarge, http.StatusText(413))
	case "VALIDATION_FAILED":
		status, m = 422, msg.New(msg.RequestInvalid, http.StatusText(422))
	case "PRECONDITION_REQUIRED":
		status, m = 428, msg.New(configVersionRequired, http.StatusText(428))
	}
	details := f.Details
	if details == nil {
		details = []config.FieldError{}
	}
	writeJSON(w, r, status, errorResponse{Error: errorBody{Code: f.Code, Message: m.Log, Key: string(m.Key), Details: details, Current: f.Current}})
}

func recordLiveLAN(ctx context.Context, store *config.Store, actor authz.Actor) error {
	dir := generation.Dir(store.Directory())
	p, err := generation.ReadPointers(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if p.Live == nil {
		return nil
	}
	g, err := generation.Read(dir, *p.Live)
	if err != nil {
		return err
	}
	body, err := store.ManagementLAN(ctx, g.SavedVersion)
	return kept.RecordLiveLAN(ctx, kept.Root, store.Directory(), actor, body, err)
}

// recoveryKeptRoot is the test seam. Production leaves it empty.
var recoveryKeptRoot string

func writeRecovery(ctx context.Context, store *config.Store) error {
	input, err := store.ApplyInput(ctx, nil)
	if err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Declaration json.RawMessage   `json:"declaration"`
		Secrets     map[string]string `json:"secrets"`
	}{input.Value, input.Secrets})
	if err != nil {
		return err
	}
	var keptStore *kept.Store
	if recoveryKeptRoot != "" {
		keptStore, err = kept.OpenIn(recoveryKeptRoot, store.Directory())
	} else {
		keptStore, err = kept.Open(store.Directory())
	}
	if err != nil {
		return err
	}
	return keptStore.Put(ctx, "recovery", body, true)
}

// aliasSearchInvalid refuses an alias search query with m.
func aliasSearchInvalid(m *msg.Error) *apiFailure {
	return failure(http.StatusBadRequest, "INVALID_REQUEST", m)
}

func parseAliasSearchQuery(values url.Values) (config.AliasSearchQuery, *apiFailure) {
	allowed := map[string]bool{
		"type": true, "q": true, "kind": true, "family": true,
		"excludeGroups": true, "exclude": true, "limit": true,
	}
	for key, vals := range values {
		if !allowed[key] || len(vals) != 1 {
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchInvalid, "Invalid alias search query."))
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
		return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchTypeInvalid, "Alias search type must be addresses or ports."))
	}
	if !utf8.ValidString(out.Query) || utf8.RuneCountInString(out.Query) > 256 {
		return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchQueryInvalid, "Alias search query is invalid or too long."))
	}
	if !utf8.ValidString(out.Exclude) || utf8.RuneCountInString(out.Exclude) > 128 {
		return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchExcludeInvalid, "Alias search exclude ID is invalid or too long."))
	}
	if out.Kind != "" {
		validKinds := []string{"host", "network", "range", "group", "url", "hostnames"}
		if out.Type == "ports" {
			validKinds = []string{"tcp", "udp", "icmp", "icmpv6", "group"}
		}
		if !slices.Contains(validKinds, out.Kind) {
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchKindInvalid, "Invalid alias kind for this search type."))
		}
	}
	if out.Family != "" {
		if out.Type != "addresses" || (out.Family != "ipv4" && out.Family != "ipv6") {
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchFamilyInvalid, "Invalid alias family filter."))
		}
	}
	if raw, ok := values["excludeGroups"]; ok {
		switch raw[0] {
		case "true":
			out.ExcludeGroups = true
		case "false":
			out.ExcludeGroups = false
		default:
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchExcludeGroupsInvalid, "Invalid excludeGroups flag."))
		}
	}
	if raw, ok := values["limit"]; ok {
		n, err := strconv.Atoi(raw[0])
		if err != nil || n < 1 || n > 50 {
			return config.AliasSearchQuery{}, aliasSearchInvalid(msg.New(configAliasSearchLimitInvalid, "Alias search limit must be between 1 and 50."))
		}
		out.Limit = n
	}
	return out, nil
}
