package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the API's access checks.
const (
	securityCapabilityMissing msg.Key = "api.security.capabilityMissing"
	securityIdentityRequired  msg.Key = "api.security.identityRequired"
)

type routeCapability struct {
	Method     string
	Path       string
	Capability authz.Capability
}

type requestActor struct {
	Actor              authz.Actor
	Source             string
	AccountID          string
	AccountKind        identity.AccountKind
	RoleIDs            []string
	SessionSelector    string
	AuthorizationEpoch uint64
	TokenScope         []authz.Capability
	Capabilities       []authz.Capability
	Root               bool
	// Admin marks a signed-in session of the web interface's main administrator (identity.MainAdmin), whose password is
	// also the console's; never an API token.
	Admin bool
}

type authenticatedActorKey struct{}

var engineRoutes = buildEngineRoutes()

func buildEngineRoutes() []routeCapability {
	var routes []routeCapability
	add := func(capability authz.Capability, path string, methods ...string) {
		for _, method := range methods {
			routes = append(routes, routeCapability{Method: method, Path: path, Capability: capability})
		}
	}
	read := []string{http.MethodGet, http.MethodHead}
	add(authz.StatusRead, "/api/v1/status/prefixes", read...)
	add(authz.StatusRead, "/api/v1/status/leases", read...)
	add(authz.StatusRead, "/api/v1/status/lldp", read...)
	add(authz.StatusRead, "/api/v1/status/offloads", read...)
	add(authz.StatusRead, "/api/v1/status/links", read...)
	add(authz.StatusRead, "/api/v1/status/system", read...)
	add(authz.StatusRead, "/api/v1/status/usage", read...)
	add(authz.StatusRead, "/api/v1/status/traffic", read...)
	add(authz.StatusRead, "/api/v1/status/connections", read...)
	add(authz.StatusRead, "/api/v1/openapi.json", read...)
	add(authz.BackupsCreate, "/api/v1/backups", http.MethodPost)
	add(authz.BackupsRestore, "/api/v1/restores/preview", http.MethodPost)
	add(authz.BackupsRestore, "/api/v1/restores", http.MethodPost)
	add(authz.BackupsRestore, "/api/v1/system/factory-reset", http.MethodGet, http.MethodPost)
	for action, method := range syncActions {
		methods := []string{method}
		if method == http.MethodGet {
			methods = read
		}
		add(syncCapability(action), strings.TrimSuffix(syncAPIPath+"/"+action, "/"), methods...)
	}
	add(authz.ConfigurationRead, "/api/v1/schema", read...)
	add(authz.ConfigurationRead, "/api/v1/config", read...)
	add(authz.ConfigurationRead, "/api/v1/config/{collection}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/{collection}", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/{collection}/{id}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/{collection}/{id}", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationWrite, "/api/v1/config/changes", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/upgrade/preview", http.MethodPost)
	add(authz.ConfigurationWrite, "/api/v1/config/upgrade", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/versions", read...)
	add(authz.ConfigurationRead, "/api/v1/versions/{id}", read...)
	add(authz.ConfigurationRead, "/api/v1/versions/retention", read...)
	add(authz.ConfigurationRead, "/api/v1/preview/network", read...)
	add(authz.ConfigurationRead, trafficSimulatePath, http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/applies", read...)
	add(authz.ConfigurationApply, "/api/v1/applies", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/applies/{id}", read...)
	add(authz.ConfigurationConfirm, "/api/v1/applies/{id}/confirmation", http.MethodPost)
	add(authz.ConfigurationApply, "/api/v1/applies/{id}/rollback", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/rules", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/rules", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/rules/{id}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/rules/{id}", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationWrite, "/api/v1/config/rules/order", http.MethodPut)
	add(authz.ConfigurationRead, "/api/v1/config/aliases/search", read...)
	add(authz.ConfigurationRead, "/api/v1/config/aliases/{kind}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/aliases/{kind}", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/aliases/{kind}/{id}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/aliases/{kind}/{id}", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationRead, "/api/v1/aliases/addresses/status", read...)
	add(authz.ConfigurationWrite, "/api/v1/aliases/addresses/{id}/refresh", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/notifications/channels", read...)
	add(authz.NotificationsManage, "/api/v1/config/notifications/channels", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/notifications/channels/{id}", read...)
	add(authz.NotificationsManage, "/api/v1/config/notifications/channels/{id}", http.MethodPut, http.MethodDelete)
	for _, kind := range []string{"cas", "certificates", "tls-crypt-keys"} {
		add(authz.ConfigurationRead, "/api/v1/config/pki/"+kind, read...)
		add(authz.CertificatesManage, "/api/v1/config/pki/"+kind, http.MethodPost)
		add(authz.ConfigurationRead, "/api/v1/config/pki/"+kind+"/{id}", read...)
		add(authz.CertificatesManage, "/api/v1/config/pki/"+kind+"/{id}", http.MethodPut, http.MethodDelete)
	}
	for _, kind := range []string{"accounts", "orders"} {
		add(authz.ConfigurationRead, "/api/v1/config/acme/"+kind, read...)
		add(authz.CertificatesManage, "/api/v1/config/acme/"+kind, http.MethodPost)
		add(authz.ConfigurationRead, "/api/v1/config/acme/"+kind+"/{id}", read...)
		add(authz.CertificatesManage, "/api/v1/config/acme/"+kind+"/{id}", http.MethodPut, http.MethodDelete)
	}
	add(authz.ConfigurationRead, "/api/v1/config/vpn/wireguard", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/vpn/wireguard", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/vpn/wireguard/{id}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/vpn/wireguard/{id}", http.MethodPut, http.MethodDelete)
	add(authz.VPNRead, "/api/v1/status/vpn/wireguard", read...)
	add(authz.VPNControl, "/api/v1/vpn/wireguard/keypair", http.MethodPost)
	add(authz.VPNControl, "/api/v1/vpn/wireguard/{id}/peers/{peerId}/config", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/vpn/ipsec", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/vpn/ipsec", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/vpn/ipsec/{id}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/vpn/ipsec/{id}", http.MethodPut, http.MethodDelete)
	add(authz.VPNRead, "/api/v1/status/vpn/ipsec", read...)
	add(authz.VPNControl, "/api/v1/vpn/ipsec/{id}/initiate", http.MethodPost)
	add(authz.VPNControl, "/api/v1/vpn/ipsec/{id}/terminate", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/ddns", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/ddns", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/ddns/{id}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/ddns/{id}", http.MethodPut, http.MethodDelete)
	add(authz.StatusRead, "/api/v1/status/ddns", read...)
	add(authz.StatusRead, pfbStatusPath, read...)
	add(authz.ConfigurationWrite, pfbUpdatePath, http.MethodPost)
	add(authz.ConfigurationRead, pfbCatalogPath, read...)
	add(authz.ConfigurationApply, pfbCatalogPath, http.MethodPost)
	add(authz.ConfigurationRead, pfbCountriesPath, read...)
	add(authz.ConfigurationRead, pfbDoHServersPath, read...)
	add(authz.ConfigurationWrite, pfbTextCheckPath, http.MethodPost)
	add(authz.ConfigurationWrite, pfbUpstreamCheckPath, http.MethodPost)
	add(authz.ConfigurationRead, pfbUnlocksPath, read...)
	add(authz.ConfigurationRead, pfbAddressPath+"{address}", read...)
	add(authz.ConfigurationApply, pfbUnlocksPath, http.MethodPost)
	add(authz.ConfigurationApply, pfbUnlockPath+"{address}", http.MethodDelete)
	add(authz.ConfigurationWrite, "/api/v1/ddns/{id}/update", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/upnp", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/upnp", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationRead, "/api/v1/config/metrics", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/metrics", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationRead, "/api/v1/config/logs", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/logs", http.MethodPut, http.MethodDelete)
	add(authz.LogsRead, "/api/v1/logs", read...)
	add(authz.ConfigurationRead, "/api/v1/config/system", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/system", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationRead, "/api/v1/config/oidc", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/oidc", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationRead, "/api/v1/config/clock", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/clock", http.MethodPut, http.MethodDelete)
	for _, kind := range []string{"ipFeeds", "ipLists", "dnsFeeds", "dnsLists", "users", "userGroups", "policies", "scripts", "hooks", "credentials"} {
		add(authz.ConfigurationRead, "/api/v1/config/pfblockerng/"+kind, read...)
		add(authz.ConfigurationWrite, "/api/v1/config/pfblockerng/"+kind, http.MethodPost)
		add(authz.ConfigurationRead, "/api/v1/config/pfblockerng/"+kind+"/{id}", read...)
		add(authz.ConfigurationWrite, "/api/v1/config/pfblockerng/"+kind+"/{id}", http.MethodPut, http.MethodDelete)
	}
	add(authz.ConfigurationWrite, "/api/v1/config/pfblockerng/ipLists/order", http.MethodPut)
	add(authz.ConfigurationWrite, "/api/v1/config/pfblockerng/dnsLists/order", http.MethodPut)
	add(authz.ConfigurationWrite, "/api/v1/config/pfblockerng/policies/order", http.MethodPut)
	add(authz.ConfigurationWrite, "/api/v1/config/pfblockerng/hooks/order", http.MethodPut)
	for _, settings := range []string{"ipSettings", "dnsSettings"} {
		add(authz.ConfigurationRead, "/api/v1/config/pfblockerng/"+settings, read...)
		add(authz.ConfigurationWrite, "/api/v1/config/pfblockerng/"+settings, http.MethodPut, http.MethodDelete)
	}
	add(authz.StatusRead, "/api/v1/status/upnp", read...)
	add(authz.StatusRead, "/api/v1/status/rule-counters", read...)
	add(authz.ConfigurationApply, "/api/v1/upnp/mappings/clear", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/vpn/openvpn", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/vpn/openvpn", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/vpn/openvpn/{id}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/vpn/openvpn/{id}", http.MethodPut, http.MethodDelete)
	add(authz.VPNRead, "/api/v1/status/vpn/openvpn", read...)
	add(authz.VPNControl, "/api/v1/vpn/openvpn/{id}/client-profile", http.MethodPost)
	// It stores keys; the handler also requires configuration.write for the instance.
	add(authz.CertificatesManage, "/api/v1/vpn/openvpn/import-profile", http.MethodPost)
	add(authz.VPNControl, "/api/v1/vpn/openvpn/{id}/clients/{cid}/disconnect", http.MethodPost)
	add(authz.CertificatesRead, "/api/v1/status/acme", read...)
	add(authz.CertificatesManage, "/api/v1/acme/orders/{id}/renew", http.MethodPost)
	add(authz.CertificatesManage, "/api/v1/acme/orders/{id}/test-staging", http.MethodPost)
	add(authz.CertificatesManage, "/api/v1/pki/cas/generate", http.MethodPost)
	add(authz.CertificatesManage, "/api/v1/pki/certificates/generate", http.MethodPost)
	add(authz.CertificatesManage, "/api/v1/pki/cas/import", http.MethodPost)
	add(authz.CertificatesManage, "/api/v1/pki/certificates/import", http.MethodPost)
	add(authz.CertificatesManage, "/api/v1/pki/tls-crypt-keys/generate", http.MethodPost)
	add(authz.CertificatesManage, "/api/v1/pki/tls-crypt-keys/import", http.MethodPost)
	add(authz.CertificatesRead, "/api/v1/pki/cas/{id}/pem", read...)
	add(authz.CertificatesRead, "/api/v1/pki/certificates/{id}/pem", read...)
	add(authz.CertificatesManage, "/api/v1/pki/certificates/{id}/revoke", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/management", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/management", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationRead, "/api/v1/config/nat/outbound", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/nat/outbound", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationRead, "/api/v1/config/dns", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/dns", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationRead, "/api/v1/config/nat/{list}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/nat/{list}", http.MethodPost)
	add(authz.ConfigurationRead, "/api/v1/config/nat/{list}/{id}", read...)
	add(authz.ConfigurationWrite, "/api/v1/config/nat/{list}/{id}", http.MethodPut, http.MethodDelete)
	add(authz.ConfigurationWrite, "/api/v1/config/nat/{list}/order", http.MethodPut)
	add(authz.UsersRead, "/api/v1/capabilities", read...)
	add(authz.UsersRead, "/api/v1/roles", read...)
	add(authz.UsersRead, "/api/v1/users", read...)
	add(authz.UsersManage, "/api/v1/users", http.MethodPost)
	add(authz.UsersRead, "/api/v1/users/{id}", read...)
	add(authz.UsersManage, "/api/v1/users/{id}", http.MethodPatch, http.MethodDelete)
	add(authz.UsersManage, "/api/v1/users/{id}/password", http.MethodPut)
	add(authz.TokensManageSelf, "/api/v1/tokens", read...)
	add(authz.TokensManageSelf, "/api/v1/tokens", http.MethodPost)
	add(authz.TokensManageSelf, "/api/v1/tokens/{selector}", http.MethodDelete)
	add(authz.NotificationsRead, "/api/v1/notifications", read...)
	add(authz.NotificationsManage, "/api/v1/notifications/{id}/dismiss", http.MethodPost)
	add(authz.NotificationsManage, "/api/v1/notifications/channels/{id}/test", http.MethodPost)
	add(authz.AuditRead, "/api/v1/audit/events", read...)
	add(authz.AuditRead, "/api/v1/audit/export", read...)
	add(authz.StatusRead, "/api/v1/fleet/state", read...)
	add(authz.StatusRead, "/api/v1/fleet/devices", read...)
	add(authz.StatusRead, "/api/v1/fleet/devices/{id}", read...)
	add(authz.StatusRead, "/api/v1/fleet/topology", read...)
	add(authz.StatusRead, "/api/v1/fleet/vlans/flow", read...)
	add(authz.StatusRead, "/api/v1/fleet/clients", read...)
	add(authz.ConfigurationRead, "/api/v1/fleet/targets", read...)
	add(authz.ConfigurationWrite, "/api/v1/fleet/targets", http.MethodPost)
	add(authz.ConfigurationWrite, "/api/v1/fleet/targets/{id}", http.MethodDelete)
	add(authz.ConfigurationWrite, "/api/v1/fleet/targets/{id}/poll", http.MethodPost)
	add(authz.ConfigurationWrite, "/api/v1/fleet/diagnostics", http.MethodPost)
	add(authz.StatusRead, fleetEventsPath, http.MethodGet)
	add(authz.StatusRead, "/api/v1/system/update", read...)
	add(authz.ConfigurationApply, "/api/v1/system/update/check", http.MethodPost)
	add(authz.ConfigurationApply, "/api/v1/system/update/stage", http.MethodPost)
	add(authz.ConfigurationApply, "/api/v1/system/update/rollback", http.MethodPost)
	add(authz.ConfigurationApply, "/api/v1/system/update/reboot", http.MethodPost)
	add(authz.ConfigurationApply, "/api/v1/system/hostname", http.MethodPost)
	add(authz.AddonsRead, "/api/v1/addons", read...)
	add(authz.AddonsRead, "/api/v1/addons/{slug}", read...)
	add(authz.AddonsRead, "/api/v1/addons/catalog", read...)
	add(authz.AddonsManage, "/api/v1/addons/catalog/refresh", http.MethodPost)
	add(authz.AddonsManage, "/api/v1/addons/{slug}/stage", http.MethodPost, http.MethodDelete)
	add(authz.AddonsManage, "/api/v1/addons/{slug}/start", http.MethodPost)
	add(authz.AddonsManage, "/api/v1/addons/{slug}/stop", http.MethodPost)
	add(authz.AddonsManage, "/api/v1/addons/{slug}/restart", http.MethodPost)
	add(authz.AddonsRead, "/api/v1/addons/{slug}/logs/{name}", read...)
	add(authz.AddonsRead, "/api/v1/addons/{slug}/changelog", read...)
	add(authz.AddonsRead, "/api/v1/addons/{slug}/icon.svg", read...)
	return routes
}

func validateRouteCapabilities(document []byte, routes []routeCapability) error {
	var contract struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &contract); err != nil {
		return fmt.Errorf("decode OpenAPI routes: %w", err)
	}
	if contract.Paths == nil {
		return fmt.Errorf("OpenAPI document has no paths")
	}
	known := authz.Catalog()
	classified := make(map[string]authz.Capability, len(routes))
	for _, route := range routes {
		key := route.Method + " " + route.Path
		if !slices.Contains(known, route.Capability) {
			return fmt.Errorf("route %s has unknown capability %q", key, route.Capability)
		}
		if _, exists := classified[key]; exists {
			return fmt.Errorf("route %s has multiple capability declarations", key)
		}
		classified[key] = route.Capability
	}
	contractRoutes := make(map[string]struct{})
	for path, operations := range contract.Paths {
		for method, operation := range operations {
			method = strings.ToUpper(method)
			if method == "PARAMETERS" || strings.HasPrefix(method, "X-") {
				continue
			}
			switch method {
			case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			default:
				return fmt.Errorf("OpenAPI route %s %s is not a supported HTTP method", path, strings.ToLower(method))
			}
			var annotation struct {
				WebAuthRoute bool             `json:"x-andaru-web-auth-route"`
				Capability   authz.Capability `json:"x-required-capability"`
			}
			if err := json.Unmarshal(operation, &annotation); err != nil {
				return fmt.Errorf("decode OpenAPI route %s %s: %w", path, strings.ToLower(method), err)
			}
			if annotation.WebAuthRoute {
				continue
			}
			key := method + " " + path
			contractRoutes[key] = struct{}{}
			capability, exists := classified[key]
			if !exists {
				return fmt.Errorf("unclassified route %s %s", path, strings.ToLower(method))
			}
			// The capability the contract names, where it names one, is the one the route asks for.
			if annotation.Capability != "" && annotation.Capability != capability {
				return fmt.Errorf("route %s %s asks for %q, the OpenAPI contract names %q", path, strings.ToLower(method), capability, annotation.Capability)
			}
		}
	}
	for key := range classified {
		if _, exists := contractRoutes[key]; !exists {
			return fmt.Errorf("route %s is absent from OpenAPI", key)
		}
	}
	return nil
}

func routeForRequest(method, path string) (routeCapability, bool) {
	method = strings.ToUpper(method)
	best, bestScore, found := routeCapability{}, -1, false
	for _, route := range engineRoutes {
		if route.Method != method || !routePathMatches(route.Path, path) {
			continue
		}
		score := routeSpecificity(route.Path)
		if score > bestScore {
			best, bestScore, found = route, score, true
		}
	}
	return best, found
}

func routePathMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for i, part := range patternParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			if pathParts[i] == "" {
				return false
			}
			continue
		}
		if part != pathParts[i] {
			return false
		}
	}
	return true
}

func routeSpecificity(pattern string) int {
	score := 0
	for _, part := range strings.Split(strings.Trim(pattern, "/"), "/") {
		if !strings.HasPrefix(part, "{") {
			score += 2
		}
		score++
	}
	return score
}

// managesUsers says whether actor may change what can make someone an administrator: root or a signed-in session with
// users.manage, never an API token, which can outlive the session that issued it. A route's own capability comes on top.
func managesUsers(actor requestActor) bool {
	return actor.Root || actor.Actor.Kind == authz.ActorAccount && hasCapability(actor, authz.UsersManage)
}

func actorFromRequest(r *http.Request) (requestActor, bool) {
	peer, ok := r.Context().Value(peerKey{}).(peerIdentity)
	if ok && peer.verified && peer.uid == 0 {
		return requestActor{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0", Capabilities: authz.Catalog(), Root: true}, true
	}
	principal, ok := r.Context().Value(authenticatedActorKey{}).(requestActor)
	if !ok || principal.Root || !validRequestActor(principal) {
		return requestActor{}, false
	}
	return principal, true
}

// withVerifiedPrincipal is called only after identity store authentication succeeds.
func withVerifiedPrincipal(ctx context.Context, principal identity.Principal, source string) context.Context {
	trusted := requestActor{
		Actor: principal.Actor, Source: source, AccountID: principal.Account.ID, AccountKind: principal.Account.Kind,
		RoleIDs: slices.Clone(principal.Account.RoleIDs), SessionSelector: principal.SessionSelector,
		AuthorizationEpoch: principal.AuthorizationEpoch, Capabilities: slices.Clone(principal.Capabilities),
		Admin: principal.Actor.Kind == authz.ActorAccount && identity.MainAdmin(principal.Account),
	}
	if principal.Token != nil {
		trusted.TokenScope = slices.Clone(principal.Token.Scope)
	}
	if validRequestActor(trusted) {
		return context.WithValue(ctx, authenticatedActorKey{}, trusted)
	}
	return ctx
}

func validRequestActor(actor requestActor) bool {
	if !validSource(actor.Source) {
		return false
	}
	switch actor.Actor.Kind {
	case authz.ActorAccount:
		if !validAccountActorID(actor.Actor.ID) || actor.AccountID != actor.Actor.ID {
			return false
		}
	case authz.ActorToken:
		if !validTokenActorID(actor.Actor.ID) || !validAccountActorID(actor.AccountID) {
			return false
		}
	default:
		return false
	}
	known := authz.Catalog()
	for _, capability := range actor.Capabilities {
		if !slices.Contains(known, capability) {
			return false
		}
	}
	for _, capability := range actor.TokenScope {
		if !slices.Contains(known, capability) {
			return false
		}
	}
	return true
}

func validAccountActorID(id string) bool {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' || id[14] != '4' {
		return false
	}
	for i, char := range id {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return id[19] == '8' || id[19] == '9' || id[19] == 'a' || id[19] == 'b'
}

func validTokenActorID(id string) bool {
	if len(id) != 22 {
		return false
	}
	for _, char := range id {
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func validSource(source string) bool {
	if source == "unix" || source == "local" {
		return true
	}
	if strings.HasPrefix(source, "unix:uid:") {
		value := strings.TrimPrefix(source, "unix:uid:")
		if value == "0" {
			return true
		}
		parsed, err := strconv.ParseUint(value, 10, 32)
		return err == nil && parsed > 0 && strconv.FormatUint(parsed, 10) == value
	}
	address, err := netip.ParseAddr(source)
	return err == nil && address.String() == source
}

func hasCapability(actor requestActor, required authz.Capability) bool {
	if actor.Root {
		return true
	}
	if slices.Contains(actor.Capabilities, required) {
		return true
	}
	return required == authz.TokensManageSelf && slices.Contains(actor.Capabilities, authz.TokensManageAll)
}
func capabilitiesFor(actor requestActor) []authz.Capability {
	if actor.Root {
		return authz.Catalog()
	}
	return actor.Capabilities
}

func authorizeRequest(w http.ResponseWriter, r *http.Request) (requestActor, bool) {
	actor, ok := actorFromRequest(r)
	if !ok {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(securityIdentityRequired))
		return requestActor{}, false
	}
	route, ok := routeForRequest(r.Method, r.URL.Path)
	if !ok {
		if actor.Root {
			return actor, true
		}
		writeMessage(w, r, http.StatusNotFound, "NOT_FOUND", msg.New(msg.NotFound))
		return requestActor{}, false
	}
	if !hasCapability(actor, route.Capability) && !ownPasswordChange(actor, r.Method, r.URL.Path) {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", msg.New(securityCapabilityMissing))
		return requestActor{}, false
	}
	return actor, true
}

// denyPermission records in the security audit that actor lacks the permission for the request, and refuses it with
// message. A handler that finds this out by itself, past the capability of its route, refuses through here.
func denyPermission(w http.ResponseWriter, r *http.Request, audits *audit.Store, actor requestActor, message *msg.Error) {
	if recordDenial(w, r, audits, actor) {
		writeMessage(w, r, http.StatusForbidden, "FORBIDDEN", message)
	}
}

// recordDenial records in the security audit that actor lacks the permission for the request, even once its client has
// gone. When the audit cannot hold it, it answers so and returns false.
func recordDenial(w http.ResponseWriter, r *http.Request, audits *audit.Store, actor requestActor) bool {
	if _, err := audits.Append(context.WithoutCancel(r.Context()), audit.Event{
		Actor: actor.Actor, Source: actor.Source, Action: audit.ActionPermissionDenied, Result: audit.ResultDenied,
		Category: audit.CategoryGeneral, Metadata: map[string]string{audit.MetadataReasonCode: audit.ReasonPermissionDenied},
	}); err != nil {
		writeMessage(w, r, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", msg.New(webAuthorizationUnavailable))
		return false
	}
	return true
}

func ownPasswordChange(actor requestActor, method, path string) bool {
	if actor.Root || actor.AccountID == "" || actor.Actor.Kind != authz.ActorAccount || method != http.MethodPut {
		return false
	}
	id, ok := strings.CutPrefix(path, "/api/v1/users/")
	if !ok {
		return false
	}
	id, ok = strings.CutSuffix(id, "/password")
	return ok && id == actor.AccountID && !strings.Contains(id, "/")
}

type securityCoordinator struct {
	identities identity.Store
	audits     *audit.Store
	stateDir   string
	// standby says this node is a standby, which writes no provider account; nil on a node that is always active.
	standby func() bool
	// onTrial says that an update is on trial, during which no sign-in writes a provider account either; nil is never.
	onTrial func() bool
}

type operationExecution struct {
	Outcome      audit.Outcome
	Value        any
	Replay       bool
	Committed    bool
	AuditPending bool
	MutationErr  error
}

func newSecurityCoordinator(identities identity.Store, audits *audit.Store, stateDir string) *securityCoordinator {
	return &securityCoordinator{identities: identities, audits: audits, stateDir: stateDir}
}

// withAuthorizationLock serializes account transactions with generation authorization transitions.
func (c *securityCoordinator) withAuthorizationLock(ctx context.Context, fn func() error) error {
	if os.Geteuid() != 0 {
		return fn()
	}
	lock, err := authz.Acquire(ctx, c.stateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, pending, err := lock.Pending(); err != nil {
		return err
	} else if pending {
		return authz.ErrTransitionInProgress
	}
	return fn()
}

func (c *securityCoordinator) LookupOperation(ctx context.Context, operationID string) (audit.OperationRecord, bool, error) {
	record, found, err := c.identities.LookupOperation(ctx, operationID)
	if err != nil || !found {
		return audit.OperationRecord{}, found, err
	}
	return audit.OperationRecord{
		OperationID: record.OperationID,
		RequestHash: record.RequestHash,
		Actor:       record.Actor,
		Source:      record.Source,
		Action:      audit.Action(record.Action),
		Target:      record.Target,
		Category:    audit.Category(record.Category),
		Outcome: audit.Outcome{
			OperationID: record.OperationID,
			Result:      audit.Result(record.Result),
			Target:      record.OutcomeTarget,
			Metadata:    record.Metadata,
		},
	}, true, nil
}

// execute runs mutate, audited, holding the authorization lock.
func (c *securityCoordinator) execute(
	ctx context.Context,
	actor requestActor,
	operationID string,
	fingerprint []byte,
	action audit.Action,
	category audit.Category,
	target string,
	mutate func(context.Context) (string, any, error),
) (operationExecution, error) {
	return c.executeUnder(ctx, c.withAuthorizationLock, actor, operationID, fingerprint, action, category, target, nil, mutate)
}

// executeUnder is execute with mutate run by lock, and metadata in the outcome of its success.
func (c *securityCoordinator) executeUnder(
	ctx context.Context,
	lock func(context.Context, func() error) error,
	actor requestActor,
	operationID string,
	fingerprint []byte,
	action audit.Action,
	category audit.Category,
	target string,
	metadata map[string]string,
	mutate func(context.Context) (string, any, error),
) (operationExecution, error) {
	requestHash, err := c.identities.HashRequest(ctx, fingerprint)
	if err != nil {
		return operationExecution{}, err
	}
	intent := audit.Intent{
		OperationID: operationID,
		Actor:       actor.Actor,
		Source:      actor.Source,
		Action:      action,
		Target:      target,
		RequestHash: requestHash,
		Category:    category,
	}
	recorded, err := c.audits.Begin(ctx, intent)
	if err != nil {
		return operationExecution{}, err
	}
	if recorded.Replay {
		if recorded.Outcome == nil {
			return operationExecution{}, audit.ErrIntegrity
		}
		outcome := *recorded.Outcome
		if action == audit.ActionTokenCreated {
			outcome.Metadata = cloneStringMap(outcome.Metadata)
			outcome.Metadata[audit.MetadataSecretUnavailable] = "true"
		}
		return operationExecution{Outcome: outcome, Replay: true, Committed: true}, nil
	}
	operationCtx := identity.WithOperation(ctx, identity.OperationIntent{
		OperationID: operationID,
		RequestHash: requestHash,
		Actor:       actor.Actor,
		Source:      actor.Source,
		Action:      string(action),
		Target:      target,
		Category:    string(category),
	})
	var createdTarget string
	var value any
	var mutationErr error
	lockErr := lock(operationCtx, func() error {
		createdTarget, value, mutationErr = mutate(operationCtx)
		return mutationErr
	})
	if lockErr != nil && mutationErr == nil {
		return operationExecution{}, lockErr
	}
	if mutationErr != nil {
		outcome := audit.Outcome{OperationID: operationID, Result: audit.ResultNotCommitted}
		finishErr := c.audits.Finish(ctx, outcome)
		return operationExecution{Outcome: outcome, MutationErr: mutationErr, AuditPending: finishErr != nil}, nil
	}
	outcome := audit.Outcome{OperationID: operationID, Result: audit.ResultSuccess, Metadata: metadata}
	if action == audit.ActionAccountCreated || action == audit.ActionTokenCreated {
		outcome.Target = createdTarget
	}
	if action == audit.ActionTokenCreated {
		outcome.Metadata = map[string]string{audit.MetadataSecretUnavailable: "false"}
	}
	finishErr := c.audits.Finish(ctx, outcome)
	return operationExecution{Outcome: outcome, Value: value, Committed: true, AuditPending: finishErr != nil}, nil
}
