package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
)

func TestRouteCapabilityTableMatchesPublishedRoutes(t *testing.T) {
	if err := validateRouteCapabilities(openAPIDocument, engineRoutes); err != nil {
		t.Fatal(err)
	}
}

func TestRouteCapabilityValidationRefusesUnclassifiedRoute(t *testing.T) {
	document := []byte(`{"openapi":"3.1.0","paths":{"/api/v1/new":{"get":{}}}}`)
	if err := validateRouteCapabilities(document, nil); err == nil || !strings.Contains(err.Error(), "/api/v1/new get") {
		t.Fatalf("unclassified route error = %v", err)
	}
}

func TestActorComesOnlyFromVerifiedContext(t *testing.T) {
	request := httptest.NewRequest("GET", "/api/v1/status/links", nil)
	request.Header.Set("X-Andaru-Actor", "account:attacker")
	request.Header.Set("X-Andaru-Source", "198.51.100.9")
	if _, ok := actorFromRequest(request); ok {
		t.Fatal("headers created an actor")
	}

	request = request.WithContext(context.WithValue(request.Context(), peerKey{}, peerIdentity{uid: 0, verified: true}))
	request.Header.Set("X-Andaru-Actor", "account:attacker")
	request.Header.Set("X-Andaru-Source", "198.51.100.9")
	got, ok := actorFromRequest(request)
	if !ok || got.Actor != (authz.Actor{Kind: authz.ActorSystem, ID: "root"}) || got.Source != "unix:uid:0" {
		t.Fatalf("root peer actor = %+v, verified=%t", got, ok)
	}
}

func TestSavedAndLiveRoleRoutesUseDifferentCapabilities(t *testing.T) {
	for _, test := range []struct {
		method, path string
		want         authz.Capability
	}{
		{http.MethodGet, "/api/v1/config/roles", authz.ConfigurationRead},
		{http.MethodPost, "/api/v1/config/roles", authz.ConfigurationWrite},
		{http.MethodPut, "/api/v1/config/roles/rol_00000000-0000-4000-8000-000000000001", authz.ConfigurationWrite},
		{http.MethodGet, "/api/v1/roles", authz.UsersRead},
		{http.MethodGet, pfbCatalogPath, authz.ConfigurationRead},
		{http.MethodPost, pfbCatalogPath, authz.ConfigurationApply},
		{http.MethodGet, pfbUnlocksPath, authz.ConfigurationRead},
		{http.MethodGet, pfbAddressPath + "192.0.2.1", authz.ConfigurationRead},
		{http.MethodPost, pfbUnlocksPath, authz.ConfigurationApply},
		{http.MethodDelete, pfbUnlockPath + "192.0.2.1", authz.ConfigurationApply},
	} {
		route, ok := routeForRequest(test.method, test.path)
		if !ok || route.Capability != test.want {
			t.Fatalf("%s %s capability = %q, found=%t, want %q", test.method, test.path, route.Capability, ok, test.want)
		}
	}
}

// A route asking for another capability than the contract names is refused.
func TestRouteCapabilityValidationRefusesAnotherCapability(t *testing.T) {
	document := []byte(`{"openapi":"3.1.0","paths":{"/api/v1/x":{"post":{"x-required-capability":"configuration.apply"}}}}`)
	routes := []routeCapability{{Method: http.MethodPost, Path: "/api/v1/x", Capability: authz.ConfigurationRead}}
	if err := validateRouteCapabilities(document, routes); err == nil || !strings.Contains(err.Error(), "configuration.apply") {
		t.Fatalf("error = %v", err)
	}
}

// A new key pair and a peer's configuration (its pre-shared key) need VPN control, not read.
func TestWireGuardSecretRoutesNeedVPNControl(t *testing.T) {
	for _, path := range []string{"/api/v1/vpn/wireguard/keypair", "/api/v1/vpn/wireguard/wg_00000000-0000-4000-8000-000000000001/peers/wgp_00000000-0000-4000-8000-000000000001/config"} {
		route, ok := routeForRequest(http.MethodPost, path)
		if !ok || route.Capability != authz.VPNControl {
			t.Fatalf("POST %s capability = %q, found=%t", path, route.Capability, ok)
		}
	}
}
