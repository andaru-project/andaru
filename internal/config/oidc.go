package config

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
)

// Message keys of the sign-in through an OpenID Connect provider.
const (
	oidcCaCertificateInvalid msg.Key = "config.oidc.caCertificateInvalid"
	oidcIssuerInvalid        msg.Key = "config.oidc.issuerInvalid"
	oidcOfflineAccess        msg.Key = "config.oidc.offlineAccess"
	oidcOpenidRequired       msg.Key = "config.oidc.openidRequired"
	oidcRoleUnknown          msg.Key = "config.oidc.roleUnknown"
)

// oidcSettings is the OpenID Connect provider people sign in through, and the roles its groups give them. Its
// presence turns the sign-in on.
type oidcSettings struct {
	// Issuer is kept exactly as written: the provider's tokens must name it byte for byte.
	Issuer       string           `json:"issuer"`
	ClientID     string           `json:"clientId"`
	ClientSecret *secretReference `json:"clientSecret"`
	Scopes       []string         `json:"scopes,omitempty"`
	// GroupsClaim is the name of one top-level claim, never a path.
	GroupsClaim string        `json:"groupsClaim,omitempty"`
	Roles       []oidcMapping `json:"roles"`
	// CACertificate, when set, is trusted for the provider instead of the system's certificate authorities.
	CACertificate string `json:"caCertificate,omitempty"`
}

// oidcMapping gives the members of Group, compared exactly, the role with the ID Role.
type oidcMapping struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

func (o *oidcSettings) secrets() []channelSecret {
	if o.ClientSecret == nil { // a declaration not validated yet
		return nil
	}
	return []channelSecret{{"/clientSecret", o.ClientSecret}}
}

// validateOIDC checks what the schema cannot. It never contacts the provider.
func validateOIDC(d *declaration) []FieldError {
	o := d.OIDC
	if o == nil {
		return nil
	}
	var out []FieldError
	bad := func(path string, e *msg.Error) { out = append(out, fieldError("/oidc"+path, e)) }
	// An empty query or fragment shows in the text only.
	if u, err := url.Parse(o.Issuer); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(o.Issuer, "?#") {
		bad("/issuer", msg.New(oidcIssuerInvalid))
	}
	if o.Scopes != nil && !slices.Contains(o.Scopes, "openid") {
		bad("/scopes", msg.New(oidcOpenidRequired))
	}
	if i := slices.Index(o.Scopes, "offline_access"); i >= 0 {
		bad(fmt.Sprintf("/scopes/%d", i), msg.New(oidcOfflineAccess))
	}
	for i, m := range o.Roles {
		if !slices.ContainsFunc(slices.Concat(authz.BuiltIns(), d.Roles), func(r authz.Role) bool { return r.ID == m.Role }) {
			bad(fmt.Sprintf("/roles/%d/role", i), msg.New(oidcRoleUnknown))
		}
	}
	if o.CACertificate != "" {
		certs, err := pki.Certificates([]byte(o.CACertificate))
		// A self-signed certificate is its own anchor, as in the certificate authorities.
		if err != nil || slices.ContainsFunc(certs, func(c *x509.Certificate) bool { return !c.IsCA && !pki.SelfSigned(c) }) {
			bad("/caCertificate", msg.New(oidcCaCertificateInvalid))
		}
	}
	return out
}

// ProviderRoles returns the issuer of the saved head's OpenID Connect provider and the IDs of the roles its mapping
// names: "" and none without a provider.
func (s *Store) ProviderRoles(ctx context.Context) (issuer string, roles []string, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		if o := state.Config.OIDC; o != nil {
			issuer = o.Issuer
			for _, m := range o.Roles {
				roles = append(roles, m.Role)
			}
		}
		return nil
	})
	return
}
