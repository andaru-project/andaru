package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/secret"
)

// Logout is what the provider says ended: its session SessionID, or without one all of Subject's. Without a Subject it
// does not say whose the session was.
type Logout struct {
	Subject   string
	SessionID string
}

// VerifyLogout checks a logout token as OpenID Connect Back-Channel Logout §2.6 has it. Its errors are Errors.
func (c *Client) VerifyLogout(ctx context.Context, provider *config.Provider, raw secret.SecretValue) (Logout, error) {
	leave, err := c.wait()
	if err != nil {
		return Logout{}, err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, signInLimit)
	defer cancel()
	m, err := c.discover(ctx, provider)
	if err != nil {
		return Logout{}, err
	}
	token, all, err := check(c, provider, m, "the logout token", func(verifier *oidc.IDTokenVerifier) (*oidc.LogoutToken, error) {
		return verifier.VerifyLogout(ctx, string(raw))
	})
	if err != nil {
		return Logout{}, err
	}
	invalid := func(step string) (Logout, error) {
		return Logout{}, &Error{Reason: audit.ReasonTokenInvalid, Step: "the logout token: " + step}
	}
	encoded, _, _ := strings.Cut(string(raw), ".")
	var header claims
	if decoded, err := base64.RawURLEncoding.DecodeString(encoded); err != nil || json.Unmarshal(decoded, &header) != nil {
		return invalid("its header")
	}
	_, typed := header["typ"]
	_, issued := all["iat"]
	switch typ := header.text("typ"); {
	case typed && !strings.EqualFold(typ, "logout+jwt") && !strings.EqualFold(typ, "JWT"):
		return invalid("its type")
	case !only(token.Audience, provider.ClientID):
		return invalid("another audience")
	case !issued:
		return invalid("no time of issue")
	}
	return Logout{Subject: token.Subject, SessionID: token.SessionID}, nil
}
