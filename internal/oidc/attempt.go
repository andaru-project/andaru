package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/secret"
)

const (
	// AttemptLife is how long a person may take at the provider.
	AttemptLife = 10 * time.Minute
	// maxSourceAttempts is how many sign-ins one source may have in progress; the oldest makes room.
	maxSourceAttempts = 8
	maxAttempts       = 256
)

// Attempt is a sign-in in progress: what Andaru sent to the provider, to check its answer against.
type Attempt struct {
	State    secret.SecretValue
	Nonce    secret.SecretValue
	Verifier secret.SecretValue
	// RedirectURI is where the provider sends the browser back to.
	RedirectURI string
	// Settings is the digest of the settings the attempt began under.
	Settings [32]byte
	source   string
	began    time.Time
}

// random is a new secret of 32 random bytes, as text.
func random() secret.SecretValue { return secret.SecretValue(oauth2.GenerateVerifier()) }

// Begin begins a sign-in of the browser at source. It returns the provider's page the person signs in on, and the
// cookie that ties the attempt to the browser. Its errors are Errors.
func (c *Client) Begin(ctx context.Context, provider *config.Provider, source, redirectURI string) (authorizationURL string, cookie secret.SecretValue, err error) {
	if err = ready(provider); err != nil {
		return "", "", err
	}
	m := c.cached(provider)
	if m == nil {
		leave, err := c.wait()
		if err != nil {
			return "", "", err
		}
		defer leave()
		if m, err = c.discover(ctx, provider); err != nil {
			return "", "", err
		}
	}
	cookie = random()
	attempt := Attempt{State: random(), Nonce: random(), Verifier: random(), RedirectURI: redirectURI, Settings: provider.Digest, source: source, began: c.now()}
	if !c.add(sha256.Sum256([]byte(cookie)), attempt) {
		return "", "", &Error{Reason: audit.ReasonRateLimited, Step: "too many sign-ins are in progress"}
	}
	flow := m.oauth(provider, redirectURI)
	return flow.AuthCodeURL(string(attempt.State), oidc.Nonce(string(attempt.Nonce)), oauth2.S256ChallengeOption(string(attempt.Verifier))), cookie, nil
}

// add keeps attempt, and reports whether there was room.
func (c *Client) add(key [32]byte, attempt Attempt) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	var oldest [32]byte
	count := 0
	for k, other := range c.Attempts {
		switch {
		case c.expired(other):
			delete(c.Attempts, k)
		case other.source == attempt.source:
			if count == 0 || other.began.Before(c.Attempts[oldest].began) {
				oldest = k
			}
			count++
		}
	}
	if count >= maxSourceAttempts {
		delete(c.Attempts, oldest)
	}
	if len(c.Attempts) >= maxAttempts {
		return false
	}
	c.Attempts[key] = attempt
	return true
}

func (c *Client) expired(attempt Attempt) bool { return c.now().Sub(attempt.began) > AttemptLife }

// Take ends the attempt of the browser with that cookie and returns it, unless there is none, it took too long or
// state is another's. It is gone in each case.
func (c *Client) Take(cookie, state string) (Attempt, bool) {
	key := sha256.Sum256([]byte(cookie))
	c.mu.Lock()
	attempt, ok := c.Attempts[key]
	delete(c.Attempts, key)
	c.mu.Unlock()
	if !ok || c.expired(attempt) || subtle.ConstantTimeCompare([]byte(state), []byte(attempt.State)) != 1 {
		return Attempt{}, false
	}
	return attempt, true
}
