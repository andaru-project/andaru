package bus

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
)

type listenerKind uint8

const (
	listenerAuth  listenerKind = iota // Options.Listeners (opt.Grants + opt.Authenticate)
	listenerPeer                      // Options.PeerListeners (opt.Grants + opt.PeerUser)
	listenerToken                     // Options.TokenListeners (b.clients + constant-time token)
)

type dynamicClient struct {
	token  string
	grants Grants
}

var addonSlugPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func validAddonUser(user string) bool {
	slug, ok := strings.CutPrefix(user, "addon.")
	return ok && slug != "bus-socket" && addonSlugPattern.MatchString(slug)
}

// validAddonFilter is the add-on manifest rule again, in depth: an add-on is granted only the topics add-ons may use.
func validAddonFilter(user, filter string, publish bool) bool {
	return validFilter(filter) && len(filter) <= MaxTopic && addon.BusTopicAllowed(strings.TrimPrefix(user, "addon."), filter, publish)
}

// SetClient registers or updates a dynamic token-authenticated add-on client ("addon.<slug>") on TokenListeners,
// closing any existing TokenListener connections for user so rotated tokens or changed grants take effect at once.
func (b *Bus) SetClient(user, token string, grants Grants) error {
	if !validAddonUser(user) {
		return fmt.Errorf("bus: invalid add-on client user %q", user)
	}
	if token == "" || strings.ContainsRune(token, 0) {
		return errors.New("bus: add-on client token must be non-empty without NUL bytes")
	}
	for _, filter := range grants.Publish {
		if !validAddonFilter(user, filter, true) {
			return fmt.Errorf("bus: %s publish grant %q is not allowed", user, filter)
		}
	}
	for _, filter := range grants.Subscribe {
		if !validAddonFilter(user, filter, false) {
			return fmt.Errorf("bus: %s subscribe grant %q is not allowed", user, filter)
		}
	}
	b.mu.Lock()
	select {
	case <-b.closed:
		b.mu.Unlock()
		return errors.New("bus: closed")
	default:
	}
	b.clients[user] = dynamicClient{
		token: token,
		grants: Grants{
			Publish:   slices.Clone(grants.Publish),
			Subscribe: slices.Clone(grants.Subscribe),
		},
	}
	toClose := b.tokenConnsLocked(user)
	b.mu.Unlock()
	for _, c := range toClose {
		c.close()
	}
	return nil
}

// RemoveClient revokes a dynamic add-on client and immediately closes any existing TokenListener connections for user.
func (b *Bus) RemoveClient(user string) {
	b.mu.Lock()
	delete(b.clients, user)
	toClose := b.tokenConnsLocked(user)
	b.mu.Unlock()
	for _, c := range toClose {
		c.close()
	}
}

// tokenConnsLocked returns active TokenListener connections authenticated as user. Caller holds b.mu.
func (b *Bus) tokenConnsLocked(user string) []*conn {
	var out []*conn
	for c := range b.conns {
		if c.kind == listenerToken && c.user == user {
			out = append(out, c)
		}
	}
	return out
}
