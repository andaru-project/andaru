package config

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of notifications.
const (
	notificationsFromInvalid       msg.Key = "config.notifications.fromInvalid"
	notificationsNtfyServerInvalid msg.Key = "config.notifications.ntfyServerInvalid"
	notificationsPasswordRequired  msg.Key = "config.notifications.passwordRequired"
	notificationsSmtpHostInvalid   msg.Key = "config.notifications.smtpHostInvalid"
	notificationsToDuplicate       msg.Key = "config.notifications.toDuplicate"
	notificationsToInvalid         msg.Key = "config.notifications.toInvalid"
	notificationsUsernameRequired  msg.Key = "config.notifications.usernameRequired"
	objectControlOrFormat          msg.Key = "config.object.controlOrFormat"
)

// NotificationChannel is a saved channel, for sending. It names its secrets, never their values: andaru-outbound
// reads the values from OutboundSecrets when it sends.
type NotificationChannel struct {
	ID          string
	Name        string
	Enabled     bool
	Kind        string
	Language    string // a locale web/src/locales ships, en when the channel names none
	MinSeverity string
	Sources     []string
	// Secrets names the secret of each credential the channel holds, by its place in the channel: /webhook/url,
	// /webhook/authorization, /ntfy/token, /pushover/token, /pushover/user, /telegram/token or /email/password.
	Secrets map[string]string
	// Server and Topic are ntfy's; ChatID is Telegram's chat.
	Server, Topic, ChatID string
	// Host, Port, Security, Username, From and To are e-mail's; Username is empty when the server is sent no
	// credentials.
	Host, Security, Username, From string
	Port                           int
	To                             []string
	// Unresolved says a secret it references has no value, as after a restore without secrets: it cannot send.
	Unresolved bool
}

// NotificationChannels returns the channels of the saved head, enabled or not.
func (s *Store) NotificationChannels(ctx context.Context) (result []NotificationChannel, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		result = notificationChannels(state)
		return nil
	})
	return
}

func notificationChannels(state savedState) (result []NotificationChannel) {
	for _, c := range state.Config.Notifications.Channels {
		n := NotificationChannel{ID: c.ID, Name: c.Name, Enabled: c.Enabled == nil || *c.Enabled, Kind: c.Kind,
			Language: cmp.Or(c.Language, "en"), MinSeverity: c.Filter.MinSeverity, Sources: c.Filter.Sources,
			Secrets: map[string]string{}}
		for _, s := range c.secrets() {
			if s.ref == nil {
				continue
			}
			_, ok := state.Secrets.Scopes["core"][s.ref.Secret]
			n.Secrets[s.path], n.Unresolved = s.ref.Secret, n.Unresolved || s.ref.Unresolved || !ok
		}
		switch {
		case c.Ntfy != nil:
			n.Server, n.Topic = c.Ntfy.Server, c.Ntfy.Topic
		case c.Telegram != nil:
			n.ChatID = c.Telegram.ChatID
		case c.Email != nil:
			m := c.Email
			n.Host, n.Port, n.Security, n.Username, n.From, n.To = m.Host, m.Port, m.Security, m.Username, m.From, m.To
		}
		result = append(result, n)
	}
	return
}

// Outbound is what andaru-outbound sends for: the saved head's notification channels, dynamic DNS entries and ACME
// orders, and, by name, the values of the secrets they reference: what andaru-outbound may read, and no other secret.
type Outbound struct {
	Channels []NotificationChannel
	Entries  []DDNSEntry
	Orders   []ACMEOrder
	Values   map[string]secret.SecretValue
}

// OutboundSecrets returns the saved head's Outbound. All of it comes from one read, so the values are those of the
// channels, entries and orders returned.
func (s *Store) OutboundSecrets(ctx context.Context) (out Outbound, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		out = outboundSecretsOf(&state)
		return nil
	})
	return
}

// SecretValues are the values of every secret of the saved head, the core's and the add-ons': what no notification
// may carry (notify.Scrub). Those of netplaneOpen are no secrets.
func (s *Store) SecretValues(ctx context.Context) (values []secret.SecretValue, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		open := netplaneOpen(&state)
		for scope, entries := range state.Secrets.Scopes {
			for name := range entries {
				if scope == "core" && open[name] {
					continue
				}
				v, _ := secret.Ref(name, true).Reveal(scopeStore(entries))
				values = append(values, v)
			}
		}
		return nil
	})
	return
}

func outboundSecretsOf(state *savedState) Outbound {
	out := Outbound{Channels: notificationChannels(*state), Entries: ddnsEntriesOf(state, nil), Orders: acmeSettingsOf(state).Orders,
		Values: map[string]secret.SecretValue{}}
	var names []string
	for _, c := range state.Config.Notifications.Channels {
		for _, s := range c.secrets() {
			if s.ref != nil && !s.ref.Unresolved {
				names = append(names, s.ref.Secret)
			}
		}
	}
	for _, e := range state.Config.DDNS {
		for _, s := range e.secrets() {
			if s.ref != nil && !s.ref.Unresolved {
				names = append(names, s.ref.Secret)
			}
		}
	}
	for _, o := range out.Orders {
		names = slices.AppendSeq(names, maps.Values(o.Secrets)) // their resolved secrets only
	}
	core := scopeStore(state.Secrets.Scopes["core"])
	for _, name := range names {
		if v, ok := secret.Ref(name, true).Reveal(core); ok {
			out.Values[name] = v
		}
	}
	return out
}

// coreValue is the value of the core secret name, as render and the PKI read it; empty when there is none.
func coreValue(secrets secretDocument, name string) secret.SecretValue {
	v, _ := secret.Ref(name, true).Reveal(scopeStore(secrets.Scopes["core"]))
	return v
}

// scopeStore is a scope of the secret document as a secret.Store.
type scopeStore map[string]secretEntry

func (s scopeStore) Lookup(name string) (string, bool) {
	e, ok := s[name]
	return e.Value, ok
}

// webhookURL reports whether s is an http or https URL with a host, as a webhook's URL and an ntfy server must be.
func webhookURL(s string) bool {
	u, e := url.Parse(s)
	return e == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// validateChannels checks the notification channels' names, sources, ntfy servers and e-mail fields. The schema checks their kinds and
// severities, and the save their secrets.
func validateChannels(d *declaration, bad func(string, *msg.Error)) {
	seen := map[string]bool{}
	for i, c := range d.Notifications.Channels {
		p := fmt.Sprintf("/notifications/channels/%d", i)
		if seen[c.ID] {
			bad(p+"/id", msg.New(objectDuplicateId))
		}
		if invalidText(c.Name, true) {
			bad(p+"/name", msg.New(objectControlOrFormat))
		}
		if seen["name:"+c.Name] {
			bad(p+"/name", msg.New(objectNameExists))
		}
		seen[c.ID], seen["name:"+c.Name] = true, true
		if c.Ntfy != nil && !ntfyServer(c.Ntfy.Server) {
			bad(p+"/ntfy/server", msg.New(notificationsNtfyServerInvalid))
		}
		if c.Email != nil {
			validateEmail(c.Email, p+"/email", bad)
		}
		for j, source := range c.Filter.Sources {
			if invalidText(source, true) {
				bad(fmt.Sprintf("%s/filter/sources/%d", p, j), msg.New(objectControlOrFormat))
			}
		}
	}
}

// ntfyServer reports whether s is an ntfy server's base URL, which may sit under a path behind a proxy. It is not a
// secret, so it may not hold credentials, and the publish path is added to it, so it has no query or fragment.
func ntfyServer(s string) bool {
	u, e := url.Parse(s)
	return e == nil && webhookURL(s) && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

// validHost reports whether h is a host name or an IP address without a zone; a name's last label is not numeric.
func validHost(h string) bool {
	labels := strings.Split(h, ".")
	_, numeric := strconv.Atoi(labels[len(labels)-1])
	a, e := netip.ParseAddr(h)
	return e == nil && a.Zone() == "" || searchDomain.MatchString(strings.ToLower(h)) && numeric != nil
}

// validateEmail checks an e-mail channel's server and addresses. No field may hold a control character, so none can
// add a header or an SMTP command.
func validateEmail(m *email, p string, bad func(string, *msg.Error)) {
	if !validHost(m.Host) {
		bad(p+"/host", msg.New(notificationsSmtpHostInvalid))
	}
	if invalidText(m.Username, true) {
		bad(p+"/username", msg.New(objectControlOrFormat))
	}
	switch {
	case m.Username != "" && m.Password == nil:
		bad(p+"/password", msg.New(notificationsPasswordRequired))
	case m.Username == "" && m.Password != nil:
		bad(p+"/username", msg.New(notificationsUsernameRequired))
	}
	if _, ok := emailAddress(m.From); !ok {
		bad(p+"/from", msg.New(notificationsFromInvalid))
	}
	seen := map[string]bool{}
	for i, to := range m.To {
		a, ok := emailAddress(to)
		switch {
		case !ok:
			bad(fmt.Sprintf("%s/to/%d", p, i), msg.New(notificationsToInvalid))
		case seen[strings.ToLower(a)]:
			bad(fmt.Sprintf("%s/to/%d", p, i), msg.New(notificationsToDuplicate))
		}
		seen[strings.ToLower(a)] = true
	}
}

// emailAddress is s's address, when s is one RFC 5322 address with no control or format character, its name included.
func emailAddress(s string) (string, bool) {
	a, e := mail.ParseAddress(s)
	// An address a MAIL or RCPT command cannot carry as it is (a quoted local part with spaces or brackets) is refused.
	// A display name is cut to 64 bytes so its encoded word, which a header cannot fold, stays well within a line.
	if e != nil || len(a.Name) > 64 || invalidText(s, true) || invalidText(a.Name, true) || invalidText(a.Address, true) || strings.ContainsAny(a.Address, " <>\"\\()[],;:") || strings.Count(a.Address, "@") != 1 {
		return "", false
	}
	return a.Address, true
}
