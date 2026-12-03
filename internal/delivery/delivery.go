// Package delivery is the job format between the notifications layer, which publishes a job on Topic(channel) for
// each notification a channel's filter passes, and andaru-outbound, which sends it.
package delivery

import (
	"encoding/json"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	// Filter is what andaru-outbound's consumer, Consumer, reads.
	Filter   = "delivery/#"
	Consumer = "deliveries"
	// JobType is the type of a job's event.
	JobType = "delivery.job.v1"
	// Source is the source andaru-outbound raises its own notifications as, on notification/delivery.
	Source = "delivery"
)

// SecretsFile holds a Secrets: the values of the secrets the saved notification channels and dynamic DNS entries
// reference, and no other secret. The engine writes it, readable by andaru-outbound alone, before it publishes a job
// and on each save, and removes it when it cannot.
const SecretsFile = "/run/andaru-outbound/secrets.json"

// Secrets is SecretsFile's content, by channel or dynamic DNS entry ID: each one's saved destination and the values
// of its secrets, by name. A job's secrets are read only while its destination is the one saved with them, so a
// value is never sent to a destination it was not saved for.
type Secrets map[string]SavedSecrets

// SavedSecrets is one channel's or dynamic DNS entry's entry in Secrets.
type SavedSecrets struct {
	Destination string            `json:"destination"` // its jobs' Destination
	Values      map[string]string `json:"values"`
}

// Destination is where the job sends, as far as it says without its secrets: its kind, its targets' fields but the
// credentials, and which secret fills each credential. A webhook's URL is a secret, so its destination is its kind
// and the names of its secrets.
func (j Job) Destination() string {
	raw, _ := json.Marshal([]any{j.Kind, j.Webhook, j.Ntfy, j.Pushover, j.Telegram, j.Email, j.Secrets}) // cannot fail
	return string(raw)
}

// Topic is where the jobs for a channel are published.
func Topic(channel string) string { return "delivery/" + channel }

// Kinds of channel.
const (
	Webhook  = "webhook"
	Ntfy     = "ntfy"
	Pushover = "pushover"
	Telegram = "telegram"
	Email    = "email"
)

// Job is one notification for one channel, with what the channel needs to send it. It names the channel's secrets,
// never their values: andaru-outbound reads those from SecretsFile at each attempt and hands them to the sender beside
// the job, which never holds them.
type Job struct {
	// ID is the notification event's ID and the channel's: a job published again keeps it.
	ID      string  `json:"id"`
	Channel string  `json:"channel"`
	Name    string  `json:"name"` // the channel's name, for the operator
	Kind    string  `json:"kind"`
	Message Message `json:"message"`
	// Language is the locale a channel with no web UI renders the message in; empty is English.
	Language string `json:"language,omitempty"`
	// Origin is the web UI's origin, such as https://fw.example, which makes the message's link a full URL; empty
	// when not known, and a channel that needs a full URL then sends no link.
	Origin string `json:"origin,omitempty"`
	// Event is the notification's own event on the bus, which the webhook sends as it is.
	Event json.RawMessage `json:"event"`
	// Webhook is set for Kind Webhook.
	Webhook *WebhookTarget `json:"webhook,omitempty"`
	// Ntfy, Pushover, Telegram and Email are set for their kinds.
	Ntfy     *NtfyTarget     `json:"ntfy,omitempty"`
	Pushover *PushoverTarget `json:"pushover,omitempty"`
	Telegram *TelegramTarget `json:"telegram,omitempty"`
	Email    *EmailTarget    `json:"email,omitempty"`
	// Secrets names the secret of each credential, by its place in the channel, such as /webhook/url
	// (config.NotificationChannel's Secrets).
	Secrets map[string]string `json:"secrets,omitempty"`
}

// Message is the notification a job sends: its subject, detail and lines are messages, which a job from before they
// had keys holds as plain text, read as common.detail.
type Message struct {
	Source   string       `json:"source"`
	Key      string       `json:"key"`
	Severity string       `json:"severity"`
	Subject  *msg.Error   `json:"subject"`
	Detail   *msg.Error   `json:"detail,omitempty"`
	Lines    []*msg.Error `json:"lines,omitempty"`
	Link     string       `json:"link,omitempty"`
	Raised   time.Time    `json:"raised"`
}

// The targets below are where a channel sends; its credentials are secrets, by these places in Secrets.

// WebhookTarget is an HTTP POST of the message's JSON to the secret at /webhook/url, with the one at
// /webhook/authorization, when set, as its Authorization header.
type WebhookTarget struct{}

// NtfyTarget is a topic on an ntfy server; the secret at /ntfy/token, when set, is sent as a bearer token.
type NtfyTarget struct {
	Server string `json:"server"`
	Topic  string `json:"topic"`
}

// PushoverTarget is a Pushover application's token, /pushover/token, and the user key it sends to, /pushover/user.
type PushoverTarget struct{}

// TelegramTarget is the chat a Telegram bot, by its token at /telegram/token, sends to.
type TelegramTarget struct {
	ChatID string `json:"chatId"`
}

// EmailTarget is an SMTP server, its user name when it takes credentials (the password is /email/password), and the
// addresses a message is sent from and to. Security is "tls", implicit TLS, or "starttls".
type EmailTarget struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Security string   `json:"security"`
	Username string   `json:"username,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}
