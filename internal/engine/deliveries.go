package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/delivery"
	"github.com/andaru-project/andaru/internal/notify"
)

// channelReader reads the saved notification channels, which name their secrets: the store's NotificationChannels.
type channelReader func(context.Context) ([]config.NotificationChannel, error)

// secretsFile keeps delivery.SecretsFile current: the values of the secrets the saved channels reference, which
// andaru-outbound reads when it sends a job. Its directory is setgid andaru-outbound, so the file, 0640, is that
// group's to read and no one else's.
type secretsFile struct {
	path string
	read func(context.Context) (map[string]string, error) // the store's NotificationSecrets
	mu   sync.Mutex
}

// write replaces the file with the saved head's values. A nil secretsFile writes nothing.
func (f *secretsFile) write(ctx context.Context) error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	values, err := f.read(ctx)
	if err != nil {
		return fmt.Errorf("read the notification secrets: %w", err)
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	err = os.WriteFile(tmp, raw, 0o640)
	if err == nil {
		err = os.Chmod(tmp, 0o640) // the umask may have taken the group's read
	}
	if err == nil {
		err = os.Rename(tmp, f.path)
	}
	if err != nil {
		return fmt.Errorf("write the notification secrets: %w", err)
	}
	return nil
}

// deliverNotifications publishes a delivery job for each raise to each enabled channel whose filter passes it. A
// job's ID is the event's and the channel's, so a raise handed on again makes the same jobs, which andaru-outbound
// sends once.
func deliverNotifications(events *bus.Bus, channels channelReader, secrets *secretsFile, origin string, log *slog.Logger) notify.Deliver {
	return func(e bus.Event, r notify.Raise, payload []byte) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// The values a job names are in the file before the job is published. It is written before the channels are
		// read, so a save between the two rewrites it with what they name. Jobs are published even when it fails:
		// andaru-outbound retries a job whose secrets it does not find, and a channel without secrets needs none.
		if err := secrets.write(ctx); err != nil {
			log.Error("notification deliveries wait for their secrets", "error", err)
		}
		list, err := channels(ctx)
		if err != nil {
			return fmt.Errorf("read the notification channels: %w", err)
		}
		var failed error
		for _, c := range list {
			// A channel's own failure is not sent to it.
			if !c.Enabled || !passes(c, e.Source, r.Severity) || e.Source == delivery.Source && r.Key == "channel/"+c.ID {
				continue
			}
			if c.Unresolved {
				log.Warn("notification not sent: the channel's secrets have no value", "channel", c.ID, "name", c.Name, "source", e.Source, "key", r.Key)
				continue
			}
			// The layer records a raise from the future as raised now; the job says the same.
			raised := e.Time
			if now := time.Now().UTC(); raised.After(now) {
				raised = now
			}
			// One channel's failure keeps no other from its job.
			failed = errors.Join(failed, publishJob(events, c, origin, e.ID+":"+c.ID, e.Source, raised, r, payload))
		}
		return failed
	}
}

var severityRank = map[string]int{notify.Info: 0, notify.Warning: 1, notify.Critical: 2}

// passes reports whether c's filter lets a raise of severity from source through.
func passes(c config.NotificationChannel, source, severity string) bool {
	return severityRank[severity] >= severityRank[c.MinSeverity] && (len(c.Sources) == 0 || slices.Contains(c.Sources, source))
}

// publishJob publishes, durably, the job sending r to c. event is the notification's own event. The job names c's
// secrets; their values are in the secrets file, which the caller has written.
func publishJob(events *bus.Bus, c config.NotificationChannel, origin, id, source string, raised time.Time, r notify.Raise, event []byte) error {
	job := delivery.Job{ID: id, Origin: origin, Channel: c.ID, Name: c.Name, Kind: c.Kind, Event: event, Language: c.Language,
		Message: delivery.Message{Source: source, Key: r.Key, Severity: r.Severity, Subject: r.Subject, Detail: r.Detail,
			Lines: r.Lines, Link: r.Link, Raised: raised}, Secrets: c.Secrets}
	switch c.Kind {
	case delivery.Webhook:
		job.Webhook = &delivery.WebhookTarget{}
	case delivery.Ntfy:
		job.Ntfy = &delivery.NtfyTarget{Server: c.Server, Topic: c.Topic}
	case delivery.Pushover:
		job.Pushover = &delivery.PushoverTarget{}
	case delivery.Telegram:
		job.Telegram = &delivery.TelegramTarget{ChatID: c.ChatID}
	case delivery.Email:
		job.Email = &delivery.EmailTarget{Host: c.Host, Port: c.Port, Security: c.Security, Username: c.Username,
			From: c.From, To: c.To}
	}
	payload, err := bus.NewEvent(delivery.JobType, "notifications", job)
	if err == nil {
		err = events.Publish(delivery.Topic(c.ID), payload, true)
	}
	if err != nil {
		return fmt.Errorf("publish the delivery job %s: %w", id, err)
	}
	return nil
}
