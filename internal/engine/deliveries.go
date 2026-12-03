package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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

// secretsFile keeps delivery.SecretsFile current: each saved notification channel's, dynamic DNS entry's and ACME
// order's destination and the values of the secrets it references, which andaru-outbound reads when it sends a job. Its
// directory is setgid andaru-outbound, so the file, 0640, is that group's to read and no one else's.
type secretsFile struct {
	path string
	read func(context.Context) (config.Outbound, error) // the store's OutboundSecrets
	mu   sync.Mutex
}

// write replaces the file with the saved head's channels. A nil secretsFile writes nothing.
func (f *secretsFile) write(ctx context.Context) error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.replace(ctx)
}

// rewrite is write after a save: when it cannot write, it removes the file, which may hold values the head no
// longer does, so no job reads them; andaru-outbound retries until a write succeeds.
func (f *secretsFile) rewrite(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := f.replace(ctx)
	if err != nil {
		if e := os.Remove(f.path); e != nil && !errors.Is(e, fs.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}

func (f *secretsFile) replace(ctx context.Context) error {
	out, err := f.read(ctx)
	if err != nil {
		return fmt.Errorf("read the outbound secrets: %w", err)
	}
	file := delivery.Secrets{}
	save := func(id, destination string, names map[string]string) {
		saved := delivery.SavedSecrets{Destination: destination, Values: map[string]string{}}
		for _, name := range names {
			if v, ok := out.Values[name]; ok { // a secret the store lacks is not sent as empty: its job fails instead
				saved.Values[name] = string(v)
			}
		}
		file[id] = saved
	}
	for _, c := range out.Channels {
		if !c.Unresolved {
			save(c.ID, channelJob(c).Destination(), c.Secrets)
		}
	}
	for _, e := range out.Entries {
		if e.Enabled && len(e.Unresolved) == 0 { // a disabled entry sends nothing
			save(e.ID, entryJob(e).Destination(), e.Secrets)
		}
	}
	for _, o := range out.Orders {
		if len(o.Unresolved) == 0 { // a staging test runs a disabled order too
			save(o.ID, orderJob(o).Destination(), o.Secrets)
		}
	}
	raw, err := json.Marshal(file)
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
		return fmt.Errorf("write the outbound secrets: %w", err)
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
				log.Warn("notification not sent: the channel's secrets have no value", "channel", c.ID, "name", c.Name, "source", e.Source, "notification", r.Key)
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
	job := channelJob(c)
	job.ID, job.Origin, job.Name, job.Event, job.Language = id, origin, c.Name, event, c.Language
	job.Message = delivery.Message{Source: source, Key: r.Key, Severity: r.Severity, Subject: r.Subject, Detail: r.Detail,
		Lines: r.Lines, Link: r.Link, Raised: raised}
	payload, err := bus.NewEvent(delivery.JobType, "notifications", job)
	if err == nil {
		err = events.Publish(delivery.Topic(c.ID), payload, true)
	}
	if err != nil {
		return fmt.Errorf("publish the delivery job %s: %w", id, err)
	}
	return nil
}

// channelJob is the part of c's jobs that says where they go: its kind, its targets without their credentials, and
// the names of its secrets.
func channelJob(c config.NotificationChannel) delivery.Job {
	job := delivery.Job{Channel: c.ID, Kind: c.Kind, Secrets: c.Secrets}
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
	return job
}
