// Package outbound is andaru-outbound: the unprivileged service that talks to the outside world for the engine,
// which has no network. It reads delivery jobs from the bus and sends them, fetches the lists of the address
// aliases fed from a URL or from host names, runs dynamic DNS updates, pushes the settings repository, and relays the
// engine's connections to the OpenID Connect provider.
package outbound

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/andaru-project/andaru/internal/acme"
	"github.com/andaru-project/andaru/internal/aliasfeed"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/ddns"
	"github.com/andaru-project/andaru/internal/delivery"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
	scrub "github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/relay"
	"github.com/andaru-project/andaru/internal/secret"
)

// User is the user andaru-outbound runs as, and the name it gives the bus.
const User = "andaru-outbound"

// Message keys of andaru-outbound's notifications, and of the footer of what it sends.
const (
	notifyMissedSubject  msg.Key = "outbound.missed.subject"
	notifyMissedDetail   msg.Key = "outbound.missed.detail"
	notifyQueueSubject   msg.Key = "outbound.queue.subject"
	notifyQueueDetail    msg.Key = "outbound.queue.detail"
	notifyChannelSubject msg.Key = "outbound.channel.subject"
	notifyChannelDetail  msg.Key = "outbound.channel.detail"
	sentBy               msg.Key = "outbound.sentBy"
	secretsUnreadable    msg.Key = "outbound.secrets.unreadable"
	secretsElsewhere     msg.Key = "outbound.secrets.otherDestination"
	secretsMissing       msg.Key = "outbound.secrets.missing"
	retryWindowOver      msg.Key = "outbound.retryWindowOver"
)

// failuresToRaise is how many jobs in a row a channel gives up before it raises a notification of its own.
const failuresToRaise = 3

// Service sends the jobs on the bus's delivery topics.
type Service struct {
	Socket   string // the bus's services socket
	CacheDir string // where sent job IDs and jobs waiting for a retry are kept
	Relay    string // the socket the engine reaches its OpenID Connect provider through (internal/relay); "" serves none
	HTTP     *http.Client
	// AliasHTTP fetches alias lists; nil is aliasClient's default.
	AliasHTTP *http.Client
	// Lookup resolves a host name's addresses; nil is Go's own resolver.
	Lookup func(ctx context.Context, name string) ([]netip.Addr, error)
	Log    *slog.Logger
	// RetryFor is how long after its first attempt a failing job is given up; zero means an hour.
	RetryFor time.Duration
	// Backoff is the wait before the nth retry; nil doubles from 5 s up to 5 minutes.
	Backoff func(n int) time.Duration
	// Ready, if set, is called each time the consumers are attached.
	Ready func()
	// ACME issues the certificates of the engine's ACME orders; nil is the real CA and DNS providers.
	ACME *acme.Issuer
	// DDNS is how dynamic DNS jobs reach the providers; nil is ddnsClient's.
	DDNS *ddns.Net
	// SecretsFile is where a delivery or dynamic DNS job's secrets are read, by name; empty is delivery.SecretsFile.
	SecretsFile string

	// syncLocal is the engine's local settings repository; "" is gitsync.LocalRepository.
	syncLocal string
	// syncInbox is where a fetch leaves its bundle; "" is gitsync.Inbox.
	syncInbox string
	// syncBackoff is the wait before a push's nth retry; nil doubles from 5 s up to 15 minutes.
	syncBackoff func(n int) time.Duration
	// syncWaitDelay is how long a run that ran out of time waits for its output to close, as ssh, git's child,
	// outlives git's kill and holds the pipes; zero is 10 s.
	syncWaitDelay time.Duration
	// syncLease is how long a push is tried after the engine last asked for it; zero is 30 minutes, three of the
	// engine's re-asks while the remote is unreachable.
	syncLease time.Duration
	// handled, if set, is called each time handling a delivery job from the bus returns, finished or not. For tests.
	handled func()
	// ddnsWaits, if set, is called each time a dynamic DNS job waits for a slot. For tests.
	ddnsWaits func()
	// syncLocked, if set, is called just before a job takes the settings repository's lock ("wait"), holding it
	// ("held"), and just before it releases it ("release"). For tests.
	syncLocked func(phase string)

	feeds   feeds
	sent    *sent
	retries *retries
	// Sync is the settings repository's push queue, set by Run. Exported, so fmt never reads the deploy key it holds
	// past its methods.
	Sync         *syncQueue
	mu           sync.Mutex
	failures     map[string]int      // jobs each channel gave up in a row
	lastErr      map[string]error    // why each channel's last job was given up
	sending      map[string]struct{} // the IDs of the jobs being sent from the bus
	noticeMu     sync.Mutex
	noticeKnown  bool // whether noticeRaised says what the queue's notification is
	noticeRaised bool
	// channelRaised is each channel's notification, once this run published it.
	channelRaised map[string]bool
}

// Run serves until ctx ends, reconnecting to the bus whenever the connection is lost.
func (s *Service) Run(ctx context.Context) error {
	if s.Log == nil {
		s.Log = slog.Default()
	}
	// git and ssh start in a directory under the cache, so a relative cache would not find the paths given them.
	abs, err := filepath.Abs(s.CacheDir)
	if err != nil {
		return err
	}
	s.CacheDir = abs
	if !plainPath.MatchString(s.CacheDir) {
		return fmt.Errorf("the cache directory %q may hold only letters, digits and / . _ + -: ssh reads paths in it", s.CacheDir)
	}
	if s.HTTP == nil {
		// A redirect would send the job's headers to another host, and could turn the POST into a GET that answers 2xx.
		s.HTTP = &http.Client{Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if s.AliasHTTP == nil {
		s.AliasHTTP = aliasClient(nil)
	}
	if s.Lookup == nil {
		s.Lookup = lookupGo
	}
	s.feeds.inFlight = map[string]*feed{}
	if s.RetryFor == 0 {
		s.RetryFor = time.Hour
	}
	if s.Backoff == nil {
		s.Backoff = func(n int) time.Duration { return min(5*time.Second<<min(n, 6), 5*time.Minute) }
	}
	if s.sent, err = openSent(s.CacheDir); err != nil {
		return fmt.Errorf("read the sent jobs: %w", err)
	}
	if s.retries, err = openRetries(s.CacheDir); err != nil {
		return fmt.Errorf("read the jobs waiting for a retry: %w", err)
	}
	if s.Sync, err = openSyncQueue(s.CacheDir, cmp.Or(s.syncLease, 30*time.Minute), s.syncBackoff); err != nil {
		return fmt.Errorf("make the settings repository's cache: %w", err)
	}
	s.failures, s.lastErr, s.sending, s.channelRaised = map[string]int{}, map[string]error{}, map[string]struct{}{}, map[string]bool{}
	if s.Relay != "" {
		relayed := make(chan struct{})
		go func() {
			defer close(relayed)
			// Sign-in through the provider is unavailable until a restart; the jobs go on.
			if err := relay.Serve(ctx, s.Relay); err != nil {
				s.Log.Error("no relay to the OpenID Connect provider", "socket", s.Relay, "error", err)
			}
		}()
		defer func() { <-relayed }()
	}
	for attempt := 0; ; attempt++ {
		err := s.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		s.Log.Warn("bus connection lost; reconnecting", "error", err)
		if !sleep(ctx, min(time.Second<<min(attempt, 5), 30*time.Second)) {
			return nil
		}
	}
}

// session reads the consumers over one connection. Jobs are sent concurrently and acked in order; a job whose first
// send fails is acked once it waits in the retry queue. Alias requests are fetched concurrently too, maxFetches at a
// time, and acked in order once their result is published.
func (s *Service) session(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c, err := bus.Dial(ctx, s.Socket, User, "")
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Consume(ctx, delivery.Consumer, delivery.Filter); err != nil {
		return err
	}
	if err := c.Consume(ctx, aliasfeed.Consumer, aliasfeed.Filter); err != nil {
		return err
	}
	// Not consumers: an order or a dynamic DNS job carries credentials, so it is never in the bus's log, and one
	// missed is asked again.
	if err := c.Subscribe(ctx, acme.OrderFilter); err != nil {
		return err
	}
	if err := c.Subscribe(ctx, ddns.Filter); err != nil {
		return err
	}
	for _, topic := range []string{gitsync.PushTopic, gitsync.ProbeTopic, gitsync.FetchTopic} {
		if err := c.Subscribe(ctx, topic); err != nil {
			return err
		}
	}
	s.Log.Info("reading delivery jobs and alias requests", "socket", s.Socket)
	s.queueNotice(ctx, c)
	if s.Ready != nil {
		s.Ready()
	}
	var acks, aliasAcks order
	done, aliasDone, failed := make(chan int64), make(chan []int64), make(chan error)
	slots, ddnsSlots := make(chan struct{}, maxFetches), make(chan struct{}, maxUpdates)
	// HTTP-01 owns port 8480 and runs one at a time, independent of DNS-01 so DNS propagation never delays port 80.
	acmeHTTP01Slot := make(chan struct{}, 1)
	acmeDNS01Slot := make(chan struct{}, 2)
	var running sync.WaitGroup
	defer running.Wait()
	defer cancel() // runs first: the jobs still being sent stop, unacked, and the bus delivers them again
	running.Add(1)
	go func() {
		defer running.Done()
		s.retryLoop(ctx, c, &running)
	}()
	running.Add(1)
	go func() {
		defer running.Done()
		s.syncLoop(ctx, c)
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case seq := <-done:
			if ack := acks.finish(seq); ack > 0 {
				if err := c.Ack(delivery.Consumer, ack); err != nil {
					return err
				}
			}
		case err := <-failed:
			return err
		case seqs := <-aliasDone:
			var ack int64
			for _, seq := range seqs {
				ack = max(ack, aliasAcks.finish(seq))
			}
			if ack > 0 {
				if err := c.Ack(aliasfeed.Consumer, ack); err != nil {
					return err
				}
			}
		case d, ok := <-c.Messages():
			switch {
			case !ok:
				return errors.New("the bus closed the connection")
			case d.Detached:
				return fmt.Errorf("another connection took the %s consumer over", d.Consumer)
			case d.Consumer == "" && strings.HasPrefix(d.Topic, "acme-order/"):
				running.Add(1)
				go func(m bus.Message) {
					defer running.Done()
					s.handleACME(ctx, c, acmeHTTP01Slot, acmeDNS01Slot, m)
				}(d.Message)
			case d.Consumer == "" && strings.HasPrefix(d.Topic, "ddns-update/"):
				running.Add(1)
				go func(m bus.Message) {
					defer running.Done()
					if err := s.handleDDNS(ctx, c, ddnsSlots, m); err != nil {
						select {
						case failed <- err:
						case <-ctx.Done():
						}
					}
				}(d.Message)
			case d.Consumer == "" && d.Topic == gitsync.PushTopic:
				if r := s.handleSyncPush(d.Message); r != nil {
					running.Add(1)
					go func() {
						defer running.Done()
						if err := s.publishSync(ctx, c, gitsync.ResultTopic, gitsync.ResultType, r); err != nil {
							s.Log.Warn("settings repository result not published", "error", err)
						}
					}()
				}
			case d.Consumer == "" && d.Topic == gitsync.ProbeTopic:
				running.Add(1)
				go func(m bus.Message) {
					defer running.Done()
					s.handleSyncProbe(ctx, c, m)
				}(d.Message)
			case d.Consumer == "" && d.Topic == gitsync.FetchTopic:
				running.Add(1)
				go func(m bus.Message) {
					defer running.Done()
					s.handleSyncFetch(ctx, c, m)
				}(d.Message)
			case d.Consumer == aliasfeed.Consumer && d.Gap:
				s.Log.Warn("alias requests may have been missed; the engine asks again on each alias's interval")
				if err := c.Ack(aliasfeed.Consumer, d.Seq); err != nil {
					return err
				}
			case d.Consumer == aliasfeed.Consumer:
				if aliasAcks.has(d.Seq) {
					break // delivered again after a gap; the first copy is still being handled
				}
				aliasAcks.start(d.Seq)
				running.Add(1)
				go func(m bus.Message) {
					defer running.Done()
					seqs, err := s.handleAlias(ctx, c, slots, m)
					switch {
					case err != nil:
						select {
						case failed <- err:
						case <-ctx.Done():
						}
					case len(seqs) > 0:
						select {
						case aliasDone <- seqs:
						case <-ctx.Done():
						}
					}
				}(d.Message)
			case d.Gap:
				s.raise(ctx, c, notify.Raise{Key: "missed", Severity: notify.Warning,
					Subject: msg.New(notifyMissedSubject), Detail: msg.New(notifyMissedDetail)})
				if err := c.Ack(delivery.Consumer, d.Seq); err != nil {
					return err
				}
			case acks.has(d.Seq):
				// The bus sends the unacked events again after a gap; the first copy is still being handled.
			default:
				acks.start(d.Seq)
				running.Add(1)
				go func(m bus.Message) {
					defer running.Done()
					finished := s.handle(ctx, c, m)
					if s.handled != nil {
						s.handled()
					}
					if finished {
						select {
						case done <- m.Seq:
						case <-ctx.Done():
						}
					}
				}(d.Message)
			}
		}
	}
}

// handle sends a job from the bus once; false means it stopped unfinished, because the session ended.
func (s *Service) handle(ctx context.Context, c *bus.Client, m bus.Message) bool {
	var e struct {
		Type string       `json:"type"`
		Data delivery.Job `json:"data"`
	}
	err := json.Unmarshal(m.Payload, &e)
	if err == nil && (e.Type != delivery.JobType || e.Data.ID == "") {
		err = fmt.Errorf("type %q, job ID %q", e.Type, e.Data.ID)
	}
	if err != nil {
		// Retrying a job it cannot read would never succeed.
		s.Log.Error("delivery job unreadable; skipped", "topic", m.Topic, "seq", m.Seq, "error", err)
		return true
	}
	job := e.Data
	// Queued first: a retry that succeeds records the job as sent before it leaves the queue.
	if s.retries.has(job.ID) || s.sent.seen(job.ID, time.Now()) {
		return true
	}
	// A copy delivered again while the first is being sent is done: the first is sent or queued, and if the session
	// ends first, the bus delivers whichever copy is unacked again.
	s.mu.Lock()
	_, busy := s.sending[job.ID]
	s.sending[job.ID] = struct{}{}
	s.mu.Unlock()
	if busy {
		return true
	}
	defer func() {
		s.mu.Lock()
		delete(s.sending, job.ID)
		s.mu.Unlock()
	}()
	// Again, now that this copy owns the ID: one that finished in between has recorded the job.
	if s.retries.has(job.ID) || s.sent.seen(job.ID, time.Now()) {
		return true
	}
	now := time.Now()
	err = s.send(ctx, job)
	switch {
	case isPartial(err):
		s.sentPartly(ctx, c, job, err)
	case err == nil:
		s.sentOK(ctx, c, job)
	case ctx.Err() != nil:
		return false
	case isPermanent(err):
		s.giveUp(ctx, c, job, 1, err)
	default:
		s.Log.Warn("delivery failed; will retry", "job", job.ID, "channel", job.Channel, "error", err)
		// Acked even when the write fails, since holding the cursor would hold up every channel: the queue keeps the
		// job in memory, and only a restart before a later write succeeds loses it, which the operator is told.
		s.queued(ctx, c, job, s.retries.save(&retry{Job: job, First: now, Attempts: 1, Next: now.Add(s.Backoff(0))}))
	}
	return true
}

// retryLoop sends the queued jobs as they come due, each in its own goroutine.
func (s *Service) retryLoop(ctx context.Context, c *bus.Client, running *sync.WaitGroup) {
	tick := time.NewTicker(min(time.Second, s.Backoff(0)))
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		for _, item := range s.retries.due(time.Now()) {
			running.Add(1)
			go func() {
				defer running.Done()
				defer s.retries.release(item)
				s.retryOnce(ctx, c, item)
			}()
		}
	}
}

func (s *Service) retryOnce(ctx context.Context, c *bus.Client, item *retry) {
	if s.sent.seen(item.Job.ID, time.Now()) { // sent before a crash took it out of the queue
		if err := s.retries.remove(item.Job.ID); err != nil {
			s.Log.Warn("remove a finished retry", "job", item.Job.ID, "error", err)
		}
		s.queueNotice(ctx, c)
		return
	}
	if item.restored && time.Since(item.First) > s.RetryFor { // its hour ran out while the service was down
		s.giveUp(ctx, c, item.Job, item.Attempts, msg.New(retryWindowOver))
		if err := s.retries.remove(item.Job.ID); err != nil {
			s.Log.Warn("remove a finished retry", "job", item.Job.ID, "error", err)
		}
		s.queueNotice(ctx, c)
		return
	}
	err := s.send(ctx, item.Job)
	switch {
	case isPartial(err):
		s.sentPartly(ctx, c, item.Job, err)
	case err == nil:
		s.sentOK(ctx, c, item.Job)
	case ctx.Err() != nil:
		return // the entry stays as it was, for the next session
	case isPermanent(err) || time.Since(item.First)+s.Backoff(item.Attempts) > s.RetryFor:
		s.giveUp(ctx, c, item.Job, item.Attempts+1, err)
	default:
		s.Log.Warn("delivery failed; will retry", "job", item.Job.ID, "channel", item.Job.Channel, "attempt", item.Attempts+1, "error", err)
		next := &retry{Job: item.Job, First: item.First, Attempts: item.Attempts + 1}
		next.Next = time.Now().Add(s.Backoff(item.Attempts))
		s.queued(ctx, c, item.Job, s.retries.save(next))
		return
	}
	if err := s.retries.remove(item.Job.ID); err != nil {
		s.Log.Warn("remove a finished retry", "job", item.Job.ID, "error", err)
	}
	s.queueNotice(ctx, c)
}

// queued logs a failed write to the retry queue and brings the queue's notification up to date.
func (s *Service) queued(ctx context.Context, c *bus.Client, job delivery.Job, err error) {
	if err != nil {
		s.Log.Error("write to the retry queue", "job", job.ID, "error", err)
	}
	s.queueNotice(ctx, c)
}

// queueNotice raises the queue's notification while jobs are held in memory only, and clears it once none are. It
// holds its own lock across the publish, so two calls cannot cross, and a publish that fails is tried by the next call.
// Its state starts unknown, so the first call after a start clears a notification a previous run raised.
func (s *Service) queueNotice(ctx context.Context, c *bus.Client) {
	s.noticeMu.Lock()
	defer s.noticeMu.Unlock()
	err := s.retries.memoryOnly()
	if s.noticeKnown && s.noticeRaised == (err != nil) {
		return
	}
	r := notify.Raise{Key: "queue"}
	if err != nil {
		r = notify.Raise{Key: "queue", Severity: notify.Warning, Subject: msg.New(notifyQueueSubject),
			Detail: notify.Clip(msg.Wrap(notifyQueueDetail, err))}
	}
	if s.raise(ctx, c, r) {
		s.noticeKnown, s.noticeRaised = true, err != nil
	}
}

func (s *Service) send(ctx context.Context, job delivery.Job) error {
	creds, err := s.resolve(job)
	if err != nil {
		return err
	}
	return s.deliver(ctx, job, creds)
}

// deliver sends job with its credentials, by their places in job.Secrets.
func (s *Service) deliver(ctx context.Context, job delivery.Job, creds map[string]secret.SecretValue) error {
	switch job.Kind {
	case delivery.Webhook:
		return sendWebhook(ctx, s.HTTP, job, creds)
	case delivery.Ntfy:
		return sendNtfy(ctx, s.HTTP, job, creds)
	case delivery.Pushover:
		return sendPushover(ctx, s.HTTP, job, creds)
	case delivery.Telegram:
		return sendTelegram(ctx, s.HTTP, job, creds)
	case delivery.Email:
		return sendEmail(ctx, job, creds)
	}
	return permanent(fmt.Errorf("unknown channel kind %q", job.Kind))
}

func (s *Service) sentOK(ctx context.Context, c *bus.Client, job delivery.Job) {
	if err := s.sent.add(job.ID, time.Now()); err != nil {
		s.Log.Warn("record a sent job", "job", job.ID, "error", err)
	}
	s.mu.Lock()
	delete(s.failures, job.Channel)
	s.mu.Unlock()
	s.channelNotice(ctx, c, job)
}

// sentPartly records a job sent to some of its recipients only. It is not sent again, but it counts as one of the
// channel's failures: a recipient refused every time raises the channel's notification as a dead channel does.
func (s *Service) sentPartly(ctx context.Context, c *bus.Client, job delivery.Job, err error) {
	if err := s.sent.add(job.ID, time.Now()); err != nil {
		s.Log.Warn("record a sent job", "job", job.ID, "error", err)
	}
	s.Log.Warn("sent, but a recipient was refused", "job", job.ID, "channel", job.Channel, "error", err)
	s.mu.Lock()
	s.failures[job.Channel]++
	s.lastErr[job.Channel] = err
	s.mu.Unlock()
	s.channelNotice(ctx, c, job)
}

func isPartial(err error) bool { return errors.As(err, new(partialError)) }

// giveUp logs a job given up; the third in a row for its channel raises the channel's notification.
func (s *Service) giveUp(ctx context.Context, c *bus.Client, job delivery.Job, attempts int, err error) {
	s.Log.Error("delivery given up", "job", job.ID, "channel", job.Channel, "attempts", attempts, "error", err)
	s.mu.Lock()
	s.failures[job.Channel]++
	s.lastErr[job.Channel] = err
	s.mu.Unlock()
	s.channelNotice(ctx, c, job)
}

// detail is err as a notification's {detail}: its message, which the web UI renders in the user's language, or else
// its text.
func detail(err error) any {
	if m, ok := errors.AsType[*msg.Error](err); ok {
		return m
	}
	return err.Error()
}

// channelNotice makes the channel's notification match its failures: raised from the third job given up in a row
// until a job is sent. Like queueNotice it holds noticeMu across the publish and reads the count there, so a success
// and a failure cannot publish out of order; and it starts unknown, so the first call after a start clears a
// notification a previous run raised.
func (s *Service) channelNotice(ctx context.Context, c *bus.Client, job delivery.Job) {
	s.noticeMu.Lock()
	defer s.noticeMu.Unlock()
	s.mu.Lock()
	n, err := s.failures[job.Channel], s.lastErr[job.Channel]
	s.mu.Unlock()
	want := n >= failuresToRaise
	was, known := s.channelRaised[job.Channel]
	// Known, nothing changes; unknown, only a success may clear: a warning from before a restart stands while the
	// channel still fails.
	if known && was == want || !known && !want && n > 0 {
		return
	}
	r := notify.Raise{Key: "channel/" + job.Channel}
	if want {
		r = notify.Raise{Key: r.Key, Severity: notify.Warning, Link: "/system/notifications",
			Subject: notify.Clip(msg.New(notifyChannelSubject).With(map[string]any{"channel": cmp.Or(job.Name, job.Channel)})),
			Detail:  notify.Clip(msg.New(notifyChannelDetail).With(map[string]any{"count": n, "detail": detail(err)}))}
	}
	if s.raise(ctx, c, r) {
		s.channelRaised[job.Channel] = want
	}
}

// raise publishes one of andaru-outbound's own notifications, or clears it when r has no severity, and says whether
// the bus took it.
func (s *Service) raise(ctx context.Context, c *bus.Client, r notify.Raise) bool {
	topic, payload, err := notify.Event(delivery.Source, r)
	if err == nil {
		err = c.Publish(ctx, topic, payload, true)
	}
	if err != nil {
		s.Log.Error("raise a notification", "notification", r.Key, "error", err)
	}
	return err == nil
}

// redact drops the URL from a failed request's error: a webhook's URL is often its secret, and the error goes to the
// journal and into a notification other channels send.
func redact(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return fmt.Errorf("%s request: %w", u.Op, u.Err)
	}
	return err
}

// permanentError is a failure no retry can fix.
type permanentError struct{ error }

func permanent(err error) error { return permanentError{err} }

func isPermanent(err error) bool { return errors.As(err, new(permanentError)) }

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// secrets reads the values of names, by their place, for the channel, dynamic DNS entry or ACME order id, from the
// secrets file. A value is read only for the destination it was saved with: a job from before its channel, entry or
// order changed fails, rather than send the new value where it no longer goes.
func (s *Service) secrets(id, destination string, names map[string]string) (map[string]secret.SecretValue, error) {
	raw, err := os.ReadFile(cmp.Or(s.SecretsFile, delivery.SecretsFile))
	var file delivery.Secrets
	if err == nil {
		err = json.Unmarshal(raw, &file)
	}
	var se *json.SyntaxError
	if errors.As(err, &se) {
		err = fmt.Errorf("invalid JSON at byte %d", se.Offset) // its text quotes a character, which may be a secret's
	}
	if err != nil {
		return nil, msg.Wrap(secretsUnreadable, err)
	}
	learn(file)
	saved, ok := file[id]
	if !ok || saved.Destination != destination {
		return nil, msg.New(secretsElsewhere)
	}
	values, store := map[string]secret.SecretValue{}, secret.Map(saved.Values)
	for place, name := range names {
		v, ok := secret.Ref(name, true).Reveal(store)
		if !ok {
			return nil, msg.New(secretsMissing)
		}
		values[place] = v
	}
	return values, nil
}

// learn adds the file's values, every job's, to those its logs are scrubbed of (scrub.Add), with every value it has
// read since it started: any of them may come back in a library's or a remote service's error, and a job may still
// hold one the file has since replaced. It holds no other store secret (the settings repository's deploy key is not
// one).
func learn(file delivery.Secrets) {
	var values []secret.SecretValue
	for _, saved := range file {
		store := secret.Map(saved.Values)
		for name := range saved.Values {
			v, _ := secret.Ref(name, true).Reveal(store)
			values = append(values, v)
		}
	}
	scrub.Add(values...)
}

// resolve reads the values of the secrets job names, by their places, from the secrets file at each attempt: the
// job, and the retry queue's copy of it, hold names only, and the values go to the sender beside it. A name the file
// lacks, or a destination other than the file's for the job's channel, is retried, as the engine may not have written
// the file yet; a job whose channel no longer names that secret, or sends elsewhere, fails each attempt and is given up
// an hour after its first, as any failing job is.
func (s *Service) resolve(job delivery.Job) (map[string]secret.SecretValue, error) {
	if len(job.Secrets) == 0 {
		return nil, nil
	}
	return s.secrets(job.Channel, job.Destination(), job.Secrets)
}
