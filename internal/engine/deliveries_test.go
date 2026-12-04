package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/acme"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/delivery"
	"github.com/andaru-project/andaru/internal/notify"
	"github.com/andaru-project/andaru/internal/secret"
)

type sentJob struct {
	topic string
	job   delivery.Job
}

// jobBus is a bus with what is published on delivery/# read back.
func jobBus(t *testing.T) (*bus.Bus, chan sentJob) {
	t.Helper()
	events, err := bus.Open(bus.Options{Path: filepath.Join(t.TempDir(), "bus.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	jobs := make(chan sentJob, 16)
	if _, err = events.Subscribe(delivery.Filter, func(topic string, payload []byte) {
		var e struct {
			Type string
			Data delivery.Job
		}
		if json.Unmarshal(payload, &e) != nil || e.Type != delivery.JobType {
			t.Errorf("not a job: %s", payload)
		}
		jobs <- sentJob{topic, e.Data}
	}); err != nil {
		t.Fatal(err)
	}
	return events, jobs
}

// jobs runs in a synctest bubble: once every goroutine of the bubble waits, a minute of its clock on, every job
// published is in ch.
func jobs(t *testing.T, ch chan sentJob) []sentJob {
	t.Helper()
	time.Sleep(time.Minute)
	var got []sentJob
	for {
		synctest.Wait() // again after each take: a handler may have waited for room in ch
		select {
		case j := <-ch:
			got = append(got, j)
		default:
			return got
		}
	}
}

func TestPasses(t *testing.T) {
	for _, row := range []struct {
		min, severity string
		sources       []string
		source        string
		want          bool
	}{
		{"", notify.Info, nil, "apply", true},
		{notify.Info, notify.Info, nil, "apply", true},
		{notify.Warning, notify.Info, nil, "apply", false},
		{notify.Warning, notify.Warning, nil, "apply", true},
		{notify.Warning, notify.Critical, nil, "apply", true},
		{notify.Critical, notify.Warning, nil, "apply", false},
		{notify.Info, notify.Info, []string{"disk", "apply"}, "apply", true},
		{notify.Info, notify.Critical, []string{"disk"}, "apply", false},
	} {
		c := config.NotificationChannel{MinSeverity: row.min, Sources: row.sources}
		if got := passes(c, row.source, row.severity); got != row.want {
			t.Errorf("%+v: %v", row, got)
		}
	}
}

var (
	opsChannel = config.NotificationChannel{ID: "ntf_ops", Name: "ops", Enabled: true, Language: "de", Kind: delivery.Webhook, MinSeverity: notify.Warning,
		Secrets: map[string]string{"/webhook/url": "OPS_URL", "/webhook/authorization": "OPS_AUTH"}}
	plainChannel = config.NotificationChannel{ID: "ntf_plain", Name: "plain", Enabled: true, Kind: delivery.Webhook, Secrets: map[string]string{"/webhook/url": "PLAIN_URL"}}
	offChannel   = config.NotificationChannel{ID: "ntf_off", Name: "off", Kind: delivery.Webhook, Secrets: map[string]string{"/webhook/url": "OFF_URL"}}
	lostChannel  = config.NotificationChannel{ID: "ntf_lost", Name: "lost", Enabled: true, Kind: delivery.Webhook, Unresolved: true}
)

func someChannels(context.Context) ([]config.NotificationChannel, error) {
	return []config.NotificationChannel{opsChannel, plainChannel, offChannel, lostChannel}, nil
}

// A raise makes one job for each enabled channel that can send and whose filter passes it, with an ID the same event
// makes again.
func TestDeliverNotifications(t *testing.T) { synctest.Test(t, testDeliverNotifications) }

func testDeliverNotifications(t *testing.T) {
	events, ch := jobBus(t)
	deliver := deliverNotifications(events, someChannels, nil, "", slog.New(slog.DiscardHandler))
	r := notify.Raise{Key: "apply/3", Severity: notify.Warning, Subject: plainMsg("Apply 3 failed"), Detail: plainMsg("why"), Link: "/applies/3"}
	payload, _ := bus.NewEvent(notify.RaisedType, "engine", r)
	var e bus.Event
	if err := json.Unmarshal(payload, &e); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := deliver(e, r, payload); err != nil {
			t.Fatal(err)
		}
	}
	got := jobs(t, ch)
	if len(got) != 4 || got[0].job.ID != got[2].job.ID || got[1].job.ID != got[3].job.ID {
		t.Fatalf("jobs %+v", got)
	}
	ops, plain := got[0], got[1]
	if ops.job.Channel != opsChannel.ID {
		ops, plain = plain, ops
	}
	want := delivery.Message{Source: "engine", Key: r.Key, Severity: r.Severity, Subject: r.Subject, Detail: r.Detail, Link: r.Link, Raised: e.Time}
	if ops.topic != "delivery/ntf_ops" || ops.job.ID != e.ID+":ntf_ops" || ops.job.Name != "ops" || ops.job.Kind != delivery.Webhook ||
		!reflect.DeepEqual(ops.job.Message, want) || ops.job.Language != "de" || plain.job.Language != "" || string(ops.job.Event) != string(payload) ||
		ops.job.Webhook == nil || !reflect.DeepEqual(ops.job.Secrets, opsChannel.Secrets) {
		t.Fatalf("ops job %+v", ops)
	}
	if plain.topic != "delivery/ntf_plain" || plain.job.ID != e.ID+":ntf_plain" {
		t.Fatalf("plain job %+v", plain)
	}

	// Below the minimum severity, only the channel with none hears of it.
	r.Severity = notify.Info
	if err := deliver(e, r, payload); err != nil {
		t.Fatal(err)
	}
	if got = jobs(t, ch); len(got) != 1 || got[0].job.Channel != plainChannel.ID {
		t.Fatalf("info jobs %+v", got)
	}
}

// A channel's own failure is sent to every other channel but not to it.
func TestChannelFailureNotSentToIt(t *testing.T) { synctest.Test(t, testChannelFailureNotSentToIt) }

func testChannelFailureNotSentToIt(t *testing.T) {
	events, ch := jobBus(t)
	deliver := deliverNotifications(events, someChannels, nil, "", slog.New(slog.DiscardHandler))
	r := notify.Raise{Key: "channel/ntf_ops", Severity: notify.Warning, Subject: plainMsg("Channel ops is failing")}
	payload, _ := bus.NewEvent(notify.RaisedType, delivery.Source, r)
	var e bus.Event
	_ = json.Unmarshal(payload, &e)
	if err := deliver(e, r, payload); err != nil {
		t.Fatal(err)
	}
	if got := jobs(t, ch); len(got) != 1 || got[0].job.Channel != plainChannel.ID {
		t.Fatalf("jobs %+v", got)
	}
}

// A channel list that cannot be read retries the raise.
func TestDeliverRetriesUnreadChannels(t *testing.T) {
	events, _ := jobBus(t)
	deliver := deliverNotifications(events, func(context.Context) ([]config.NotificationChannel, error) { return nil, errors.New("busy") }, nil, "", slog.New(slog.DiscardHandler))
	if err := deliver(bus.Event{ID: "x", Source: "s"}, notify.Raise{Severity: notify.Info}, nil); err == nil {
		t.Fatal("no error")
	}
}

// Raises reach the channels through the layer, and a clear does not.
func TestLayerDeliversToChannels(t *testing.T) { synctest.Test(t, testLayerDeliversToChannels) }

func testLayerDeliversToChannels(t *testing.T) {
	events, ch := jobBus(t)
	layer, err := notify.Open(filepath.Join(t.TempDir(), "notifications.db"), events, slog.New(slog.DiscardHandler),
		deliverNotifications(events, someChannels, nil, "", slog.New(slog.DiscardHandler)), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer layer.Close()
	if err = notify.Publish(events, "disk", notify.Raise{Key: "var", Severity: notify.Info, Subject: plainMsg("s")}); err != nil {
		t.Fatal(err)
	}
	if err = notify.Publish(events, "disk", notify.Raise{Key: "var"}); err != nil {
		t.Fatal(err)
	}
	if got := jobs(t, ch); len(got) != 1 || got[0].job.Channel != plainChannel.ID || got[0].job.Message.Key != "var" {
		t.Fatalf("jobs %+v", got)
	}
}

func TestTestChannel(t *testing.T) { synctest.Test(t, testTestChannel) }

func testTestChannel(t *testing.T) {
	events, ch := jobBus(t)
	// A secrets file that cannot be written holds up no test, as it holds up no delivery.
	unwritable := &secretsFile{path: filepath.Join(t.TempDir(), "missing", "secrets.json"), read: func(context.Context) (config.Outbound, error) {
		return config.Outbound{}, nil
	}}
	h := newHandlerWithAllServices(nil, http.NotFoundHandler(), nil, nil, nil, nil, nil, notificationsAPI{channels: someChannels, secrets: unwritable, events: events}, nil)
	call := func(method, path string, capabilities ...authz.Capability) *httptest.ResponseRecorder {
		t.Helper()
		actor := requestActor{Actor: authz.Actor{Kind: authz.ActorAccount, ID: "00000000-0000-4000-8000-000000000001"},
			AccountID: "00000000-0000-4000-8000-000000000001", Source: "unix", Capabilities: capabilities}
		r := httptest.NewRequest(method, path, nil)
		r = r.WithContext(context.WithValue(r.Context(), authenticatedActorKey{}, actor))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	path := notificationsPath + "/channels/ntf_off/test"
	if w := call(http.MethodPost, path, authz.NotificationsRead); w.Code != http.StatusForbidden {
		t.Fatalf("without notifications.manage: %d", w.Code)
	}
	w := call(http.MethodPost, path, authz.NotificationsManage)
	var body struct{ Job string }
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &body) != nil || !strings.HasPrefix(body.Job, "test:") || !strings.HasSuffix(body.Job, ":ntf_off") {
		t.Fatalf("test: %d %s", w.Code, w.Body)
	}
	got := jobs(t, ch)
	if len(got) != 1 {
		t.Fatalf("jobs %+v", got)
	}
	j := got[0]
	var e bus.Event
	if j.topic != "delivery/ntf_off" || j.job.ID != body.Job || j.job.Name != "off" || !reflect.DeepEqual(j.job.Secrets, offChannel.Secrets) ||
		j.job.Message.Source != "notifications" || j.job.Message.Key != "test" || j.job.Message.Severity != notify.Info ||
		j.job.Message.Subject.Error() != "Test notification from Andaru" || j.job.Message.Detail.Error() != "A test of the notification channel off." ||
		json.Unmarshal(j.job.Event, &e) != nil || e.Type != notify.RaisedType || e.Source != "notifications" || body.Job != "test:"+e.ID+":ntf_off" {
		t.Fatalf("job %+v", j)
	}
	for _, row := range []struct {
		method, path string
		status       int
	}{
		{http.MethodPost, notificationsPath + "/channels/ntf_none/test", http.StatusNotFound},
		{http.MethodPost, notificationsPath + "/channels//test", http.StatusNotFound},
		{http.MethodPost, notificationsPath + "/channels/ntf_off", http.StatusNotFound},
		{http.MethodPost, notificationsPath + "/channels/ntf_lost/test", http.StatusConflict},
	} {
		if w := call(row.method, row.path, authz.NotificationsManage); w.Code != row.status {
			t.Errorf("%s %s: %d %s", row.method, row.path, w.Code, w.Body)
		}
	}
	if got := jobs(t, ch); len(got) != 0 {
		t.Fatalf("jobs %+v", got)
	}
}

// A job one channel cannot be given keeps no other channel from its job.
func TestOneChannelFailureKeepsTheOthers(t *testing.T) {
	synctest.Test(t, testOneChannelFailureKeepsTheOthers)
}

func testOneChannelFailureKeepsTheOthers(t *testing.T) {
	events, ch := jobBus(t)
	broken := plainChannel
	broken.ID = "ntf_#" // no topic can hold it
	list := func(context.Context) ([]config.NotificationChannel, error) {
		return []config.NotificationChannel{broken, opsChannel}, nil
	}
	r := notify.Raise{Key: "k", Severity: notify.Critical, Subject: plainMsg("s")}
	payload, _ := bus.NewEvent(notify.RaisedType, "engine", r)
	var e bus.Event
	if err := json.Unmarshal(payload, &e); err != nil {
		t.Fatal(err)
	}
	if err := deliverNotifications(events, list, nil, "", slog.New(slog.DiscardHandler))(e, r, payload); err == nil {
		t.Fatal("the broken channel's failure was not reported")
	}
	if got := jobs(t, ch); len(got) != 1 || got[0].job.Channel != opsChannel.ID {
		t.Fatalf("jobs %+v", got)
	}
}

// Each kind of channel's job carries its own target, and no other.
func TestPublishJobTargetsEachKind(t *testing.T) { synctest.Test(t, testPublishJobTargetsEachKind) }

func testPublishJobTargetsEachKind(t *testing.T) {
	events, ch := jobBus(t)
	for _, row := range []struct {
		c    config.NotificationChannel
		want delivery.Job
	}{
		{config.NotificationChannel{Kind: delivery.Webhook, Secrets: map[string]string{"/webhook/url": "U", "/webhook/authorization": "A"}},
			delivery.Job{Webhook: &delivery.WebhookTarget{}}},
		{config.NotificationChannel{Kind: delivery.Ntfy, Server: "https://ntfy.sh", Topic: "alerts", Secrets: map[string]string{"/ntfy/token": "T"}},
			delivery.Job{Ntfy: &delivery.NtfyTarget{Server: "https://ntfy.sh", Topic: "alerts"}}},
		{config.NotificationChannel{Kind: delivery.Pushover, Secrets: map[string]string{"/pushover/token": "T", "/pushover/user": "U"}},
			delivery.Job{Pushover: &delivery.PushoverTarget{}}},
		{config.NotificationChannel{Kind: delivery.Telegram, ChatID: "-100", Secrets: map[string]string{"/telegram/token": "T"}},
			delivery.Job{Telegram: &delivery.TelegramTarget{ChatID: "-100"}}},
		{config.NotificationChannel{Kind: delivery.Email, Host: "smtp.example.com", Port: 587, Security: "starttls", Username: "u",
			From: "a@example.com", To: []string{"ops@example.com"}, Secrets: map[string]string{"/email/password": "P"}},
			delivery.Job{Email: &delivery.EmailTarget{Host: "smtp.example.com", Port: 587, Security: "starttls", Username: "u",
				From: "a@example.com", To: []string{"ops@example.com"}}}},
	} {
		row.c.ID = "ntf_" + row.c.Kind
		if err := publishJob(events, row.c, "", "e:"+row.c.ID, "apply", time.Unix(1, 0), notify.Raise{Key: "k", Severity: notify.Info, Subject: plainMsg("s")}, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		got := jobs(t, ch)
		if len(got) != 1 {
			t.Fatalf("%s: jobs %+v", row.c.Kind, got)
		}
		j := got[0].job
		if j.Kind != row.c.Kind || fmt.Sprint(j.Webhook, j.Ntfy, j.Pushover, j.Telegram, j.Email) != fmt.Sprint(row.want.Webhook, row.want.Ntfy, row.want.Pushover, row.want.Telegram, row.want.Email) ||
			!reflect.DeepEqual(j.Secrets, row.c.Secrets) {
			t.Errorf("%s: job %+v", row.c.Kind, j)
		}
	}
}

// A job carries the management origin, so a channel can send the notification's link as a full URL.
func TestJobCarriesTheOrigin(t *testing.T) { synctest.Test(t, testJobCarriesTheOrigin) }

func testJobCarriesTheOrigin(t *testing.T) {
	events, ch := jobBus(t)
	list := func(context.Context) ([]config.NotificationChannel, error) {
		return []config.NotificationChannel{opsChannel}, nil
	}
	r := notify.Raise{Key: "k", Severity: notify.Critical, Subject: plainMsg("s"), Link: "/system"}
	payload, _ := bus.NewEvent(notify.RaisedType, "engine", r)
	var e bus.Event
	if err := json.Unmarshal(payload, &e); err != nil {
		t.Fatal(err)
	}
	if err := deliverNotifications(events, list, nil, "https://fw.example", slog.New(slog.DiscardHandler))(e, r, payload); err != nil {
		t.Fatal(err)
	}
	if got := jobs(t, ch); len(got) != 1 || got[0].job.Origin != "https://fw.example" {
		t.Fatalf("jobs %+v", got)
	}
}

// A job names its channel's secrets and carries none of their values; the secrets file holds the values, for
// andaru-outbound alone, and is written before the job is published.
func TestJobsNameSecretsNotValues(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077)) // the engine's, which takes the group's read from a new file
	events, err := bus.Open(bus.Options{Path: filepath.Join(t.TempDir(), "bus.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	file := &secretsFile{path: filepath.Join(t.TempDir(), "secrets.json"), read: func(context.Context) (config.Outbound, error) {
		return config.Outbound{Channels: []config.NotificationChannel{opsChannel, lostChannel}, Values: revealed(map[string]string{"OPS_URL": "https://hooks.example/T0K3N", "OPS_AUTH": "Bearer X"})}, nil
	}}
	payloads := make(chan []byte, 4)
	if _, err := events.Subscribe(delivery.Filter, func(_ string, payload []byte) {
		if raw, err := os.ReadFile(file.path); err != nil || !strings.Contains(string(raw), "T0K3N") {
			t.Errorf("the secrets file was not written before the job: %s %v", raw, err)
		}
		payloads <- payload
	}); err != nil {
		t.Fatal(err)
	}
	list := func(context.Context) ([]config.NotificationChannel, error) {
		if _, err := os.Stat(file.path); err != nil {
			t.Error("the channels were read before the secrets file was written")
		}
		return []config.NotificationChannel{opsChannel}, nil
	}
	r := notify.Raise{Key: "k", Severity: notify.Critical, Subject: plainMsg("s")}
	payload, _ := bus.NewEvent(notify.RaisedType, "engine", r)
	var e bus.Event
	if err := json.Unmarshal(payload, &e); err != nil {
		t.Fatal(err)
	}
	if err := deliverNotifications(events, list, file, "", slog.New(slog.DiscardHandler))(e, r, payload); err != nil {
		t.Fatal(err)
	}
	got := <-payloads
	if strings.Contains(string(got), "T0K3N") || strings.Contains(string(got), "Bearer X") || !strings.Contains(string(got), `"secrets":{"/webhook/authorization":"OPS_AUTH","/webhook/url":"OPS_URL"}`) {
		t.Fatalf("job %s", got)
	}
	if info, err := os.Stat(file.path); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("secrets file %v %v", info, err)
	}
	var saved delivery.Secrets
	if raw, err := os.ReadFile(file.path); err != nil || json.Unmarshal(raw, &saved) != nil || !reflect.DeepEqual(saved, delivery.Secrets{
		"ntf_ops": {Destination: channelJob(opsChannel).Destination(), Values: map[string]string{"OPS_URL": "https://hooks.example/T0K3N", "OPS_AUTH": "Bearer X"}}}) {
		t.Fatalf("secrets file %s %v", raw, err)
	}
}

// The destination the engine saves a channel's secrets with is the one its jobs carry, as andaru-outbound decodes them.
func TestSavedDestinationIsTheJobs(t *testing.T) { synctest.Test(t, testSavedDestinationIsTheJobs) }

func testSavedDestinationIsTheJobs(t *testing.T) {
	events, ch := jobBus(t)
	email := config.NotificationChannel{ID: "ntf_mail", Name: "mail", Enabled: true, Kind: delivery.Email, Host: "smtp.example",
		Port: 465, Security: "tls", Username: "u", From: "a@example.com", To: []string{"ops@example.com"}, Secrets: map[string]string{"/email/password": "E_PASS"}}
	ntfy := config.NotificationChannel{ID: "ntf_ntfy", Name: "n", Enabled: true, Kind: delivery.Ntfy, Server: "https://ntfy.example", Topic: "alerts"}
	for _, c := range []config.NotificationChannel{email, ntfy} {
		if err := publishJob(events, c, "", "e:"+c.ID, "engine", time.Time{}, notify.Raise{Key: "k", Severity: notify.Info, Subject: plainMsg("s")}, nil); err != nil {
			t.Fatal(err)
		}
		got := jobs(t, ch)
		if len(got) != 1 || got[0].job.Destination() != channelJob(c).Destination() {
			t.Errorf("%s: job %+v, saved %s", c.ID, got, channelJob(c).Destination())
		}
	}
}

// A file the engine cannot rewrite is removed, so no job reads a value the saved channels no longer hold.
func TestSecretsFileGoesWhenItCannotBeWritten(t *testing.T) {
	values := map[string]string{"OPS_URL": "https://old.example/hook"}
	var failed error
	file := &secretsFile{path: filepath.Join(t.TempDir(), "secrets.json"), read: func(context.Context) (config.Outbound, error) {
		return config.Outbound{Channels: []config.NotificationChannel{opsChannel}, Values: revealed(values)}, failed
	}}
	if err := file.write(context.Background()); err != nil {
		t.Fatal(err)
	}
	failed = errors.New("the store is unavailable")
	// A delivery or a test send changed nothing: the file holds the head still.
	if err := file.write(context.Background()); err == nil {
		t.Fatal("a failed read wrote the file")
	}
	if _, err := os.Stat(file.path); err != nil {
		t.Fatalf("a failed write outside a save removed the file: %v", err)
	}
	if err := file.rewrite(context.Background()); err == nil {
		t.Fatal("a failed read wrote the file")
	}
	if _, err := os.Stat(file.path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the old file stayed: %v", err)
	}
}

// A secrets file that cannot be written holds up no job: andaru-outbound retries one whose secrets it lacks.
func TestJobsPublishWhenTheSecretsFileFails(t *testing.T) {
	events, err := bus.Open(bus.Options{Path: filepath.Join(t.TempDir(), "bus.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	file := &secretsFile{path: filepath.Join(t.TempDir(), "missing", "secrets.json"), read: func(context.Context) (config.Outbound, error) {
		return config.Outbound{}, nil
	}}
	payloads := make(chan []byte, 4)
	if _, err := events.Subscribe(delivery.Filter, func(_ string, payload []byte) { payloads <- payload }); err != nil {
		t.Fatal(err)
	}
	list := func(context.Context) ([]config.NotificationChannel, error) {
		return []config.NotificationChannel{opsChannel}, nil
	}
	r := notify.Raise{Key: "k", Severity: notify.Critical, Subject: plainMsg("s")}
	payload, _ := bus.NewEvent(notify.RaisedType, "engine", r)
	var e bus.Event
	if err := json.Unmarshal(payload, &e); err != nil {
		t.Fatal(err)
	}
	if err := deliverNotifications(events, list, file, "", slog.New(slog.DiscardHandler))(e, r, payload); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-payloads:
		if !strings.Contains(string(got), `"secrets":{`) {
			t.Fatalf("job %s", got)
		}
	case <-time.After(5 * time.Second): // a failsafe: the bus hands the job on as it is published
		t.Fatal("no job was published")
	}
}

// The file holds what can be sent: no disabled dynamic DNS entry, no ACME order a restore left a secret of unresolved,
// and no secret the store lacks, which would go out empty. A disabled order's secrets are there, for its staging test.
func TestSecretsFileHoldsOnlyWhatIsSent(t *testing.T) {
	on := config.DDNSEntry{ID: "ddn_on", Enabled: true, Provider: "duckdns", Hostname: "a.duckdns.org", Secrets: map[string]string{"token": "D_TOKEN"}}
	off := config.DDNSEntry{ID: "ddn_off", Provider: "duckdns", Hostname: "b.duckdns.org", Secrets: map[string]string{"token": "D_OFF"}}
	order := config.ACMEOrder{ID: "aco_1", AccountID: "aca_1", Challenge: "dns-01", DNS01: &acme.DNS01{Provider: "cloudflare"},
		Secrets: map[string]string{acme.AccountKey: "A_KEY", acme.APIToken: "A_CF"}}
	unresolved := config.ACMEOrder{ID: "aco_2", Challenge: "http-01", Secrets: map[string]string{acme.AccountKey: "A_KEY"}, Unresolved: []string{"/x"}}
	file := &secretsFile{path: filepath.Join(t.TempDir(), "secrets.json"), read: func(context.Context) (config.Outbound, error) {
		return config.Outbound{Channels: []config.NotificationChannel{opsChannel}, Entries: []config.DDNSEntry{on, off}, Orders: []config.ACMEOrder{order, unresolved},
			Values: revealed(map[string]string{"OPS_URL": "u", "D_TOKEN": "d", "D_OFF": "x", "A_KEY": "k", "A_CF": "c"})}, nil
	}}
	if err := file.write(context.Background()); err != nil {
		t.Fatal(err)
	}
	var saved delivery.Secrets
	if raw, err := os.ReadFile(file.path); err != nil || json.Unmarshal(raw, &saved) != nil || !reflect.DeepEqual(saved, delivery.Secrets{
		"ntf_ops": {Destination: channelJob(opsChannel).Destination(), Values: map[string]string{"OPS_URL": "u"}},
		"ddn_on":  {Destination: entryJob(on).Destination(), Values: map[string]string{"D_TOKEN": "d"}},
		"aco_1":   {Destination: orderJob(order).Destination(), Values: map[string]string{"A_KEY": "k", "A_CF": "c"}}}) {
		t.Fatalf("secrets file %s %v", raw, err)
	}
}

// revealed loads every secret of values, by name, as the store does.
func revealed(values map[string]string) map[string]secret.SecretValue {
	out := map[string]secret.SecretValue{}
	for name := range values {
		out[name], _ = secret.Ref(name, true).Reveal(secret.Map(values))
	}
	return out
}
