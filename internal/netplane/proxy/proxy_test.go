// SPDX-License-Identifier: AGPL-3.0-or-later
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/driver/andaru"
	"github.com/andaru-project/andaru/internal/netplane/driver/rtlplayground"
	"github.com/andaru-project/andaru/internal/netplane/model"
)

// service runs the service on a socket until the test ends. The channel gets what it returned.
func service(t *testing.T, forget time.Duration) (string, <-chan error) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done, ended := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(ended)
		done <- serve(ctx, l, forget)
	}()
	t.Cleanup(func() { cancel(); <-ended })
	return socket, done
}

func remoteDriver(t *testing.T, socket, kind string) driver.Driver {
	t.Helper()
	for _, d := range Drivers(socket, nil) {
		if d.Kind() == kind {
			return d
		}
	}
	t.Fatalf("no driver %s", kind)
	return nil
}

func allow(string, string, syscall.RawConn) error { return nil }

// device is an Andaru firewall on the network, which answers those with its token.
func device(t *testing.T, answer http.HandlerFunc) driver.TargetConfig {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer TEST_ONLY_TOKEN" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		answer(w, r)
	}))
	t.Cleanup(server.Close)
	return driver.TargetConfig{ID: "fw", Driver: "andaru", Endpoint: server.URL, Enabled: true, DialControl: allow,
		Settings: map[string]any{"allow_insecure_http": true}, ResolvedSecrets: map[string]string{"api_token": "TEST_ONLY_TOKEN"}}
}

func links(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/status/links" {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write([]byte(`{"items":[{"name":"eth0","linkType":"ether","linkAddress":"02:00:5e:00:53:01"}]}`))
}

// A poll through the service gives what the driver gives by itself, the credentials sent along, and asks about the
// address it connects to.
func TestPollThroughTheService(t *testing.T) {
	socket, _ := service(t, time.Hour)
	cfg := device(t, links)
	direct, err := andaru.New().Poll(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	cfg.DialControl = func(_, address string, _ syscall.RawConn) error {
		asked = append(asked, address)
		return nil
	}
	got, err := remoteDriver(t, socket, "andaru").Poll(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimPrefix(cfg.Endpoint, "http://"); len(asked) == 0 || asked[0] != want {
		t.Errorf("asked about %v, want %s", asked, want)
	}
	if got.TargetID != "fw" || got.Devices[0].TargetID != "fw" {
		t.Errorf("a snapshot of %q with a device of %q", got.TargetID, got.Devices[0].TargetID)
	}
	text := func(s *driver.Snapshot) string { // without the times of the poll
		s.CollectedAt = time.Time{}
		for i := range s.Devices {
			s.Devices[i].LastSeen = time.Time{}
		}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if g, w := text(got), text(direct); g != w || len(got.Devices) != 1 {
		t.Errorf("through the service\n%s\nby itself\n%s", g, w)
	}
}

// Nothing a poll observes is lost on the way: what the store needs and no JSON showed is there too.
func TestSnapshotSurvivesTheWay(t *testing.T) {
	want := driver.Snapshot{Inventory: driver.Inventory{Links: []model.Link{{Counters: &model.PortCounters{RxBytes: 1<<63 + 1, Counter32: true}}}}}
	raw, err := json.Marshal(reply{Snapshot: &want})
	if err != nil {
		t.Fatal(err)
	}
	var got reply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Snapshot.Links[0].Counters, want.Links[0].Counters) {
		t.Errorf("got %+v", got.Snapshot.Links[0].Counters)
	}
}

// The engine's refusal of an address is what a poll fails with, and nothing is sent to that address.
func TestRefusedAddress(t *testing.T) {
	socket, _ := service(t, time.Hour)
	cfg := device(t, func(http.ResponseWriter, *http.Request) { t.Error("a refused device got a request") })
	refused := errors.New("on the WAN")
	cfg.DialControl = func(string, string, syscall.RawConn) error { return refused }
	d := remoteDriver(t, socket, "andaru")
	if _, err := d.Poll(t.Context(), cfg); err != refused {
		t.Errorf("a refused address: %v", err)
	}
	cfg.DialControl = nil
	if _, err := d.Poll(t.Context(), cfg); err == nil {
		t.Error("polled a target whose addresses nothing judges")
	}
}

// The drivers that keep their client between polls reach the device at every poll, and it is the poll's own engine side
// that judges each address.
func TestEachPollJudgesItsOwnAddresses(t *testing.T) {
	socket, _ := service(t, time.Hour)
	for _, kind := range []string{"andaru", "openwrt", "opnsense", "pfsense", "rtlplayground", "unifi"} {
		t.Run(kind, func(t *testing.T) {
			var requests, logins atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path == "/api/auth/login" {
					logins.Add(1)
				}
				_, _ = w.Write([]byte(`{"data":[]}`))
			}))
			defer server.Close()
			secrets := map[string]string{"username": "TEST_ONLY_USER", "password": "TEST_ONLY_PASSWORD", "api_token": "TEST_ONLY_TOKEN"}
			if kind != "unifi" { // which would not log in with one
				secrets["api_key"], secrets["api_secret"] = "TEST_ONLY_KEY", "TEST_ONLY_SECRET"
			}
			d := remoteDriver(t, socket, kind)
			poll := func(judge func(string, string, syscall.RawConn) error) error {
				_, err := d.Poll(t.Context(), driver.TargetConfig{ID: kind, Driver: kind, Endpoint: server.URL, DialControl: judge,
					Settings:        map[string]any{"allow_insecure_http": true, "metrics_url": server.URL + "/metrics"},
					ResolvedSecrets: secrets})
				return err
			}
			for n := range 2 {
				asked, before := 0, requests.Load()
				err := poll(func(string, string, syscall.RawConn) error { asked++; return nil })
				if asked == 0 || requests.Load() == before {
					t.Errorf("poll %d asked %d times and sent %d requests: %v", n+1, asked, requests.Load()-before, err)
				}
			}
			if n := logins.Load(); kind == "unifi" && n != 1 {
				t.Errorf("logged in %d times for 2 polls", n)
			}
			refused, before := errors.New("on the WAN"), requests.Load()
			if err := poll(func(string, string, syscall.RawConn) error { return refused }); err != refused || requests.Load() != before {
				t.Errorf("a poll refused after others sent %d requests: %v", requests.Load()-before, err)
			}
		})
	}
}

// A job's credentials arrive, and show nowhere but on the socket.
func TestJobHidesItsCredentials(t *testing.T) {
	want := map[string]string{"api_token": "TEST_ONLY_TOKEN"}
	sent := newJob(driver.TargetConfig{ID: "fw", ResolvedSecrets: want}, nil)
	raw, err := json.Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	var got job
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Secrets.plain(), want) {
		t.Errorf("credentials that arrived: %v", got.Secrets.plain())
	}
	for _, j := range []job{sent, got} {
		if text := fmt.Sprintf("%v %+v %#v", j, j, j); strings.Contains(text, "TEST_ONLY_TOKEN") {
			t.Errorf("a job prints its credentials: %s", text)
		}
	}
}

// A canceled poll ends in the service too, and before the caller goes on.
func TestCanceledPollEndsInTheService(t *testing.T) {
	socket, _ := service(t, time.Hour)
	reached := make(chan struct{})
	cfg := device(t, func(_ http.ResponseWriter, r *http.Request) {
		close(reached)
		<-r.Context().Done() // the service closed the connection
	})
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-reached; cancel() }()
	if _, err := remoteDriver(t, socket, "andaru").Poll(ctx, cfg); err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("a canceled poll: %v", err)
	}
}

// The service ends when no job ever came.
func TestServiceEndsWithNothingToDo(t *testing.T) {
	_, done := service(t, time.Millisecond)
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Minute):
		t.Fatal("it did not end")
	}
}

// Diagnostics go through the service, their kinds of error with them, except those of this box.
func TestDiagnosticThroughTheService(t *testing.T) {
	socket, _ := service(t, time.Hour)
	cfg := device(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotImplemented) })
	if least := remoteDriver(t, socket, "rtlplayground").(driver.MinIntervalDriver).MinPollInterval(); least != rtlplayground.New().MinPollInterval() {
		t.Errorf("the least interval of rtlplayground is %v", least)
	}
	d := remoteDriver(t, socket, "andaru").(driver.DiagnosticDriver)
	ping := model.DiagnosticRequest{Kind: model.DiagPing, Target: "192.0.2.1"}
	if _, err := d.RunDiagnostic(t.Context(), cfg, ping); !errors.Is(err, driver.ErrDiagnosticUnsupported) || !strings.Contains(err.Error(), "too old") {
		t.Errorf("a device without diagnostics: %v", err)
	}
	cfg.Endpoint = andaru.LocalEndpoint
	if _, err := d.RunDiagnostic(t.Context(), cfg, ping); err == nil || !strings.Contains(err.Error(), "own firewall") {
		t.Errorf("this box: %v", err)
	}
	ran := false
	for _, d := range Drivers(socket, func(context.Context, model.DiagnosticRequest) (*model.DiagnosticResult, error) {
		ran = true
		return &model.DiagnosticResult{}, nil
	}) {
		if d.Kind() == "andaru" {
			if _, err := d.(driver.DiagnosticDriver).RunDiagnostic(t.Context(), cfg, ping); err != nil || !ran {
				t.Errorf("this box, by the engine: ran %v, %v", ran, err)
			}
		}
	}
	cfg.Endpoint = "http://192.0.2.1"
	ping.DeviceID = "asked"
	wrong := remoteDriver(t, answering(t, `{"diagnostic":{"device_id":"another"}}`), "andaru").(driver.DiagnosticDriver)
	if res, err := wrong.RunDiagnostic(t.Context(), cfg, ping); err != nil || res.DeviceID != "asked" {
		t.Errorf("a result of another device: %+v, %v", res, err)
	}
	if _, ok := remoteDriver(t, socket, "snmp").(driver.DiagnosticDriver); ok {
		t.Error("SNMP runs no diagnostics")
	}
}

// holding is a driver whose polls last until they are let go.
type holding struct {
	driver.Driver
	begun atomic.Int32
	let   chan struct{}
}

func (*holding) Kind() string { return "holding" }

func (h *holding) Poll(context.Context, driver.TargetConfig) (*driver.Snapshot, error) {
	h.begun.Add(1)
	<-h.let
	return &driver.Snapshot{}, nil
}

// Two polls of a target the engine sent, having given up the first, do not meet in its driver, and the target is kept
// for as long as one lasts.
func TestOnePollOfATargetAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stopped := false
		s := &server{forget: time.Minute, known: map[string]*target{}, idle: func() { stopped = true }}
		h := &holding{let: make(chan struct{})}
		held := s.target("fw", h.Kind())
		held.drivers = []driver.Driver{h}
		s.done(held)
		for range 2 {
			go s.run(t.Context(), driver.TargetConfig{ID: "fw", Driver: h.Kind()}, job{})
		}
		synctest.Wait() // one polls, and the other waits for it
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if res := s.run(ctx, driver.TargetConfig{ID: "fw", Driver: h.Kind()}, job{}); res.Failure == "" {
			t.Error("a canceled poll waited for its turn")
		}
		time.Sleep(2 * s.forget)
		synctest.Wait()
		if n := h.begun.Load(); n != 1 {
			t.Errorf("%d polls at once", n)
		}
		if s.known["fw"] != held || stopped {
			t.Error("a target was forgotten during its poll")
		}
		h.let <- struct{}{}
		synctest.Wait()
		if n := h.begun.Load(); n != 2 {
			t.Errorf("%d polls began once the first ended", n)
		}
		h.let <- struct{}{}
		time.Sleep(2 * s.forget)
		synctest.Wait()
		if len(s.known) != 0 || !stopped {
			t.Error("a target without polls is kept")
		}
	})
}

// A ping canceled while OPNsense is asked about it is still removed there, over a connection of its own to the address
// the engine allowed. No other address is connected to by then.
func TestCanceledPingIsRemoved(t *testing.T) {
	socket, _ := service(t, time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	removed := make(chan struct{}, 1) // the ping may be removed before the test waits for it
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/ping/set"):
			_, _ = w.Write([]byte(`{"result":"ok","uuid":"TEST_JOB"}`))
		case strings.Contains(r.URL.Path, "/ping/start/"):
			_, _ = io.Copy(io.Discard, r.Body) // or the server does not see the connection go
			cancel()
			<-r.Context().Done()
		case strings.Contains(r.URL.Path, "TEST_JOB"):
			_, _ = w.Write([]byte(`{"status":"ok","result":"deleted"}`))
			select {
			case removed <- struct{}{}:
			default:
			}
		}
	}))
	defer server.Close()
	d := remoteDriver(t, socket, "opnsense").(driver.DiagnosticDriver)
	cfg := driver.TargetConfig{ID: "fw", Driver: "opnsense", Endpoint: server.URL, DialControl: allow, Settings: map[string]any{"allow_insecure_http": true},
		ResolvedSecrets: map[string]string{"api_key": "TEST_ONLY_KEY", "api_secret": "TEST_ONLY_SECRET"}}
	go func() {
		_, _ = d.RunDiagnostic(ctx, cfg, model.DiagnosticRequest{Kind: model.DiagPing, Target: "192.0.2.1"})
	}()
	select {
	case <-removed:
	case <-time.After(time.Minute):
		t.Fatal("the ping was left running")
	}
}

// answering is a service that has gone wrong: it says reply to every job, and then nothing.
func answering(t *testing.T, reply string) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			defer nc.Close()
			go func() { _, _ = io.Copy(io.Discard, nc) }()
			_, _ = io.WriteString(nc, reply)
		}
	}()
	t.Cleanup(func() { _ = l.Close(); <-ended })
	return socket
}

// What the service says is of the polled target and of now, whatever it says.
func TestSnapshotKeepsToItsTarget(t *testing.T) {
	socket := answering(t, `{"snapshot":{"target_id":"local","collected_at":"2999-01-01T00:00:00Z","marked_offline":true,
		"stale":{"clients":"2999-01-01T00:00:00Z"},"devices":[{"id":"d","target_id":"local","last_seen":"2999-01-01T00:00:00Z"}],
		"clients":[{"mac":"02:00:5e:00:53:01","last_seen":"2999-01-01T00:00:00Z"}]}}`)
	got, err := remoteDriver(t, socket, "andaru").Poll(t.Context(), driver.TargetConfig{ID: "fw", DialControl: allow})
	if err != nil {
		t.Fatal(err)
	}
	if got.TargetID != "fw" || got.Devices[0].TargetID != "fw" || got.MarkedOffline || got.Stale != nil {
		t.Errorf("a snapshot that says more than its target's: %+v", got)
	}
	now := time.Now()
	if got.CollectedAt.After(now) || got.Devices[0].LastSeen.After(now) || got.Clients[0].LastSeen.After(now) {
		t.Errorf("a snapshot of the future: %+v", got)
	}
}

// No reply takes the engine's memory, or keeps it answering.
func TestReplyLimits(t *testing.T) {
	list := func(entry string, n int) string {
		return `{"snapshot":{"devices":[` + strings.TrimSuffix(strings.Repeat(entry+",", n), ",") + `]}}`
	}
	for name, reply := range map[string]string{
		"bytes":     strings.Repeat(" ", maxReply) + `{"snapshot":{}}`,
		"objects":   list(`{}`, maxObjects),
		"values":    `{"snapshot":{"devices":[{"macs":[` + strings.Repeat(`"",`, maxValues) + `""]}]}}`,
		"questions": strings.Repeat(`{"dial":{}}`, maxQuestions+1) + `{"snapshot":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := remoteDriver(t, answering(t, reply), "andaru").Poll(t.Context(), driver.TargetConfig{ID: "fw", DialControl: allow}); err == nil {
				t.Error("accepted")
			}
		})
	}
	// A full table of a large switch passes, and what stands in a text does not count.
	entry := `{"device_id":"d","link_name":"{[,\\\"{[,","mac":"02:00:5e:00:53:01","vlan":1}`
	if tooMuch([]byte(list(entry, maxObjects/8))) || tooMuch([]byte(`"`+strings.Repeat("{,", maxValues)+`"`)) {
		t.Error("a table of a real size is refused")
	}
}

// A canceled poll ends though the service never answers.
func TestCanceledPollEndsWithoutTheService(t *testing.T) {
	socket := answering(t, `{"dial":{}}`)
	ctx, cancel := context.WithCancel(t.Context())
	judge := func(string, string, syscall.RawConn) error { cancel(); return nil } // the job is under way
	done := make(chan error, 1)
	go func() {
		_, err := remoteDriver(t, socket, "andaru").Poll(ctx, driver.TargetConfig{ID: "fw", DialControl: judge})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a poll without an answer passed")
		}
	case <-time.After(time.Minute):
		t.Fatal("it did not end")
	}
}

// Another driver for a target leaves nothing of the one before, with its login.
func TestAnotherDriverForgetsTheLogin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{forget: time.Minute, known: map[string]*target{}, idle: func() { t.Error("stopped with a job under way") }}
		before := s.target("fw", "unifi")
		s.done(before)
		if s.target("fw", "unifi") != before {
			t.Error("the login is not kept")
		}
		s.done(before)
		after := s.target("fw", "andaru")
		if after == before {
			t.Error("the login is kept for another driver")
		}
		time.Sleep(2 * s.forget) // the time of the one before is up
		synctest.Wait()
		if s.known["fw"] != after || len(s.known) != 1 {
			t.Error("the new driver was forgotten with the one before")
		}
	})
}
