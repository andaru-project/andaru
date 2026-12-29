// SPDX-License-Identifier: AGPL-3.0-or-later
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/driver/andaru"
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
	text := func(s *driver.Snapshot) string { // without the times of the poll
		s.CollectedAt = time.Time{}
		for i := range s.Devices {
			s.Devices[i].LastSeen = time.Time{}
		}
		s.TargetID = "fw"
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

// A target is forgotten, with its login and credentials, and the service ends once none is left, or when none ever came.
func TestServiceEndsWithNothingToDo(t *testing.T) {
	wait := func(done <-chan error) {
		t.Helper()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Minute):
			t.Fatal("it did not end")
		}
	}
	idle := make(chan error, 1)
	s := &server{forget: time.Millisecond, known: map[string]*target{}, idle: func() { idle <- nil }}
	s.drivers("fw")
	wait(idle)
	_, done := service(t, time.Millisecond)
	wait(done)
}

// Diagnostics go through the service, their kinds of error with them, except those of this box.
func TestDiagnosticThroughTheService(t *testing.T) {
	socket, _ := service(t, time.Hour)
	cfg := device(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotImplemented) })
	d := remoteDriver(t, socket, "andaru").(driver.DiagnosticDriver)
	ping := model.DiagnosticRequest{Kind: model.DiagPing, Target: "192.0.2.1"}
	if _, err := d.RunDiagnostic(t.Context(), cfg, ping); !errors.Is(err, driver.ErrDiagnosticUnsupported) || !strings.Contains(err.Error(), "too old") {
		t.Errorf("a device without diagnostics: %v", err)
	}
	cfg.Endpoint = andaru.LocalEndpoint
	if _, err := d.RunDiagnostic(t.Context(), cfg, ping); err == nil || !strings.Contains(err.Error(), "own firewall") {
		t.Errorf("this box: %v", err)
	}
	if _, ok := remoteDriver(t, socket, "snmp").(driver.DiagnosticDriver); ok {
		t.Error("SNMP runs no diagnostics")
	}
}
