package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/ddns"
	"github.com/andaru-project/andaru/internal/msg"
)

func TestDDNSAPI(t *testing.T) {
	b := newDDNSBench(t)
	id := "ddn_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	b.entries[0].ID = id
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", Error: ddnsText("cloudflare: update the record: status 500")})
	a := &ddnsAPI{ddns: c}
	call := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(method, path, nil), authz.ConfigurationWrite))
		return w
	}
	w := call(http.MethodGet, ddnsStatusPath)
	var got ddnsStatus
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Entries) != 1 {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	e := got.Entries[0]
	if e.ID != id || e.Failures != 1 || e.NextTry == nil || e.IPv6 != nil || e.IPv4 == nil || e.IPv4.Result != "failed" || e.IPv4.Current != "8.8.8.8" ||
		!strings.Contains(w.Body.String(), `"error":{"message":"cloudflare: update the record: status 500","key":"common.detail","params":{"detail":"cloudflare: update the record: status 500"}}`) {
		t.Fatalf("status: %s", w.Body)
	}
	if w := call(http.MethodPost, ddnsAPIPrefix+id+"/update"); w.Code != 202 {
		t.Fatalf("update now: %d %s", w.Code, w.Body)
	}
	// A second ask within ten seconds is refused, saying when to ask again.
	if w := call(http.MethodPost, ddnsAPIPrefix+id+"/update"); w.Code != 429 || w.Header().Get("Retry-After") != "10" || !strings.Contains(w.Body.String(), "RATE_LIMITED") ||
		!strings.Contains(w.Body.String(), "Ask again in 10 s.") {
		t.Fatalf("second update now: %d %v %s", w.Code, w.Header(), w.Body)
	}
	c.schedule(context.Background())
	if jobs := b.take(); len(jobs) != 1 || !jobs[0].IPv4.Due {
		t.Fatalf("update now sent %+v", jobs)
	}
	for path, code := range map[string]int{
		ddnsAPIPrefix + "ddn_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e50/update": 404,
		ddnsAPIPrefix + "nope/update":                                     404,
		ddnsAPIPrefix + id:                                                404,
	} {
		if w := call(http.MethodPost, path); w.Code != code {
			t.Fatalf("POST %s: %d", path, w.Code)
		}
	}
	if w := call(http.MethodGet, ddnsAPIPrefix+id+"/update"); w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatalf("GET update: %d", w.Code)
	}
	if w := call(http.MethodPost, ddnsStatusPath); w.Code != 405 {
		t.Fatalf("POST status: %d", w.Code)
	}
}

// A keyed outcome with params crosses the bus, the state file and a restart, and the status API serves its key and
// params.
func TestDDNSStatusKeepsAKeyedMessage(t *testing.T) {
	const otherRecords msg.Key = "ddns.outcome.otherRecords"
	b := newDDNSBench(t)
	c := b.coordinator()
	c.schedule(context.Background())
	b.answer(c, b.take()[0], &ddns.Outcome{Address: "8.8.8.8", OK: true, Message: msg.New(otherRecords).With(map[string]any{"count": 1, "type": "A"})})
	w := httptest.NewRecorder()
	(&ddnsAPI{ddns: b.coordinator()}).ServeHTTP(w, withActor(httptest.NewRequest(http.MethodGet, ddnsStatusPath, nil), authz.ConfigurationWrite))
	want := `"message":{"message":"1 other A record left as it is.","key":"ddns.outcome.otherRecords","params":{"count":1,"type":"A"}}`
	if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
}

// Update now is audited as ddns.update on the entry: a success, and a refusal as a failure.
func TestDDNSUpdateNowIsAudited(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("audit store requires root")
	}
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	audits, err := audit.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	b := newDDNSBench(t)
	id := "ddn_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	b.entries[0].ID = id
	a := &ddnsAPI{ddns: b.coordinator(), audits: audits}
	for range 2 {
		a.ServeHTTP(httptest.NewRecorder(), withActor(httptest.NewRequest(http.MethodPost, ddnsAPIPrefix+id+"/update", nil), authz.ConfigurationWrite))
	}
	events, err := audits.ListEvents(t.Context(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	var results []audit.Result
	for _, e := range events {
		if e.Action != audit.ActionDDNSUpdate || e.Target != id {
			t.Fatalf("event %+v", e)
		}
		results = append(results, e.Result)
	}
	if want := []audit.Result{audit.ResultPending, audit.ResultSuccess, audit.ResultPending, audit.ResultFailure}; !slices.Equal(results, want) {
		t.Fatalf("results %v, want %v", results, want)
	}
}
