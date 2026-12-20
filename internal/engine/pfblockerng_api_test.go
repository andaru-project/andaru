package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

func TestPfbAPI(t *testing.T) {
	b := newPfbBench(t)
	var down []string
	var broken error
	a := &pfbAPI{updates: b.pfbUpdates, down: func(context.Context) ([]string, error) { return down, broken }}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(method, path, strings.NewReader(body)), authz.ConfigurationWrite))
		return w
	}
	state := func(want string) {
		t.Helper()
		if w := call(http.MethodGet, pfbStatusPath, ""); w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
			t.Fatalf("status: %d %s\nwant %s", w.Code, w.Body, want)
		}
	}
	refused := func(status int, code string) {
		t.Helper()
		if w := call(http.MethodPost, pfbUpdatePath, ""); w.Code != status || !strings.Contains(w.Body.String(), `"`+code+`"`) {
			t.Fatalf("update: %d %s", w.Code, w.Body)
		}
	}
	const lists = `"lists":[{"id":"pfl_1","name":"Abuse","family":"ipv4","feeds":[{"name":"a","checkedAt":null}]}]}`
	b.run.settings.IPLists = append(b.run.settings.IPLists, pfblockerng.IPList{Name: "Off", Family: "ipv4"})
	b.core.NextDue = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC).Unix()
	state(`{"enabled":true,"core":true,"outpost":true,"updating":false,"update":null,"waiting":true,"applyPending":false,"nextUpdate":"2026-12-20T10:15:00Z","nextScheduled":"2026-12-21T00:00:00Z",` + lists)
	b.clock = b.clock.Add(time.Minute)
	if w := call(http.MethodPost, pfbUpdatePath, ""); w.Code != 202 || b.core.Took() != "manual ip none" {
		t.Fatalf("update: %d %s", w.Code, w.Body)
	}
	refused(409, "UPDATE_RUNS")
	b.ends(pfblockerng.Succeeded)
	b.core.Checked = map[string]int64{"ipv4:a_v4": b.clock.Unix()}
	down = []string{generation.OutpostUnit}
	state(`{"enabled":true,"core":true,"outpost":false,"updating":false,"update":{"trigger":"manual","startedAt":"2026-12-20T10:06:00Z","finishedAt":"2026-12-20T10:06:05Z","result":"success"},"waiting":false,"applyPending":false,"nextUpdate":null,"nextScheduled":"2026-12-21T00:00:00Z",` +
		strings.Replace(lists, "null", `"2026-12-20T10:06:05Z"`, 1))

	b.save(8)
	b.run.pending = true
	refused(409, "APPLY_PENDING")
	b.run.pending = false
	b.core.Stop()
	refused(503, "PFBLOCKERNG_UNAVAILABLE")
	state(`{"enabled":true,"core":false,"outpost":false,"updating":false,"update":{"trigger":"manual","startedAt":"2026-12-20T10:06:00Z","finishedAt":"2026-12-20T10:06:05Z","result":"success"},"waiting":true,"applyPending":false,"nextUpdate":"2026-12-20T10:15:00Z","nextScheduled":null,` + lists)
	b.set = pfbFile{}
	refused(409, "PFBLOCKERNG_OFF")
	state(`{"enabled":false,"core":false,"outpost":false,"updating":false,"update":null,"waiting":false,"applyPending":false,"nextUpdate":null,"nextScheduled":null,"lists":[]}`)
	broken = errors.New("no systemd")
	for _, c := range []struct {
		method, path, body string
		status             int
	}{
		{http.MethodGet, pfbStatusPath, "", 503}, {http.MethodGet, pfbStatusPath + "?x=1", "", 400}, {http.MethodPost, pfbStatusPath, "", 405},
		{http.MethodGet, pfbUpdatePath, "", 405}, {http.MethodPost, pfbUpdatePath, "{}", 400},
	} {
		if w := call(c.method, c.path, c.body); w.Code != c.status {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
}
