package engine

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
)

// unlockBench has two Deny lists, one of IPv6 and one that is off, and a combined list. Own holds 192.0.2.9 for an own entry.
func unlockBench(t *testing.T) (*pfbBench, func(method, path, body string) *httptest.ResponseRecorder) {
	b := newPfbBench(t)
	b.run.settings.IPLists = []pfblockerng.IPList{
		{ID: "ipl_1", Name: "Ads", Family: "ipv4", Enabled: true, Action: "deny"}, {ID: "ipl_2", Name: "Own", Family: "ipv4", Enabled: true, Action: "deny"},
		{ID: "ipl_3", Name: "Six", Family: "ipv6", Enabled: true, Action: "deny"}, {ID: "ipl_4", Name: "Off", Family: "ipv4", Action: "deny"},
	}
	b.core.DenyTables = []string{"pfB_Deny_Aggregated_v4", "pfB_Own_v4", "pfB_Ads_v4", "pfB_Six_v6"}
	b.core.Resources = map[string]pfbtest.Resource{
		"ip-set/Ads/ipv4":        {Members: "192.0.2.1\n198.51.100.0/24\n"},
		"ip-set/Own/ipv4":        {Members: "192.0.2.1\n192.0.2.9\n", Kept: []string{"Own source"}},
		"ip-aggregate/deny/ipv4": {Members: "192.0.2.1\n192.0.2.9\n198.51.100.0/24\n", Kept: []string{"Own source"}},
		"ip-set/Six/ipv6":        {Members: "2001:db8::/48\n"},
	}
	a := &pfbAPI{updates: b.pfbUpdates}
	return b, func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(method, path, strings.NewReader(body)), authz.ConfigurationApply))
		return w
	}
}

func TestPfbUnlocks(t *testing.T) {
	b, call := unlockBench(t)
	answers := func(method, path, body string, status int, want string) {
		t.Helper()
		if w := call(method, path, body); w.Code != status || strings.TrimSpace(w.Body.String()) != want {
			t.Fatalf("%s %s %s: %d %s\nwant %s", method, path, body, w.Code, w.Body, want)
		}
	}
	asked := func(want string) {
		t.Helper()
		if took := b.core.Took(); took != want {
			t.Fatalf("Core was asked %s\nwant %s", took, want)
		}
	}
	answers("GET", pfbUnlocksPath, "", 200, `{"enabled":true,"queued":false,"unlocks":[]}`)

	// In every list that holds it, the combined one included. 10:05 is 1797761100.
	answers("POST", pfbUnlocksPath, `{"address":" 192.0.2.1 ","duration":"5m"}`, 200, `{"queued":false}`)
	first := `{"address":"192.0.2.1","expires":1797761400,"table":"pfB_Deny_Aggregated_v4"},{"address":"192.0.2.1","expires":1797761400,"table":"pfB_Own_v4"},{"address":"192.0.2.1","expires":1797761400,"table":"pfB_Ads_v4"}`
	asked("unlocks [" + first + "]")

	// Another one leaves the first, and its own text does not matter.
	b.clock = b.clock.Add(90*time.Second + time.Millisecond)
	answers("POST", pfbUnlocksPath, `{"address":"2001:DB8:0::1","duration":"1m"}`, 200, `{"queued":false}`)
	asked(`unlocks [{"address":"2001:db8::1","expires":1797761250,"table":"pfB_Six_v6"},` + first + "]")
	const ads, own = `{"id":"ipl_1","name":"Ads"}`, `{"id":"ipl_2","name":"Own"}`
	answers("GET", pfbUnlocksPath, "", 200, `{"enabled":true,"queued":false,"unlocks":[`+
		`{"address":"2001:db8::1","expiresAt":"2026-12-20T10:07:30Z","remainingSeconds":59,"lists":[{"id":"ipl_3","name":"Six"}]},`+
		`{"address":"192.0.2.1","expiresAt":"2026-12-20T10:10:00Z","remainingSeconds":209,"lists":[`+ads+`,`+own+`]}]}`)

	// A list that is off or gone is not named. Again: the end moves, and only the sets that hold the address now have a row.
	b.core.Unlocks = append(b.core.Unlocks, map[string]any{"address": "192.0.2.1", "table": "pfB_Gone_v4", "expires": 1797761400}, map[string]any{"address": "192.0.2.1", "table": "pfB_Off_v4", "expires": 1797761400})
	if w := call("GET", pfbUnlocksPath, ""); !strings.Contains(w.Body.String(), `"lists":[`+ads+`,`+own+`]`) {
		t.Fatalf("%s", w.Body)
	}
	b.core.Queued = true
	answers("POST", pfbUnlocksPath, `{"address":"192.0.2.1","duration":"24h"}`, 200, `{"queued":true}`)
	if took := b.core.Took(); strings.Count(took, `"expires":1797847590`) != 3 || strings.Contains(took, "Gone") || strings.Contains(took, "Off") || !strings.Contains(took, "2001:db8::1") {
		t.Fatalf("Core was asked %s", took)
	}
	if w := call("GET", pfbUnlocksPath, ""); !strings.Contains(w.Body.String(), `"queued":true`) || !strings.Contains(w.Body.String(), `"lists":[`+ads+`,`+own+`]`) {
		t.Fatalf("%s", w.Body)
	}

	// The end before its time, of this one alone.
	answers("DELETE", pfbUnlockPath+"192.0.2.1", "", 200, `{"queued":true}`)
	asked(`unlocks [{"address":"2001:db8::1","expires":1797761250,"table":"pfB_Six_v6"}]`)
	answers("DELETE", pfbUnlockPath+"2001:DB8::1", "", 200, `{"queued":true}`)
	asked("unlocks []")
	if w := call("DELETE", pfbUnlockPath+"192.0.2.1", ""); w.Code != 404 || !strings.Contains(w.Body.String(), `"NOT_UNLOCKED"`) || b.core.Took() != "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestPfbUnlockRefused(t *testing.T) {
	b, call := unlockBench(t)
	refused := func(body string, status int, code, words string) {
		t.Helper()
		if w := call("POST", pfbUnlocksPath, body); w.Code != status || !strings.Contains(w.Body.String(), `"`+code+`"`) || !strings.Contains(w.Body.String(), words) || strings.Contains(w.Body.String(), "hunter2") {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		if took := b.core.Took(); took != "" {
			t.Fatalf("%s: Core was asked %s", body, took)
		}
	}
	for _, address := range []string{"", "192.0.2.0/24", "example.com", "fe80::1%eth0", "::ffff:192.0.2.1", "192.0.2.1 5m"} {
		refused(`{"address":"`+address+`","duration":"5m"}`, 400, "INVALID_ADDRESS", "one IPv4 or IPv6 address")
	}
	for _, duration := range []string{"", "2d", "25h", "5"} {
		refused(`{"address":"192.0.2.1","duration":"`+duration+`"}`, 400, "INVALID_DURATION", "24 hours")
	}
	for _, body := range []string{"", "{", `{"address":"192.0.2.1","duration":"5m","table":"pfB_Ads_v4"}`, `{"address":"` + strings.Repeat("1", 2000) + `","duration":"5m"}`} {
		refused(body, 400, "INVALID_REQUEST", "an address and a duration")
	}
	refused(`{"address":"192.0.2.77","duration":"5m"}`, 409, "NOT_BLOCKED", "192.0.2.77")

	// An own entry holds it: Core refuses, and the message names the list, not the combined one.
	b.core.Refuse["SetTemporaryIPUnlocks"] = "conflict"
	refused(`{"address":"192.0.2.9","duration":"5m"}`, 409, "CUSTOM_SOURCE", "in a network: Own.")
	// Ads holds it and has no Custom Source, and neither has a list that is on with the combined one's: Core is changing them.
	refused(`{"address":"198.51.100.4","duration":"5m"}`, 409, "LISTS_CHANGE", "198.51.100.4")
	b.run.settings.IPLists[1].Enabled = false
	refused(`{"address":"192.0.2.9","duration":"5m"}`, 409, "LISTS_CHANGE", "192.0.2.9")
	// Ads has a Custom Source too, but the one that holds the address may be that of the list that is off.
	ads := b.core.Resources["ip-set/Ads/ipv4"]
	b.core.Resources["ip-set/Ads/ipv4"] = pfbtest.Resource{Members: "192.0.2.9\n", Kept: []string{"Ads source"}}
	refused(`{"address":"192.0.2.9","duration":"5m"}`, 409, "LISTS_CHANGE", "192.0.2.9")
	b.run.settings.IPLists[1].Enabled = true
	refused(`{"address":"192.0.2.9","duration":"5m"}`, 409, "CUSTOM_SOURCE", "in a network: Ads, Own.")
	// Nor does a list that was made Exempt have the set that it had, until an Update.
	b.run.settings.IPLists[1].Action = "exempt"
	refused(`{"address":"192.0.2.9","duration":"5m"}`, 409, "LISTS_CHANGE", "192.0.2.9")
	b.run.settings.IPLists[1].Action = "deny"
	b.core.Resources["ip-set/Ads/ipv4"] = ads
	// Renewed when no set holds it any more.
	b.core.Unlocks = []map[string]any{{"address": "192.0.2.77", "table": "pfB_Ads_v4", "expires": 1797761400}}
	refused(`{"address":"192.0.2.77","duration":"5m"}`, 409, "NOT_BLOCKED", "192.0.2.77")
	// Core never refuses the unlock of another address for what it holds, also while that waits: the list is named.
	b.core.Queued = true
	b.core.Unlocks = []map[string]any{{"address": "192.0.2.1", "table": "pfB_Ads_v4", "expires": 1797761400}}
	refused(`{"address":"192.0.2.9","duration":"5m"}`, 409, "CUSTOM_SOURCE", "in a network: Own.")
	// Core refuses to lock too, whether or not something waits.
	b.core.Queued = false
	if w := call("DELETE", pfbUnlockPath+"192.0.2.1", ""); w.Code != 409 || !strings.Contains(w.Body.String(), `"LISTS_CHANGE"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	b.core.Unlocks = nil
	b.core.Refuse["SetTemporaryIPUnlocks"] = "unavailable"
	refused(`{"address":"192.0.2.1","duration":"5m"}`, 503, "PFBLOCKERNG_UNAVAILABLE", "")
	delete(b.core.Refuse, "SetTemporaryIPUnlocks")

	// What is not known would be ended by the change.
	b.core.Refuse["GetTemporaryIPUnlocks"] = "unavailable"
	refused(`{"address":"192.0.2.1","duration":"5m"}`, 503, "PFBLOCKERNG_UNAVAILABLE", "")
	if w := call("GET", pfbUnlocksPath, ""); w.Code != 503 || !strings.Contains(w.Body.String(), "PFBLOCKERNG_UNAVAILABLE") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	b.set = pfblockerng.FileState{Revision: 1} // of the DNS service only
	refused(`{"address":"192.0.2.1","duration":"5m"}`, 409, "PFBLOCKERNG_OFF", "")
	if w := call("GET", pfbUnlocksPath, ""); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"enabled":false,"queued":false,"unlocks":[]}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, c := range []struct {
		method, path, body string
		status             int
	}{
		{http.MethodPut, pfbUnlocksPath, "", 405}, {http.MethodGet, pfbUnlocksPath + "?x=1", "", 400}, {http.MethodGet, pfbUnlockPath + "192.0.2.1", "", 405},
		{http.MethodDelete, pfbUnlockPath + "192.0.2.1", "{}", 400}, {http.MethodDelete, pfbUnlockPath, "", 404}, {http.MethodDelete, pfbUnlockPath + "192.0.2.0/24", "", 404},
	} {
		if w := call(c.method, c.path, c.body); w.Code != c.status {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
}

// Core can refuse for the row of another address, whose unlock an Update ended since the read, and after it carried out the
// change. The engine reads again, and tries once more unless Core has what was asked for.
func TestPfbUnlockTriedAgain(t *testing.T) {
	type rows = []map[string]any
	six := func(end int64) map[string]any {
		return map[string]any{"address": "2001:db8::1", "table": "pfB_Six_v6", "expires": end}
	}
	other := map[string]any{"address": "192.0.2.1", "table": "pfB_Ads_v4", "expires": 1797761400}
	const unlock, sixSent = `{"address":"2001:db8::1","duration":"5m"}`, `{"address":"2001:db8::1","expires":1797761400,"table":"pfB_Six_v6"}`
	for name, c := range map[string]struct {
		method, path, body string
		before, after      rows // what Core holds before it refuses, and after
		took               string
	}{
		"unlock, another ended":     {"POST", pfbUnlocksPath, unlock, rows{other}, nil, "unlocks [" + sixSent + "]"},
		"lock, another ended":       {"DELETE", pfbUnlockPath + "2001:db8::1", "", rows{six(1797761300), other}, rows{six(1797761300)}, "unlocks []"},
		"unlocked all the same":     {"POST", pfbUnlocksPath, unlock, rows{six(1797761300), other}, rows{other, six(1797761400)}, ""},
		"locked all the same":       {"DELETE", pfbUnlockPath + "2001:db8::1", "", rows{six(1797761300), other}, rows{other}, ""},
		"still unlocked to the old": {"POST", pfbUnlocksPath, unlock, rows{six(1797761300), other}, rows{six(1797761300)}, "unlocks [" + sixSent + "]"},
	} {
		t.Run(name, func(t *testing.T) {
			b, call := unlockBench(t)
			b.core.Unlocks = c.before
			sets := 0
			b.core.Called = func(method string) {
				if method != "SetTemporaryIPUnlocks" {
					return
				}
				if sets++; sets == 1 {
					b.core.Refuse[method], b.core.Unlocks = "conflict", c.after
				} else {
					delete(b.core.Refuse, method)
				}
			}
			if w := call(c.method, c.path, c.body); w.Code != 200 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if took := b.core.Took(); took != c.took {
				t.Fatalf("Core was asked %s\nwant %s", took, c.took)
			}
		})
	}
}

// When what Core holds after its refusal cannot be read, it may have made the change, which the audit then says.
func TestPfbUnlockUncertain(t *testing.T) {
	for _, read := range []string{"GetTemporaryIPUnlocks", "GetResources"} {
		b, _ := unlockBench(t)
		b.core.Called = func(method string) {
			if method == "SetTemporaryIPUnlocks" {
				b.core.Refuse[method], b.core.Refuse[read] = "conflict", "unavailable"
			}
		}
		if _, err := b.letThrough(t.Context(), netip.MustParseAddr("192.0.2.1"), time.Minute); !errors.Is(err, pfblockerng.ErrUncertain) {
			t.Errorf("%s: %v", read, err)
		}
	}
}

// Two at once: the second reads what the first set, so neither is lost.
func TestPfbUnlocksOneAtATime(t *testing.T) {
	b, call := unlockBench(t)
	second := make(chan int)
	started := false
	b.core.Called = func(method string) {
		if method == "SetTemporaryIPUnlocks" && !started {
			started = true
			if b.unlocking.TryLock() {
				t.Error("another change can begin")
			}
			go func() { second <- call("POST", pfbUnlocksPath, `{"address":"2001:db8::1","duration":"5m"}`).Code }()
		}
	}
	if w := call("POST", pfbUnlocksPath, `{"address":"192.0.2.1","duration":"5m"}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if code := <-second; code != 200 {
		t.Fatalf("%d", code)
	}
	if took := b.core.Took(); strings.Count(took, `"address":"192.0.2.1"`) != 6 || !strings.Contains(took, "2001:db8::1") {
		t.Fatalf("Core was asked %s", took)
	}
}

// An unlock that ends between the read and the change is Core's to leave out. One that has ended by the time it is shown has
// no time left.
func TestPfbUnlockEnds(t *testing.T) {
	b, call := unlockBench(t)
	b.core.Unlocks = []map[string]any{{"address": "192.0.2.1", "table": "pfB_Ads_v4", "expires": b.clock.Unix() + 1}}
	b.core.Called = func(method string) {
		if method == "GetResources" {
			b.clock = b.clock.Add(time.Second)
		}
	}
	if w := call("POST", pfbUnlocksPath, `{"address":"2001:db8::1","duration":"5m"}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if took := b.core.Took(); !strings.Contains(took, "192.0.2.1") {
		t.Fatalf("Core was asked %s", took)
	}
	if w := call("GET", pfbUnlocksPath, ""); strings.Count(w.Body.String(), `"remainingSeconds":0,`) != 1 {
		t.Fatalf("%s", w.Body)
	}
}

// A client that leaves does not end what it asked for.
func TestPfbUnlockOutlastsItsClient(t *testing.T) {
	b, _ := unlockBench(t)
	ctx, leave := context.WithCancel(t.Context())
	b.core.Called = func(method string) {
		if method == "SetTemporaryIPUnlocks" {
			leave()
		}
	}
	w := httptest.NewRecorder()
	(&pfbAPI{updates: b.pfbUpdates}).ServeHTTP(w, withActor(httptest.NewRequestWithContext(ctx, http.MethodPost, pfbUnlocksPath, strings.NewReader(`{"address":"192.0.2.1","duration":"5m"}`)), authz.ConfigurationApply))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// An open page repeats these reads, so an error is logged when it begins, and again after a read that worked.
func TestPfbReadsLogAnErrorOnce(t *testing.T) {
	b, _ := unlockBench(t)
	var broken error
	a := &pfbAPI{updates: b.pfbUpdates, down: func(context.Context) ([]string, error) { return nil, broken }}
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	read := func(ctx context.Context, path string) {
		a.ServeHTTP(httptest.NewRecorder(), withActor(httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil), authz.ConfigurationApply))
	}
	logged := func(path, line string, fail, mend func()) {
		t.Helper()
		for range 2 {
			fail()
			for range 3 {
				read(t.Context(), path)
			}
			mend()
			read(t.Context(), path)
		}
		if n := strings.Count(logs.String(), line); n != 2 {
			t.Errorf("%q logged %d times, want once for each time that it began:\n%s", line, n, logs.String())
		}
		logs.Reset()
	}
	refuse := func(method string) (fail, mend func()) {
		return func() { b.core.Refuse[method] = "unavailable" }, func() { delete(b.core.Refuse, method) }
	}
	fail, mend := refuse("GetTemporaryIPUnlocks")
	logged(pfbUnlocksPath, "pfBlockerNG's unlocks unavailable", fail, mend)
	fail, mend = refuse("GetSchedule")
	logged(pfbStatusPath, "pfBlockerNG's schedule", fail, mend)
	logged(pfbStatusPath, "pfBlockerNG's status unavailable", func() { broken = errors.New("no systemd") }, func() { broken = nil })

	// Another error is news, and a page that was closed meanwhile is none.
	broken = errors.New("one")
	read(t.Context(), pfbStatusPath)
	broken = context.Canceled
	read(t.Context(), pfbStatusPath)
	broken = errors.New("two")
	read(t.Context(), pfbStatusPath)
	if n := strings.Count(logs.String(), "status unavailable"); n != 2 {
		t.Errorf("logged %d times, want the two errors:\n%s", n, logs.String())
	}
}
