package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/andaru-project/andaru/internal/config"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/update"
)

func replySocket(t *testing.T, handler http.Handler) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return path
}

func TestCtlDoesNotPrintUntrustedReplies(t *testing.T) {
	for _, tc := range []struct {
		name, operation, body string
		status                int
	}{
		{"API failure", "links", `{"error":{"code":"INVENTORY_UNAVAILABLE","message":"Unavailable","details":[]}}`, 503},
		{"invalid JSON", "links", "not-json", 200},
		{"invalid UTF-8", "links", "{\"items\":[],\"note\":\"bad\xff\"}", 200},
		{"truncated JSON", "links", `{"items":[`, 200},
		{"null snapshot", "links", `null`, 200},
		{"null items", "links", `{"items":null}`, 200},
		{"wrong items shape", "links", `{"items":{}}`, 200},
		{"wrong contract envelope", "openapi", `{"items":[]}`, 200},
		{"empty contract version", "openapi", `{"openapi":"","paths":{}}`, 200},
		{"null contract paths", "openapi", `{"openapi":"3.1.1","paths":null}`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			var out, diagnostics bytes.Buffer
			code := run(context.Background(), []string{"ctl", "--socket", path, tc.operation}, strings.NewReader(""), &out, &diagnostics)
			if code != 1 || out.Len() != 0 || diagnostics.Len() == 0 {
				t.Fatalf("failed response became successful/partial output: exit=%d stdout=%q stderr=%q", code, out.String(), diagnostics.String())
			}
		})
	}
}

func TestCtlRejectsOversizedReplyBeforePrinting(t *testing.T) {
	path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"items":[]}`)
		_, _ = io.WriteString(w, strings.Repeat(" ", 8*1024*1024))
	}))
	var out, diagnostics bytes.Buffer
	if code := run(context.Background(), []string{"ctl", "--socket", path, "links"}, strings.NewReader(""), &out, &diagnostics); code != 1 || out.Len() != 0 {
		t.Fatalf("oversize reply became success: exit=%d stdout bytes=%d", code, out.Len())
	}
}

func TestCtlDoesNotFollowRedirects(t *testing.T) {
	var requests atomic.Int32
	path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Location", "/redirected")
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, `{"items":[]}`)
	}))
	var out, diagnostics bytes.Buffer
	code := run(context.Background(), []string{"ctl", "--socket", path, "links"}, strings.NewReader(""), &out, &diagnostics)
	if code != 1 || out.Len() != 0 || requests.Load() != 1 {
		t.Fatalf("redirect escaped the selected API operation: exit=%d requests=%d stdout=%q", code, requests.Load(), out.String())
	}
}

func TestCtlTransportFailureHasNoSuccessOutput(t *testing.T) {
	var out, diagnostics bytes.Buffer
	path := filepath.Join(t.TempDir(), "missing.sock")
	code := run(context.Background(), []string{"ctl", "--socket", path, "links"}, strings.NewReader(""), &out, &diagnostics)
	if code != 1 || out.Len() != 0 || diagnostics.Len() == 0 {
		t.Fatalf("missing engine became success: exit=%d stdout=%q stderr=%q", code, out.String(), diagnostics.String())
	}
}

func TestEnvelopeAcceptsEmptyCollections(t *testing.T) {
	for operation, body := range map[string]string{
		"links":   `{"items":[]}`,
		"openapi": `{"openapi":"3.1.1","paths":{}}`,
	} {
		if !validEnvelope(operation, []byte(body)) {
			t.Fatalf("%s rejected a valid empty collection", operation)
		}
	}
}

func TestSingletonEnvelopeReadsUnsetAsNullAtVersionZero(t *testing.T) {
	for body, want := range map[string]bool{
		`{"value":null,"version":"0"}`:                 true,
		`{"value":{"mode":"automatic"},"version":"3"}`: true,
		`{"value":{},"version":"0"}`:                   false,
		`{"value":null,"version":"3"}`:                 false,
		`{"value":[],"version":"3"}`:                   false,
	} {
		if validEnvelope("singleton", []byte(body)) != want {
			t.Fatalf("%s: want %v", body, want)
		}
	}
}

func TestInvalidArgumentsAreUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		nil, {"unknown"}, {"engine", "extra"}, {"engine", "--socket", "relative"},
		{"ctl"}, {"ctl", "unknown"}, {"ctl", "links", "extra"}, {"ctl", "--socket", "relative", "links"},
		{"engine", "--state-dir", "relative"}, {"engine", "--state-dir", "/tmp/../tmp"},
		{"engine", "--state-dir"}, {"ctl", "--state-dir", "/tmp", "links"},
	} {
		var out, diagnostics bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &out, &diagnostics); code != 2 || out.Len() != 0 || diagnostics.Len() == 0 {
			t.Fatalf("%q: exit=%d stdout=%q stderr=%q", args, code, out.String(), diagnostics.String())
		}
	}
}

func TestCtlConfigurationUsageErrors(t *testing.T) {
	id := "zon_00000000-0000-4000-8000-000000000001"
	for _, args := range [][]string{
		{"config"}, {"config", "replace", "zones", id}, {"config", "delete", "--version", "*", "zones", id},
		{"config", "list", "unknown"}, {"config", "get", "zones", "../bad"}, {"versions", "list", "--limit", "101"},
		{"versions", "get", "1e3"}, {"config", "changes", "extra"},
		{"config", "delete", "--version", "3", "addons", "org.andaru.tailscale"},
		{"config", "delete", "--version", "3", "--settings", "maybe", "addons", "org.andaru.tailscale"},
		{"config", "delete", "--version", "3", "--settings", "keep", "addons", "../bad"},
		{"config", "delete", "--version", "3", "--settings", "keep", "zones", id},
	} {
		var out, diag bytes.Buffer
		argv := append([]string{"ctl", "--socket", filepath.Join(t.TempDir(), "missing.sock")}, args...)
		if code := run(context.Background(), argv, strings.NewReader("{}"), &out, &diag); code != 2 || out.Len() != 0 {
			t.Fatalf("usage %v exit=%d stdout=%s", args, code, out.String())
		}
	}
}

// Uninstalling an add-on through ctl names the settings choice the API requires.
func TestCtlConfigDeleteAddon(t *testing.T) {
	for _, settings := range []string{"keep", "delete"} {
		req, err := ctlOperation([]string{"config", "delete", "--version", "3", "--settings", settings, "addons", "org.andaru.tailscale"}, io.Discard)
		if err != nil || req.method != "DELETE" || req.kind != "ack" || req.path != "/api/v1/config/addons/org.andaru.tailscale?settings="+settings || req.tag != `"org.andaru.tailscale.3"` {
			t.Fatalf("%s: %+v %v", settings, req, err)
		}
	}
}

func TestCtlConfigurationReplyBoundary(t *testing.T) {
	path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"state":"saved","savedVersion":"0","value":null,"unusedSecrets":[]}`)
	}))
	var out, diag bytes.Buffer
	if code := run(context.Background(), []string{"ctl", "--socket", path, "config", "show"}, strings.NewReader(""), &out, &diag); code != 1 || out.Len() != 0 {
		t.Fatal("invalid saved snapshot became success")
	}
	input := strings.NewReader(strings.Repeat("x", 2*1024*1024))
	out.Reset()
	diag.Reset()
	if code := run(context.Background(), []string{"ctl", "--socket", filepath.Join(t.TempDir(), "missing.sock"), "config", "create", "zones"}, input, &out, &diag); code != 1 || out.Len() != 0 || input.Len() < 1024*1024-1 {
		t.Fatal("stdin was not bounded before transmission")
	}
}

func TestCtlPreviewUsageAndReplyBoundary(t *testing.T) {
	for _, args := range [][]string{
		{"preview"}, {"preview", "other"}, {"preview", "network", "extra"},
		{"preview", "network", "--saved-version", "x"}, {"preview", "network", "--saved-version", "01"}, {"preview", "network", "--version", "1"},
		// An unset shell variable must not silently preview the head.
		{"preview", "network", "--saved-version", ""}, {"preview", "network", "--saved-version="},
	} {
		var out, diag bytes.Buffer
		argv := append([]string{"ctl", "--socket", filepath.Join(t.TempDir(), "missing.sock")}, args...)
		if code := run(context.Background(), argv, strings.NewReader(""), &out, &diag); code != 2 || out.Len() != 0 {
			t.Fatalf("usage %v exit=%d stdout=%s", args, code, out.String())
		}
	}
	valid := `{"state":"preview","savedVersion":"3","realizable":true,"resolved":[],"files":[],"findings":[]}`
	for name, body := range map[string]string{
		"saved state passed off as a preview": `{"state":"saved","savedVersion":"3","realizable":true,"resolved":[],"files":[],"findings":[]}`,
		"null files":                          `{"state":"preview","savedVersion":"3","realizable":true,"resolved":[],"files":null,"findings":[]}`,
		"findings not a list":                 `{"state":"preview","savedVersion":"3","realizable":true,"resolved":[],"files":[],"findings":{}}`,
		"no verdict":                          `{"state":"preview","savedVersion":"3","resolved":[],"files":[],"findings":[]}`,
		"bad version":                         `{"state":"preview","savedVersion":"x","realizable":true,"resolved":[],"files":[],"findings":[]}`,
		"":                                    valid,
	} {
		var query string
		path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RequestURI()
			_, _ = io.WriteString(w, body)
		}))
		var out, diag bytes.Buffer
		code := run(context.Background(), []string{"ctl", "--socket", path, "preview", "network", "--saved-version", "3"}, strings.NewReader(""), &out, &diag)
		if query != "/api/v1/preview/network?savedVersion=3" {
			t.Fatalf("wrong request: %s", query)
		}
		if name == "" {
			if code != 0 || strings.TrimSpace(out.String()) != valid {
				t.Fatalf("valid preview rejected: exit=%d %s %s", code, out.String(), diag.String())
			}
		} else if code != 1 || out.Len() != 0 {
			t.Fatalf("%s: became output: exit=%d %s", name, code, out.String())
		}
	}
}

func TestRealizeUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"realize"}, {"realize", "unknown"}, {"realize", "activate"}, {"realize", "activate", "0"},
		{"realize", "activate", "01"}, {"realize", "activate", "abc"}, {"realize", "activate", "1", "extra"},
		{"realize", "rollback", "3"}, {"realize", "confirm"}, {"realize", "boot", "1"},
		{"realize", "addons-release-hold", "1"},
		{"realize", "acme-http01-open"}, {"realize", "acme-http01-open", "bad name"}, {"realize", "acme-http01-open", "../x"},
		{"realize", "acme-http01-open", "averyveryverylongname"}, {"realize", "acme-http01-close", "ens18"},
		{"realize", "--state-dir", "relative", "boot"},
		{"realize", "ipsec-status"}, {"realize", "ipsec-status", "rel.json"}, {"realize", "ipsec-ctl", "initiate"},
		{"realize", "ipsec-ctl", "reload", "ips_00000001-0000-4000-8000-000000000001"}, {"realize", "ipsec-ctl", "initiate", "--all"},
		{"realize", "ipsec-ctl", "terminate", "ips_1"},
		{"realize", "upnp-status"}, {"realize", "upnp-status", "rel.json"}, {"realize", "rule-counters", "rel.json"}, {"realize", "rule-counters-save", "x"}, {"realize", "upnp-ctl"}, {"realize", "upnp-ctl", "restart"},
		{"realize", "openvpn-status"}, {"realize", "openvpn-status", "rel.json"}, {"realize", "openvpn-ctl", "disconnect", "ovpn0"},
		{"realize", "openvpn-ctl", "kill", "ovpn0", "7"}, {"realize", "openvpn-ctl", "disconnect", "tun0", "7"}, {"realize", "openvpn-ctl", "disconnect", "ovpn0", "07"},
	} {
		var out, diagnostics bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &out, &diagnostics); code != 2 || out.Len() != 0 || diagnostics.Len() == 0 {
			t.Fatalf("%q: exit=%d stdout=%q stderr=%q", args, code, out.String(), diagnostics.String())
		}
	}
	var diagnostics bytes.Buffer
	run(context.Background(), nil, strings.NewReader(""), io.Discard, &diagnostics)
	if !strings.Contains(diagnostics.String(), "andaru realize") {
		t.Fatalf("usage omits realize: %q", diagnostics.String())
	}
}

type fakeVerbs struct {
	err   error
	calls []string
}

func (f *fakeVerbs) Activate(_ context.Context, id int) error {
	f.calls = append(f.calls, fmt.Sprint("activate ", id))
	return f.err
}
func (f *fakeVerbs) Rollback(_ context.Context, id int, reason string) error {
	f.calls = append(f.calls, fmt.Sprint("rollback ", id, " ", reason))
	return f.err
}
func (f *fakeVerbs) Confirm(_ context.Context, id int) error {
	f.calls = append(f.calls, fmt.Sprint("confirm ", id))
	return f.err
}
func (f *fakeVerbs) Boot(context.Context) error { f.calls = append(f.calls, "boot"); return f.err }
func (f *fakeVerbs) SyncLeases(context.Context) error {
	f.calls = append(f.calls, "leases")
	return f.err
}
func (f *fakeVerbs) SyncPrefixes(context.Context) error {
	f.calls = append(f.calls, "prefixes")
	return f.err
}

func (f *fakeVerbs) FillAliases(context.Context) error {
	f.calls = append(f.calls, "aliases")
	return f.err
}

func (f *fakeVerbs) FillSchedules(context.Context) error {
	f.calls = append(f.calls, "schedules")
	return f.err
}

func (f *fakeVerbs) FillLists(context.Context) error {
	f.calls = append(f.calls, "lists")
	return f.err
}

func (f *fakeVerbs) FollowLists(_ context.Context, id int) error {
	f.calls = append(f.calls, fmt.Sprintf("lists-follow %d", id))
	return f.err
}

func (f *fakeVerbs) ReleaseAddonsHold(context.Context) error {
	f.calls = append(f.calls, "addons-release-hold")
	return f.err
}

func (f *fakeVerbs) AddonControl(_ context.Context, action, slug string) error {
	f.calls = append(f.calls, "addon-ctl "+action+" "+slug)
	return f.err
}

func (f *fakeVerbs) SyncAddonBusTokens(_ context.Context, tokens map[string]string) error {
	f.calls = append(f.calls, fmt.Sprintf("addon-bus-tokens %d", len(tokens)))
	return f.err
}

func (f *fakeVerbs) SyncCertificates(_ context.Context, s generation.CertSync) error {
	f.calls = append(f.calls, fmt.Sprintf("cert-sync %d", len(s.Addons)))
	return f.err
}

func (f *fakeVerbs) HandleAddonEvent(_ context.Context, ev generation.AddonEvent) error {
	f.calls = append(f.calls, "addon-event "+ev.Slug+" "+ev.Topic)
	return f.err
}

func (f *fakeVerbs) Health(context.Context) ([]update.Fault, map[string]string) { return nil, nil }

func (f *fakeVerbs) SaveCounters(context.Context) error {
	f.calls = append(f.calls, "rule-counters-save")
	return f.err
}

func (f *fakeVerbs) ACMEHTTP01(_ context.Context, ifaces []string) error {
	f.calls = append(f.calls, strings.TrimSpace("acme-http01 "+strings.Join(ifaces, " ")))
	return f.err
}

// What each verb does while an update is on trial. A new verb has to say: one that changes the installed image takes the
// update lock (update.Lock), which refuses then.
func TestRealizeVerbsDuringATrial(t *testing.T) {
	const (
		refuses = "takes the update lock" // TestEveryOperationRefusesDuringATrial, and internal/reset's refusals
		reads   = "changes nothing"
		asked   = "the engine runs it for a request, which it refuses"
		goesOn  = "the box's own work, which goes on and is lost if the box goes back"
		trial   = "is the check, or writes nothing during one"
	)
	during := map[string]string{
		"update-check": refuses, "update-stage": refuses, "update-rollback": refuses, "update-reboot": refuses, "factory-reset": refuses, "factory-reset-cleanup": refuses,
		"wg-status": reads, "ipsec-status": reads, "openvpn-status": reads, "upnp-status": reads, "rule-counters": reads, "addon-log": reads, "upnp-ready": reads,
		"activate": asked, "confirm": asked, "set-hostname": asked, "addon-stage": asked, "addon-ctl": asked, "ipsec-ctl": asked, "upnp-ctl": asked, "openvpn-ctl": asked,
		"rollback": goesOn, "boot": goesOn, "leases": goesOn, "prefixes": goesOn, "aliases": goesOn, "schedules": goesOn, "lists": goesOn, "lists-follow": goesOn, "addons-release-hold": goesOn,
		"addon-unstage": goesOn, "addon-bus-tokens": goesOn, "addon-event": goesOn, "addon-catalog-fetch": goesOn, "cert-sync": goesOn, "rule-counters-save": goesOn,
		"acme-http01-open": goesOn, "acme-http01-close": goesOn, "console-password": goesOn,
		"update-trial": trial, "update-baseline": trial,
	}
	for verb := range realizeArgs {
		if during[verb] == "" {
			t.Errorf("what does realize %s do during a trial?", verb)
		}
		delete(during, verb)
	}
	if len(during) != 0 {
		t.Errorf("no such verbs: %v", during)
	}
}

func TestRealizeExitCodes(t *testing.T) {
	for _, row := range []struct {
		args []string
		err  error
		call string
		code int
	}{
		{[]string{"activate", "7"}, nil, "activate 7", 0},
		{[]string{"activate", "7"}, errors.New("verification failed"), "activate 7", 1},
		{[]string{"confirm", "7"}, nil, "confirm 7", 0},
		// A timer firing after a confirmation must not leave a failed unit behind.
		{[]string{"rollback", "7", "deadline"}, fmt.Errorf("roll back 7: %w", generation.ErrWrongState), "rollback 7 deadline", 0},
		{[]string{"rollback", "7", "requested"}, errors.New("disk"), "rollback 7 requested", 1},
		// Boot must never hold up sysinit.target.
		{[]string{"boot"}, errors.New("nothing usable"), "boot", 0},
		// A failed lease sync shows on its unit; the path unit runs it again at the next lease event.
		{[]string{"leases"}, errors.New("Kea not answering"), "leases", 1},
		{[]string{"aliases"}, nil, "aliases", 0},
		{[]string{"schedules"}, nil, "schedules", 0},
		{[]string{"lists"}, nil, "lists", 0},
		{[]string{"lists-follow", "7"}, nil, "lists-follow 7", 0},
		{[]string{"addons-release-hold"}, nil, "addons-release-hold", 0},
		{[]string{"addons-release-hold"}, errors.New("busy"), "addons-release-hold", 1},
		{[]string{"addon-ctl", "restart", "tailscale"}, nil, "addon-ctl restart tailscale", 0},
		{[]string{"addon-ctl", "start", "tailscale"}, generation.ErrSafeModeActive, "addon-ctl start tailscale", 1},
		{[]string{"acme-http01-open", "ens18", "br0.10"}, nil, "acme-http01 ens18 br0.10", 0},
		{[]string{"acme-http01-close"}, nil, "acme-http01", 0},
		{[]string{"rule-counters-save"}, nil, "rule-counters-save", 0},
	} {
		verbs := &fakeVerbs{err: row.err}
		var diagnostics bytes.Buffer
		var dir string
		code := realizeCommand(context.Background(), append([]string{"--state-dir", "/srv/state"}, row.args...), nil, &diagnostics, func(stateDir, _ string) (realizeVerbs, error) {
			dir = stateDir
			return verbs, nil
		})
		if code != row.code || !slices.Equal(verbs.calls, []string{row.call}) || dir != "/srv/state" || (row.err != nil && !errors.Is(row.err, generation.ErrWrongState)) != (diagnostics.Len() > 0) {
			t.Fatalf("%q: exit=%d calls=%q dir=%q stderr=%q", row.args, code, verbs.calls, dir, diagnostics.String())
		}
	}
	// The engine tries lists-follow again at each event of an apply, so that verb makes none.
	for _, row := range []struct {
		args []string
		told bool
	}{{[]string{"confirm", "7"}, true}, {[]string{"lists-follow", "7"}, false}} {
		var diagnostics bytes.Buffer
		args := append([]string{"--bus-socket", filepath.Join(t.TempDir(), "missing.sock")}, row.args...)
		realizeCommand(context.Background(), args, nil, &diagnostics, func(string, string) (realizeVerbs, error) { return &fakeVerbs{}, nil })
		if strings.Contains(diagnostics.String(), "event bus not told") != row.told {
			t.Fatalf("%q: %s", row.args, diagnostics.String())
		}
	}
	code := realizeCommand(context.Background(), []string{"boot"}, nil, io.Discard, func(string, string) (realizeVerbs, error) { return nil, errors.New("not root") })
	if code != 1 {
		t.Fatalf("a refused privilege check exited %d", code)
	}
}

func TestCtlApplyUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"apply"}, {"apply", "firewall", "--saved-version", "7"}, {"apply", "network"},
		// An unset shell variable must not apply anything.
		{"apply", "network", "--saved-version", ""}, {"apply", "network", "--saved-version", "07"},
		{"apply", "network", "--saved-version", "7", "--confirm-timeout", "abc"}, {"apply", "network", "--saved-version", "7", "extra"},
		{"applies"}, {"applies", "get"}, {"applies", "confirm", "x"}, {"applies", "confirm", "0"}, {"applies", "rollback", "01"},
		{"applies", "list", "extra"}, {"applies", "unknown", "1"}, {"applies", "confirm", "1", "extra"},
	} {
		var out, diag bytes.Buffer
		argv := append([]string{"ctl", "--socket", filepath.Join(t.TempDir(), "missing.sock")}, args...)
		if code := run(context.Background(), argv, strings.NewReader(""), &out, &diag); code != 2 || out.Len() != 0 {
			t.Fatalf("usage %v exit=%d stdout=%s", args, code, out.String())
		}
	}
}

func TestCtlApplyAndApplies(t *testing.T) {
	const awaiting = `{"id":"3","savedVersion":"7","state":"awaiting_confirmation","previous":null,"deadline":"2026-11-11T12:02:00Z","createdAt":"2026-11-11T12:00:00Z","confirmTimeoutSeconds":60,"files":[]}`
	const failed = `{"id":"3","savedVersion":"7","state":"failed","previous":null,"reason":{"message":"The network was not verified in time: eth0 lost its IPv4 address.","key":"generation.verify.lostIPv4","params":{"interface":"eth0"}},"createdAt":"2026-11-11T12:00:00Z","confirmTimeoutSeconds":60,"files":[]}`
	const pending = `{"id":"3","savedVersion":"7","state":"confirmed","previous":null,"reason":"confirmed; completes at the next boot","createdAt":"2026-11-11T12:00:00Z","confirmTimeoutSeconds":60,"files":[]}`
	const list = `{"pointers":{"confirmed":null,"lastKnownGood":null,"pending":"3","live":"3"},"items":[]}`
	for _, row := range []struct {
		name         string
		args         []string
		reply        string
		method, path string
		body         string
		code         int
		stdout       bool
		stderrHas    string
	}{
		{"apply", []string{"apply", "network", "--saved-version", "7", "--confirm-timeout", "60"}, awaiting,
			"POST", "/api/v1/applies", `{"savedVersion":"7","confirmTimeoutSeconds":60}`, 0, true,
			"Live until 2026-11-11T12:02:00Z. From a NEW session, run: andaru ctl applies confirm 3\n"},
		{"apply defaults", []string{"apply", "network", "--saved-version", "7"}, awaiting,
			"POST", "/api/v1/applies", `{"savedVersion":"7","confirmTimeoutSeconds":120}`, 0, true, "applies confirm 3"},
		{"apply failed", []string{"apply", "network", "--saved-version", "7"}, failed,
			"POST", "/api/v1/applies", `{"savedVersion":"7","confirmTimeoutSeconds":120}`, 1, true, "apply failed: The network was not verified in time: eth0 lost its IPv4 address.\n"},
		{"confirm", []string{"applies", "confirm", "3"}, strings.Replace(awaiting, "awaiting_confirmation", "confirmed", 1), "POST", "/api/v1/applies/3/confirmation", "", 0, true, ""},
		{"confirm not yet permanent", []string{"applies", "confirm", "3"}, pending, "POST", "/api/v1/applies/3/confirmation", "", 0, true, "completes at the next boot"},
		{"rollback", []string{"applies", "rollback", "3"}, strings.Replace(awaiting, "awaiting_confirmation", "rolled_back", 1), "POST", "/api/v1/applies/3/rollback", "", 0, true, ""},
		{"get", []string{"applies", "get", "3"}, awaiting, "GET", "/api/v1/applies/3", "", 0, true, ""},
		{"list", []string{"applies", "list"}, list, "GET", "/api/v1/applies", "", 0, true, ""},
		{"list with a keyed reason", []string{"applies", "list"}, strings.Replace(list, `"items":[]`, `"items":[`+failed+`]`, 1), "GET", "/api/v1/applies", "", 0, true, ""},
		{"get with a keyed reason", []string{"applies", "get", "3"}, failed, "GET", "/api/v1/applies/3", "", 0, true, ""},
		{"list with null items", []string{"applies", "list"}, `{"pointers":{},"items":null}`, "GET", "/api/v1/applies", "", 1, false, "invalid"},
		{"apply without a state", []string{"applies", "get", "3"}, `{"id":"3","files":[]}`, "GET", "/api/v1/applies/3", "", 1, false, "invalid"},
		{"apply with null files", []string{"applies", "get", "3"}, strings.Replace(awaiting, `"files":[]`, `"files":null`, 1), "GET", "/api/v1/applies/3", "", 1, false, "invalid"},
	} {
		t.Run(row.name, func(t *testing.T) {
			var method, path, body string
			socket := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, _ := io.ReadAll(r.Body)
				method, path, body = r.Method, r.URL.RequestURI(), string(data)
				_, _ = io.WriteString(w, row.reply)
			}))
			var out, diag bytes.Buffer
			code := run(context.Background(), append([]string{"ctl", "--socket", socket}, row.args...), strings.NewReader("ignored"), &out, &diag)
			if method != row.method || path != row.path || body != row.body {
				t.Fatalf("request = %s %s %s", method, path, body)
			}
			if code != row.code || (out.Len() > 0) != row.stdout || !strings.Contains(diag.String(), row.stderrHas) || (row.stderrHas == "" && diag.Len() != 0) {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, out.String(), diag.String())
			}
			if row.stdout && strings.TrimSpace(out.String()) != row.reply {
				t.Fatalf("stdout = %q", out.String())
			}
		})
	}
	var out, diag bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing.sock")
	if code := run(context.Background(), []string{"ctl", "--socket", missing, "applies", "confirm", "3"}, strings.NewReader(""), &out, &diag); code != 1 || !strings.Contains(diag.String(), "andaru ctl applies list") {
		t.Fatalf("exit=%d stderr=%q", code, diag.String())
	}
}

// andaru ctl sync role switches the role as root; a switch to standby applies the standby configuration, which the
// operator confirms as any apply.
func TestCtlSyncRole(t *testing.T) {
	for _, args := range [][]string{
		{"sync"}, {"sync", "role"}, {"sync", "role", "leader"}, {"sync", "settings", "active"}, {"sync", "role", "standby", "extra"},
		{"sync", "role", "standby", "--confirm-timeout", "60"}, {"sync", "role", "active", "--confirm-timeout", "60"},
	} {
		var out, diag bytes.Buffer
		argv := append([]string{"ctl", "--socket", filepath.Join(t.TempDir(), "missing.sock")}, args...)
		if code := run(context.Background(), argv, strings.NewReader(""), &out, &diag); code != 2 || out.Len() != 0 {
			t.Fatalf("usage %v exit=%d stdout=%s", args, code, out.String())
		}
	}
	const apply = `{"id":"4","savedVersion":"7","state":"awaiting_confirmation","previous":"3","deadline":"2026-12-08T12:02:00Z","createdAt":"2026-12-08T12:00:00Z","confirmTimeoutSeconds":60,"files":[]}`
	const active = `{"enabled":true,"role":"active"}`
	standby := `{"enabled":true,"role":"standby","apply":` + apply + `}`
	for _, row := range []struct {
		name, reply, body, stderrHas string
		args                         []string
		code                         int
	}{
		{"active", active, `{"role":"active"}`, "", []string{"sync", "role", "active"}, 0},
		{"standby", standby, `{"role":"standby"}`,
			"Live until 2026-12-08T12:02:00Z. From a NEW session, run: andaru ctl applies confirm 4\n", []string{"sync", "role", "standby"}, 0},
		{"standby without an apply", `{"enabled":true,"role":"standby"}`, `{"role":"standby"}`, "reported no apply of the standby configuration\n", []string{"sync", "role", "standby"}, 1},
		{"standby failed", strings.Replace(standby, `"state":"awaiting_confirmation"`, `"state":"failed","reason":{"message":"The network was not verified in time.","key":"generation.verify.timeout"}`, 1),
			`{"role":"standby"}`, "apply failed: The network was not verified in time.\n", []string{"sync", "role", "standby"}, 1},
		{"standby still activating", strings.Replace(strings.Replace(standby, `"state":"awaiting_confirmation"`, `"state":"activating"`, 1), `"deadline":"2026-12-08T12:02:00Z",`, "", 1),
			`{"role":"standby"}`, "Apply 4 is still activating, and the engine may restart meanwhile. Once it answers, run: andaru ctl applies get 4;", []string{"sync", "role", "standby"}, 1},
		{"invalid role", `{"role":"leader"}`, `{"role":"active"}`, "invalid", []string{"sync", "role", "active"}, 1},
		{"invalid apply", `{"role":"standby","apply":{"id":"0"}}`, `{"role":"standby"}`, "invalid", []string{"sync", "role", "standby"}, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			var method, path, body, contentType string
			socket := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, _ := io.ReadAll(r.Body)
				method, path, body, contentType = r.Method, r.URL.RequestURI(), string(data), r.Header.Get("Content-Type")
				_, _ = io.WriteString(w, row.reply)
			}))
			var out, diag bytes.Buffer
			code := run(context.Background(), append([]string{"ctl", "--socket", socket}, row.args...), strings.NewReader("ignored"), &out, &diag)
			if method != "PUT" || path != "/api/v1/sync/role" || body != row.body || contentType != "application/json" {
				t.Fatalf("request = %s %s %s %s", method, path, body, contentType)
			}
			if code != row.code || !strings.Contains(diag.String(), row.stderrHas) || (row.stderrHas == "" && diag.Len() != 0) {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, out.String(), diag.String())
			}
		})
	}
}

func TestConfigOrder(t *testing.T) {
	a, b := "rul_00000001-0000-4000-8000-000000000001", "rul_00000002-0000-4000-8000-000000000002"
	req, err := ctlOperation([]string{"config", "order", "rules", "--version", "7", b, a}, io.Discard)
	if err != nil || req.method != "PUT" || req.path != "/api/v1/config/rules/order" || req.tag != `"order.7"` || string(req.payload) != `["`+b+`","`+a+`"]` {
		t.Fatalf("request %+v %v", req, err)
	}
	for _, args := range [][]string{
		{"config", "order", "sideways", "--version", "7", a},
		{"config", "order", "forward", "--version", "7", a},
		{"config", "order", "rules", a},
		{"config", "order", "rules", "--version", "7", "zon_00000001-0000-4000-8000-000000000001"},
	} {
		if _, err := ctlOperation(args, io.Discard); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
}

func TestConfigFilterCollections(t *testing.T) {
	for args, want := range map[string]ctlRequest{
		"config list rules":                                                 {method: "GET", path: "/api/v1/config/rules", kind: "collection"},
		"config create aliases/addresses":                                   {method: "POST", path: "/api/v1/config/aliases/addresses", kind: "object"},
		"config get management":                                             {method: "GET", path: "/api/v1/config/management", kind: "singleton"},
		"config list schedules":                                             {method: "GET", path: "/api/v1/config/schedules", kind: "collection"},
		"config get clock":                                                  {method: "GET", path: "/api/v1/config/clock", kind: "singleton"},
		"config get system":                                                 {method: "GET", path: "/api/v1/config/system", kind: "singleton"},
		"config replace --version 0 dns":                                    {method: "PUT", path: "/api/v1/config/dns", kind: "singleton", tag: `"dns.0"`},
		"config create dhcp":                                                {method: "POST", path: "/api/v1/config/dhcp", kind: "object"},
		"config get dhcp dhp_00000001-0000-4000-8000-000000000001":          {method: "GET", path: "/api/v1/config/dhcp/dhp_00000001-0000-4000-8000-000000000001", kind: "object"},
		"config get schedules sch_00000001-0000-4000-8000-000000000001":     {method: "GET", path: "/api/v1/config/schedules/sch_00000001-0000-4000-8000-000000000001", kind: "object"},
		"config replace --version 0 nat/outbound":                           {method: "PUT", path: "/api/v1/config/nat/outbound", kind: "singleton", tag: `"nat.outbound.0"`},
		"config get aliases/ports svc_00000001-0000-4000-8000-000000000001": {method: "GET", path: "/api/v1/config/aliases/ports/svc_00000001-0000-4000-8000-000000000001", kind: "object"},
	} {
		req, err := ctlOperation(strings.Fields(args), io.Discard)
		if err != nil || req.method != want.method || req.path != want.path || req.kind != want.kind || req.tag != want.tag {
			t.Fatalf("%s: %+v %v", args, req, err)
		}
	}
}

func TestSaveEnvelopeAcceptsFilterResults(t *testing.T) {
	rule := `{"id":"rul_00000001-0000-4000-8000-000000000001","name":"r","action":"accept"}`
	save := `{"state":"saved","savedVersion":"4","created":{},"items":[
		{"collection":"rules","id":"rul_00000001-0000-4000-8000-000000000001","value":` + rule + `,"version":"4"},
		{"collection":"rules","id":"rules","version":"4"},
		{"collection":"roles","id":"rol_00000001-0000-4000-8000-000000000001","value":{"id":"rol_00000001-0000-4000-8000-000000000001","name":"Operator","capabilities":["status.read"]},"version":"4"},
		{"collection":"management","id":"management","value":{"segment":"seg_00000001-0000-4000-8000-000000000001"},"version":"4"},
		{"collection":"system","id":"system","value":{"history":{"keepSavedVersions":50}},"version":"4"},
		{"collection":"nat.outbound","id":"nat.outbound","deleted":true}]}`
	if !validEnvelope("save", []byte(save)) {
		t.Fatal("save reply with filter items rejected")
	}
	for name, bad := range map[string]string{
		"slash collection":   `{"collection":"aliases/ports","id":"svc_00000001-0000-4000-8000-000000000001","value":{},"version":"4"}`,
		"the form before":    `{"collection":"policy.forward","id":"policy.forward","version":"4"}`,
		"singleton bad id":   `{"collection":"management","id":"mgmt","value":{},"version":"4"}`,
		"order with no vers": `{"collection":"rules","id":"rules"}`,
	} {
		if validEnvelope("save", []byte(`{"state":"saved","savedVersion":"4","created":{},"items":[`+bad+`]}`)) {
			t.Fatalf("%s accepted", name)
		}
	}
	order := `{"state":"saved","savedVersion":"5","version":"5","order":["rul_00000001-0000-4000-8000-000000000001"]}`
	if !validEnvelope("order", []byte(order)) {
		t.Fatal("order reply rejected")
	}
}

func TestConfigNATLists(t *testing.T) {
	a, b := "pfw_00000001-0000-4000-8000-000000000001", "pfw_00000002-0000-4000-8000-000000000002"
	for args, want := range map[string]ctlRequest{
		"config list nat/port-forwards":     {method: "GET", path: "/api/v1/config/nat/port-forwards", kind: "collection"},
		"config create nat/one-to-one":      {method: "POST", path: "/api/v1/config/nat/one-to-one", kind: "object"},
		"config get nat/port-forwards " + a: {method: "GET", path: "/api/v1/config/nat/port-forwards/" + a, kind: "object"},
	} {
		req, err := ctlOperation(strings.Fields(args), io.Discard)
		if err != nil || req.method != want.method || req.path != want.path || req.kind != want.kind {
			t.Fatalf("%s: %+v %v", args, req, err)
		}
	}
	req, err := ctlOperation([]string{"config", "order", "nat/port-forwards", "--version", "7", b, a}, io.Discard)
	if err != nil || req.path != "/api/v1/config/nat/port-forwards/order" || string(req.payload) != `["`+b+`","`+a+`"]` {
		t.Fatalf("order %+v %v", req, err)
	}
	if _, err := ctlOperation([]string{"config", "order", "nat/port-forwards", "--version", "7", "rul_00000001-0000-4000-8000-000000000001"}, io.Discard); err == nil {
		t.Fatal("a rule ID ordered a NAT list")
	}
	if !validChanged(config.ChangedView{Collection: "nat.portForwards", ID: "nat.portForwards", Version: "4"}) {
		t.Fatal("a NAT list order result was refused")
	}
}

func TestConfigPfBlockerNG(t *testing.T) {
	const feed = "00000001-0000-4000-8000-000000000001"
	list, creds := "ipl_00000001-0000-4000-8000-000000000001", "fcr_00000001-0000-4000-8000-000000000001"
	for args, want := range map[string]ctlRequest{
		"config list pfblockerng/ipLists":                   {method: "GET", path: "/api/v1/config/pfblockerng/ipLists", kind: "collection"},
		"config get pfblockerng/ipLists " + list:            {method: "GET", path: "/api/v1/config/pfblockerng/ipLists/" + list, kind: "object"},
		"config get pfblockerng/ipFeeds " + feed:            {method: "GET", path: "/api/v1/config/pfblockerng/ipFeeds/" + feed, kind: "object"},
		"config create pfblockerng/credentials":             {method: "POST", path: "/api/v1/config/pfblockerng/credentials", kind: "object"},
		"config create pfblockerng/scripts":                 {method: "POST", path: "/api/v1/config/pfblockerng/scripts", kind: "object"},
		"config create pfblockerng/hooks":                   {method: "POST", path: "/api/v1/config/pfblockerng/hooks", kind: "object"},
		"config get pfblockerng/credentials " + creds:       {method: "GET", path: "/api/v1/config/pfblockerng/credentials/" + creds, kind: "object"},
		"config replace --version 0 pfblockerng/ipSettings": {method: "PUT", path: "/api/v1/config/pfblockerng/ipSettings", kind: "singleton"},
	} {
		req, err := ctlOperation(strings.Fields(args), io.Discard)
		if err != nil || req.method != want.method || req.path != want.path || req.kind != want.kind {
			t.Fatalf("%s: %+v %v", args, req, err)
		}
	}
	req, err := ctlOperation([]string{"config", "order", "pfblockerng/ipLists", "--version", "7", list}, io.Discard)
	if err != nil || req.path != "/api/v1/config/pfblockerng/ipLists/order" || string(req.payload) != `["`+list+`"]` {
		t.Fatalf("order %+v %v", req, err)
	}
	if _, err := ctlOperation([]string{"config", "order", "pfblockerng/ipLists", "--version", "7", creds}, io.Discard); err == nil {
		t.Fatal("the ID of credentials ordered the lists")
	}
	for _, v := range []config.ChangedView{{Collection: "pfblockerng.ipLists", ID: list, Deleted: true}, {Collection: "pfblockerng.ipFeeds", ID: feed, Deleted: true}, {Collection: "pfblockerng.credentials", ID: creds, Deleted: true}, {Collection: "pfblockerng.scripts", ID: "lsc_00000001-0000-4000-8000-000000000001", Deleted: true}, {Collection: "pfblockerng.hooks", ID: "hok_00000001-0000-4000-8000-000000000001", Deleted: true}, {Collection: "pfblockerng.hooks", ID: "pfblockerng.hooks", Version: "2"},
		{Collection: "pfblockerng.ipSettings", ID: "pfblockerng.ipSettings", Deleted: true}, {Collection: "pfblockerng.ipLists", ID: "pfblockerng.ipLists", Version: "4"}} {
		if !validChanged(v) {
			t.Fatalf("refused %+v", v)
		}
	}
}

func TestConfigDHCPv6(t *testing.T) {
	id := "dh6_00000001-0000-4000-8000-000000000001"
	for args, want := range map[string]ctlRequest{
		"config list dhcp6":      {method: "GET", path: "/api/v1/config/dhcp6", kind: "collection"},
		"config create dhcp6":    {method: "POST", path: "/api/v1/config/dhcp6", kind: "object"},
		"config get dhcp6 " + id: {method: "GET", path: "/api/v1/config/dhcp6/" + id, kind: "object"},
	} {
		req, err := ctlOperation(strings.Fields(args), io.Discard)
		if err != nil || req.method != want.method || req.path != want.path || req.kind != want.kind {
			t.Fatalf("%s: %+v %v", args, req, err)
		}
	}
	if !validChanged(config.ChangedView{Collection: "dhcp6", ID: id, Deleted: true}) {
		t.Fatal("a DHCPv6 result was refused")
	}
}

// The answer to a batch may name any collection of the store.
func TestChangesOfEveryCollectionAreAccepted(t *testing.T) {
	for _, collection := range config.Collections() {
		id, err := config.NewID(collection)
		if err != nil {
			t.Fatal(err)
		}
		const uuid = "00000001-0000-4000-8000-000000000001"
		id = id[:len(id)-len(uuid)] + uuid // only the prefix matters, and a new ID is random
		value := `{"id":"` + id + `","name":"x"}`
		switch {
		case collection.Singleton():
			id, value = string(collection), `{}`
		case collection == config.CollectionAddons:
			id = "org.example.addon"
			value = `{"id":"` + id + `","enabled":true}`
		}
		items := []config.ChangedView{{Collection: collection, ID: id, Version: "4", Value: json.RawMessage(value)}, {Collection: collection, ID: id, Deleted: true}}
		if collection.Ordered() {
			items = append(items, config.ChangedView{Collection: collection, ID: string(collection), Version: "4"})
		}
		for _, item := range items {
			if !validChanged(item) {
				t.Errorf("refused %s %s, deleted %v", item.Collection, item.ID, item.Deleted)
			}
		}
		if validChanged(config.ChangedView{Collection: collection, ID: "x", Version: "4", Value: json.RawMessage(value)}) {
			t.Errorf("accepted %s under a wrong ID", collection)
		}
	}
	addon := json.RawMessage(`{"id":"org.example.addon","enabled":true}`)
	for name, item := range map[string]config.ChangedView{
		"an unknown collection":          {Collection: "unknown", ID: "zon_00000001-0000-4000-8000-000000000001", Deleted: true},
		"an add-on under no add-on's ID": {Collection: config.CollectionAddons, ID: "x", Deleted: true},
		"an add-on at version 0":         {Collection: config.CollectionAddons, ID: "org.example.addon", Version: "0", Value: addon},
		"a singleton at version 0":       {Collection: config.CollectionLogs, ID: "logs", Version: "0", Value: json.RawMessage(`{}`)},
		"a singleton that is no object":  {Collection: config.CollectionLogs, ID: "logs", Version: "4", Value: json.RawMessage(`[]`)},
		"an order of an unordered list":  {Collection: config.CollectionZones, ID: "zones", Version: "4"},
		"a saved object without a value": {Collection: config.CollectionZones, ID: "zon_00000001-0000-4000-8000-000000000001", Version: "4"},
		"another add-on's value":         {Collection: config.CollectionAddons, ID: "org.example.other", Version: "4", Value: addon},
	} {
		if validChanged(item) {
			t.Errorf("accepted %s", name)
		}
	}
}

// andaru ctl prefixes prints the engine's prefix view, and nothing that is not one.
func TestCtlPrefixes(t *testing.T) {
	var asked string
	reply := `{"wans":[]}`
	path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		_, _ = io.WriteString(w, reply)
	}))
	var out, diag bytes.Buffer
	if code := run(context.Background(), []string{"ctl", "--socket", path, "prefixes"}, strings.NewReader(""), &out, &diag); code != 0 || asked != "/api/v1/status/prefixes" || !strings.Contains(out.String(), `"wans"`) {
		t.Fatalf("%d %q %q %q", code, asked, out.String(), diag.String())
	}
	reply = `{"items":[]}`
	out.Reset()
	if code := run(context.Background(), []string{"ctl", "--socket", path, "prefixes"}, strings.NewReader(""), &out, &diag); code != 1 || out.Len() != 0 {
		t.Fatal("a reply without wans became success")
	}
}

// andaru ctl leases prints the engine's lease view, and nothing that is not one.
func TestCtlLeases(t *testing.T) {
	var asked string
	reply := `{"v4":[],"v6":[]}`
	path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		_, _ = io.WriteString(w, reply)
	}))
	var out, diag bytes.Buffer
	if code := run(context.Background(), []string{"ctl", "--socket", path, "leases"}, strings.NewReader(""), &out, &diag); code != 0 || asked != "/api/v1/status/leases" || !strings.Contains(out.String(), `"v4"`) {
		t.Fatalf("%d %q %q %q", code, asked, out.String(), diag.String())
	}
	reply = `{"wans":[]}`
	out.Reset()
	if code := run(context.Background(), []string{"ctl", "--socket", path, "leases"}, strings.NewReader(""), &out, &diag); code != 1 || out.Len() != 0 {
		t.Fatal("a reply without v4/v6 became success")
	}
}

// andaru ctl offloads prints the engine's device offload view.
func TestCtlOffloads(t *testing.T) {
	var asked string
	path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		_, _ = io.WriteString(w, `{"items":[{"interface":"wan","permanentAddress":"52:54:00:00:00:01","offloads":{"largeReceive":{"active":false,"fixed":true}}}]}`)
	}))
	var out, diag bytes.Buffer
	if code := run(context.Background(), []string{"ctl", "--socket", path, "offloads"}, strings.NewReader(""), &out, &diag); code != 0 || asked != "/api/v1/status/offloads" || !strings.Contains(out.String(), `"largeReceive"`) {
		t.Fatalf("%d %q %q %q", code, asked, out.String(), diag.String())
	}
}

// andaru ctl lldp prints the engine's LLDP neighbor view, and nothing that is not one.
func TestCtlLLDP(t *testing.T) {
	var asked string
	reply := `{"items":[{"ifIndex":2,"interface":"enp1s0","chassisId":"52:54:00:aa:bb:01","portId":"gi1/0/1","systemName":"core-sw","capabilities":["bridge"]}]}`
	path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		_, _ = io.WriteString(w, reply)
	}))
	var out, diag bytes.Buffer
	if code := run(context.Background(), []string{"ctl", "--socket", path, "lldp"}, strings.NewReader(""), &out, &diag); code != 0 || asked != "/api/v1/status/lldp" || !strings.Contains(out.String(), `"core-sw"`) {
		t.Fatalf("%d %q %q %q", code, asked, out.String(), diag.String())
	}
	reply = `{"wans":[]}`
	out.Reset()
	if code := run(context.Background(), []string{"ctl", "--socket", path, "lldp"}, strings.NewReader(""), &out, &diag); code != 1 || out.Len() != 0 {
		t.Fatal("a reply without items became success")
	}
}

func TestConfigVirtualAddresses(t *testing.T) {
	id := "vip_00000001-0000-4000-8000-000000000001"
	for args, want := range map[string]ctlRequest{
		"config list virtualAddresses":      {method: "GET", path: "/api/v1/config/virtualAddresses", kind: "collection"},
		"config create virtualAddresses":    {method: "POST", path: "/api/v1/config/virtualAddresses", kind: "object"},
		"config get virtualAddresses " + id: {method: "GET", path: "/api/v1/config/virtualAddresses/" + id, kind: "object"},
	} {
		req, err := ctlOperation(strings.Fields(args), io.Discard)
		if err != nil || req.method != want.method || req.path != want.path || req.kind != want.kind {
			t.Fatalf("%s: %+v %v", args, req, err)
		}
	}
	if !validChanged(config.ChangedView{Collection: "virtualAddresses", ID: id, Deleted: true}) {
		t.Fatal("a virtual address result was refused")
	}
}

func TestConfigRoutes(t *testing.T) {
	id := "rte_00000001-0000-4000-8000-000000000001"
	for args, want := range map[string]ctlRequest{
		"config list routes":      {method: "GET", path: "/api/v1/config/routes", kind: "collection"},
		"config create routes":    {method: "POST", path: "/api/v1/config/routes", kind: "object"},
		"config get routes " + id: {method: "GET", path: "/api/v1/config/routes/" + id, kind: "object"},
	} {
		req, err := ctlOperation(strings.Fields(args), io.Discard)
		if err != nil || req.method != want.method || req.path != want.path || req.kind != want.kind {
			t.Fatalf("%s: %+v %v", args, req, err)
		}
	}
	if !validChanged(config.ChangedView{Collection: "routes", ID: id, Deleted: true}) {
		t.Fatal("a route result was refused")
	}
}

func TestConfigWireGuard(t *testing.T) {
	id := "wg_00000001-0000-4000-8000-000000000001"
	for args, want := range map[string]ctlRequest{
		"config list vpn/wireguard":      {method: "GET", path: "/api/v1/config/vpn/wireguard", kind: "collection"},
		"config create vpn/wireguard":    {method: "POST", path: "/api/v1/config/vpn/wireguard", kind: "object"},
		"config get vpn/wireguard " + id: {method: "GET", path: "/api/v1/config/vpn/wireguard/" + id, kind: "object"},
	} {
		req, err := ctlOperation(strings.Fields(args), io.Discard)
		if err != nil || req.method != want.method || req.path != want.path || req.kind != want.kind {
			t.Fatalf("%s: %+v %v", args, req, err)
		}
	}
	if !validChanged(config.ChangedView{Collection: "vpn.wireguard", ID: id, Deleted: true}) {
		t.Fatal("a WireGuard result was refused")
	}
}

func TestConfigIPsec(t *testing.T) {
	id := "ips_00000001-0000-4000-8000-000000000001"
	for args, want := range map[string]ctlRequest{
		"config list vpn/ipsec":      {method: "GET", path: "/api/v1/config/vpn/ipsec", kind: "collection"},
		"config create vpn/ipsec":    {method: "POST", path: "/api/v1/config/vpn/ipsec", kind: "object"},
		"config get vpn/ipsec " + id: {method: "GET", path: "/api/v1/config/vpn/ipsec/" + id, kind: "object"},
	} {
		req, err := ctlOperation(strings.Fields(args), io.Discard)
		if err != nil || req.method != want.method || req.path != want.path || req.kind != want.kind {
			t.Fatalf("%s: %+v %v", args, req, err)
		}
	}
	if !validChanged(config.ChangedView{Collection: "vpn.ipsec", ID: id, Deleted: true}) {
		t.Fatal("an IPsec result was refused")
	}
}

// andaru ctl pfblockerng prints pfBlockerNG's state; its update asks for one now, and it shows, adds and ends unlocks.
func TestCtlPfBlockerNG(t *testing.T) {
	var asked []string
	path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/pfblockerng/status":
			_, _ = io.WriteString(w, `{"enabled":false,"lists":[]}`)
		case "POST /api/v1/pfblockerng/update":
			body, _ := io.ReadAll(r.Body)
			asked = append(asked, string(body))
			w.WriteHeader(202)
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "GET /api/v1/pfblockerng/unlocks":
			_, _ = io.WriteString(w, `{"enabled":true,"queued":false,"unlocks":[]}`)
		case "POST /api/v1/pfblockerng/unlocks", "DELETE /api/v1/pfblockerng/unlocks/2001:db8::1":
			body, _ := io.ReadAll(r.Body)
			asked = append(asked, r.Method+string(body))
			_, _ = io.WriteString(w, `{"queued":true}`)
		default:
			w.WriteHeader(404)
		}
	}))
	for args, want := range map[string]struct {
		code int
		out  string
	}{"": {0, `{"enabled":false,"lists":[]}`}, " update": {0, `{"ok":true}`}, " update now": {2, ""}, " update --force-download": {2, ""}, " update --force-download everything": {2, ""}, " update --force-parse=x": {2, ""}, " update --force-parse now": {2, ""}, " stop": {2, ""},
		" unlocks": {0, `{"enabled":true,"queued":false,"unlocks":[]}`}, " unlocks all": {2, ""}, " lock": {2, ""}, " lock 2001:db8::1 5m": {2, ""},
		" unlock": {2, ""}, " unlock example.com": {2, ""}, " unlock 192.0.2.1 5m now": {2, ""}} {
		var out, diag bytes.Buffer
		if code := run(context.Background(), append([]string{"ctl", "--socket", path}, strings.Fields("pfblockerng"+args)...), strings.NewReader(""), &out, &diag); code != want.code || strings.TrimSpace(out.String()) != want.out {
			t.Errorf("pfblockerng%s: exit %d, %q, %s", args, code, out.String(), diag.String())
		}
	}
	for _, c := range [][2]string{
		{"update", `{"forceParse":false,"forceDownload":"none"}`}, {"update --force-parse --force-download all", `{"forceParse":true,"forceDownload":"all"}`},
		{"update --force-download feeds", `{"forceParse":false,"forceDownload":"feeds"}`},
		{"unlock 192.0.2.1", `POST{"address":"192.0.2.1","duration":"5m"}`}, {"unlock 2001:DB8::1 24h", `POST{"address":"2001:db8::1","duration":"24h"}`},
		{"lock 2001:DB8::1", "DELETE"},
	} {
		asked = nil
		var out, diag bytes.Buffer
		if code := run(context.Background(), append([]string{"ctl", "--socket", path, "pfblockerng"}, strings.Fields(c[0])...), strings.NewReader(""), &out, &diag); code != 0 || strings.TrimSpace(out.String()) != map[bool]string{true: `{"ok":true}`, false: `{"queued":true}`}[strings.HasPrefix(c[0], "update")] || len(asked) != 1 || asked[0] != c[1] {
			t.Errorf("%s: exit %d, %q, %s, asked %q", c[0], code, out.String(), diag.String(), asked)
		}
	}
}

// andaru ctl ddns prints the engine's dynamic DNS state, and ddns update asks for one entry's update now.
func TestCtlDDNS(t *testing.T) {
	var asked, method string
	status, reply := 200, `{"entries":[]}`
	path := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked, method = r.URL.Path, r.Method
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	var out, diag bytes.Buffer
	if code := run(context.Background(), []string{"ctl", "--socket", path, "ddns"}, strings.NewReader(""), &out, &diag); code != 0 || asked != "/api/v1/status/ddns" || !strings.Contains(out.String(), `"entries"`) {
		t.Fatalf("%d %q %q %q", code, asked, out.String(), diag.String())
	}
	const id = "ddn_00000000-0000-4000-8000-000000000001"
	status, reply = 202, `{"ok":true}`
	out.Reset()
	if code := run(context.Background(), []string{"ctl", "--socket", path, "ddns", "update", id}, strings.NewReader(""), &out, &diag); code != 0 || method != "POST" || asked != "/api/v1/ddns/"+id+"/update" {
		t.Fatalf("%d %s %q %q", code, method, asked, diag.String())
	}
	if code := run(context.Background(), []string{"ctl", "--socket", path, "ddns", "update", "zon_00000000-0000-4000-8000-000000000001"}, strings.NewReader(""), &out, &diag); code != 2 {
		t.Fatalf("another object's ID: exit %d", code)
	}
}
