package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/update"
)

// Every operation of the API that is no GET is refused during a trial, unless it is named here or in changesNothing with
// what it does: a new one that changes something needs no entry, and one that is wrongly let through has to be put there.
func TestATrialRefusesEveryChange(t *testing.T) {
	// The operations that the web listener answers itself, which are not in engineRoutes.
	webOwn := map[string]string{
		"POST /api/v1/session":             "signs in",
		"DELETE /api/v1/session":           "signs out",
		"POST /api/v1/session/oidc":        "signs in; providerAccount writes no account during a trial",
		"POST /api/v1/session/oidc/logout": "signs out",
		"DELETE /api/v1/sessions/{id}":     "signs out",
		"PUT /api/v1/session/preferences":  "refused by webAPI.preferences",
	}
	var contract struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openAPIDocument, &contract); err != nil {
		t.Fatal(err)
	}
	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached = true })
	onTrial := update.ErrTrial
	h := newHandlerWithDeps(handlerDeps{readLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, nil }, configuration: next, identityAPI: next, auditAPI: next, fleetAPI: next, updateAPI: next, hostnameAPI: next,
		notificationsAPI: next, aliasesAPI: next, addonsAPI: next, addonCatalogAPI: next, pkiAPI: next, acmeAPI: next, wireguardAPI: next, ipsecAPI: next,
		upnpAPI: next, ruleCountersAPI: next, openvpnAPI: next, ddnsAPI: next, pfbAPI: next, syncAPI: next, retentionAPI: next,
		onTrial: func() *msg.Error { return onTrial }})
	call := func(method, path string) *httptest.ResponseRecorder {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rootRequest(method, regexp.MustCompile(`\{[^}]*\}`).ReplaceAllString(path, "x")))
		return rec
	}
	refused, let := 0, map[string]bool{}
	for path, operations := range contract.Paths {
		for method, operation := range operations {
			method = strings.ToUpper(method)
			if method == "PARAMETERS" || strings.HasPrefix(method, "X-") {
				continue
			}
			key := method + " " + path
			var own struct {
				Web bool `json:"x-andaru-web-auth-route"`
			}
			if err := json.Unmarshal(operation, &own); err != nil {
				t.Fatal(err)
			}
			if own.Web {
				if webOwn[key] == "" && requestChangesState(method) {
					t.Errorf("what does %s do during a trial?", key)
				}
				delete(webOwn, key)
				continue
			}
			rec := call(method, path)
			switch {
			case !requestChangesState(method) || changesNothing[path]:
				if rec.Code == http.StatusConflict {
					t.Errorf("%s changes nothing and is refused", key)
				}
				if requestChangesState(method) {
					let[path] = true
				}
			case rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"UPDATE_TRIAL"`) || !strings.Contains(rec.Body.String(), `"update.trial"`) || reached:
				t.Errorf("%s: %d %s", key, rec.Code, rec.Body)
			default:
				refused++
			}
		}
	}
	if refused == 0 || len(let) != len(changesNothing) || len(webOwn) != 0 {
		t.Errorf("%d refused; let through %v of %v; no such operations %v", refused, let, changesNothing, webOwn)
	}
	onTrial = update.ErrUnreadable
	if rec := call(http.MethodPost, "/api/v1/users"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"update.trialUnreadable"`) || reached {
		t.Errorf("a record that cannot be read: %d %s", rec.Code, rec.Body)
	}
	onTrial = nil
	if call(http.MethodPost, "/api/v1/users"); !reached {
		t.Error("a change is refused without a trial")
	}
}

func TestTheUpdateHelpersRefusalIsATrial(t *testing.T) {
	if status, code, m := runnerError(update.ErrTrial); status != http.StatusConflict || code != "UPDATE_TRIAL" || m != update.ErrTrial {
		t.Errorf("%d %s %v", status, code, m)
	}
}

func TestFaultsAreNotedEachMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		calls := make(chan []string)
		runner := systemdRunner{stateDir: "/s", exec: func(_ context.Context, _ string, args ...string) error {
			calls <- args
			return errors.New("the box is busy") // which does not end it
		}}
		done := make(chan struct{})
		go func() { defer close(done); noteFaults(ctx, runner) }()
		for range 2 {
			args := strings.Join(<-calls, " ")
			if !strings.HasSuffix(args, " update-baseline") || !strings.Contains(args, "LogLevelMax=notice") || !strings.Contains(args, "--unit=andaru-update-baseline ") {
				t.Errorf("ran %s", args)
			}
		}
		cancel()
		<-done
	})
}
