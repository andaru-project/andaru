//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/secret"
)

// What runs is read from the generations folder: its number, its settings and whether an apply awaits its confirmation.
func TestLivePfb(t *testing.T) {
	requireRoot(t)
	stateDir := filepath.Join(privateTestDir(t), "state")
	store, err := config.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	change, err := config.ObjectChange("create", "pfblockerng.ipLists", "", nil, []byte(`{"name":"Mine","enabled":true,"family":"ipv4","action":"alias","entries":[{"kind":"asn","ref":"AS64500","enabled":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.Save(t.Context(), authz.Actor{Kind: authz.ActorSystem, ID: "root"}, change)
	if err != nil {
		t.Fatal(err)
	}
	saved := string(result.SavedVersion)
	seedLiveFiles(t, stateDir, 1, saved, nil)
	seedLiveFiles(t, stateDir, 2, saved, nil)
	seen, err := livePfb(stateDir, store)(t.Context())
	if err != nil || seen.id != 2 || seen.pending || seen.settings == nil || len(seen.settings.IPLists) != 1 {
		t.Fatalf("%+v %v", seen, err)
	}
	one, two := 1, 2
	raw, err := json.Marshal(generation.Pointers{Live: &two, Pending: &two, Confirmed: &one})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(generation.Dir(stateDir), "pointers.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if seen, err = livePfb(stateDir, store)(t.Context()); err != nil || seen.id != 2 || !seen.pending {
		t.Fatalf("%+v %v", seen, err)
	}
}

// The lists through the API: Core's refusal is the field's, and the preview has the settings file without its secrets.
func TestPfBlockerNGLists(t *testing.T) {
	h, store := configurationFixture(t)
	refuse := true
	judge := func(_ context.Context, declaration json.RawMessage, secrets map[string]secret.SecretValue) (*pfblockerng.Report, error) {
		s, err := pfblockerng.Read(declaration)
		if err != nil || s == nil {
			return nil, err
		}
		if len(secrets) != 1 {
			t.Errorf("%d secrets", len(secrets))
		}
		if refuse {
			return &pfblockerng.Report{Problems: []pfblockerng.Problem{{Path: "/pfblockerng/ipLists/0/name", Message: msg.Wrap(msg.Detail, errors.New("reserved"))}}}, nil
		}
		return &pfblockerng.Report{Sets: []pfblockerng.Set{{Name: "pfB_Abuse_v4", Family: 4, List: s.IPLists[0].ID}}}, nil
	}
	store.SetCoreCheck(judge)
	before := coreCheck
	coreCheck = judge
	t.Cleanup(func() { coreCheck = before })

	w := configCall(h, http.MethodPost, "/api/v1/config/pfblockerng/credentials", `{"name":"acct","secrets":{"key":{"secret":"feed_key","set":"hunter22","expectedVersion":"0"}}}`, "")
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "hunter22") {
		t.Fatalf("credentials: %d %s", w.Code, w.Body)
	}
	creds := valueID(t, apiObject(t, w))
	feed := `{"name":"f","family":"ipv4","kind":"download","source":"https://x.example/{key}","format":"auto","state":"enabled","update":{"every":"daily"},"credential":"` + creds + `"}`
	if w = configCall(h, http.MethodPost, "/api/v1/config/pfblockerng/ipFeeds", feed, ""); w.Code != http.StatusCreated {
		t.Fatalf("feed: %d %s", w.Code, w.Body)
	}
	list := `{"name":"Abuse","enabled":true,"family":"ipv4","action":"deny","inbound":{},"entries":[{"kind":"feed","ref":"` + valueID(t, apiObject(t, w)) + `","enabled":true}]}`
	if w = configCall(h, http.MethodPost, "/api/v1/config/pfblockerng/ipLists", list, ""); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"/name"`) || !strings.Contains(w.Body.String(), "reserved") {
		t.Fatalf("refused: %d %s", w.Code, w.Body)
	}
	refuse = false
	if w = configCall(h, http.MethodPost, "/api/v1/config/pfblockerng/ipLists", list, ""); w.Code != http.StatusCreated {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	if w = configCall(h, http.MethodGet, "/api/v1/config/pfblockerng/ipLists", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"Abuse"`) {
		t.Fatalf("lists: %d %s", w.Code, w.Body)
	}
	// An alias list is found with its family, as one of the other may have its name.
	if w = configCall(h, http.MethodPost, "/api/v1/config/pfblockerng/ipLists", `{"name":"Mine","enabled":true,"family":"ipv6","action":"alias","entries":[{"kind":"asn","ref":"AS64500","enabled":true}]}`, ""); w.Code != http.StatusCreated {
		t.Fatalf("alias list: %d %s", w.Code, w.Body)
	}
	if w = configCall(h, http.MethodGet, "/api/v1/config/aliases/search?type=addresses&q=mine&lists=true", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"family":"ipv6"`) {
		t.Fatalf("search: %d %s", w.Code, w.Body)
	}
	if w = configCall(h, http.MethodPut, "/api/v1/config/pfblockerng/ipSettings", `{"place":"ownFirst","scheduledUpdates":true,"updateAt":{"weekday":7,"hour":0,"minute":0},"checkText":false,"blockPrivateHosts":true,"reservedFilter":true}`, `"pfblockerng.ipSettings.0"`); w.Code != http.StatusOK {
		t.Fatalf("settings: %d %s", w.Code, w.Body)
	}
	const dnsSettings = `{"response":"nxdomain","wildcard":false,"tldAllow":false,"top1m":false,"top1mSource":"tranco","top1mCount":1000,"idn":"off","idnMalicious":true,"idnSuspicious":false,"cnameValidation":false,"safeSearch":false,"youtube":"off","blockDoh":false,"parsing":"ports","shortRegex":false,"sharedSuffixes":true,"allowSharedSuffixes":false,"feedsAtPublicSuffixes":"honor","feedsAtSharedSuffixes":"honor","categories":"daily"}`
	if w = configCall(h, http.MethodPut, "/api/v1/config/pfblockerng/dnsSettings", dnsSettings, `"pfblockerng.dnsSettings.0"`); w.Code != http.StatusOK {
		t.Fatalf("DNS settings: %d %s", w.Code, w.Body)
	}
	if w = configCall(h, http.MethodGet, "/api/v1/config/pfblockerng/dnsSettings", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"response":"nxdomain"`) {
		t.Fatalf("DNS settings: %d %s", w.Code, w.Body)
	}
	// The preview shows the settings' revision, which follows the secret's version in the declaration it is rendered from.
	revision := func() string {
		t.Helper()
		body := configCall(h, http.MethodGet, previewPath, "", "").Body.String()
		m := regexp.MustCompile(`\\"revision\\": (\d+)`).FindStringSubmatch(body)
		if m == nil {
			t.Fatal(body)
		}
		return m[1]
	}
	was := revision()
	if w = configCall(h, http.MethodGet, "/api/v1/config/pfblockerng/credentials/"+creds, "", ""); w.Code != http.StatusOK {
		t.Fatalf("credentials: %d %s", w.Code, w.Body)
	}
	if w = configCall(h, http.MethodPut, "/api/v1/config/pfblockerng/credentials/"+creds, `{"name":"acct","secrets":{"key":{"secret":"feed_key","set":"hunter33","expectedVersion":"1"}}}`, w.Header().Get("ETag")); w.Code != http.StatusOK {
		t.Fatalf("secret: %d %s", w.Code, w.Body)
	}
	if now := revision(); now == was || now != revision() {
		t.Errorf("revision %s, then %s", was, now)
	}
	w = configCall(h, http.MethodGet, previewPath, "", "")
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, pfblockerng.SettingsFile) || strings.Contains(body, "hunter") || !strings.Contains(body, `"MANAGEMENT_REQUIRED"`) || strings.Contains(body, "LISTS_") {
		t.Fatalf("preview: %d %s", w.Code, body)
	}
}
