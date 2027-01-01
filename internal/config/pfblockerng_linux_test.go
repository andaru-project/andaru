package config

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/secret"
)

// Core judges the feeds also while no list is on, so it gets the values that they sign in with: without them it would refuse
// credentials that are fine.
func TestPfBlockerNGCheckedWithSecretsWhileOff(t *testing.T) {
	fixture := pfbFixture(t, pfbListMap(map[string]any{"enabled": false}))
	fixture["pfblockerng"].(map[string]any)["ipFeeds"] = []any{pfbFeedMap(map[string]any{"credential": pfbCreds, "passwordField": "token"})}
	d := accepted(t, fixture)
	secrets := emptySecrets()
	secrets.Scopes["core"]["ft"] = secretEntry{Value: "hunter2"}
	asked := false
	s := &Store{}
	s.SetCoreCheck(func(_ context.Context, _ json.RawMessage, values map[string]secret.SecretValue) (*pfblockerng.Report, error) {
		asked = true
		if values["ft"] != "hunter2" {
			t.Errorf("Core got no value of ft, among %d", len(values))
		}
		return nil, nil
	})
	if refused := s.checkPfBlockerNG(t.Context(), &pfbSettings{}, &d, secrets); len(refused) != 0 || !asked {
		t.Fatalf("%+v, asked %v", refused, asked)
	}
}

// A save adds only DNS over HTTPS servers of Core's list, as Core would block nothing for another one. One that is saved already
// stays: a later version of Core may have dropped it.
func TestPfBlockerNGDoHServers(t *testing.T) {
	list := filepath.Join(t.TempDir(), "doh.conf")
	if err := os.WriteFile(list, []byte("local-zone: \"dns.google\" always_nxdomain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Store{dohServers: list}
	s.SetCoreCheck(func(context.Context, json.RawMessage, map[string]secret.SecretValue) (*pfblockerng.Report, error) {
		return nil, nil
	})
	settings := func(general []string, policies ...[]string) *declaration {
		d := &declaration{}
		d.PfBlockerNG.DNSSettings = &pfbDNSSettings{DoHServers: general}
		for _, servers := range policies {
			d.PfBlockerNG.Policies = append(d.PfBlockerNG.Policies, pfbPolicy{DoHServers: servers})
		}
		return d
	}
	refused := func(old, d *declaration) (out string) {
		for _, e := range s.checkPfBlockerNG(t.Context(), &old.PfBlockerNG, d, emptySecrets()) {
			out += fmt.Sprintln(e.Path, e.Key, e.Params["server"])
		}
		return out
	}
	added := settings([]string{"quad9.net", "dns.google"}, nil, []string{"dns.google", "doh.example.net"})
	if got, want := refused(&declaration{}, added), "/pfblockerng/dnsSettings/dohServers/0 config.pfblockerng.dohServerUnknown quad9.net\n/pfblockerng/policies/1/dohServers/1 config.pfblockerng.dohServerUnknown doh.example.net\n"; got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	if got := refused(added, added); got != "" {
		t.Errorf("what is saved already is refused: %s", got)
	}
	s.dohServers = "/nowhere/doh.conf"
	if got := refused(&declaration{}, added); got != "" {
		t.Errorf("refused without a list: %s", got)
	}
}
