package config

import (
	"context"
	"encoding/json"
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
	if refused := s.checkPfBlockerNG(t.Context(), &d, secrets); len(refused) != 0 || !asked {
		t.Fatalf("%+v, asked %v", refused, asked)
	}
}
