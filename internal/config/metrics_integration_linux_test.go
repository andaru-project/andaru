//go:build integration

package config

import (
	"context"
	"encoding/json"
	"testing"
)

// An enabled listener's credential reaches the realization input; a disabled one's does not.
func TestMetricsRealizationInput(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, ownedDir(t))
	if _, err := s.Save(ctx, systemRootActor, networkInput(t)); err != nil {
		t.Fatal(err)
	}
	head, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Segments []struct {
			ID string `json:"id"`
		} `json:"segments"`
	}
	if err = json.Unmarshal(head.Value, &d); err != nil || len(d.Segments) == 0 {
		t.Fatalf("segments %s %v", head.Value, err)
	}
	save := func(enabled bool, password map[string]any) {
		t.Helper()
		version := Version("0")
		if object, _, err := s.Get(ctx, "metrics", "metrics"); err == nil {
			version = object.Version
		}
		raw, _ := json.Marshal(metricsMap(map[string]any{"enabled": enabled, "segments": []any{d.Segments[0].ID},
			"auth": map[string]any{"method": "basic", "username": "prometheus", "password": password}}))
		change, err := ObjectChange("replace", "metrics", "metrics", &version, raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Save(ctx, systemRootActor, change); err != nil {
			t.Fatal(faultText(err))
		}
	}
	save(true, secretSet("metrics_pw", "s3cret"))
	if in, err := s.RealizationInput(ctx, nil); err != nil || in.Secrets["metrics_pw"] != "s3cret" {
		t.Fatalf("enabled: %v %v", in.Secrets, err)
	}
	save(false, map[string]any{})
	if in, err := s.RealizationInput(ctx, nil); err != nil || in.Secrets["metrics_pw"] != "" {
		t.Fatalf("disabled: %v %v", in.Secrets, err)
	}
}
