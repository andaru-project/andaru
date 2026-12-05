package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateHostnameAndHandler(t *testing.T) {
	got, err := ValidateHostname("  Andaru-Edge01  ")
	if err != nil || got != "andaru-edge01" {
		t.Fatalf("ValidateHostname: got %q (%v)", got, err)
	}
	for _, bad := range []string{"", "-edge", "edge-", "edge.local", "bad host", strings.Repeat("a", 64)} {
		if _, err := ValidateHostname(bad); err == nil {
			t.Fatalf("expected invalid hostname for %q", bad)
		}
	}

	var applied string
	h := newHostnameHandler(func(_ context.Context, name string) error {
		applied = name
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/system/hostname", strings.NewReader(`{"hostname":"Edge-GW"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || applied != "edge-gw" {
		t.Fatalf("POST hostname: code=%d applied=%q body=%s", rec.Code, applied, rec.Body.String())
	}
	var reply map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil || reply["hostname"] != "edge-gw" {
		t.Fatalf("unexpected reply: %v %s", err, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/system/hostname", strings.NewReader(`{"hostname":"bad.name"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid hostname: got %d, want 422", rec.Code)
	}
}
