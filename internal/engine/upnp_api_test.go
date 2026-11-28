package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/generation"
)

func TestUPnPAPI(t *testing.T) {
	running := generation.UPnPStatus{ServiceActive: true, Mappings: []generation.UPnPMapping{{Protocol: "tcp", ExternalPort: 4000, InternalAddress: "192.0.2.10", InternalPort: 4000, Description: "game"}}}
	state := running
	cleared := 0
	var clearErr error
	a := &upnpAPI{stateDir: t.TempDir(),
		status: func(_ context.Context, file string) error {
			raw, _ := json.Marshal(state)
			return os.WriteFile(file, raw, 0o600)
		},
		clear: func(context.Context) error { cleared++; return clearErr },
	}
	call := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(method, path, nil), authz.ConfigurationApply))
		return w
	}
	w := call(http.MethodGet, upnpStatusPath)
	var got generation.UPnPStatus
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.ServiceActive || len(got.Mappings) != 1 || got.Mappings[0] != running.Mappings[0] {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	if w := call(http.MethodPost, upnpClearPath); w.Code != 200 || cleared != 1 {
		t.Fatalf("clear: %d %s", w.Code, w.Body)
	}
	clearErr = errors.New("restart failed")
	if w := call(http.MethodPost, upnpClearPath); w.Code != 502 || cleared != 2 {
		t.Fatalf("failed clear: %d %s", w.Code, w.Body)
	}
	state = generation.UPnPStatus{}
	if w := call(http.MethodPost, upnpClearPath); w.Code != 409 || cleared != 2 {
		t.Fatalf("stopped: %d %s", w.Code, w.Body)
	}
	if w := call(http.MethodGet, upnpStatusPath); w.Code != 200 || w.Body.String() != "{\"serviceActive\":false,\"mappings\":[]}\n" {
		t.Fatalf("stopped status: %d %q", w.Code, w.Body)
	}
	if w := call(http.MethodPut, upnpStatusPath); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("PUT status: %d", w.Code)
	}
	if w := call(http.MethodGet, upnpClearPath); w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatalf("GET clear: %d", w.Code)
	}
	a.status = func(context.Context, string) error { return errors.New("realize failed") }
	if w := call(http.MethodGet, upnpStatusPath); w.Code != 503 {
		t.Fatalf("realize failure: %d", w.Code)
	}
	// An unreadable mapping list does not stop the restart that rebuilds miniupnpd's table.
	clearErr = nil
	if w := call(http.MethodPost, upnpClearPath); w.Code != 200 || cleared != 3 {
		t.Fatalf("clear without a status: %d %s", w.Code, w.Body)
	}
}
