package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
)

func TestRuleCountersAPI(t *testing.T) {
	a := &ruleCountersAPI{stateDir: t.TempDir(), read: func(_ context.Context, file string) error {
		return os.WriteFile(file, []byte(`{"rules":{"rul_a":{"packets":3,"bytes":180}},"policies":{"input":{"packets":2,"bytes":120,"attempts":1}},"totals":{"blocked":{"packets":2,"bytes":120,"attempts":1},"allowed":{"packets":3,"bytes":180}},"sets":{"pfB_A_v4":{"list":"ipl_a","entries":19,"packets":3,"bytes":252}}}`), 0o600)
	}}
	call := func(method string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(method, ruleCountersPath, nil), authz.StatusRead))
		return w
	}
	if w := call(http.MethodGet); w.Code != 200 || w.Body.String() != `{"rules":{"rul_a":{"packets":3,"bytes":180}},"policies":{"input":{"packets":2,"bytes":120,"attempts":1}},"totals":{"blocked":{"packets":2,"bytes":120,"attempts":1},"allowed":{"packets":3,"bytes":180}},"sets":{"pfB_A_v4":{"list":"ipl_a","entries":19,"packets":3,"bytes":252}}}`+"\n" {
		t.Fatalf("GET: %d %q", w.Code, w.Body)
	}
	if w := call(http.MethodPost); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST: %d", w.Code)
	}
	a.read = func(context.Context, string) error { return errors.New("realize failed") }
	if w := call(http.MethodGet); w.Code != 503 {
		t.Fatalf("realize failure: %d", w.Code)
	}
	if entries, _ := os.ReadDir(a.stateDir); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
}
