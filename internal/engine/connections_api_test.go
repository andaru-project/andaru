package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The connection tracking table as the schema promises it, filtered by the one parameter.
func TestConnectionsStatus(t *testing.T) {
	root := t.TempDir()
	systemRoot = root
	t.Cleanup(func() { systemRoot = "" })
	h := newHandler(nil, http.NotFoundHandler())
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rootRequest(http.MethodGet, path))
		return rec
	}

	// A kernel without the table has no connections.
	rec := get("/api/v1/status/connections")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"matched":0,"items":[]}` {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	writeUnder(t, root, "/proc/net/nf_conntrack", strings.Join([]string{
		"ipv4 2 tcp 6 431983 ESTABLISHED src=192.168.1.100 dst=192.200.0.107 sport=46592 dport=443 src=192.200.0.107 dst=100.128.31.10 sport=443 dport=46592 [ASSURED] mark=0 use=2",
		"ipv4 2 icmp 1 29 src=192.168.1.100 dst=192.168.1.1 type=8 code=0 id=7 packets=2 bytes=168 src=192.168.1.1 dst=192.168.1.100 type=0 code=0 id=7 packets=2 bytes=168 mark=0 use=2",
	}, "\n")+"\n")
	rec = get("/api/v1/status/connections")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"matched":2`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	validResponse(t, "ConnectionsResponse", rec.Body.Bytes())
	rec = get("/api/v1/status/connections?filter=icmp")
	validResponse(t, "ConnectionsResponse", rec.Body.Bytes())
	if !strings.Contains(rec.Body.String(), `"matched":1`) || !strings.Contains(rec.Body.String(), `"sentBytes":168`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	for _, query := range []string{"?filter=a&filter=b", "?limit=5", "?filter=a&since=1", "?filter=%zz", "?filter=" + strings.Repeat("a", 201)} {
		if rec := get("/api/v1/status/connections" + query); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", query, rec.Code, rec.Body)
		}
	}
}
