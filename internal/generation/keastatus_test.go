package generation

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Kea serves once its sockets bind; an interface it retries only for want of carrier binds when a cable is plugged in,
// which an apply must not wait for (#576). Anything else it retries is still a failure.
func TestKeaStatusAcceptsOnlyUnpluggedRetries(t *testing.T) {
	for _, c := range []struct {
		name    string
		sockets map[string]any
		ok      bool
	}{
		{"ready", map[string]any{"status": "ready"}, true},
		{"unplugged", map[string]any{"status": "retrying", "errors": []string{"the interface ens19 is not running"}}, true},
		{"unplugged and missing address", map[string]any{"status": "retrying", "errors": []string{
			"the interface ens19 is not running", "failed to open socket on interface ens20, reason: no address"}}, false},
		{"retrying without errors", map[string]any{"status": "retrying"}, false},
		{"failed", map[string]any{"status": "failed", "errors": []string{"the interface ens19 is not running"}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, keaSocket)
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			go func() {
				for {
					conn, err := l.Accept()
					if err != nil {
						return
					}
					_, _ = bufio.NewReader(conn).ReadString('}')
					raw, _ := json.Marshal(map[string]any{"result": 0, "arguments": map[string]any{"sockets": c.sockets}})
					_, _ = conn.Write(raw)
					_ = conn.Close()
				}
			}()
			err = Realizer{Root: root}.keaStatus(context.Background(), keaSocket)
			if (err == nil) != c.ok {
				t.Fatalf("keaStatus = %v, want ok %v", err, c.ok)
			}
		})
	}
}
