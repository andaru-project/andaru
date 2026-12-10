package generation

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Kea serves once its sockets bind; an interface it retries only for want of carrier binds when a cable is plugged in,
// which an apply must not wait for (#576), nor restart Kea for. Anything else is still a failure.
func TestKeaStatusAcceptsOnlyUnpluggedRetries(t *testing.T) {
	for _, c := range []struct {
		name    string
		sockets map[string]any
		ok      bool
	}{
		{"ready", map[string]any{"status": "ready"}, true},
		{"unplugged", map[string]any{"status": "retrying", "errors": []string{"the interface ens19 is not running"}}, true},
		{"unplugged and no address", map[string]any{"status": "retrying", "errors": []string{
			"the interface ens19 is not running", "the interface ens20 has no usable IPv4 addresses configured"}}, false},
		{"down", map[string]any{"status": "retrying", "errors": []string{"the interface ens19 is down"}}, false},
		{"no errors", map[string]any{"status": "retrying"}, false},
		{"failed unplugged", map[string]any{"status": "failed", "errors": []string{"the interface ens19 is not running"}}, true}, // rebindKea binds it
		// Running again since, with its gain missed between two samples: only a restart binds it.
		{"failed and running again", map[string]any{"status": "failed", "errors": []string{"the interface ens20 is not running"}}, false},
		{"failed and links unknown", map[string]any{"status": "failed", "errors": []string{"the interface ens19 is not running"}}, false},
		{"failed down", map[string]any{"status": "failed", "errors": []string{"the interface ens19 is down"}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A short root: a unix socket path is limited to 108 bytes, and t.TempDir carries the test's name.
			root, err := os.MkdirTemp("", "kea")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(root)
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
			links := func(context.Context, string, ...string) ([]byte, error) {
				if c.name == "failed and links unknown" {
					return nil, errors.New("ip failed")
				}
				return []byte(`[{"ifname":"ens20","flags":["UP","LOWER_UP"],"operstate":"UP"}]`), nil
			}
			err = Realizer{Root: root, Run: links}.keaStatus(context.Background(), keaSocket)
			if (err == nil) != c.ok {
				t.Fatalf("keaStatus = %v, want ok %v", err, c.ok)
			}
		})
	}
}
