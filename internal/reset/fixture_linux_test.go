package reset

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/andaru-project/andaru/internal/identity"
)

// The reset tests embed their own copy of the configuration fixture, since the root suites run without the source
// tree. In the source tree the two must stay the same.
func TestNetworkFixtureMatchesConfigs(t *testing.T) {
	want, err := os.ReadFile("../config/testdata/network.json")
	if err != nil {
		t.Skip("no source tree:", err)
	}
	if !bytes.Equal(networkFixture, want) {
		t.Fatal("internal/reset/testdata/network.json differs from internal/config/testdata/network.json")
	}
}

// The idle check reads generation state as the check it replaced did: root-owned, not writable by group or others,
// and bounded in size.
func TestReadStrictModesAndLimit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root-owned files")
	}
	dir := t.TempDir()
	write := func(name string, mode os.FileMode, data []byte) string {
		path := dir + "/" + name
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var v struct{ State string }
	for _, mode := range []os.FileMode{0o600, 0o640, 0o400} {
		if err := readStrict(write("ok", mode, []byte(`{"State":"confirmed"}`)), &v); err != nil {
			t.Errorf("mode %o refused: %v", mode, err)
		}
		os.Remove(dir + "/ok")
	}
	for _, mode := range []os.FileMode{0o620, 0o602} {
		if err := readStrict(write("w", mode, []byte(`{"State":"confirmed"}`)), &v); err == nil {
			t.Errorf("mode %o accepted", mode)
		}
		os.Remove(dir + "/w")
	}
	if err := readStrict(write("big", 0o600, bytes.Repeat([]byte(" "), metadataLimit+1)), &v); err == nil {
		t.Error("an oversized file was read")
	}
	for _, trailing := range []string{`{"State":"x"}}`, `{"State":"x"}]`, `{"State":"x"}{}`} {
		if err := readStrict(write("t", 0o600, []byte(trailing)), &v); err == nil {
			t.Errorf("trailing data accepted: %s", trailing)
		}
	}
	fifo := dir + "/fifo"
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := readStrict(fifo, &v); err == nil {
		t.Error("a FIFO was read")
	}
}

// networkFixture is a copy of config's fixture, embedded so the test binary runs without the source tree, as in CI.
//
//go:embed testdata/network.json
var networkFixture []byte

// network is the fixture declaration with its LAN as the management segment, without IPv6.
func network(t *testing.T) map[string]any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(networkFixture, &d); err != nil {
		t.Fatal(err)
	}
	lan := d["segments"].([]any)[1].(map[string]any)
	lan["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "none"}
	d["management"] = map[string]any{"segment": lan["id"]}
	return d
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const resetPassword = "unique-reset-password-41"

var resetHashes = sync.OnceValues(func() (identity.AdminHashes, error) {
	return identity.HashAdminPassword(context.Background(), []byte(resetPassword))
})

// testHashes are the hashes of resetPassword, the admin password every test reset is given.
func testHashes(t testing.TB) identity.AdminHashes {
	t.Helper()
	hashes, err := resetHashes()
	if err != nil {
		t.Fatal(err)
	}
	return hashes
}
