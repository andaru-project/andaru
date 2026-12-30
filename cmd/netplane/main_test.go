// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/ncruces/go-sqlite3/driver"
)

func TestIsLoopbackListen(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8099", "[::1]:8099", "localhost:8099"} {
		if !isLoopbackListen(addr) {
			t.Errorf("isLoopbackListen(%q) = false, want true", addr)
		}
	}
	for _, addr := range []string{":8099", "0.0.0.0:8099", "[::]:8099", "192.168.1.10:8099", "invalid"} {
		if isLoopbackListen(addr) {
			t.Errorf("isLoopbackListen(%q) = true, want false", addr)
		}
	}
}

func TestIngressOnlyMode(t *testing.T) {
	for _, c := range []struct {
		token, ha   string
		allow, want bool
	}{
		{"", "/data/options.json", false, true},
		{"tok", "/data/options.json", false, false},
		{"", "/data/options.json", true, false},
		{"", "", false, false}, // standalone: refused on a public listen, open on loopback, as before
	} {
		if got := ingressOnlyMode(c.token, c.ha, c.allow); got != c.want {
			t.Errorf("ingressOnlyMode(%q, %q, %v) = %v", c.token, c.ha, c.allow, got)
		}
	}
}

// What an older version kept of its readings is deleted. Another file at that path is not Netplane's to delete.
func TestRemoveOldDatabase(t *testing.T) {
	database := func(statement string) func(*testing.T, string) {
		return func(t *testing.T, path string) {
			t.Helper()
			db, err := sql.Open("sqlite3", "file:"+path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(t.Context(), statement); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name  string
		write func(*testing.T, string)
		left  int
	}{
		{"nothing there", func(*testing.T, string) {}, 0},
		{"an older version's", func(t *testing.T, path string) {
			database("CREATE TABLE IF NOT EXISTS target_snapshots (target_id TEXT PRIMARY KEY)")(t, path)
			for _, suffix := range []string{"-wal", "-shm"} { // as a killed server leaves them
				if err := os.WriteFile(path+suffix, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}, 0},
		{"another program's database", database("CREATE TABLE notes (text TEXT)"), 1},
		{"another file", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("CREATE TABLE target_snapshots"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "netplane.db")
			tc.write(t, path)
			if err := removeOldDatabase(path); err != nil {
				t.Fatal(err)
			}
			if left, err := os.ReadDir(dir); err != nil || len(left) != tc.left {
				t.Errorf("left %v, %v, want %d files", left, err, tc.left)
			}
		})
	}
}
