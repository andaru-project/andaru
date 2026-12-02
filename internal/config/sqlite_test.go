package config

import (
	"context"
	"path/filepath"
	"testing"
)

// A read-only open waits for a lock as long as a writer does, not the driver's default minute.
func TestReadOnlyOpenSetsBusyTimeout(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "config.db")
	rw, err := openDatabase(ctx, path, "rwc", false)
	if err != nil {
		t.Fatal(err)
	}
	rw.Close()
	ro, err := openDatabase(ctx, path, "ro", false)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var timeout int
	if err = ro.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&timeout); err != nil || timeout != 2000 {
		t.Fatalf("busy_timeout = %d, %v", timeout, err)
	}
}
