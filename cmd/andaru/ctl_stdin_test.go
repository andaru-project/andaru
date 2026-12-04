package main

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestCtlBlockedStdinHonorsCancellation(t *testing.T) {
	synctest.Test(t, testCtlBlockedStdinHonorsCancellation)
}

func testCtlBlockedStdinHonorsCancellation(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close() // never written before: the read blocks until cancellation
	ctx, cancel := context.WithCancel(context.Background())
	code := make(chan int, 1)
	var out, diag bytes.Buffer
	go func() {
		code <- run(ctx, []string{"ctl", "--socket", filepath.Join(t.TempDir(), "missing.sock"), "config", "create", "zones"}, reader, &out, &diag)
	}()
	synctest.Wait() // the command waits for stdin
	select {
	case <-code:
		t.Fatal("command returned before cancellation")
	default:
	}
	cancel()
	select {
	case c := <-code:
		if c != 1 || out.Len() != 0 {
			t.Fatalf("cancelled stdin read exit=%d stdout=%q", c, out.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked stdin read ignored context cancellation")
	}
}
