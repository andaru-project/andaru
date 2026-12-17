//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/engine"
	"golang.org/x/sys/unix"
)

func awaitIdentityPromptCount(t *testing.T, master *os.File, marker string, count int, transcript *bytes.Buffer) {
	t.Helper()
	buf := make([]byte, 1024)
	poll := []unix.PollFd{{Fd: int32(master.Fd()), Events: unix.POLLIN}}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if strings.Count(transcript.String(), marker) >= count {
			return
		}
		if n, _ := unix.Poll(poll, 50); n > 0 {
			n, err := unix.Read(int(master.Fd()), buf)
			if err == nil {
				transcript.Write(buf[:n])
			}
		}
	}
	t.Fatalf("prompt %q count %d not found in %q", marker, count, transcript.String())
}

func TestIdentityCLIRootPTYAndActualAPIFlow(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("identity integration requires root")
	}
	root, err := os.MkdirTemp("/var/tmp", "andaru-identity-cli-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err = os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "run", "engine.sock")
	stateDir := filepath.Join(root, "state")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engine.Serve(ctx, socket, stateDir) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("engine shutdown: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("engine did not stop")
		}
	}()
	for deadline := time.Now().Add(30 * time.Second); ; {
		if _, err = os.Stat(socket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("engine socket unavailable: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	master, _, cleanup := withBackupPTY(t)
	defer cleanup()
	var transcript bytes.Buffer

	call := func(args ...string) []byte {
		t.Helper()
		var out, diag bytes.Buffer
		if code := runIdentity(context.Background(), socket, args, &out, &diag); code != 0 {
			t.Fatalf("identity %v code=%d stdout=%q stderr=%q", args, code, out.String(), diag.String())
		}
		return out.Bytes()
	}
	// adminPassword sets admin's password at the console prompts, as an operator would.
	adminPassword := func(password string) {
		t.Helper()
		var out, diag bytes.Buffer
		code := make(chan int, 1)
		prompts := strings.Count(transcript.String(), "Repeat new password:")
		go func() {
			code <- runIdentity(context.Background(), socket, []string{"users", "admin-password"}, &out, &diag)
		}()
		awaitIdentityPromptCount(t, master, "New password:", prompts+1, &transcript)
		_, _ = master.WriteString(password + "\n")
		awaitIdentityPromptCount(t, master, "Repeat new password:", prompts+1, &transcript)
		_, _ = master.WriteString(password + "\n")
		if c := <-code; c != 0 || diag.Len() != 0 || strings.Contains(transcript.String(), password) || strings.Contains(out.String(), password) {
			t.Fatalf("admin-password code=%d stdout=%q stderr=%q tty=%q", c, out.String(), diag.String(), transcript.String())
		}
	}
	// With no install seed, the engine creates no administrator: the console sets the first one's password.
	if empty := call("users", "list", "--limit", "10"); !bytes.Contains(empty, []byte(`"items":[]`)) {
		t.Fatalf("users before the console set a password: %s", empty)
	}
	adminPassword("unique-console-password-41")
	users := call("users", "list", "--limit", "10")
	var page struct {
		Items []struct {
			ID       string `json:"id"`
			Revision int64  `json:"revision"`
		} `json:"items"`
	}
	if err = json.Unmarshal(users, &page); err != nil || len(page.Items) != 1 {
		t.Fatalf("users=%s err=%v", users, err)
	}
	adminID := page.Items[0].ID
	created := call("users", "create", "--login", "service01", "--kind", "service", "--roles", "read-only", "--revision", "1")
	var operation struct {
		Target string `json:"target"`
	}
	if err = json.Unmarshal(created, &operation); err != nil || operation.Target == "" {
		t.Fatalf("create=%s err=%v", created, err)
	}
	serviceRaw := call("users", "get", operation.Target)
	var service struct {
		Revision int64 `json:"revision"`
	}
	if err = json.Unmarshal(serviceRaw, &service); err != nil {
		t.Fatal(err)
	}
	call("users", "update", operation.Target, "--display-name", "Automation", "--revision", fmt.Sprint(service.Revision))
	serviceRaw = call("users", "get", operation.Target)
	if err = json.Unmarshal(serviceRaw, &service); err != nil {
		t.Fatal(err)
	}
	token := call("tokens", "create", "--account-id", operation.Target, "--name", "integration", "--scope", "status.read", "--no-expiry")
	var issued struct {
		Selector string `json:"selector"`
		Secret   string `json:"secret"`
	}
	if err = json.Unmarshal(token, &issued); err != nil || issued.Selector == "" || issued.Secret == "" {
		t.Fatalf("token=%s err=%v", token, err)
	}
	listedTokens := call("tokens", "list", "--account-id", operation.Target)
	if !bytes.Contains(listedTokens, []byte(issued.Selector)) || bytes.Contains(listedTokens, []byte(issued.Secret)) {
		t.Fatalf("token list leaked or omitted token: %s", listedTokens)
	}
	serviceRaw = call("users", "get", operation.Target)
	if err = json.Unmarshal(serviceRaw, &service); err != nil {
		t.Fatal(err)
	}
	call("users", "disable", operation.Target, "--revision", fmt.Sprint(service.Revision))
	call("tokens", "revoke", issued.Selector)
	serviceRaw = call("users", "get", operation.Target)
	if err = json.Unmarshal(serviceRaw, &service); err != nil {
		t.Fatal(err)
	}
	call("users", "delete", operation.Target, "--revision", fmt.Sprint(service.Revision))
	var missingOut, missingErr bytes.Buffer
	if code := runIdentity(context.Background(), socket, []string{"users", "get", operation.Target}, &missingOut, &missingErr); code != 1 || missingOut.Len() != 0 || !strings.Contains(missingErr.String(), "NOT_FOUND") {
		t.Fatalf("deleted user remained readable: code=%d stdout=%q stderr=%q", code, missingOut.String(), missingErr.String())
	}
	audits := call("audit", "list", "--limit", "100")
	for _, action := range []string{"account.created", "account.updated", "account.disabled", "account.deleted", "token.created", "token.revoked"} {
		if !bytes.Contains(audits, []byte(`"action":"`+action+`"`)) {
			t.Fatalf("actual %s audit event missing: %s", action, audits)
		}
	}

	adminRaw := call("users", "get", adminID)
	var admin struct {
		Revision int64 `json:"revision"`
	}
	if err = json.Unmarshal(adminRaw, &admin); err != nil || admin.Revision < 3 {
		t.Fatalf("admin=%s err=%v", adminRaw, err)
	}
	const resetPassword = "unique-reset-password-42"
	var resetOut, resetErr bytes.Buffer
	resetCode := make(chan int, 1)
	go func() {
		resetCode <- runIdentity(context.Background(), socket, []string{"users", "password-reset", adminID, "--revision", fmt.Sprint(admin.Revision)}, &resetOut, &resetErr)
	}()
	awaitIdentityPromptCount(t, master, "New password:", 1, &transcript)
	_, _ = master.WriteString(resetPassword + "\n")
	awaitIdentityPromptCount(t, master, "Repeat new password:", 1, &transcript)
	_, _ = master.WriteString(resetPassword + "\n")
	if code := <-resetCode; code != 0 || resetErr.Len() != 0 || strings.Contains(transcript.String(), resetPassword) || strings.Contains(resetOut.String(), resetPassword) {
		t.Fatalf("reset code=%d stdout=%q stderr=%q tty=%q", code, resetOut.String(), resetErr.String(), transcript.String())
	}
	// The console's reset of a forgotten admin password changes admin, and the audit says so.
	adminPassword("unique-console-password-43")
	audits = call("audit", "list", "--limit", "100")
	var events struct {
		Items []struct{ Action, Target, Result string } `json:"items"`
	}
	changes := 0
	if err = json.Unmarshal(audits, &events); err != nil {
		t.Fatal(err)
	}
	for _, e := range events.Items {
		if e.Action == "password.changed" && e.Target == adminID && e.Result == "success" {
			changes++
		}
	}
	// One from password-reset, one from admin-password.
	if changes != 2 {
		t.Fatalf("admin's password.changed audit events: %d in %s", changes, audits)
	}
}

func TestIdentityCLIPasswordPromptsFailClosed(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("identity integration requires root")
	}
	master, _, cleanup := withBackupPTY(t)
	defer cleanup()
	var stdout, stderr, transcript bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runIdentity(context.Background(), "/does/not/exist", []string{"users", "password-reset", "12345678-1234-4234-8234-123456789abc", "--revision", "1"}, &stdout, &stderr)
	}()
	awaitIdentityPromptCount(t, master, "New password:", 1, &transcript)
	_, _ = master.WriteString("unique-reset-password-41\n")
	awaitIdentityPromptCount(t, master, "Repeat new password:", 1, &transcript)
	_, _ = master.WriteString("different-reset-password-42\n")
	if code := <-done; code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "matching passwords") || strings.Contains(transcript.String(), "unique-reset-password-41") {
		t.Fatalf("mismatch code=%d stdout=%q stderr=%q tty=%q", code, stdout.String(), stderr.String(), transcript.String())
	}
}
