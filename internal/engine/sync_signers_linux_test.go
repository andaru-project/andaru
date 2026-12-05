package engine

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/gitsync"
)

// ownSigner is the fixture's own allowed_signers line under node.
func (f *syncFixture) ownSigner(node string) string {
	return "node:" + node + " " + f.sync.publicKey("signing")
}

func (f *syncFixture) signers(t *testing.T) []string {
	t.Helper()
	st, err := f.sync.load()
	if err != nil {
		t.Fatal(err)
	}
	return st.AllowedSigners
}

// Enabling adds the node's own signing key as node:<name>, once, and keeps the others; disabling keeps the list.
func TestSyncEnableAddsTheOwnKey(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	if got := f.signers(t); !slices.Equal(got, []string{f.ownSigner("a")}) {
		t.Fatalf("signers after enable = %q", got)
	}
	_, other := testSigningKey(t)
	if _, _, err := f.sync.setSigners(t.Context(), []string{"admin:ops " + other, f.ownSigner("a")}); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if got := f.signers(t); !slices.Equal(got, []string{"admin:ops " + other, f.ownSigner("a")}) {
		t.Fatalf("signers after disable and enable = %q", got)
	}
}

// A rename replaces the own key's principal, so one key never carries two; a URL change keeps the list.
func TestSyncRenameReplacesTheOwnPrincipal(t *testing.T) {
	f := newSyncFixture(t)
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	_, other := testSigningKey(t)
	if _, _, err := f.sync.setSigners(t.Context(), []string{"node:b " + other, f.ownSigner("a")}); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.configure(t.Context(), "git@example.com:other.git", syncTestHostKey, "c"); err != nil {
		t.Fatal(err)
	}
	if got := f.signers(t); !slices.Equal(got, []string{"node:b " + other, f.ownSigner("c")}) {
		t.Fatalf("signers after the rename = %q", got)
	}
	// The own key under another principal takes the node's, kept once (a stage 1 list may repeat a key).
	for _, list := range [][]string{{"admin:x " + f.sync.publicKey("signing")}, {"admin:x " + f.sync.publicKey("signing"), f.ownSigner("c")}} {
		if _, _, err := f.sync.setSigners(t.Context(), list); err != nil {
			t.Fatal(err)
		}
		if got := f.signers(t); !slices.Equal(got, []string{f.ownSigner("c")}) {
			t.Fatalf("signers %q saved as %q", list, got)
		}
	}
}

// PUT /api/v1/sync/signers takes the password and backups.exportSecrets, refuses a malformed line by its number and
// the removal of the own key while sync is enabled, and audits each signer added and removed.
func TestSyncSignersAPI(t *testing.T) {
	f := newSyncFixture(t)
	audits, err := audit.Open(t.Context(), f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	api := f.api(audits)
	f.enable(t)
	all := []authz.Capability{authz.BackupsCreate, authz.BackupsExportSecrets}
	_, other := testSigningKey(t)
	body := func(password string, lines ...string) string {
		raw, _ := json.Marshal(map[string]any{"password": password, "allowedSigners": lines})
		return string(raw)
	}
	const password = "unique-admin-password-41"
	put := func(body string, caps ...authz.Capability) (int, string) {
		w := f.call(api, http.MethodPut, "/api/v1/sync/signers", body, caps...)
		return w.Code, w.Body.String()
	}
	keep := []string{f.ownSigner("a"), "admin:ops " + other}
	for _, c := range []struct {
		name string
		body string
		caps []authz.Capability
		code int
		key  string
	}{
		{"no capability", body(password, keep...), []authz.Capability{authz.BackupsCreate}, http.StatusForbidden, string(backupSecretExportForbidden)},
		{"no password", body("", keep...), all, http.StatusForbidden, string(backupSecretExportForbidden)},
		{"wrong password", body("wrong-password", keep...), all, http.StatusForbidden, string(backupSecretExportForbidden)},
		{"malformed line", body(password, f.ownSigner("a"), "admin:ops not-a-key"), all, http.StatusBadRequest, string(syncSignersInvalid)},
		{"own key removed", body(password, "admin:ops "+other), all, http.StatusConflict, string(syncOwnSignerRequired)},
	} {
		if code, out := put(c.body, c.caps...); code != c.code || !strings.Contains(out, `"key":"`+c.key+`"`) {
			t.Fatalf("%s: %d %s", c.name, code, out)
		}
	}
	if _, out := put(body(password, f.ownSigner("a"), "admin:ops not-a-key"), all...); !strings.Contains(out, `"line":2`) {
		t.Fatalf("malformed line not named: %s", out)
	}
	if got := f.signers(t); !slices.Equal(got, []string{f.ownSigner("a")}) {
		t.Fatalf("a refused change changed the list: %q", got)
	}
	code, out := put(body(password, keep...), all...)
	if code != http.StatusOK {
		t.Fatalf("replace: %d %s", code, out)
	}
	var status syncStatus
	if err = json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(other))
	if len(status.AllowedSigners) != 2 || status.AllowedSigners[1] != (syncSigner{Principal: "admin:ops", Key: other, Fingerprint: ssh.FingerprintSHA256(pub)}) {
		t.Fatalf("status signers = %+v", status.AllowedSigners)
	}
	if code, out = put(body(password, f.ownSigner("a"))); code != http.StatusOK {
		t.Fatalf("root's replace without a password: %d %s", code, out)
	}
	events, err := audits.ListEvents(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		if e.Action == audit.ActionSyncSettingsChanged && e.Result != audit.ResultPending {
			got = append(got, e.Target+" "+string(e.Result))
		}
	}
	added := "+admin:ops " + ssh.FingerprintSHA256(pub)
	removed := "-admin:ops " + ssh.FingerprintSHA256(pub)
	want := []string{" failure", " failure", " success", added + " success", " success", removed + " success"}
	if !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
}

// Enabling refuses a list the own key would take past gitsync.MaxSigners, and a change drops the last fetch, verified
// with the list it replaced.
func TestSyncSignersRefusals(t *testing.T) {
	f := newSyncFixture(t)
	if err := f.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	var full []string
	for range gitsync.MaxSigners {
		_, key := testSigningKey(t)
		full = append(full, "admin:x "+key)
	}
	if _, _, err := f.sync.setSigners(t.Context(), full); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sync.exportIdentity(t.Context(), syncTestPassphrase); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.setEnabled(t.Context(), true); err != errSyncSignersFull {
		t.Fatalf("enable with %d signers: %v", len(full), err)
	}
	if got := f.signers(t); len(got) != gitsync.MaxSigners {
		t.Fatalf("a refused enable changed the list: %d signers", len(got))
	}
	f.sync.mu.Lock()
	f.sync.fetch = &syncFetchState{FetchResult: gitsync.FetchResult{ID: "f", Head: "0123456789abcdef0123456789abcdef01234567"}}
	f.sync.mu.Unlock()
	if _, _, err := f.sync.setSigners(t.Context(), full[:1]); err != nil {
		t.Fatal(err)
	}
	if f.sync.fetched() != "" {
		t.Fatal("a change of the signers kept the fetch verified with the old list")
	}
}
