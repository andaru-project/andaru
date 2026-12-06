package engine

import (
	"bytes"
	"testing"
)

// A request's fingerprint never holds its secrets (#511): it is the body without them, its keys sorted.
func TestWithoutFieldsDropsSecrets(t *testing.T) {
	got := withoutFields([]byte(`{"passphrase":"correct horse","includeSecrets":true,"password":"amber-falcon"}`), "passphrase", "password")
	if string(got) != `{"includeSecrets":true}` {
		t.Fatalf("fingerprint body = %s", got)
	}
	for _, raw := range []string{"", "null", `"password"`, `{"password":`} {
		if got := withoutFields([]byte(raw), "password"); got != nil {
			t.Fatalf("withoutFields(%q) = %s, want nil: a body it cannot read is not hashed", raw, got)
		}
	}
}

// A restore's fingerprint is the same whatever passphrase and passwords it gives (#511).
func TestRestoreFingerprintLeavesOutSecrets(t *testing.T) {
	revision := int64(3)
	archive := []byte("archive")
	bare := restoreOptions{Stores: []string{"users"}, OperationID: "restore-1", ExpectedIdentityRevision: &revision,
		RootAdministrator: &rootAdministratorOptions{Login: "admin"}}
	secret := bare
	secret.Passphrase, secret.Password = "correct horse battery staple", "amber-falcon-river-2026"
	secret.RootAdministrator = &rootAdministratorOptions{Login: "admin", Password: "violet-lemur-console-2026"}
	if !bytes.Equal(restoreFingerprint(archive, secret), restoreFingerprint(archive, bare)) {
		t.Fatal("the restore fingerprint depends on a passphrase or password")
	}
	if secret.RootAdministrator.Password == "" {
		t.Fatal("the fingerprint cleared the root administrator's password the restore needs")
	}
	other := bare
	other.Stores = []string{"configuration"}
	if bytes.Equal(restoreFingerprint(archive, other), restoreFingerprint(archive, bare)) {
		t.Fatal("the restore fingerprint lost the request's other options")
	}
	other = bare
	other.RootAdministrator = &rootAdministratorOptions{Login: "recovery"}
	if bytes.Equal(restoreFingerprint(archive, other), restoreFingerprint(archive, bare)) {
		t.Fatal("the restore fingerprint lost the root administrator's login")
	}
}
