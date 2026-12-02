package identity

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
)

func TestSyncDocumentsLeaveOutRevisionAndTokens(t *testing.T) {
	account := "8f1c2a4e-6b3d-4c5e-9f7a-1b2c3d4e5f60"
	users, _ := json.Marshal(usersBackupDocument{SchemaVersion: 1, IdentityRevision: 41, Accounts: []backupAccount{{ID: account, Login: "admin", DisplayName: "Admin", Kind: "human", Enabled: true, RoleIDs: []string{}, CreatedAt: 1, UpdatedAt: 2}}, Tombstones: []backupTombstone{}})
	credentials, _ := json.Marshal(credentialsBackupDocument{SchemaVersion: 1, IdentityRevision: 41,
		Passwords: []backupPassword{{AccountID: account, Salt: bytes.Repeat([]byte{1}, 16), Hash: bytes.Repeat([]byte{2}, 32), AlgorithmVersion: argonVersion, MemoryKiB: 65536, TimeCost: 3, Parallelism: 1, UpdatedAt: 2}},
		Tokens:    []backupToken{{Selector: bytes.Repeat([]byte{3}, tokenSelectorBytes), AccountID: account, SecretHash: bytes.Repeat([]byte{4}, 32), Name: "ci"}}})
	synced, err := SyncDocuments(BackupDocuments{IdentityRevision: 41, Users: users, UserCredentials: credentials})
	if err != nil {
		t.Fatal(err)
	}
	for _, lone := range []BackupDocuments{{Users: users}, {UserCredentials: credentials}} {
		if _, err = SyncDocuments(lone); err == nil {
			t.Fatal("users and credentials synced apart")
		}
	}
	for _, doc := range [][]byte{synced.Users, synced.UserCredentials} {
		if bytes.Contains(doc, []byte("identityRevision")) || bytes.Contains(doc, []byte("tokens")) {
			t.Fatalf("synced %s", doc)
		}
	}
	var hashes struct{ Passwords []struct{ Hash string } }
	if err = json.Unmarshal(synced.UserCredentials, &hashes); err != nil || len(hashes.Passwords) != 1 || hashes.Passwords[0].Hash == "" {
		t.Fatalf("no hash to encrypt: %s", synced.UserCredentials)
	}
	// The receiving store holds the account and another, at revision 7, with tokens: one each, and one of the
	// account's revoked on a password change.
	gone := "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	token := func(id string, selector byte, revoke bool) backupToken {
		return backupToken{Selector: bytes.Repeat([]byte{selector}, tokenSelectorBytes), AccountID: id, SecretHash: bytes.Repeat([]byte{4}, 32), Name: "ci", Scopes: []authz.Capability{}, RevokeOnPasswordChange: revoke}
	}
	currentUsers, _ := json.Marshal(usersBackupDocument{SchemaVersion: 1, IdentityRevision: 7, Accounts: []backupAccount{
		{ID: gone, Login: "old", DisplayName: "Old", Kind: "human", Enabled: true, RoleIDs: []string{}, CreatedAt: 1, UpdatedAt: 1},
		{ID: account, Login: "admin", DisplayName: "Admin", Kind: "human", Enabled: true, RoleIDs: []string{}, CreatedAt: 1, UpdatedAt: 1}}, Tombstones: []backupTombstone{}})
	current := func(hash byte) BackupDocuments {
		raw, _ := json.Marshal(credentialsBackupDocument{SchemaVersion: 1, IdentityRevision: 7,
			Passwords: []backupPassword{{AccountID: account, Salt: bytes.Repeat([]byte{1}, 16), Hash: bytes.Repeat([]byte{hash}, 32), AlgorithmVersion: argonVersion, MemoryKiB: 65536, TimeCost: 3, Parallelism: 1, UpdatedAt: 2}},
			Tokens:    []backupToken{token(gone, 3, false), token(account, 3, false), token(account, 5, true)}})
		return BackupDocuments{IdentityRevision: 7, Users: currentUsers, UserCredentials: raw}
	}
	selectors := func(docs RestoreDocuments, hash byte) []byte {
		t.Helper()
		restored, err := FromSyncDocuments(docs, current(hash))
		if err != nil {
			t.Fatal(err)
		}
		u, c, err := decodeRestoreDocuments(restored)
		if err != nil || u.IdentityRevision != 7 || c.IdentityRevision != 7 || len(u.Accounts) != 1 {
			t.Fatalf("restored %+v %+v %v", u, c, err)
		}
		var out []byte
		for _, tk := range c.Tokens {
			if tk.AccountID != account {
				t.Fatalf("kept the token of an account the import removes: %+v", tk)
			}
			out = append(out, tk.Selector[0])
		}
		return out
	}
	// The account's tokens stay while its password does; one revoked on a password change goes when the import
	// changes the password or has none.
	if got := selectors(synced, 2); !bytes.Equal(got, []byte{3, 5}) {
		t.Errorf("same password: tokens %v", got)
	}
	if got := selectors(synced, 9); !bytes.Equal(got, []byte{3}) {
		t.Errorf("changed password: tokens %v", got)
	}
	// Indentation does not count against the backup limit.
	var indented bytes.Buffer
	if err = json.Indent(&indented, synced.Users, "", strings.Repeat(" ", maxBackupDocumentSize/8)); err != nil || indented.Len() <= maxBackupDocumentSize {
		t.Fatalf("indent %d %v", indented.Len(), err)
	}
	if got := selectors(RestoreDocuments{Users: indented.Bytes(), UserCredentials: synced.UserCredentials}, 2); !bytes.Equal(got, []byte{3, 5}) {
		t.Errorf("indented: tokens %v", got)
	}
	none := RestoreDocuments{Users: synced.Users, UserCredentials: []byte(`{"schemaVersion":1,"passwords":[]}`)}
	if got := selectors(none, 2); !bytes.Equal(got, []byte{3}) {
		t.Errorf("no password: tokens %v", got)
	}
	// The documents come as a pair, in their own form: no revision, no tokens.
	for name, docs := range map[string]RestoreDocuments{
		"users alone":          {Users: synced.Users},
		"credentials alone":    {UserCredentials: synced.UserCredentials},
		"users revision":       {Users: []byte(`{"schemaVersion":1,"identityRevision":3,"accounts":[],"tombstones":[]}`), UserCredentials: synced.UserCredentials},
		"credentials revision": {Users: synced.Users, UserCredentials: []byte(`{"schemaVersion":1,"identityRevision":3,"passwords":[]}`)},
		"credentials tokens":   {Users: synced.Users, UserCredentials: []byte(`{"schemaVersion":1,"passwords":[],"tokens":[]}`)},
	} {
		if _, err = FromSyncDocuments(docs, current(2)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}
