package identity

import (
	"bytes"
	"encoding/json"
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
	for _, doc := range [][]byte{synced.Users, synced.UserCredentials} {
		if bytes.Contains(doc, []byte("identityRevision")) || bytes.Contains(doc, []byte("tokens")) {
			t.Fatalf("synced %s", doc)
		}
	}
	var hashes struct{ Passwords []struct{ Hash string } }
	if err = json.Unmarshal(synced.UserCredentials, &hashes); err != nil || len(hashes.Passwords) != 1 || hashes.Passwords[0].Hash == "" {
		t.Fatalf("no hash to encrypt: %s", synced.UserCredentials)
	}
	// The receiving store holds the account and another, each with a token, at revision 7.
	gone := "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	// The times are set: decodeBackupJSON refuses the null an unset time is exported as.
	at := int64(5)
	token := func(id string) backupToken {
		return backupToken{Selector: bytes.Repeat([]byte{3}, tokenSelectorBytes), AccountID: id, SecretHash: bytes.Repeat([]byte{4}, 32), Name: "ci", Scopes: []authz.Capability{}, ExpiresAt: &at, RevokedAt: &at, LastUsedAt: &at}
	}
	currentUsers, _ := json.Marshal(usersBackupDocument{SchemaVersion: 1, IdentityRevision: 7, Accounts: []backupAccount{
		{ID: gone, Login: "old", DisplayName: "Old", Kind: "human", Enabled: true, RoleIDs: []string{}, CreatedAt: 1, UpdatedAt: 1},
		{ID: account, Login: "admin", DisplayName: "Admin", Kind: "human", Enabled: true, RoleIDs: []string{}, CreatedAt: 1, UpdatedAt: 1}}, Tombstones: []backupTombstone{}})
	currentCredentials, _ := json.Marshal(credentialsBackupDocument{SchemaVersion: 1, IdentityRevision: 7, Passwords: []backupPassword{}, Tokens: []backupToken{token(gone), token(account)}})
	current := BackupDocuments{IdentityRevision: 7, Users: currentUsers, UserCredentials: currentCredentials}
	restored, err := FromSyncDocuments(synced, current)
	if err != nil {
		t.Fatal(err)
	}
	u, c, err := decodeRestoreDocuments(restored)
	if err != nil || u.IdentityRevision != 7 || c.IdentityRevision != 7 || len(c.Passwords) != 1 || !bytes.Equal(c.Passwords[0].Hash, bytes.Repeat([]byte{2}, 32)) || len(u.Accounts) != 1 {
		t.Fatalf("restored %+v %+v %v", u, c, err)
	}
	// The store's tokens stay, but those of an account the import removes.
	if len(c.Tokens) != 1 || c.Tokens[0].AccountID != account {
		t.Fatalf("tokens %+v", c.Tokens)
	}
	if _, err = FromSyncDocuments(RestoreDocuments{Users: []byte(`{"schemaVersion":1,"identityRevision":3,"accounts":[],"tombstones":[]}`)}, current); err == nil {
		t.Fatal("read a revision from the repository")
	}
}
