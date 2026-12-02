package identity

import (
	"bytes"
	"encoding/json"
	"testing"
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
	restored, err := FromSyncDocuments(synced, 7)
	if err != nil {
		t.Fatal(err)
	}
	u, c, err := decodeRestoreDocuments(restored)
	if err != nil || u.IdentityRevision != 7 || c.IdentityRevision != 7 || len(c.Tokens) != 0 || len(c.Passwords) != 1 || !bytes.Equal(c.Passwords[0].Hash, bytes.Repeat([]byte{2}, 32)) || len(u.Accounts) != 1 {
		t.Fatalf("restored %+v %+v %v", u, c, err)
	}
	if _, err = FromSyncDocuments(RestoreDocuments{Users: []byte(`{"schemaVersion":1,"identityRevision":3,"accounts":[],"tombstones":[]}`)}, 7); err == nil {
		t.Fatal("read a revision from the repository")
	}
}
