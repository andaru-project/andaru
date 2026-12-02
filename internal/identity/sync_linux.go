package identity

import (
	"bytes"
	"encoding/json"
	"slices"
)

// syncUsersDocument is users.json in the settings repository: the backup's document without its identity revision,
// which a restore reassigns.
type syncUsersDocument struct {
	SchemaVersion int               `json:"schemaVersion"`
	Accounts      []backupAccount   `json:"accounts"`
	Tombstones    []backupTombstone `json:"tombstones"`
}

// syncCredentialsDocument is user-credentials.json in the settings repository: passwords only, since API tokens
// stay on the node that issued them. Each password's hash is a secret value, which config.EncryptSecrets encrypts.
type syncCredentialsDocument struct {
	SchemaVersion int              `json:"schemaVersion"`
	Passwords     []backupPassword `json:"passwords"`
}

// SyncDocuments are a backup's users documents in the settings repository's form, without the identity revision and
// API tokens.
func SyncDocuments(docs BackupDocuments) (RestoreDocuments, error) {
	var out RestoreDocuments
	// The repository holds users with their passwords or neither: one without the other cannot be read back.
	if (docs.Users == nil) != (docs.UserCredentials == nil) {
		return out, ErrInvalid
	}
	if docs.Users != nil {
		var users usersBackupDocument
		if err := json.Unmarshal(docs.Users, &users); err != nil {
			return out, err
		}
		raw, err := json.Marshal(syncUsersDocument{users.SchemaVersion, users.Accounts, users.Tombstones})
		if err != nil {
			return out, err
		}
		out.Users = raw
	}
	if docs.UserCredentials != nil {
		var credentials credentialsBackupDocument
		if err := json.Unmarshal(docs.UserCredentials, &credentials); err != nil {
			return out, err
		}
		raw, err := json.Marshal(syncCredentialsDocument{credentials.SchemaVersion, credentials.Passwords})
		if err != nil {
			return out, err
		}
		out.UserCredentials = raw
	}
	return out, nil
}

// FromSyncDocuments reads the repository's users documents, decrypted, back as a backup's for PrepareRestore, with
// current, the receiving store's export with credentials. The two documents come as a pair. They take current's
// identity revision, and its API tokens whose account the import keeps, since a restore deletes every token its
// documents leave out; a token revoked on a password change goes when the import changes or drops that password.
func FromSyncDocuments(docs RestoreDocuments, current BackupDocuments) (RestoreDocuments, error) {
	var users syncUsersDocument
	var credentials syncCredentialsDocument
	// The repository indents its documents; the backup limit holds for them compact.
	for _, doc := range []*json.RawMessage{&docs.Users, &docs.UserCredentials} {
		var compact bytes.Buffer
		if *doc != nil && json.Compact(&compact, *doc) == nil {
			*doc = compact.Bytes()
		}
	}
	if docs.Users == nil || docs.UserCredentials == nil || decodeBackupJSON(docs.Users, &users) != nil || decodeBackupJSON(docs.UserCredentials, &credentials) != nil {
		return RestoreDocuments{}, ErrInvalid
	}
	var own credentialsBackupDocument
	if err := json.Unmarshal(current.UserCredentials, &own); err != nil {
		return RestoreDocuments{}, err
	}
	tokens := []backupToken{}
	for _, token := range own.Tokens {
		if !slices.ContainsFunc(users.Accounts, func(a backupAccount) bool { return a.ID == token.AccountID }) {
			continue
		}
		if token.RevokeOnPasswordChange && !bytes.Equal(passwordHash(credentials.Passwords, token.AccountID), passwordHash(own.Passwords, token.AccountID)) {
			continue
		}
		tokens = append(tokens, token)
	}
	var out RestoreDocuments
	var err error
	if out.Users, err = json.Marshal(usersBackupDocument{users.SchemaVersion, current.IdentityRevision, users.Accounts, users.Tombstones}); err != nil {
		return RestoreDocuments{}, err
	}
	if out.UserCredentials, err = json.Marshal(credentialsBackupDocument{credentials.SchemaVersion, current.IdentityRevision, credentials.Passwords, tokens}); err != nil {
		return RestoreDocuments{}, err
	}
	return out, nil
}

// passwordHash is account's password hash in passwords; nil when it has none, which no hash equals.
func passwordHash(passwords []backupPassword, account string) []byte {
	i := slices.IndexFunc(passwords, func(p backupPassword) bool { return p.AccountID == account })
	if i < 0 {
		return nil
	}
	return passwords[i].Hash
}
