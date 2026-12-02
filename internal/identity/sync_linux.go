package identity

import "encoding/json"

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

// FromSyncDocuments reads the repository's users documents, decrypted, back as a backup's, with revision, the
// receiving store's, for PrepareRestore. They hold no API tokens.
func FromSyncDocuments(docs RestoreDocuments, revision int64) (RestoreDocuments, error) {
	var out RestoreDocuments
	if docs.Users != nil {
		var users syncUsersDocument
		if err := decodeBackupJSON(docs.Users, &users); err != nil {
			return out, ErrInvalid
		}
		raw, err := json.Marshal(usersBackupDocument{users.SchemaVersion, revision, users.Accounts, users.Tombstones})
		if err != nil {
			return out, err
		}
		out.Users = raw
	}
	if docs.UserCredentials != nil {
		var credentials syncCredentialsDocument
		if err := decodeBackupJSON(docs.UserCredentials, &credentials); err != nil {
			return out, ErrInvalid
		}
		raw, err := json.Marshal(credentialsBackupDocument{credentials.SchemaVersion, revision, credentials.Passwords, []backupToken{}})
		if err != nil {
			return out, err
		}
		out.UserCredentials = raw
	}
	return out, nil
}
