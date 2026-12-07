package identity

import "testing"

// A restore's preview counts the deleted accounts whose record it adds or dates earlier, not those it keeps.
func TestRestorePreviewCountsTombstones(t *testing.T) {
	const a, b, c = "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633a", "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b", "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633c"
	before := usersBackupDocument{Tombstones: []backupTombstone{{AccountID: a, DeletedAt: 5}, {AccountID: b, DeletedAt: 5}}}
	after := usersBackupDocument{Tombstones: []backupTombstone{{AccountID: a, DeletedAt: 5}, {AccountID: b, DeletedAt: 3}, {AccountID: c, DeletedAt: 7}}}
	if got := identityRestorePreview(1, before, credentialsBackupDocument{}, after, credentialsBackupDocument{}).Tombstones; got != 2 {
		t.Errorf("tombstones %d, want 2", got)
	}
	if got := identityRestorePreview(1, before, credentialsBackupDocument{}, before, credentialsBackupDocument{}).Tombstones; got != 0 {
		t.Errorf("unchanged tombstones counted %d", got)
	}
}
