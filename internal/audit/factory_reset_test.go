package audit

import (
	"context"
	"errors"
	"testing"
)

func TestFactoryResetEvent(t *testing.T) {
	s, _ := openTestStore(t)
	ctx := context.Background()
	for _, reason := range []string{ReasonFactoryResetBackupWritten, ReasonFactoryResetBackupSkipped} {
		event := testEvent(ActionFactoryResetStarted, CategoryProtected, ResultSuccess)
		event.Metadata = map[string]string{MetadataReasonCode: reason}
		if _, err := s.Append(ctx, event); err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
	}
	event := testEvent(ActionFactoryResetStarted, CategoryProtected, ResultSuccess)
	event.Metadata = map[string]string{MetadataReasonCode: "factory_reset_backup_/root/backup.tar"}
	if _, err := s.Append(ctx, event); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an unknown reason was recorded: %v", err)
	}
}
