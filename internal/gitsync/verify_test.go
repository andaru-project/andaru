package gitsync

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

// lsTree answers ls-tree -r -z -l with entries, each a path and its size.
func lsTree(entries map[string]int64) func(args ...string) (string, error) {
	return func(args ...string) (string, error) {
		if args[0] != "ls-tree" {
			return "", errors.New("unexpected git " + strings.Join(args, " "))
		}
		var out strings.Builder
		for p, size := range entries {
			fmt.Fprintf(&out, "100644 blob 0123456789012345678901234567890123456789 %d\t%s\x00", size, p)
		}
		return out.String(), nil
	}
}

// The documents together are held to DocumentsMax, each within DocumentMax.
func TestDocumentsTotalLimit(t *testing.T) {
	entries := map[string]int64{"shared/manifest.json": 2, "nodes/a/manifest.json": 2}
	for i := range DocumentsMax/DocumentMax + 1 {
		entries[fmt.Sprintf("shared/d%d.json", i)] = DocumentMax
	}
	if _, err := Documents(lsTree(entries), "c", "a"); err == nil || !isKey(err, verifyDocumentsTooLarge) {
		t.Fatalf("Documents over the total = %v, want %s", err, verifyDocumentsTooLarge)
	}
	delete(entries, "shared/d0.json")
	if paths, err := Documents(lsTree(entries), "c", "a"); err != nil || len(paths) != len(entries) {
		t.Fatalf("Documents within the total = %d paths, %v", len(paths), err)
	}
}

func isKey(err error, key msg.Key) bool {
	var m *msg.Error
	return errors.As(err, &m) && m.Key == key
}

// Too many signers are refused at the line past MaxSigners, none at line 1.
func TestParseSignersCount(t *testing.T) {
	if _, bad := ParseSigners(nil); bad != 1 {
		t.Errorf("no signers: line %d, want 1", bad)
	}
	if _, bad := ParseSigners(make([]string, MaxSigners+5)); bad != MaxSigners+1 {
		t.Errorf("%d signers: line %d, want %d", MaxSigners+5, bad, MaxSigners+1)
	}
}
