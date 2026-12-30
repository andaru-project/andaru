package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/jsonprofile"
)

// A journal reads back with the deepest document its store holds: one that did not would keep the engine from starting.
func TestRestoreJournalHoldsTheDeepestDocument(t *testing.T) {
	deepest := json.RawMessage(strings.Repeat("[", 32) + "0" + strings.Repeat("]", 32))
	if !jsonprofile.Valid(deepest, false) {
		t.Fatal("no store holds this document")
	}
	c := newRestoreCoordinator(nil, nil, nil, t.TempDir())
	journal := restoreJournal{restoreJournalRecord: restoreJournalRecord{SchemaVersion: 1, OperationID: "op-deep", RequestHash: "hash", State: "prepared",
		Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Target: strings.Repeat("a", 32)},
		Configuration: config.RestoreDocuments{Configuration: deepest}}
	if err := c.writeJournal(journal); err != nil {
		t.Fatal(err)
	}
	if _, found, err := c.readJournal("op-deep"); err != nil || !found {
		t.Fatalf("found %v: %v", found, err)
	}
}
