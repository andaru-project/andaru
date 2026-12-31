//go:build integration

package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

// The LAN of a configuration that is no standby one is read from the store, also for a client that has left. This store
// has no such version, which only a read finds out.
func TestLastLANReadsTheStoreForAClientThatLeft(t *testing.T) {
	stateDir := filepath.Join(privateTestDir(t), "state")
	store, err := config.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	dir := generation.Dir(stateDir)
	if err = os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	id, err := generation.Create(dir, generation.Manifest{SavedVersion: "1"}, map[string][]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "pointers.json"), fmt.Appendf(nil, `{"confirmed":%d,"lastKnownGood":null,"pending":null,"live":%d}`, id, id), 0o600); err != nil {
		t.Fatal(err)
	}
	left, leave := context.WithCancel(t.Context())
	leave()
	err = recordLiveLANIn(left, filepath.Join(t.TempDir(), "kept"), stateDir, store, authz.Actor{Kind: authz.ActorAccount, ID: "acc_1"})
	if err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("the store was not read: %v", err)
	}
}
