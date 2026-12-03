//go:build integration

package config

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// Pruning keeps the newest saved versions and the protected ones, and every kept version still loads, also one
// whose objects were last changed in a version it removed.
func TestPruneHistory(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, ownedDir(t))
	if _, err := s.Save(ctx, systemRootActor, networkInput(t)); err != nil {
		t.Fatal(err)
	}
	keep := func(n int) error {
		version := Version("0")
		if object, _, err := s.Get(ctx, "system", "system"); err == nil {
			version = object.Version
		}
		raw, _ := json.Marshal(map[string]any{"history": map[string]any{"keepSavedVersions": n}})
		change, err := ObjectChange("replace", "system", "system", &version, raw)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Save(ctx, systemRootActor, change)
		return err
	}
	if err := keep(9); err == nil {
		t.Fatal("a setting under 10 saved")
	}
	// Versions 2 to 21 change the setting; 0 is the empty store and 1 the network.
	for i := range 20 {
		if err := keep(11 - i%2); err != nil {
			t.Fatal(faultText(err))
		}
	}
	none := func(Version) bool { return false }
	if removed, _, err := s.PruneHistory(ctx, 0, func(v Version) bool { return v == "1" }, true); err != nil || removed != 11 {
		t.Fatalf("dry run with 1 protected: %d %v", removed, err)
	}
	if removed, _, err := s.PruneHistory(ctx, 15, none, true); err != nil || removed != 7 {
		t.Fatalf("dry run of 15: %d %v", removed, err)
	}
	removed, held, err := s.PruneHistory(ctx, 0, none, false)
	if err != nil || removed != 12 || len(held) != 10 || !held["21"] || !held["12"] || held["11"] {
		t.Fatalf("prune: %d %v %v", removed, held, err)
	}
	if again, _, err := s.PruneHistory(ctx, 0, none, false); err != nil || again != 0 {
		t.Fatalf("second prune: %d %v", again, err)
	}
	history, err := s.History(ctx, nil, 100)
	if err != nil || len(history.Items) != 10 || history.Items[9].ID != "12" || history.Items[9].ParentID != nil {
		t.Fatalf("history: %+v %v", history, err)
	}
	// The network's objects were last changed in version 1, which is gone; the kept versions still read them.
	for _, v := range []Version{"12", "21"} {
		if _, err := s.Version(ctx, v); err != nil {
			t.Fatalf("version %s: %v", v, faultText(err))
		}
	}
	if _, err := s.Snapshot(ctx); err != nil {
		t.Fatal(faultText(err))
	}
	var fault *Fault
	if _, err := s.Version(ctx, "1"); !errors.As(err, &fault) || fault.Code != "NOT_FOUND" {
		t.Fatalf("pruned version: %v", err)
	}
	var orphans int
	if err := s.configDB.QueryRowContext(ctx, "SELECT count(*) FROM documents WHERE sha256 NOT IN (SELECT config_sha256 FROM versions)").Scan(&orphans); err != nil || orphans != 0 {
		t.Fatalf("configuration documents no version names: %d %v", orphans, err)
	}
	named := map[string]bool{}
	rows, err := s.configDB.QueryContext(ctx, "SELECT secrets_sha256 FROM versions")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var sum []byte
		if err = rows.Scan(&sum); err != nil {
			t.Fatal(err)
		}
		named[string(sum)] = true
	}
	rows.Close()
	rows, err = s.secretDB.QueryContext(ctx, "SELECT sha256 FROM documents")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var sum []byte
		if err = rows.Scan(&sum); err != nil || !named[string(sum)] {
			t.Fatalf("a secrets document no version names: %v", err)
		}
	}
	rows.Close()
	// A save after the prune builds on the head as before.
	if err := keep(10); err != nil {
		t.Fatal(faultText(err))
	}
}
