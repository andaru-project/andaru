//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

// fakeHistory holds versions 0 to 10 and keeps the newest three, or keep, besides the protected ones.
type fakeHistory struct {
	protected []config.Version
	calls     int
}

func (f *fakeHistory) PruneHistory(_ context.Context, keep int, protect func(int64) bool, _ bool) (int, map[config.Version]bool, error) {
	f.calls++
	if keep == 0 {
		keep = 3
	}
	f.protected = nil
	held := map[config.Version]bool{}
	for n := 10; n >= 0; n-- {
		v := config.Version(strconv.Itoa(n))
		if protect(int64(n)) {
			f.protected = append(f.protected, v)
		}
		if 10-n < keep || protect(int64(n)) {
			held[v] = true
		}
	}
	return 11 - len(held), held, nil
}

func TestHistoryPruner(t *testing.T) {
	root, err := os.MkdirTemp("/var/tmp", "andaru-retention-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err = os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := generation.Dir(root)
	var ids []int
	// Generation 7, the newest, is of a version the history no longer keeps.
	for _, v := range []string{"2", "3", "4", "5", "6", "7", "1"} {
		id, err := generation.Create(dir, generation.Manifest{SavedVersion: v, CreatedAt: time.Now().UTC(), ConfirmTimeoutSeconds: 120}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	point := func(p generation.Pointers) {
		raw, _ := json.Marshal(p)
		if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := &fakeHistory{}
	p := &historyPruner{store: store, dir: dir}
	ctx := context.Background()

	// Nothing applied: every version is unapplied, and nothing goes.
	if removed, err := p.prune(ctx, 0, false); err != nil || removed != 0 || store.calls != 0 {
		t.Fatalf("before the first apply: %d %v %d", removed, err, store.calls)
	}
	// An apply pending: nothing goes, but a count is given.
	point(generation.Pointers{LastKnownGood: &ids[0], Confirmed: &ids[3], Live: &ids[3], Pending: &ids[4]})
	if _, err := p.prune(ctx, 0, false); err != nil || store.calls != 0 {
		t.Fatalf("while pending: %v %d", err, store.calls)
	}
	if removed, err := p.prune(ctx, 3, true); err != nil || store.calls != 1 || removed != 4 {
		t.Fatalf("count while pending: %d %v %d", removed, err, store.calls)
	}

	point(generation.Pointers{LastKnownGood: &ids[0], Confirmed: &ids[3], Live: &ids[3]})
	removed, err := p.prune(ctx, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	// Last-known-good's version 2, the live one's 5, and every version saved after it.
	if want := []config.Version{"10", "9", "8", "7", "6", "5", "2"}; !slices.Equal(store.protected, want) || removed != 4 {
		t.Fatalf("protected %v, removed %d", store.protected, removed)
	}
	_, generations, err := generation.List(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []int
	for _, g := range generations {
		left = append(left, g.ID)
	}
	// Those of versions 3 and 4 go; the newest stays though its version is gone.
	if want := []int{ids[6], ids[5], ids[4], ids[3], ids[0]}; !slices.Equal(left, want) {
		t.Fatalf("generations left %v, want %v", left, want)
	}

	// Saving 10 adds a version, which takes one of the ten places: versions 1 and 0 go, not 0 alone.
	w := httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, retentionPath+"?keepSavedVersions=10", nil))
	if w.Code != http.StatusOK || w.Body.String() != "{\"removes\":2}\n" {
		t.Fatalf("count of 10: %d %q", w.Code, w.Body)
	}
	for query, status := range map[string]int{"keepSavedVersions=20": http.StatusOK, "keepSavedVersions=9": http.StatusBadRequest, "keepSavedVersions=x": http.StatusBadRequest, "keepSavedVersions=20&x=1": http.StatusBadRequest} {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, retentionPath+"?"+query, nil))
		if w.Code != status {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body)
		}
	}
}
