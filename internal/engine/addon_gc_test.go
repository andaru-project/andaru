package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
)

type fakePins struct {
	retained []config.Version
	catalogs map[config.Version]*addon.Catalog
}

func (f *fakePins) CollectPins(_ context.Context, retained []config.Version) error {
	f.retained = retained
	return nil
}

func (f *fakePins) AddonCatalogAt(_ context.Context, v config.Version) (*addon.Catalog, error) {
	return f.catalogs[v], nil
}

// Staged images go once neither a retained version's manifest, the head's, nor the live catalog names them.
func TestAddonCollector(t *testing.T) {
	stateDir := t.TempDir()
	seedLiveGeneration(t, stateDir, 1, "4", "sample")
	pinned := testAPIAddonCatalog(t) // the sample add-on at testAPIAddonDigest
	const orphan = "ghcr.io/example/gone@sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	staged, _ := json.Marshal(addon.StagedState{Images: map[string]addon.StagedImage{
		testAPIAddonDigest: {Digest: testAPIAddonDigest},
		orphan:             {Digest: orphan},
	}})
	if err := os.WriteFile(filepath.Join(stateDir, addon.StagedStateFile), staged, 0o600); err != nil {
		t.Fatal(err)
	}
	pins := &fakePins{catalogs: map[config.Version]*addon.Catalog{"4": pinned, "": addon.EmptyCatalog()}}
	var unstaged []string
	other := testAPIAddonCatalogWith(t, nil)
	c := &addonCollector{stateDir: stateDir, pins: pins, live: addon.NewCatalogSource(addon.EmptyCatalog()),
		unstage: func(_ context.Context, image string) error { unstaged = append(unstaged, image); return nil }}
	// No catalog yet: pins are collected, images kept.
	if err := c.collect(t.Context()); err != nil || len(unstaged) != 0 || !slices.Equal(pins.retained, []config.Version{"4"}) {
		t.Fatalf("without a catalog: unstaged %v, retained %v, %v", unstaged, pins.retained, err)
	}
	c.live = addon.NewCatalogSource(other)
	pins.catalogs[""] = addon.EmptyCatalog()
	if err := c.collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pins.retained, []config.Version{"4"}) {
		t.Fatalf("retained versions %v", pins.retained)
	}
	if !slices.Equal(unstaged, []string{orphan}) {
		t.Fatalf("unstaged %v", unstaged)
	}
	// The live catalog keeps its own images staged, for an install or an update.
	unstaged = nil
	c.live = addon.NewCatalogSource(pinned)
	pins.catalogs["4"] = addon.EmptyCatalog()
	if err := c.collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(unstaged, []string{orphan}) {
		t.Fatalf("unstaged with a live entry %v", unstaged)
	}
}
