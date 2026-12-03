package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

const fixtureImage = "ghcr.io/tailscale/tailscale@sha256:72c1e19e0aedca96b8533bbb0b4368564410ff20b17e53b804eb6c1f04a31be4"

// imageN is a distinct image digest per n.
func imageN(n int) string {
	return "ghcr.io/example/app@sha256:" + strings.Repeat(string(rune('a'+n)), 64)
}

// catalogWithImage is the Tailscale fixture with its image replaced.
func catalogWithImage(t *testing.T, image string) *addon.Catalog {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(addonFixtureDir(t), "tailscale", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "tailscale"), os.DirFS(filepath.Join(addonFixtureDir(t), "tailscale"))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tailscale", "manifest.json"), []byte(strings.Replace(string(raw), fixtureImage, image, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

// pinImage pins a manifest of image into stateDir and returns its digest.
func pinImage(t *testing.T, stateDir, image string) string {
	t.Helper()
	m, _ := catalogWithImage(t, image).BySlug("tailscale")
	digest, err := addon.PinManifest(stateDir, m)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// fakePins answers the pins of the head ("") and of the versions asked for.
type fakePins struct {
	byVersion map[config.Version]string
	broken    string // a digest named by every answer, whose pin does not load
	asked     []config.Version
}

func (f *fakePins) AddonPinsAt(_ context.Context, versions []config.Version) (map[string]bool, error) {
	f.asked = versions
	out := map[string]bool{}
	if f.broken != "" {
		out[f.broken] = true
	}
	for _, v := range append([]config.Version{""}, versions...) {
		if d, ok := f.byVersion[v]; ok {
			out[d] = true
		}
	}
	return out, nil
}

// seedGenerations creates one generation per saved version and points confirmed and live at the last, last known
// good at the first and pending at the second.
func seedGenerations(t *testing.T, stateDir string, versions ...string) {
	t.Helper()
	dir := generation.Dir(stateDir)
	var ids []int
	for _, v := range versions {
		id, err := generation.Create(dir, generation.Manifest{SavedVersion: v, CreatedAt: time.Now().UTC(), ConfirmTimeoutSeconds: 120}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	last := ids[len(ids)-1]
	raw, _ := json.Marshal(generation.Pointers{LastKnownGood: &ids[0], Pending: &ids[1], Confirmed: &last, Live: &last})
	if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Staged images go once neither the live catalog nor a manifest pinned by the head or a retained generation's
// version names them.
func TestAddonCollector(t *testing.T) {
	stateDir := t.TempDir()
	pins := &fakePins{byVersion: map[config.Version]string{
		"":  pinImage(t, stateDir, imageN(0)), // the head
		"2": pinImage(t, stateDir, imageN(1)), // last known good
		"3": pinImage(t, stateDir, imageN(2)), // pending
		"4": pinImage(t, stateDir, imageN(3)), // live
		"9": pinImage(t, stateDir, imageN(4)), // no retained generation
	}}
	images := map[string]addon.StagedImage{}
	for n := range 7 {
		images[addon.StagedKey("tailscale", "root", imageN(n))] = addon.StagedImage{Digest: imageN(n), Slug: "tailscale"}
	}
	staged, _ := json.Marshal(addon.StagedState{Images: images})
	if err := os.WriteFile(filepath.Join(stateDir, addon.StagedStateFile), staged, 0o600); err != nil {
		t.Fatal(err)
	}
	// A pin that does not load is skipped, not fatal.
	pins.broken = strings.Repeat("f", 64)
	seedGenerations(t, stateDir, "2", "3", "4")
	var unstaged []string
	applies := &sync.Mutex{}
	c := &addonCollector{stateDir: stateDir, pins: pins, applies: applies,
		live: addon.NewCatalogSource(addon.EmptyCatalog()),
		unstage: func(_ context.Context, _, _, image string) error {
			// Each image goes under the applies' lock, taken for it alone.
			if applies.TryLock() {
				applies.Unlock()
				t.Error("unstage ran without the applies' lock")
			}
			unstaged = append(unstaged, image)
			return nil
		}}

	// No catalog yet: every image stays.
	if err := c.collect(t.Context()); err != nil || len(unstaged) != 0 {
		t.Fatalf("without a catalog: unstaged %v, %v", unstaged, err)
	}
	c.live = addon.NewCatalogSource(catalogWithImage(t, imageN(5)))
	if err := c.collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	slices.Sort(pins.asked)
	if !slices.Equal(pins.asked, []config.Version{"2", "3", "4"}) {
		t.Fatalf("retained versions %v", pins.asked)
	}
	slices.Sort(unstaged)
	if want := []string{imageN(4), imageN(6)}; !slices.Equal(unstaged, want) {
		t.Fatalf("unstaged %v, want %v", unstaged, want)
	}
}

// The event bus and certificate syncs read the manifests of the version the live generation was applied from,
// not the saved head's.
func TestSyncsUseTheLiveGenerationsVersion(t *testing.T) {
	stateDir := t.TempDir()
	seedLiveGeneration(t, stateDir, 1, "7", "sample")
	var asked []config.Version
	catalog := func(_ context.Context, v config.Version) (*addon.Catalog, error) {
		asked = append(asked, v)
		return testAPIAddonCatalog(t), nil
	}
	bus := newAddonBusSync(t.TempDir(), stateDir, t.TempDir(), catalog, nil,
		func(context.Context, config.Version) ([]config.AddonBusGrant, error) {
			return []config.AddonBusGrant{{ID: "org.andaru.sample", Enabled: true}}, nil
		}, func(context.Context, string) error { return nil })
	live := 1
	if _, _, _, err := bus.desiredGrants(t.Context(), generation.Dir(stateDir), &live); err != nil {
		t.Fatal(err)
	}
	certs := newCertSync(stateDir, t.TempDir(), catalog,
		func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
			return nil, nil, nil
		}, func(context.Context, string) error { return nil })
	if _, _, err := certs.payload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, []config.Version{"7", "7"}) {
		t.Fatalf("catalog read at %v", asked)
	}
}

// A pin that cannot be read, rather than one that is invalid, stops the run: its image may be needed. Once it loads
// again it is no longer counted as unloadable.
func TestAddonCollectorUnreadablePin(t *testing.T) {
	stateDir := t.TempDir()
	seedGenerations(t, stateDir, "2", "3", "4")
	unreadable := strings.Repeat("e", 64)
	if err := os.MkdirAll(addon.PinDir(stateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	// A file where the pin's directory belongs: the stat succeeds, reading it fails.
	if err := os.WriteFile(filepath.Join(addon.PinDir(stateDir), unreadable), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	staged, _ := json.Marshal(addon.StagedState{Images: map[string]addon.StagedImage{addon.StagedKey("tailscale", "root", imageN(4)): {Digest: imageN(4), Slug: "tailscale"}}})
	if err := os.WriteFile(filepath.Join(stateDir, addon.StagedStateFile), staged, 0o600); err != nil {
		t.Fatal(err)
	}
	var unstaged []string
	c := &addonCollector{stateDir: stateDir, pins: &fakePins{broken: unreadable}, applies: &sync.Mutex{},
		live:    addon.NewCatalogSource(catalogWithImage(t, imageN(5))),
		unstage: func(_ context.Context, _, _, image string) error { unstaged = append(unstaged, image); return nil }}
	if err := c.collect(t.Context()); err == nil || errors.Is(err, addon.ErrPinInvalid) || len(unstaged) != 0 {
		t.Fatalf("unreadable pin: %v, unstaged %v", err, unstaged)
	}

	// An invalid pin is skipped and remembered; a valid one at the digest clears it.
	missing := strings.Repeat("d", 64)
	c.pins = &fakePins{broken: missing}
	if err := c.collect(t.Context()); err != nil || !slices.Equal(unstaged, []string{imageN(4)}) {
		t.Fatalf("invalid pin: %v, unstaged %v", err, unstaged)
	}
	if _, ok := c.unloadable.Load(missing); !ok {
		t.Fatal("invalid pin not remembered")
	}
	digest := pinImage(t, stateDir, imageN(4))
	c.pins = &fakePins{broken: digest}
	c.unloadable.Store(digest, true)
	if err := c.collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.unloadable.Load(digest); ok {
		t.Fatal("a pin that loads again is still counted as unloadable")
	}
}
