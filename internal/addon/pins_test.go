package addon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinManifest(t *testing.T) {
	src := fixtureCatalog(t)
	cat, err := LoadCatalog(src)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := cat.BySlug("tailscale")
	if !ValidDigest(m.Digest()) {
		t.Fatalf("digest %q", m.Digest())
	}
	stateDir := t.TempDir()
	digest, err := PinManifest(stateDir, m)
	if err != nil || digest != m.Digest() {
		t.Fatalf("pin: %s %v", digest, err)
	}
	// Pinning again is a no-op, and the pin outlives the catalog it came from.
	if again, err := PinManifest(stateDir, m); err != nil || again != digest {
		t.Fatalf("pin again: %s %v", again, err)
	}
	if err := os.RemoveAll(src); err != nil {
		t.Fatal(err)
	}
	got, err := LoadPinned(stateDir, digest)
	if err != nil || got.ID != m.ID || got.Digest() != digest || len(got.Icon()) == 0 {
		t.Fatalf("load pinned: %+v %v", got, err)
	}
	if notes, err := got.Changelog(); err != nil || !strings.Contains(string(notes), "1.0.0") {
		t.Fatalf("pinned changelog: %q %v", notes, err)
	}
	// The digest covers every file: an edited pin is refused.
	other := t.TempDir()
	if _, err := PinManifest(other, got); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(PinDir(other), digest, "tailscale", ChangelogFile), []byte("# 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPinned(other, digest); err == nil {
		t.Fatal("edited pin loaded")
	}
	if _, err := LoadPinned(stateDir, "../x"); err == nil {
		t.Fatal("invalid digest accepted")
	}

	if err := RemovePins(stateDir, map[string]bool{digest: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(PinDir(stateDir), digest)); err != nil {
		t.Fatalf("kept pin removed: %v", err)
	}
	if err := RemovePins(stateDir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPinned(stateDir, digest); err == nil {
		t.Fatal("removed pin still loads")
	}
}

func TestComposeCatalog(t *testing.T) {
	src := fixtureCatalog(t)
	live, err := LoadCatalog(src)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := live.BySlug("tailscale")
	// A newer catalog entry with the same ID: the pinned one wins.
	if err := os.WriteFile(filepath.Join(src, "tailscale", ChangelogFile), []byte("# 2.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	newer, err := LoadCatalog(src)
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := newer.BySlug("tailscale"); m.Digest() == old.Digest() {
		t.Fatal("a changed changelog kept the digest")
	}
	cat := ComposeCatalog(map[string]*Manifest{old.ID: old}, newer)
	if m, ok := cat.ByID(old.ID); !ok || m != old || len(cat.All()) != 1 {
		t.Fatalf("composed: %+v", cat.All())
	}
	// A pinned add-on the catalog dropped stays; the empty catalog adds nothing.
	cat = ComposeCatalog(map[string]*Manifest{old.ID: old}, EmptyCatalog())
	if m, ok := cat.BySlug("tailscale"); !ok || m != old {
		t.Fatal("dropped add-on lost")
	}
	if len(ComposeCatalog(nil, newer).All()) != 1 {
		t.Fatal("live entries lost")
	}
}

func TestResolveManifest(t *testing.T) {
	stateDir := t.TempDir()
	src := fixtureCatalog(t)
	cat, _ := LoadCatalog(src)
	m, _ := cat.BySlug("tailscale")
	if _, err := ResolveManifest(stateDir, m.Digest()); err == nil {
		t.Fatal("unpinned manifest resolved without a catalog")
	}
	if _, err := PinManifest(stateDir, m); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveManifest(stateDir, m.Digest()); err != nil || got.ID != m.ID {
		t.Fatalf("resolve pinned: %v", err)
	}
}
