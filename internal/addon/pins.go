package addon

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// An installed add-on keeps the catalog entry it was installed or last updated with: a copy of the entry's files in
// <stateDir>/addon-pins/<digest>/<slug>/, named by entryDigest. A newer catalog never changes what it renders; an
// update pins the newer entry, and a pin stays until no retained version or generation names it.

// PinDir is the root of the pinned catalog entries.
func PinDir(stateDir string) string { return filepath.Join(stateDir, "addon-pins") }

// Digest names the manifest's catalog entry: the SHA-256 over its files' paths and hashes.
func (m *Manifest) Digest() string { return m.digest }

// entryDigest hashes every file under dir, by slash path and content hash, in path order.
func entryDigest(dir string) (string, error) {
	var b strings.Builder
	err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s\x00%s\n", p, sha256Hex(raw))
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("hash %s: %w", dir, err)
	}
	return sha256Hex([]byte(b.String())), nil
}

// ValidDigest reports whether s can name a pinned entry.
func ValidDigest(s string) bool { return sha256Pattern.MatchString(s) }

// PinManifest copies m's catalog entry into the pin store, unless it is already there, and returns its digest.
func PinManifest(stateDir string, m *Manifest) (string, error) {
	root := PinDir(stateDir)
	final := filepath.Join(root, m.digest)
	if _, err := os.Stat(final); err == nil {
		return m.digest, nil
	}
	if m.dir == "" || !ValidDigest(m.digest) {
		return "", fmt.Errorf("add-on %s was not loaded from a catalog directory", m.ID)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(root, catalogTempPrefix)
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	err = fs.WalkDir(os.DirFS(m.dir), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(m.dir, filepath.FromSlash(p)))
		if err != nil {
			return err
		}
		return writeSynced(filepath.Join(tmp, m.Slug, filepath.FromSlash(p)), raw)
	})
	if err == nil {
		err = syncDirs(tmp)
	}
	if err != nil {
		return "", err
	}
	// The files must still be the entry the digest names: the catalog's directory may have been swapped meanwhile.
	if got, err := entryDigest(filepath.Join(tmp, m.Slug)); err != nil || got != m.digest {
		return "", fmt.Errorf("add-on %s changed while it was pinned", m.ID)
	}
	if err := os.Rename(tmp, final); err != nil && !errors.Is(err, fs.ErrExist) {
		if _, statErr := os.Stat(final); statErr != nil {
			return "", err
		}
	}
	return m.digest, syncDir(root)
}

var pinned sync.Map // digest -> *Manifest: a pin never changes, so each loads once

// LoadPinned loads the pinned entry digest, checking that its files still hash to it.
func LoadPinned(stateDir, digest string) (*Manifest, error) {
	if !ValidDigest(digest) {
		return nil, fmt.Errorf("invalid add-on manifest digest %q", digest)
	}
	dir := filepath.Join(PinDir(stateDir), digest)
	if m, ok := pinned.Load(dir); ok {
		return m.(*Manifest), nil
	}
	if _, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("pinned add-on manifest %s: %w", digest, err)
	}
	cat, err := LoadCatalog(dir)
	if err != nil {
		return nil, err
	}
	all := cat.All()
	if len(all) != 1 || all[0].digest != digest {
		return nil, fmt.Errorf("pinned add-on manifest %s does not match its files", digest)
	}
	pinned.Store(dir, all[0])
	return all[0], nil
}

// RemovePins removes every pinned entry keep does not name.
func RemovePins(stateDir string, keep map[string]bool) error {
	root := PinDir(stateDir)
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if keep[e.Name()] {
			continue
		}
		if ValidDigest(e.Name()) || strings.HasPrefix(e.Name(), catalogTempPrefix) {
			pinned.Delete(filepath.Join(root, e.Name()))
			errs = append(errs, os.RemoveAll(filepath.Join(root, e.Name())))
		}
	}
	return errors.Join(errs...)
}

// ResolveManifest loads the entry digest names: pinned, or else the current catalog's entry of that digest. It is
// how a realize verb uses exactly the manifest the engine checked.
func ResolveManifest(stateDir, digest string) (*Manifest, error) {
	if m, err := LoadPinned(stateDir, digest); err == nil {
		return m, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	cat, err := LoadInstalledCatalog(stateDir)
	if err != nil {
		return nil, err
	}
	for _, m := range cat.All() {
		if m.digest == digest {
			return m, nil
		}
	}
	return nil, fmt.Errorf("%w: no pinned or catalog manifest %s", ErrAddonNotFound, digest)
}

// ComposeCatalog is the catalog an operation uses: the pinned manifest of each installed add-on, by ID, and live's
// manifests for every other add-on. A live entry whose slug a pinned one holds is left out.
func ComposeCatalog(pins map[string]*Manifest, live *Catalog) *Catalog {
	cat := EmptyCatalog()
	add := func(m *Manifest) {
		if _, dup := cat.bySlug[m.Slug]; dup {
			return
		}
		cat.ordered = append(cat.ordered, m)
		cat.byID[m.ID] = m
		cat.bySlug[m.Slug] = m
	}
	for _, m := range pins {
		add(m)
	}
	for _, m := range live.All() {
		if _, ok := pins[m.ID]; !ok {
			add(m)
		}
	}
	slices.SortFunc(cat.ordered, func(a, b *Manifest) int { return strings.Compare(a.Slug, b.Slug) })
	return cat
}
