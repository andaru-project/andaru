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

// PinManifest copies m's catalog entry into the pin store, unless a pin of it already loads there, and returns its
// digest. A pin there that no longer loads is replaced.
func PinManifest(stateDir string, m *Manifest) (string, error) {
	if m.dir == "" || !ValidDigest(m.digest) {
		return "", fmt.Errorf("add-on %s was not loaded from a catalog directory", m.ID)
	}
	root := PinDir(stateDir)
	final := filepath.Join(root, m.digest)
	if _, err := os.Stat(final); err == nil {
		if _, err := LoadPinned(stateDir, m.digest); err == nil {
			return m.digest, nil
		}
		if err := os.RemoveAll(final); err != nil {
			return "", err
		}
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
	if err := os.Rename(tmp, final); err != nil {
		if _, statErr := os.Stat(final); statErr != nil {
			return "", err
		}
	}
	return m.digest, syncDir(root)
}

// pinned caches each pin directory's manifest, verified once: a pin is never changed in place. A directory that is
// gone drops its entry; PinManifest replaces a broken pin only after failing to load it.
var pinned sync.Map

// ErrPinInvalid reports a pin that is missing, does not parse or validate, or no longer hashes to its digest, as
// opposed to one that could not be read (permissions, I/O, open file limits), which a retry may load.
var ErrPinInvalid = errors.New("pinned add-on manifest is missing or invalid")

// LoadPinned loads the pinned entry digest, checking that its files still hash to it.
func LoadPinned(stateDir, digest string) (*Manifest, error) {
	if !ValidDigest(digest) {
		return nil, fmt.Errorf("%w: invalid digest %q", ErrPinInvalid, digest)
	}
	dir := filepath.Join(PinDir(stateDir), digest)
	if _, err := os.Stat(dir); err != nil {
		pinned.Delete(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s: %w", ErrPinInvalid, digest, err)
		}
		return nil, fmt.Errorf("pinned add-on manifest %s: %w", digest, err)
	}
	if m, ok := pinned.Load(dir); ok {
		return m.(*Manifest), nil
	}
	cat, err := LoadCatalog(dir)
	if err != nil {
		var path *fs.PathError
		if errors.As(err, &path) && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("pinned add-on manifest %s: %w", digest, err)
		}
		return nil, fmt.Errorf("%w: %s: %w", ErrPinInvalid, digest, err)
	}
	all := cat.All()
	if len(all) != 1 || all[0].digest != digest {
		return nil, fmt.Errorf("%w: %s does not match its files", ErrPinInvalid, digest)
	}
	pinned.Store(dir, all[0])
	return all[0], nil
}

// ResolveManifest loads slug's entry digest names: pinned, or else the current catalog's entry of that digest. It is
// how a realize verb uses exactly the manifest the engine checked.
func ResolveManifest(stateDir, slug, digest string) (*Manifest, error) {
	m, err := LoadPinned(stateDir, digest)
	if err != nil {
		// Not pinned, or a pin that no longer loads, which an update to the catalog's same entry replaces.
		if errors.Is(err, fs.ErrNotExist) {
			err = fmt.Errorf("%w: no pinned or catalog manifest %s", ErrAddonNotFound, digest)
		}
		if cat, catErr := LoadInstalledCatalog(stateDir); catErr == nil {
			for _, c := range cat.All() {
				if c.digest == digest {
					m, err = c, nil
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if m.Slug != slug {
		return nil, fmt.Errorf("%w: manifest %s is add-on %s, not %s", ErrAddonNotFound, digest, m.Slug, slug)
	}
	return m, nil
}

// ComposeCatalog is the catalog an operation uses: the pinned manifest of each installed add-on, by ID, and live's
// manifests for every other add-on. An ID in unavailable is pinned to a manifest that does not load: it lists live's
// entry, so the add-on can be updated to it, but PinUnavailable tells render and the syncs to fail closed. A live
// entry whose slug a pinned one holds is left out.
func ComposeCatalog(pins map[string]*Manifest, unavailable map[string]bool, live *Catalog) *Catalog {
	return ComposeCatalogWaiting(pins, unavailable, nil, live)
}

// ComposeCatalogWaiting is ComposeCatalog where the add-ons in unconfirmed, which have no pin, wait for the grants
// named (GrantsUnconfirmed): they fail closed as those in unavailable do.
func ComposeCatalogWaiting(pins map[string]*Manifest, unavailable map[string]bool, unconfirmed map[string][]string, live *Catalog) *Catalog {
	cat := EmptyCatalog()
	cat.unavailable, cat.unconfirmed = unavailable, unconfirmed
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

// PinUnavailable reports an add-on pinned to a manifest that does not load: it may not render with the entry the
// catalog lists for it until an update pins that entry.
func (c *Catalog) PinUnavailable(id string) bool {
	return c != nil && (c.unavailable[id] || len(c.unconfirmed[id]) > 0)
}

// GrantsUnconfirmed are the grants that the catalog's entry of an installed add-on without a pin declares and that
// nobody confirmed for it: the add-on fails closed, as PinUnavailable says too, until a confirmed update pins that entry.
func (c *Catalog) GrantsUnconfirmed(id string) []string {
	if c == nil {
		return nil
	}
	return c.unconfirmed[id]
}
