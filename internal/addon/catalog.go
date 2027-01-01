package addon

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Catalog holds validated add-on manifests: the signed remote catalog, the pinned manifests of installed add-ons,
// or both composed.
type Catalog struct {
	ordered     []*Manifest
	byID        map[string]*Manifest
	bySlug      map[string]*Manifest
	unavailable map[string]bool     // see ComposeCatalog
	unconfirmed map[string][]string // see GrantsUnconfirmed
}

// EmptyCatalog returns an empty catalog with no add-ons.
func EmptyCatalog() *Catalog {
	return &Catalog{
		byID:   map[string]*Manifest{},
		bySlug: map[string]*Manifest{},
	}
}

// LoadCatalog loads and strictly validates every <dir>/<slug>/manifest.json and the files beside it.
// A non-existent directory returns an empty catalog and nil error. An entry that needs a newer Andaru (its
// manifestVersion or requires, ErrUnsupportedManifestVersion) is left out with a warning, so a catalog published for
// newer appliances still loads here; any other invalid entry fails the catalog.
func LoadCatalog(dir string) (*Catalog, error) { return loadCatalog(dir, false) }

// LoadCatalogStrict is LoadCatalog failing on an entry that needs a newer Andaru too: what the linter, which runs
// the newest Andaru, checks a catalog with.
func LoadCatalogStrict(dir string) (*Catalog, error) { return loadCatalog(dir, true) }

func loadCatalog(dir string, strict bool) (*Catalog, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return EmptyCatalog(), nil
		}
		return nil, fmt.Errorf("read add-on catalog %s: %w", dir, err)
	}
	cat := EmptyCatalog()
	usedIfaces := map[string]string{}
	for _, entry := range entries {
		// Dot entries (.git, .github) and top-level files (README.md) let a catalog repository checkout load as is.
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			// A symlinked README is fine; a symlinked, broken or unreadable would-be add-on is not.
			if info, err := os.Stat(filepath.Join(dir, entry.Name())); err != nil || info.IsDir() {
				return nil, fmt.Errorf("%s: add-on directories must not be symlinks", filepath.Join(dir, entry.Name()))
			}
			continue
		}
		if !entry.IsDir() {
			continue
		}
		slug := entry.Name()
		manifestPath := filepath.Join(dir, slug, "manifest.json")
		raw, err := readBoundedFile(manifestPath, MaxManifestBytes)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", manifestPath, err)
		}
		m, err := ParseManifest(raw)
		if !strict && errors.Is(err, ErrUnsupportedManifestVersion) {
			slog.Warn("add-on catalog entry needs a newer Andaru; leaving it out", "entry", manifestPath, "error", err)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", manifestPath, err)
		}
		if m.Slug != slug {
			return nil, fmt.Errorf("%s: manifest slug %q does not match directory name %q", manifestPath, m.Slug, slug)
		}
		if err := loadAssets(filepath.Join(dir, slug), m); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, slug), err)
		}
		m.dir = filepath.Join(dir, slug)
		if m.digest, err = entryDigest(m.dir); err != nil {
			return nil, err
		}
		if prev, dup := cat.byID[m.ID]; dup {
			return nil, fmt.Errorf("%s: duplicate add-on id %q (already declared by %s)", manifestPath, m.ID, prev.Slug)
		}
		for _, ifc := range m.Interfaces {
			if prev, dup := usedIfaces[ifc.Name]; dup {
				return nil, fmt.Errorf("%s: interface %q already declared by add-on %q", manifestPath, ifc.Name, prev)
			}
			usedIfaces[ifc.Name] = m.Slug
		}
		cat.ordered = append(cat.ordered, m)
		cat.byID[m.ID] = m
		cat.bySlug[m.Slug] = m
	}
	return cat, nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f, maxBytes)
}

// readBounded reads r whole, refusing more than maxBytes.
func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("exceeds %d bytes", maxBytes)
	}
	return raw, nil
}

// All returns all catalog manifests sorted by slug.
func (c *Catalog) All() []*Manifest {
	if c == nil {
		return nil
	}
	return slices.Clone(c.ordered)
}

// ByID looks up a manifest by its stable reverse-DNS id.
func (c *Catalog) ByID(id string) (*Manifest, bool) {
	if c == nil {
		return nil, false
	}
	m, ok := c.byID[id]
	return m, ok
}

// BySlug looks up a manifest by its short slug.
func (c *Catalog) BySlug(slug string) (*Manifest, bool) {
	if c == nil {
		return nil, false
	}
	m, ok := c.bySlug[slug]
	return m, ok
}
