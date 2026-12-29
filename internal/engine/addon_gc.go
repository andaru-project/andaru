package engine

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

// addonCollector unstages the add-on images nothing retained or live needs: an image stays while the live catalog,
// or a manifest pinned by the saved head or by the version of a retained generation, names it, and the realizer
// refuses one a retained generation names. Pins themselves are never removed: each saved version stays restorable
// with its exact manifests.
type addonCollector struct {
	stateDir string
	pins     interface {
		AddonPinsAt(ctx context.Context, versions []config.Version) (map[string]bool, error)
	}
	live *addon.CatalogSource
	// unstage removes one add-on's copy of an image from one storage ("root" or "user").
	unstage func(ctx context.Context, slug, storage, image string) error
	// applies is the applies' lock: no image goes while an apply prepares a generation that may name it.
	applies sync.Locker
	wake    chan struct{}
	// unloadable are the pin digests already warned about.
	unloadable sync.Map
}

func (c *addonCollector) nudge() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *addonCollector) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		}
		if err := c.collect(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("add-on cleanup; retrying after the next change", "error", err)
		}
	}
}

// retainedVersions are the saved versions the retained generations were applied from.
func retainedVersions(stateDir string) ([]config.Version, error) {
	dir := generation.Dir(stateDir)
	p, err := generation.ReadPointers(dir)
	if err != nil {
		return nil, err
	}
	var versions []config.Version
	for _, id := range []*int{p.Confirmed, p.LastKnownGood, p.Pending, p.Live} {
		if id == nil {
			continue
		}
		g, err := generation.Read(dir, *id)
		if err != nil {
			return nil, err
		}
		if v := config.Version(g.SavedVersion); v != "" && !slices.Contains(versions, v) {
			versions = append(versions, v)
		}
	}
	return versions, nil
}

func (c *addonCollector) collect(ctx context.Context) error {
	c.applies.Lock()
	stale, err := c.stale(ctx)
	c.applies.Unlock()
	if err != nil {
		return err
	}
	for _, key := range stale {
		if err := c.unstageStale(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

// unstageStale unstages one add-on's copy of an image (an addon.StagedKey) if it is still stale, holding the
// applies' lock for this copy only: no apply settles on it while it goes, and one waiting gets the lock between copies.
func (c *addonCollector) unstageStale(ctx context.Context, key string) error {
	c.applies.Lock()
	defer c.applies.Unlock()
	stale, err := c.stale(ctx)
	if err != nil || !slices.Contains(stale, key) {
		return err
	}
	f := strings.SplitN(key, " ", 3)
	if len(f) != 3 {
		return nil
	}
	slug, storage, image := f[0], f[1], f[2]
	if err := c.unstage(ctx, slug, storage, image); err != nil && !imageReferenced(err) {
		slog.Warn("remove an add-on image nothing retained needs", "addon", slug, "storage", storage, "image", image, "error", err)
	}
	return nil
}

// stale are the staged copies (addon.StagedKeys) nothing needs. The caller holds the applies' lock.
func (c *addonCollector) stale(ctx context.Context) ([]string, error) {
	live := c.live.Current().All()
	// Before a catalog is downloaded, an add-on saved before pins has no manifest to name its image: keep them all.
	if len(live) == 0 {
		return nil, nil
	}
	versions, err := retainedVersions(c.stateDir)
	if err != nil {
		return nil, err
	}
	digests, err := c.pins.AddonPinsAt(ctx, versions)
	if err != nil {
		return nil, err
	}
	keep := map[string]bool{}
	for _, m := range live {
		keep[addon.StagedKeyOf(m)] = true
	}
	for digest := range digests {
		m, err := addon.LoadPinned(c.stateDir, digest)
		switch {
		case errors.Is(err, addon.ErrPinInvalid):
			// Its add-on fails closed and renders nothing; a generation that ran its image keeps it (the realizer).
			if _, warned := c.unloadable.LoadOrStore(digest, true); !warned {
				slog.Warn("a pinned add-on manifest does not load; its image is kept only while a generation names it", "digest", digest, "error", err)
			}
			continue
		case err != nil:
			return nil, err // unreadable for now: nothing goes until the next run reads it
		}
		c.unloadable.Delete(digest)
		keep[addon.StagedKeyOf(m)] = true
	}
	staged, err := addon.ReadStagedState(c.stateDir)
	if err != nil {
		return nil, err
	}
	var stale []string
	for _, key := range staged.Keys() {
		if !keep[key] {
			stale = append(stale, key)
		}
	}
	return stale, nil
}

// imageReferenced reports the realizer's refusal to unstage an image a retained generation names.
func imageReferenced(err error) bool {
	var exit interface{ ExitCode() int }
	return errors.As(err, &exit) && exit.ExitCode() == addon.ExitImageReferenced
}
