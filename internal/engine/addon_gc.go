package engine

import (
	"context"
	"errors"
	"log/slog"
	"slices"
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
	live    *addon.CatalogSource
	unstage func(ctx context.Context, image string) error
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
	stale, err := c.stale(ctx)
	if err != nil {
		return err
	}
	// Outside the applies' lock: the realizer still refuses an image a generation names.
	for _, image := range stale {
		if err := c.unstage(ctx, image); err != nil && !imageReferenced(err) {
			slog.Warn("remove an add-on image nothing retained needs", "image", image, "error", err)
		}
	}
	return nil
}

// stale are the staged images nothing needs, read under the applies' lock so no apply prepares a generation naming
// one meanwhile.
func (c *addonCollector) stale(ctx context.Context) ([]string, error) {
	c.applies.Lock()
	defer c.applies.Unlock()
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
		keep[m.Runtime.Image] = true
	}
	for digest := range digests {
		m, err := addon.LoadPinned(c.stateDir, digest)
		if err != nil {
			// Its add-on fails closed and renders nothing; a generation that ran its image keeps it (the realizer).
			if _, warned := c.unloadable.LoadOrStore(digest, true); !warned {
				slog.Warn("a pinned add-on manifest does not load; its image is kept only while a generation names it", "digest", digest, "error", err)
			}
			continue
		}
		keep[m.Runtime.Image] = true
	}
	staged, err := addon.ReadStagedState(c.stateDir)
	if err != nil {
		return nil, err
	}
	var stale []string
	for _, image := range staged.Digests() {
		if !keep[image] {
			stale = append(stale, image)
		}
	}
	return stale, nil
}

// imageReferenced reports the realizer's refusal to unstage an image a retained generation names.
func imageReferenced(err error) bool {
	var exit interface{ ExitCode() int }
	return errors.As(err, &exit) && exit.ExitCode() == addon.ExitImageReferenced
}
