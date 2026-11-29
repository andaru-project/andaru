package engine

import (
	"context"
	"log/slog"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

// addonCollector removes the pinned catalog entries and staged images nothing retained needs. An entry stays while
// the saved head or the version of a retained generation names it; an image while one of those versions' manifests,
// the live catalog or a retained generation names it (the realizer refuses the last with ErrImageReferenced).
type addonCollector struct {
	stateDir string
	pins     interface {
		CollectPins(ctx context.Context, retained []config.Version) error
		AddonCatalogAt(ctx context.Context, version config.Version) (*addon.Catalog, error)
	}
	live    *addon.CatalogSource
	unstage func(ctx context.Context, image string) error
	wake    chan struct{}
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
	versions, err := retainedVersions(c.stateDir)
	if err != nil {
		return err
	}
	if err := c.pins.CollectPins(ctx, versions); err != nil {
		return err
	}
	live := c.live.Current().All()
	// Before a catalog is downloaded, an add-on saved before pins has no manifest to name its image: keep them all.
	if len(live) == 0 {
		return nil
	}
	keep := map[string]bool{}
	for _, m := range live {
		keep[m.Runtime.Image] = true
	}
	for _, v := range append(versions, "") {
		cat, err := c.pins.AddonCatalogAt(ctx, v)
		if err != nil {
			return err
		}
		for _, m := range cat.All() {
			keep[m.Runtime.Image] = true
		}
	}
	staged, err := addon.ReadStagedState(c.stateDir)
	if err != nil {
		return err
	}
	for _, image := range staged.Digests() {
		if keep[image] {
			continue
		}
		if err := c.unstage(ctx, image); err != nil && !strings.Contains(err.Error(), "still referenced") {
			slog.Warn("remove an add-on image nothing retained needs", "image", image, "error", err)
		}
	}
	return nil
}
