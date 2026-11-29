package config

import (
	"context"
	"database/sql"
	"log/slog"

	"github.com/andaru-project/andaru/internal/addon"
)

// loadPins reads the pins of saved version (pinDDL).
func loadPins(ctx context.Context, conn *sql.Conn, version int64) (map[string]string, error) {
	rows, err := conn.QueryContext(ctx, "SELECT addon_id,digest FROM addon_pins WHERE version_id=?", version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pins := map[string]string{}
	for rows.Next() {
		var id, digest string
		if err := rows.Scan(&id, &digest); err != nil {
			return nil, err
		}
		pins[id] = digest
	}
	return pins, rows.Err()
}

// catalogWith is the catalog a version with pins uses: each pinned add-on's pinned manifest, except skip's, over
// live. A pin that no longer loads falls back to the catalog's entry. A store given no catalog validates no add-on.
func (s *Store) catalogWith(pins map[string]string, live *addon.Catalog, skip string) *addon.Catalog {
	pinned := map[string]*addon.Manifest{}
	for id, digest := range pins {
		if id == skip {
			continue
		}
		m, err := addon.LoadPinned(s.root, digest)
		if err != nil || m.ID != id {
			slog.Warn("pinned add-on manifest unavailable; using the catalog's entry", "addon", id, "digest", digest, "error", err)
			continue
		}
		pinned[id] = m
	}
	if live == nil && len(pinned) == 0 {
		return nil
	}
	return addon.ComposeCatalog(pinned, live)
}

// AddonCatalogAt is the catalog saved version's add-ons render and validate with; "" is the saved head.
func (s *Store) AddonCatalogAt(ctx context.Context, version Version) (cat *addon.Catalog, err error) {
	live := s.Catalog()
	err = s.read(ctx, version, nil, func(state savedState, _ VersionInfo) error {
		cat = s.catalogWith(state.pins, live, "")
		return nil
	})
	return
}

// catalog is the catalog the save validates with: the pins of the version it builds on, over the live catalog it
// read once, except the add-on it updates, which takes the live entry.
func (p *pendingSave) catalog() *addon.Catalog { return p.s.catalogWith(p.base, p.live, p.update) }

// nextPins are the new version's pins: an add-on keeps the pin of the version the save builds on, unless the save
// updates it; one without a pin (new, or saved before pins) is pinned to the live catalog's entry, when it has one.
func (p *pendingSave) nextPins() (map[string]string, error) {
	pins := map[string]string{}
	for _, a := range p.prepared.State.Config.Addons {
		if digest, ok := p.base[a.ID]; ok && a.ID != p.update {
			pins[a.ID] = digest
			continue
		}
		if m, ok := p.live.ByID(a.ID); ok {
			digest, err := addon.PinManifest(p.s.root, m)
			if err != nil {
				return nil, err
			}
			pins[a.ID] = digest
		}
	}
	return pins, nil
}

// PinUnpinned pins each add-on of the saved head that has no pin to the live catalog's entry: those saved before
// pins, and those whose entry the catalog did not hold when they were saved. It records the entry the head already
// renders with, so it is no new version.
func (s *Store) PinUnpinned(ctx context.Context) error {
	p, current, _, err := s.startSave(ctx, systemActor, nil)
	if err != nil {
		return err
	}
	defer p.Close()
	head, err := strconvVersion(current.Version)
	if err != nil {
		return err
	}
	pinned := 0
	for _, a := range current.Config.Addons {
		m, ok := p.live.ByID(a.ID)
		if _, has := current.pins[a.ID]; has || !ok {
			continue
		}
		digest, err := addon.PinManifest(s.root, m)
		if err != nil {
			return err
		}
		if _, err = p.conn.ExecContext(ctx, "INSERT INTO addon_pins VALUES(?,?,?)", head, a.ID, digest); err != nil {
			return s.fail("pin-addons", err)
		}
		pinned++
	}
	if pinned == 0 {
		return p.Close()
	}
	if _, err = p.conn.ExecContext(ctx, "COMMIT"); err != nil {
		return s.fail("pin-addons-commit", err)
	}
	p.active = false
	slog.Info("pinned the catalog entries of installed add-ons saved before pins", "count", pinned, "version", current.Version)
	return p.Close()
}

// CollectPins removes the pinned entries that neither the saved head nor any of retained (the versions the
// retained generations were applied from) names. It holds the store, so no save pins an entry meanwhile.
func (s *Store) CollectPins(ctx context.Context, retained []Version) error {
	release, err := s.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	conn, err := s.configDB.Conn(ctx)
	if err != nil {
		return unavailable()
	}
	defer conn.Close()
	var head int64
	if err := conn.QueryRowContext(ctx, "SELECT version_id FROM pointers WHERE name='saved'").Scan(&head); err != nil {
		return err
	}
	versions := []int64{head}
	for _, v := range retained {
		if n, err := strconvVersion(v); err == nil {
			versions = append(versions, n)
		}
	}
	keep := map[string]bool{}
	for _, n := range versions {
		pins, err := loadPins(ctx, conn, n)
		if err != nil {
			return err
		}
		for _, digest := range pins {
			keep[digest] = true
		}
	}
	return addon.RemovePins(s.root, keep)
}
