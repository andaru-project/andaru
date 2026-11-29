package config

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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
// live. An add-on whose pin does not load fails closed (addon.Catalog.PinUnavailable) until an update pins the
// catalog's entry again. A store given no catalog validates no add-on.
func (s *Store) catalogWith(pins map[string]string, live *addon.Catalog, skip string) *addon.Catalog {
	pinned := map[string]*addon.Manifest{}
	unavailable := map[string]bool{}
	for id, digest := range pins {
		if id == skip {
			continue
		}
		m, err := addon.LoadPinned(s.root, digest)
		if err == nil && m.ID != id {
			err = errPinOfAnother
		}
		if err != nil {
			slog.Warn("pinned add-on manifest unavailable; the add-on is not realized until it is updated", "addon", id, "digest", digest, "error", err)
			unavailable[id] = true
			continue
		}
		pinned[id] = m
	}
	if live == nil && len(pins) == 0 {
		return nil
	}
	return addon.ComposeCatalog(pinned, unavailable, live)
}

var errPinOfAnother = errors.New("the pinned manifest is another add-on's")

// readPins runs fn on a connection under the store, with the saved head's version number.
func (s *Store) readPins(ctx context.Context, fn func(conn *sql.Conn, head int64) error) error {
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
		return diagnostic("read-pins-head", err)
	}
	return fn(conn, head)
}

// AddonCatalogAt is the catalog saved version's add-ons render and validate with; "" is the saved head. It reads
// only the version's pins.
func (s *Store) AddonCatalogAt(ctx context.Context, version Version) (cat *addon.Catalog, err error) {
	live := s.Catalog()
	err = s.readPins(ctx, func(conn *sql.Conn, head int64) error {
		n := head
		if version != "" {
			var e error
			if n, e = strconvVersion(version); e != nil {
				return fault("INVALID_REQUEST", "", "Invalid version.")
			}
		}
		pins, e := loadPins(ctx, conn, n)
		cat = s.catalogWith(pins, live, "")
		return e
	})
	return
}

// AddonPinsAt are the digests the pins of the saved head and of versions name.
func (s *Store) AddonPinsAt(ctx context.Context, versions []Version) (digests map[string]bool, err error) {
	digests = map[string]bool{}
	err = s.readPins(ctx, func(conn *sql.Conn, head int64) error {
		ids := []int64{head}
		for _, v := range versions {
			if n, e := strconvVersion(v); e == nil {
				ids = append(ids, n)
			}
		}
		for _, n := range ids {
			pins, e := loadPins(ctx, conn, n)
			if e != nil {
				return e
			}
			for _, digest := range pins {
				digests[digest] = true
			}
		}
		return nil
	})
	return
}

// catalog is the catalog the save validates with: the pins of the version it builds on, over the live catalog it
// read once, except the add-on it updates, which takes the live entry.
func (p *pendingSave) catalog() *addon.Catalog { return p.s.catalogWith(p.base, p.live, p.update) }

// nextPins are the new version's pins: an add-on keeps the pin of the version the save builds on, unless the save
// updates it; one without a pin (new, or saved before pins) is pinned to the live catalog's entry, when it has one.
// A kept pin that no longer loads stays as it is: only an update pins an entry again.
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

// samePins reports whether two realizations' enabled add-ons have the same pins. An add-on without a pin in one of
// them (saved before pins) is not known to differ.
func samePins(a, b RealizationInput) bool {
	for id := range enabledAddons(a.Value) {
		da, okA := a.AddonPins[id]
		db, okB := b.AddonPins[id]
		if okA && okB && da != db {
			return false
		}
	}
	return true
}

func enabledAddons(value json.RawMessage) map[string]bool {
	var doc struct {
		Addons []struct {
			ID      string `json:"id"`
			Enabled bool   `json:"enabled"`
		} `json:"addons"`
	}
	_ = json.Unmarshal(value, &doc) // a value that does not decode differs in realized() anyway
	ids := map[string]bool{}
	for _, a := range doc.Addons {
		if a.Enabled {
			ids[a.ID] = true
		}
	}
	return ids
}
