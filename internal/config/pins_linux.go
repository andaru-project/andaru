package config

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/msg"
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
func (s *Store) catalogWith(pins map[string]string, live *addon.Catalog, skip string, addons []addonConfig) *addon.Catalog {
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
	// An installed add-on without a pin runs with the catalog's entry, unless that asks for a grant nobody confirmed.
	unconfirmed := map[string][]string{}
	for _, a := range addons {
		if _, has := pins[a.ID]; has || a.ID == skip || !a.installed() {
			continue
		}
		if m, ok := live.ByID(a.ID); ok {
			if missing := a.unconfirmed(m); len(missing) > 0 {
				unconfirmed[a.ID] = missing
			}
		}
	}
	return addon.ComposeCatalogWaiting(pinned, unavailable, unconfirmed, live)
}

// unconfirmed are the grants of m that nobody confirmed for the add-on.
func (a *addonConfig) unconfirmed(m *addon.Manifest) []string {
	return slices.DeleteFunc(m.Grants(), func(g string) bool { return slices.Contains(a.ConfirmedGrants, g) })
}

var errPinOfAnother = errors.New("the pinned manifest is another add-on's")

// versionNumber is version's number, the saved head's for "", refusing one the store does not hold.
func versionNumber(ctx context.Context, conn *sql.Conn, version Version) (int64, error) {
	var n int64
	if version == "" {
		if err := conn.QueryRowContext(ctx, "SELECT version_id FROM pointers WHERE name='saved'").Scan(&n); err != nil {
			return 0, diagnostic(ctx, "read-pins-head", err)
		}
		return n, nil
	}
	n, err := strconvVersion(version)
	if err != nil {
		return 0, fault("INVALID_REQUEST", "", msg.New(changesVersionInvalid))
	}
	var one int
	if err := conn.QueryRowContext(ctx, "SELECT 1 FROM versions WHERE id=?", n).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return 0, fault("NOT_FOUND", "", msg.New(historyVersionNotFound))
	} else if err != nil {
		return 0, diagnostic(ctx, "read-pins-version", err)
	}
	return n, nil
}

// AddonCatalogAt is the catalog saved version's add-ons render and validate with; "" is the saved head.
func (s *Store) AddonCatalogAt(ctx context.Context, version Version) (cat *addon.Catalog, err error) {
	live := s.Catalog()
	err = s.read(ctx, version, nil, func(state savedState, _ VersionInfo) error {
		cat = s.catalogWith(state.pins, live, "", state.Config.Addons)
		return nil
	})
	return
}

// AddonPinsAt are the digests the pins of the saved head and of versions name. A version the store does not hold, or
// that does not parse, names none.
func (s *Store) AddonPinsAt(ctx context.Context, versions []Version) (digests map[string]bool, err error) {
	digests = map[string]bool{}
	err = s.withConfig(ctx, func(ctx context.Context, conn *sql.Conn) error {
		for _, v := range append([]Version{""}, versions...) {
			n, e := versionNumber(ctx, conn, v)
			if f := (*Fault)(nil); v != "" && errors.As(e, &f) && (f.Code == "NOT_FOUND" || f.Code == "INVALID_REQUEST") {
				continue
			}
			if e != nil {
				return e
			}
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
func (p *pendingSave) catalog() *addon.Catalog {
	return p.s.catalogWith(p.base, p.live, p.update, p.addons)
}

// nextPins are the new version's pins: an add-on keeps the pin of the version the save builds on, unless the save
// updates it; one without a pin (new, saved before pins, or installed again) is pinned to the live catalog's entry,
// when it has one. One not installed has none.
// A kept pin that no longer loads stays as it is: only an update pins an entry again.
func (p *pendingSave) nextPins() (map[string]string, error) {
	pins := map[string]string{}
	for _, a := range p.prepared.State.Config.Addons {
		if !a.installed() {
			continue // uninstalled with its settings kept: an install pins the manifest it installs
		}
		if digest, ok := p.base[a.ID]; ok && a.ID != p.update {
			pins[a.ID] = digest
			continue
		}
		// One that asks for a grant nobody confirmed is not pinned: it waits (catalogWith).
		if m, ok := p.live.ByID(a.ID); ok && len(a.unconfirmed(m)) == 0 {
			digest, err := addon.PinManifest(p.s.root, m)
			if err != nil {
				return nil, err
			}
			pins[a.ID] = digest
		}
	}
	return pins, nil
}

// samePins reports whether two realizations' enabled add-ons have the same pins. An add-on pinned in one and not the
// other differs: the unpinned one follows the live catalog.
func samePins(a, b RealizationInput) bool {
	for id := range enabledAddons(a.Value) {
		da, okA := a.AddonPins[id]
		db, okB := b.AddonPins[id]
		if okA != okB || da != db {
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
