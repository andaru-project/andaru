//go:build integration

package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
)

// A restored add-on gets no grant that nobody confirmed (#1167). A backup carries no pins, so a restore pins the
// catalog's entry of the box it lands on. It does so only while that entry declares no grant beyond those that the saved
// entry records as confirmed: otherwise the restore succeeds, and the add-on has no manifest to run with until its
// grants are confirmed. Only the server writes the record, at a confirmed install or update; a restore takes it from
// the document.
func TestARestoredAddonWaitsForItsGrants(t *testing.T) {
	ctx := t.Context()
	const id = "org.andaru.logs"
	const journal, pfb = `"journalAccess": {"reasons": ["Ships the box's logs."]},`, `"pfblockerngAccess": {"reasons": ["Refuses listed clients."]},`
	plain, withJournal, withBoth := grantCatalog(t, ""), grantCatalog(t, journal), grantCatalog(t, journal+pfb)
	digest := func(cat *addon.Catalog) string {
		m, _ := cat.ByID(id)
		return m.Digest()
	}
	actor := authz.Actor{Kind: "system", ID: "root"}
	box := func(cat *addon.Catalog) (*Store, *addon.CatalogSource) {
		t.Helper()
		s, source := openAddonTestStore(t), addon.NewCatalogSource(cat)
		s.SetCatalog(source)
		return s, source
	}
	// save writes the add-on's entry, confirming the entry seen and grants when seen is one.
	save := func(s *Store, op Op, entry, seen string, grants ...string) error {
		t.Helper()
		target, version := "", (*Version)(nil)
		if op != OpCreate {
			view, _, err := s.Get(ctx, "addons", id)
			if err != nil {
				t.Fatal(err)
			}
			target, version = id, &view.Version
		}
		changes, err := ObjectChange(op, "addons", target, version, json.RawMessage(entry))
		if err == nil && seen != "" {
			changes, err = changes.ConfirmAddon(seen, grants)
		}
		if err == nil {
			_, err = s.Save(ctx, actor, changes)
		}
		return err
	}
	const off, on = `{"id":"` + id + `","enabled":false}`, `{"id":"` + id + `","enabled":true}`
	// restored is a new box with cat, onto which from's head was restored: a restore never stops for a grant.
	restored := func(from *Store, cat *addon.Catalog) (*Store, *addon.CatalogSource) {
		t.Helper()
		backup, err := from.Export(ctx, "", true)
		if err != nil {
			t.Fatal(err)
		}
		s, source := box(cat)
		docs := RestoreDocuments{Configuration: backup.Configuration, ConfigurationSecrets: backup.ConfigurationSecrets}
		if _, err := s.PreviewRestore(ctx, docs); err != nil {
			t.Fatalf("restore preview: %v", err)
		}
		if _, err := s.Restore(ctx, actor, "0", RestoreDocuments{Configuration: backup.Configuration, ConfigurationSecrets: backup.ConfigurationSecrets}); err != nil {
			t.Fatalf("restore: %v", err)
		}
		return s, source
	}
	// state is whether the head pins the add-on, and the grants that it waits for.
	state := func(s *Store) (pinned bool, waits string) {
		t.Helper()
		input, err := s.RealizationInput(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, pinned = input.AddonPins[id]
		if waiting := input.Catalog.GrantsUnconfirmed(id); len(waiting) > 0 != input.Catalog.PinUnavailable(id) {
			t.Fatalf("waits for %v, and fails closed: %v", waiting, input.Catalog.PinUnavailable(id))
		}
		// What the API and the add-on runtime read is the same catalog.
		if at, err := s.AddonCatalogAt(ctx, ""); err != nil || !slices.Equal(at.GrantsUnconfirmed(id), input.Catalog.GrantsUnconfirmed(id)) {
			t.Fatalf("AddonCatalogAt waits for %v, not %v (%v)", at.GrantsUnconfirmed(id), input.Catalog.GrantsUnconfirmed(id), err)
		}
		return pinned, strings.Join(input.Catalog.GrantsUnconfirmed(id), ",")
	}
	// record is the saved entry's record of confirmed grants.
	record := func(s *Store) string {
		t.Helper()
		entry, _, err := s.Get(ctx, "addons", id)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(entryGrants(t, entry.Value), ",")
	}
	is := func(what string, s *Store, wantPinned bool, wantWaits string) {
		t.Helper()
		if pinned, waits := state(s); pinned != wantPinned || waits != wantWaits {
			t.Errorf("%s: pinned %v and waiting for %q, not %v and %q", what, pinned, waits, wantPinned, wantWaits)
		}
	}
	refused := func(what, code string, err error) {
		t.Helper()
		if !strings.Contains(faultText(err), code) {
			t.Errorf("%s: %v, not %s", what, err, code)
		}
	}

	// Box A installs the add-on while its entry asks for nothing. On box B the catalog's entry asks for the journal.
	a, _ := box(plain)
	if err := save(a, OpCreate, on, ""); err != nil {
		t.Fatal(err)
	}
	b, _ := restored(a, withJournal)
	is("restored where the entry asks for the journal", b, false, "journalAccess")
	// No other save pins it, and none of it but the confirmation does.
	if _, err := b.Save(ctx, actor, Changes{Operations: []Operation{{Op: OpCreate, Collection: "zones", LocalID: "lan", Value: json.RawMessage(`{"name":"LAN"}`)}}}); err != nil {
		t.Fatal(err)
	}
	is("after a save of something else", b, false, "journalAccess")
	refused("a save of its settings while it waits", "config.addons.grantsNotConfirmed", save(b, OpReplace, on, ""))
	// A record that a client sends is none.
	refused("a save that claims the record", "VALIDATION_FAILED", save(b, OpReplace, `{"id":"`+id+`","enabled":true,"confirmedGrants":["journalAccess"]}`, ""))
	refused("a confirmation of the entry without its grant", "PRECONDITION_REQUIRED", save(b, OpReplace, on, digest(withJournal)))
	is("after the refused saves", b, false, "journalAccess")
	// Turning it off is always possible.
	if err := save(b, OpReplace, off, ""); err != nil {
		t.Errorf("turning it off while it waits: %v", err)
	}
	if err := save(b, OpReplace, on, digest(withJournal), "journalAccess"); err != nil {
		t.Fatalf("the confirmation: %v", err)
	}
	is("confirmed", b, true, "")

	// The record travels with a backup: the same grant needs no second confirmation, fewer grants need none, and one
	// more does.
	same, _ := restored(b, withJournal)
	is("restored with the confirmed grant", same, true, "")
	fewer, _ := restored(b, plain)
	is("restored where the entry asks for less", fewer, true, "")
	more, _ := restored(b, withBoth)
	is("restored where the entry asks for more", more, false, "pfblockerngAccess")
	// The confirmation names every grant of the entry, as the dialog shows them.
	refused("confirming only the grant that is new", "PRECONDITION_REQUIRED", save(more, OpReplace, on, digest(withBoth), "pfblockerngAccess"))
	if err := save(more, OpReplace, on, digest(withBoth), "journalAccess", "pfblockerngAccess"); err != nil {
		t.Errorf("confirming the entry's grants: %v", err)
	}
	is("the grants confirmed", more, true, "")

	// The server keeps the record: a client can neither set it nor drop it, so a backup has what was confirmed.
	c, _ := box(withJournal)
	refused("an install that claims the record", "PRECONDITION_REQUIRED", save(c, OpCreate, `{"id":"`+id+`","enabled":false,"confirmedGrants":["journalAccess"]}`, ""))
	if err := save(a, OpReplace, `{"id":"`+id+`","enabled":true,"confirmedGrants":["journalAccess"]}`, ""); err != nil {
		t.Fatal(err)
	}
	claimed, _ := restored(a, withJournal)
	is("restored from a box where a client claimed the record", claimed, false, "journalAccess")
	if err := save(b, OpReplace, on, ""); err != nil {
		t.Fatal(err)
	}
	kept, _ := restored(b, withJournal)
	is("restored from a box where a client left the record out", kept, true, "")
	if entry, _, err := b.Get(ctx, "addons", id); err != nil || !slices.Equal(entryGrants(t, entry.Value), []string{"journalAccess"}) {
		t.Errorf("the saved entry's record: %s %v", entry.Value, err)
	}

	// Neither does an install that claims it where the entry asks for nothing.
	d, dSource := box(plain)
	if err := save(d, OpCreate, `{"id":"`+id+`","enabled":true,"confirmedGrants":["journalAccess"]}`, ""); err != nil {
		t.Fatal(err)
	}
	claimedAtInstall, _ := restored(d, withJournal)
	is("restored from a box where the install claimed the record", claimedAtInstall, false, "journalAccess")
	// A save without a confirmation records nothing, whatever the catalog's entry asks for by then; and a confirmation
	// records only for an add-on that is installed, which is what grantsConfirmed looks at.
	dSource.Store(withJournal)
	if err := save(d, OpReplace, on, ""); err != nil {
		t.Fatal(err)
	}
	if got := record(d); got != "" {
		t.Errorf("the record after a save without a confirmation: %q", got)
	}
	const removed = `{"id":"` + id + `","enabled":false,"installed":false}`
	if err := save(d, OpReplace, removed, digest(withJournal)); err != nil {
		t.Fatal(err)
	}
	if got := record(d); got != "" {
		t.Errorf("the record of an add-on uninstalled with the entry named and no grant confirmed: %q", got)
	}
	is("uninstalled", d, false, "")
	// The record ends with the install that it was confirmed for.
	if err := save(b, OpReplace, removed, ""); err != nil {
		t.Fatal(err)
	}
	if got := record(b); got != "" {
		t.Errorf("the record of an uninstalled add-on: %q", got)
	}

	// So it does with an uninstall that keeps the settings.
	view, _, err := same.Get(ctx, "addons", id)
	if err != nil || record(same) != "journalAccess" {
		t.Fatalf("the restored box's record: %q (%v)", record(same), err)
	}
	uninstall, err := ObjectChange(OpDelete, "addons", id, &view.Version, nil)
	if err == nil {
		uninstall, err = uninstall.UninstallAddon("keep")
	}
	if err == nil {
		_, err = same.Save(ctx, actor, uninstall)
	}
	if got := record(same); err != nil || got != "" {
		t.Errorf("the record of an add-on uninstalled with its settings kept: %q (%v)", got, err)
	}

	// A waiting add-on's settings are not checked against the entry that nobody confirmed: a setting that it newly
	// requires does not stop the restore.
	needs := grantCatalog(t, journal+`"properties": [{ "name": "token", "type": "string", "required": true, "title": "Token" }],`)
	strict, _ := restored(a, needs)
	is("restored where the entry asks for the journal and a setting", strict, false, "journalAccess")

	// Restored before the catalog was downloaded, the add-on has no entry. Once the catalog lists one that asks for a
	// grant, the add-on waits, with no save in between; turned off and on again, it waits too.
	late, source := restored(a, addon.EmptyCatalog())
	is("restored without a catalog", late, false, "")
	source.Store(withJournal)
	is("the catalog arrived", late, false, "journalAccess")
	if err := save(late, OpReplace, off, ""); err != nil {
		t.Fatalf("turning it off: %v", err)
	}
	refused("turning it on again", "VALIDATION_FAILED", save(late, OpReplace, on, ""))
	if err := save(late, OpReplace, on, digest(withJournal), "journalAccess"); err != nil {
		t.Fatalf("turning it on with the confirmation: %v", err)
	}
	is("turned on with the confirmation", late, true, "")

	// The settings sync restores what another box saved, through the repository's form. The second box waits in the same
	// way and the sync does not stop; confirmed there, a later sync from the first box, whose entry records no grant,
	// does not undo it. A confirmation on the first box travels: the second box then needs none.
	var second *Store
	synced := func(from, to *Store) {
		t.Helper()
		backup, err := from.Export(ctx, "", true)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := SplitForSync(backup, nil, "fw1", nil)
		if err != nil {
			t.Fatal(err)
		}
		// The record is in the folder that every node shares, so a node reads what another confirmed.
		if record := strings.Contains(string(tree[syncShared+"/"+syncConfig]), `"confirmedGrants"`); record != (from == second) {
			t.Fatalf("the shared folder holds a record: %v", record)
		}
		docs, err := JoinFromSync(tree, nil, "fw1")
		if err != nil {
			t.Fatal(err)
		}
		head, err := to.RealizationInput(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := to.Restore(ctx, actor, head.SavedVersion, docs); err != nil {
			t.Fatalf("sync: %v", err)
		}
	}
	first, _ := box(plain)
	if err := save(first, OpCreate, on, ""); err != nil {
		t.Fatal(err)
	}
	second, _ = box(withJournal)
	synced(first, second)
	is("synced where the entry asks for the journal", second, false, "journalAccess")
	if err := save(second, OpReplace, on, digest(withJournal), "journalAccess"); err != nil {
		t.Fatalf("the confirmation on the second box: %v", err)
	}
	third, _ := box(withJournal)
	synced(second, third)
	is("synced from the box that confirmed", third, true, "")
	confirmed, err := second.RealizationInput(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	synced(first, second)
	is("synced again after the confirmation", second, true, "")
	// That sync took the record away and changed nothing that runs, so it leaves nothing to apply.
	if after, err := second.RealizationInput(ctx, nil); err != nil || record(second) != "" || !SameRealization(confirmed, after) {
		t.Errorf("after the later sync: record %q, same realization %v (%v)", record(second), err == nil && SameRealization(confirmed, after), err)
	}
}

// entryGrants is the record of confirmed grants in a saved add-on entry.
func entryGrants(t *testing.T, value json.RawMessage) []string {
	t.Helper()
	var entry struct{ ConfirmedGrants []string }
	if err := json.Unmarshal(value, &entry); err != nil {
		t.Fatal(err)
	}
	return entry.ConfirmedGrants
}
