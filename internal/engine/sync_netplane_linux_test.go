package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/secret"
)

const syncNetplaneOf = `{"schemaVersion":1,"devices":[{"id":"theirs","name":"Theirs","driver":"snmp","endpoint":"192.0.2.7","enabled":true,"pollInterval":60,"secrets":{"community":"their-community"}}]}`

func (f *syncFixture) saveDevice(t *testing.T, id, version, community string) {
	t.Helper()
	device := config.NetplaneDevice{ID: id, Name: "Device " + id, Driver: "snmp", Endpoint: "192.0.2.1", Enabled: true, PollInterval: time.Minute, Version: config.Version(version),
		Secrets: map[string]secret.SecretValue{"community": secret.SecretValue(community)}}
	if err := f.store.SaveNetplaneDevices(t.Context(), config.SystemActor(), device); err != nil {
		t.Fatal(err)
	}
}

// devicesOf are the saved devices as "<id> <community>".
func (f *syncFixture) devicesOf(t *testing.T) (out []string) {
	t.Helper()
	saved, err := f.store.NetplaneDevices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range saved {
		out = append(out, device.ID+" "+string(device.Secrets["community"]))
	}
	return out
}

// committed is the devices document of the local head, "" without one.
func (f *syncFixture) committed(t *testing.T) string {
	t.Helper()
	if f.git(t, "ls-tree", "--name-only", "HEAD", "--", syncNetplanePath) == "" {
		return ""
	}
	return f.git(t, "cat-file", "blob", "HEAD:"+syncNetplanePath)
}

func (f *syncFixture) include(t *testing.T, include bool) {
	t.Helper()
	if err := f.sync.setNetplane(include); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if got := f.committed(t) != ""; got != include {
		t.Fatalf("included %v, want %v", got, include)
	}
}

// Netplane's devices come into the repository when chosen, encrypted, and leave it when chosen again.
func TestSyncNetplaneSwitch(t *testing.T) {
	f := newSyncFixture(t)
	audits, err := audit.Open(t.Context(), f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	api := f.api(audits)
	all := []authz.Capability{authz.BackupsCreate, authz.BackupsExportSecrets}
	const on = `{"password":"unique-admin-password-41","include":true}`
	if w := f.call(api, http.MethodPut, "/api/v1/sync/netplane", on, all...); w.Code != http.StatusConflict {
		t.Fatalf("chosen while sync is off: %d %s", w.Code, w.Body)
	}
	f.enable(t)
	f.sync.cycle(t.Context())
	f.saveDevice(t, "sw", "0", "first-community")
	first := f.head(t)
	f.sync.cycle(t.Context())
	if f.head(t) != first || f.committed(t) != "" {
		t.Fatalf("a device was committed unasked: %s", f.git(t, "show", "--stat", "HEAD"))
	}
	for _, refused := range []struct {
		body string
		caps []authz.Capability
		code int
	}{{on, []authz.Capability{authz.BackupsCreate}, http.StatusForbidden}, {`{"password":"wrong-password","include":true}`, all, http.StatusForbidden},
		{`{"password":"unique-admin-password-41"}`, all, http.StatusBadRequest}} {
		if w := f.call(api, http.MethodPut, "/api/v1/sync/netplane", refused.body, refused.caps...); w.Code != refused.code {
			t.Fatalf("%s with %v: %d %s", refused.body, refused.caps, w.Code, w.Body)
		}
	}
	var status syncStatus
	w := f.call(api, http.MethodPut, "/api/v1/sync/netplane", on, all...)
	if err := json.Unmarshal(w.Body.Bytes(), &status); w.Code != http.StatusOK || err != nil || !status.Netplane {
		t.Fatalf("choose: %d %s", w.Code, w.Body)
	}
	if len(f.sync.poke) != 1 {
		t.Error("the choice waits for the next timer")
	}
	f.sync.cycle(t.Context())
	if doc := f.committed(t); !strings.Contains(doc, `"id": "sw"`) || !strings.Contains(doc, "ENC[age:") || strings.Contains(doc, "first-community") {
		t.Fatalf("committed:\n%s", doc)
	}
	if st, _ := f.sync.load(); st.Netplane != nil {
		t.Fatal("the choice outlived its commit")
	}
	if status, err := f.sync.status(t.Context()); err != nil || !status.Netplane {
		t.Fatalf("status once committed: %+v %v", status, err)
	}
	// Each change of a device is a commit that names it.
	saved, err := f.store.NetplaneDevices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f.saveDevice(t, "sw", string(saved[0].Version), "second-community")
	f.sync.cycle(t.Context())
	if subject := f.git(t, "log", "-1", "--format=%s"); !strings.Contains(subject, `"Device sw"`) {
		t.Errorf("subject = %q", subject)
	}
	id, err := f.sync.identity()
	if err != nil {
		t.Fatal(err)
	}
	tree, err := f.sync.headTree(t.Context(), f.head(t), "a")
	if err == nil {
		tree, err = config.DecryptSecrets(tree, id)
	}
	if err != nil || !strings.Contains(string(tree[syncNetplanePath]), "second-community") {
		t.Fatalf("decrypted %s: %v", tree[syncNetplanePath], err)
	}
	if w := f.call(api, http.MethodPut, "/api/v1/sync/netplane", `{"password":"unique-admin-password-41","include":false}`, all...); w.Code != http.StatusOK {
		t.Fatalf("leave out: %d %s", w.Code, w.Body)
	}
	f.sync.cycle(t.Context())
	if doc := f.committed(t); doc != "" {
		t.Fatalf("left out, committed %q", doc)
	}
	if status, err := f.sync.status(t.Context()); err != nil || status.Netplane {
		t.Fatalf("status after leaving the devices out: %+v %v", status, err)
	}
	if got := f.devicesOf(t); len(got) != 1 {
		t.Fatalf("leaving them out changed the node's devices: %v", got)
	}
	// A restore can change a device beside another setting: a commit without the devices does not name it.
	docs, err := f.store.Export(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	head, err := f.store.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	restore, err := f.store.PrepareRestore(t.Context(), config.SystemActor(), head.SavedVersion, config.RestoreDocuments{Configuration: docs.Configuration, Netplane: json.RawMessage(syncNetplaneOf)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = restore.Publish(t.Context())
	if err = errors.Join(err, restore.Close()); err != nil {
		t.Fatal(err)
	}
	f.sync.cycle(t.Context())
	if message := f.git(t, "log", "-1", "--format=%B"); !strings.Contains(message, `D zones/`) || strings.Contains(message, "Theirs") || strings.Contains(message, "netplane") {
		t.Errorf("a commit without the devices says:\n%s", message)
	}
	events, err := audits.ListEvents(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var targets []string
	for _, e := range events {
		if e.Action == audit.ActionSyncSettingsChanged && e.Result == audit.ResultSuccess {
			targets = append(targets, e.Target)
		}
	}
	if got := strings.Join(targets, ","); !strings.Contains(got, "netplane included") || !strings.Contains(got, "netplane excluded") {
		t.Errorf("audited %v", targets)
	}
}

// A device removed before its owner chose to include the devices never reaches the repository, not even in a commit of
// a version the node still had to write. From then on each version is committed with the devices it had.
func TestSyncNetplaneLeavesOutEarlierDevices(t *testing.T) {
	for _, saveAfter := range []bool{true, false} { // whether the removal is an earlier version, or the newest
		f := newSyncFixture(t)
		f.enable(t)
		f.sync.cycle(t.Context())
		remove := func(id string) {
			saved, err := f.store.NetplaneDevices(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(saved, func(d config.NetplaneDevice) bool { return d.ID == id })
			if err = f.store.DeleteNetplaneDevice(t.Context(), config.SystemActor(), id, &saved[i].Version); err != nil {
				t.Fatal(err)
			}
		}
		f.saveDevice(t, "sw", "0", "my-community")
		f.saveDevice(t, "retired", "0", "retired-community")
		remove("retired")
		if saveAfter {
			f.saveZone(t, "Guests")
		}
		f.include(t, true)
		if doc := f.committed(t); !strings.Contains(doc, `"sw"`) {
			t.Fatalf("committed %q", doc)
		}
		if history := f.git(t, "log", "-p", "--format=%B"); strings.Contains(history, "retired") {
			t.Errorf("save after the removal %v: the history holds the removed device:\n%s", saveAfter, history)
		}
		before := f.head(t)
		f.saveDevice(t, "brief", "0", "brief-community")
		remove("brief")
		f.sync.cycle(t.Context())
		if n := strings.TrimSpace(f.git(t, "rev-list", "--count", before+"..HEAD")); n != "2" {
			t.Errorf("%s commits for the two versions after the choice", n)
		}
	}
}

// deviceChanges are the devices a preview lists, as "<change> <id> <fields> <new address>".
func deviceChanges(p syncImportPreview) (out []string) {
	for _, c := range p.Changes {
		if c.Collection == config.CollectionNetplaneDevices {
			out = append(out, fmt.Sprintf("%s %s %v %s", c.Change, c.ID, c.Fields, c.Endpoint))
		}
	}
	slices.Sort(out)
	return out
}

// A node that takes a head follows it: its devices become the head's, or stay its own when the head has none.
func TestSyncNetplaneImport(t *testing.T) {
	f := newImportFixture(t)
	f.saveDevice(t, "mine", "0", "my-community")
	f.otherSaveTree(t, addZone("Remote"), func(tree config.SyncTree) { tree[syncNetplanePath] = []byte(syncNetplaneOf) })
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if len(p.Errors) != 0 || p.NetplaneChanges == nil || p.NetplaneChanges.Created != 1 || p.NetplaneChanges.Deleted != 1 {
		t.Fatalf("preview %+v, devices %+v", p, p.NetplaneChanges)
	}
	if got := deviceChanges(p); !slices.Equal(got, []string{"created theirs [] 192.0.2.7", "deleted mine [] "}) {
		t.Fatalf("listed %q", got)
	}
	if code, body := f.accept(t, p, "accept-1", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	if got := f.devicesOf(t); len(got) != 1 || got[0] != "theirs their-community" {
		t.Fatalf("devices %v", got)
	}
	head := f.head(t)
	f.sync.cycle(t.Context())
	if f.head(t) != head {
		t.Fatalf("the devices taken were committed again: %s", f.git(t, "show", "HEAD"))
	}

	// An address that changes is shown, as the device's credentials follow it; another change shows none.
	for _, change := range []struct{ old, new, listed string }{
		{"192.0.2.7", "198.51.100.9", "updated theirs [endpoint] 198.51.100.9"}, {`"Theirs"`, `"Renamed"`, "updated theirs [name] "},
	} {
		f.otherSaveTree(t, func(map[string]any) {}, func(tree config.SyncTree) {
			tree[syncNetplanePath] = []byte(strings.Replace(syncNetplaneOf, change.old, change.new, 1))
		})
		f.pull(t, f.remote, false)
		if got := deviceChanges(f.preview(t)); !slices.Equal(got, []string{change.listed}) {
			t.Fatalf("listed %q, want %q", got, change.listed)
		}
	}

	// The other node leaves them out: this one keeps its own, and does not bring them back.
	f.otherSave(t, func(map[string]any) {})
	f.pull(t, f.remote, false)
	if p = f.preview(t); len(p.Errors) != 0 || p.NetplaneChanges != nil {
		t.Fatalf("preview without devices: %+v, devices %+v", p, p.NetplaneChanges)
	}
	if code, body := f.accept(t, p, "accept-2", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	f.sync.cycle(t.Context())
	if got := f.devicesOf(t); len(got) != 1 || f.committed(t) != "" {
		t.Fatalf("devices %v, committed %q", got, f.committed(t))
	}
}

// Accepting a head takes its choice too: one made here just before and not committed yet does not undo it, and none is
// taken while the accept saves.
func TestSyncNetplaneImportDropsTheChoice(t *testing.T) {
	for _, theirs := range []bool{true, false} {
		f := newImportFixture(t)
		f.saveDevice(t, "mine", "0", "my-community")
		f.sync.cycle(t.Context())
		head := f.otherSaveTree(t, addZone("Remote"), func(tree config.SyncTree) {
			if theirs {
				tree[syncNetplanePath] = []byte(syncNetplaneOf)
			}
		})
		f.pull(t, f.remote, false)
		p := f.preview(t)
		if err := f.sync.setNetplane(!theirs); err != nil {
			t.Fatal(err)
		}
		if _, err := f.sync.reserveImport(head, syncReservation{OperationID: "held"}); err != nil {
			t.Fatal(err)
		}
		if err := f.sync.setNetplane(!theirs); !errors.Is(err, errSyncAcceptInProgress) {
			t.Errorf("included %v: chosen while an import is accepted: %v", theirs, err)
		}
		f.sync.releaseImport("held")
		if code, body := f.accept(t, p, "accept-1", nil); code != http.StatusOK {
			t.Fatalf("accept: %d %s", code, body)
		}
		f.sync.cycle(t.Context())
		if f.head(t) != head || f.committed(t) != "" != theirs {
			t.Errorf("included %v: the accept was undone: %s", theirs, f.git(t, "show", "--stat", "HEAD"))
		}
	}
}

// An import with devices that may not be saved is refused before anything is.
func TestSyncNetplaneImportRefused(t *testing.T) {
	f := newImportFixture(t)
	f.otherSaveTree(t, addZone("Remote"), func(tree config.SyncTree) {
		tree[syncNetplanePath] = []byte(strings.Replace(syncNetplaneOf, `"pollInterval":60`, `"pollInterval":0`, 1))
	})
	f.pull(t, f.remote, false)
	p := f.preview(t)
	if len(p.Errors) != 1 {
		t.Fatalf("preview %+v", p)
	}
	// The preview gives no saved version for a head it refuses: an accept sent without the page names the node's.
	head, err := f.store.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p.ExpectedSavedVersion = head.SavedVersion
	if code, body := f.accept(t, p, "accept-1", nil); code == http.StatusOK {
		t.Fatalf("accepted: %s", body)
	}
	if after, err := f.store.Snapshot(t.Context()); err != nil || after.SavedVersion != head.SavedVersion || len(f.devicesOf(t)) != 0 {
		t.Fatalf("saved version %s, was %s: %v", after.SavedVersion, head.SavedVersion, err)
	}
}

// Keeping is refused over a devices document of a newer schema also by a node that leaves the devices out, whose
// commit would remove a document it cannot read.
func TestSyncNetplaneKeepNewerSchema(t *testing.T) {
	f := newImportFixture(t)
	theirs := f.otherSaveTree(t, addZone("Remote"), func(tree config.SyncTree) {
		tree[syncNetplanePath] = []byte(strings.Replace(syncNetplaneOf, `"schemaVersion":1`, `"schemaVersion":2`, 1))
	})
	f.pull(t, f.remote, false)
	if code, body := f.keep(t, theirs); code == http.StatusOK || f.head(t) == theirs || !strings.Contains(body, syncNetplanePath) {
		t.Fatalf("keep: %d %s", code, body)
	}
}

// Keeping this node's settings keeps whether its own history includes the devices, whatever the held head does.
func TestSyncNetplaneKeep(t *testing.T) {
	for _, mine := range []bool{true, false} {
		f := newImportFixture(t)
		f.saveDevice(t, "mine", "0", "my-community")
		f.sync.cycle(t.Context())
		if mine {
			f.include(t, true)
		}
		theirs := f.otherSaveTree(t, addZone("Remote"), func(tree config.SyncTree) {
			if !mine {
				tree[syncNetplanePath] = []byte(syncNetplaneOf)
			}
		})
		f.pull(t, f.remote, false)
		if code, body := f.keep(t, theirs); code != http.StatusOK {
			t.Fatalf("keep: %d %s", code, body)
		}
		if doc := f.committed(t); strings.Contains(doc, `"mine"`) != mine || strings.Contains(doc, "theirs") {
			t.Errorf("included %v, committed %q", mine, doc)
		}
	}
}

// A keep that the engine's stop ends once the branch moved, or that fails, still has this node's own choice: the next
// commit takes it, and not the held head's, whose devices would bring this node's credentials into the repository.
func TestSyncNetplaneKeepInterrupted(t *testing.T) {
	for _, mine := range []bool{true, false} {
		for _, stops := range []bool{true, false} {
			f := newImportFixture(t)
			f.saveDevice(t, "mine", "0", "my-community")
			f.sync.cycle(t.Context())
			if mine {
				f.include(t, true)
			}
			theirs := f.otherSaveTree(t, addZone("Remote"), func(tree config.SyncTree) {
				if !mine {
					tree[syncNetplanePath] = []byte(syncNetplaneOf)
				}
			})
			f.pull(t, f.remote, false)
			f.sync.crash = func(point string) error {
				if point != "keep-moved" {
					return nil
				}
				if stops {
					panic(point)
				}
				return errors.New(point)
			}
			func() {
				defer func() { _ = recover() }()
				if err := f.sync.keep(t.Context(), theirs); err == nil {
					t.Error("kept")
				}
			}()
			f.sync.crash = nil
			if moved := f.head(t) == theirs; moved != stops {
				t.Fatalf("the branch moved: %v", moved)
			}
			f.sync.cycle(t.Context())
			if doc := f.committed(t); strings.Contains(doc, `"mine"`) != mine || strings.Contains(doc, "theirs") {
				t.Errorf("included %v, stopped %v: committed %q", mine, stops, doc)
			}
			if code, body := f.keep(t, theirs); code != http.StatusOK {
				t.Fatalf("keep again: %d %s", code, body)
			}
			if doc := f.committed(t); strings.Contains(doc, `"mine"`) != mine || strings.Contains(doc, "theirs") {
				t.Errorf("included %v, stopped %v: kept %q", mine, stops, doc)
			}
			if st := f.state(t); st.Netplane != nil {
				t.Errorf("included %v, stopped %v: the choice outlived its commit", mine, stops)
			}
		}
	}
}

// A new history starts with the devices when the old one had them; a node that joins a repository follows that one.
func TestSyncNetplaneReset(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.saveDevice(t, "sw", "0", "my-community")
	f.include(t, true)
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.enable(t)
	f.sync.cycle(t.Context())
	if !strings.Contains(f.committed(t), `"sw"`) {
		t.Fatal("the new history lacks the devices")
	}
}

func TestSyncNetplaneJoin(t *testing.T) {
	for _, included := range []bool{true, false} {
		f := newJoinFixture(t)
		f.a.saveDevice(t, "sw", "0", "a-community")
		if included {
			f.a.include(t, true)
			f.a.pushOut(t)
		}
		f.b.saveDevice(t, "own", "0", "b-community")
		chosen := true
		st, err := f.b.sync.load()
		if err == nil {
			st.Netplane = &chosen // left from a history before this one
			err = f.b.sync.save(st)
		}
		if err != nil {
			t.Fatal(err)
		}
		f.fetch(t)
		if code, body := f.join(t, "join-1", map[string]string{f.mgmt: f.lan}); code != http.StatusOK {
			t.Fatalf("join: %d %s", code, body)
		}
		want := "own b-community"
		if included {
			want = "sw a-community"
		}
		if got := f.b.devicesOf(t); len(got) != 1 || got[0] != want {
			t.Errorf("included %v: devices %v", included, got)
		}
		head := f.b.head(t)
		f.b.sync.cycle(t.Context())
		if f.b.head(t) != head || f.b.committed(t) != "" != included {
			t.Errorf("included %v: the joined node committed %s", included, f.b.git(t, "show", "--stat", "HEAD"))
		}
	}
}
