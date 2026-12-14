package engine

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/gitsync"
)

// sealedValues are the ENC[age:…] values of the local repository's files, as age files.
func (f *syncFixture) sealedValues(t *testing.T) [][]byte {
	t.Helper()
	enc := regexp.MustCompile(`ENC\[age:([A-Za-z0-9+/=]+)\]`)
	var out [][]byte
	err := filepath.WalkDir(f.sync.repo, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range enc.FindAllSubmatch(data, -1) {
			raw, err := base64.StdEncoding.DecodeString(string(m[1]))
			if err != nil {
				return err
			}
			out = append(out, raw)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Starting a new history removes the identity, the history and what it left, and keeps the keys, the signers and the
// settings; the node then pushes one root commit of its saved head, encrypted to a new identity only.
func TestSyncResetStartsANewHistory(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	latest := f.saveZone(t, "Guests")
	f.sync.cycle(t.Context())
	if len(f.commits(t)) != 2 {
		t.Fatalf("commits before the reset: %q", f.commits(t))
	}
	old, err := f.sync.identity()
	if err != nil {
		t.Fatal(err)
	}
	f.result(t, f.head(t), "pushed")
	if err = f.sync.reset(t.Context()); err != errSyncEnabled {
		t.Fatalf("reset while enabled: %v", err)
	}
	if err = f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	before, _ := f.sync.load()
	if before.Accepted == "" || before.Processed == 0 {
		t.Fatalf("nothing to forget: %+v", before)
	}
	// Heads a pull held and refused, a fetch not restored from and its bundle: all of the old history.
	before.Held, before.Refused = &syncHead{Head: before.Accepted}, &syncHead{Head: before.Accepted}
	if err = f.sync.save(before); err != nil {
		t.Fatal(err)
	}
	f.sync.fetch = &syncFetchState{}
	bundle := filepath.Join(f.sync.inbox, gitsync.InboxBundle)
	if err = os.WriteFile(bundle, []byte("bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	deploy, signing := f.sync.publicKey("deploy"), f.sync.publicKey("signing")
	if err = f.sync.reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	st, _ := f.sync.load()
	if _, err := os.Stat(bundle); !errors.Is(err, os.ErrNotExist) || f.sync.fetch != nil || f.sync.probe != nil {
		t.Fatalf("the reset kept the fetch %+v, its bundle (%v) or the probe %+v", f.sync.fetch, err, f.sync.probe)
	}
	if id, _ := f.sync.identity(); id != nil || st.Processed != 0 || st.Accepted != "" || st.ExportedRecipient != "" || st.LastPush != nil || st.Held != nil || st.Refused != nil {
		t.Fatalf("after the reset: identity %v, %+v", id, st)
	}
	if st.RepositoryURL != before.RepositoryURL || st.HostKey != before.HostKey || st.NodeName != before.NodeName ||
		!slices.Equal(st.AllowedSigners, before.AllowedSigners) || f.sync.publicKey("deploy") != deploy || f.sync.publicKey("signing") != signing {
		t.Fatalf("the reset changed what it keeps: %+v, was %+v", st, before)
	}
	if entries, _ := os.ReadDir(f.sync.repo); len(entries) != 0 {
		t.Fatalf("the local repository still holds %v", entries)
	}
	if err = f.sync.restorable(t.Context(), st); err != nil {
		t.Fatalf("a restore or join after the reset: %v", err)
	}
	if err = f.sync.setEnabled(t.Context(), true); err != errSyncIdentityRequired {
		t.Fatalf("enable without a new identity: %v", err)
	}
	if _, err = f.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err = f.sync.setEnabled(t.Context(), true); err != errSyncIdentityNotExported {
		t.Fatalf("enable without exporting the new identity: %v", err)
	}
	f.exportIdentity(t)
	// The probe that found the repository empty before the old history was pushed to it no longer counts.
	if err = f.sync.setEnabled(t.Context(), true); err != errSyncProbePending {
		t.Fatalf("enable on the probe from before the reset: %v", err)
	}
	f.probed(true)
	if err = f.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	pushes := f.pushes()
	f.sync.cycle(t.Context())
	if f.pushes() != pushes+1 {
		t.Fatal("the new history's commit was not pushed")
	}
	if got := f.commits(t); len(got) != 1 || got[0] != string(latest) {
		t.Fatalf("commits after the reset: %q, want one of %s", got, latest)
	}
	if parents := strings.Fields(f.git(t, "rev-list", "--parents", "-n1", "HEAD")); len(parents) != 1 {
		t.Fatalf("the new history's first commit has parents: %v", parents)
	}
	current, _ := f.sync.identity()
	sealed := f.sealedValues(t)
	if len(sealed) == 0 {
		t.Fatal("the new repository holds no secret to check")
	}
	for _, v := range sealed {
		if _, err := age.Decrypt(bytes.NewReader(v), old); err == nil {
			t.Fatal("a secret of the new history decrypts with the retired identity")
		}
		if _, err := age.Decrypt(bytes.NewReader(v), current); err != nil {
			t.Fatalf("a secret of the new history does not decrypt with the new identity: %v", err)
		}
	}
}

// A reset stopped after removing the identity refuses enabling and generating until it runs again.
func TestSyncResetStoppedAfterTheIdentity(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stopped")
	f.sync.crash = func(point string) error {
		if point == "reset-identity" {
			return stop
		}
		return nil
	}
	if err := f.sync.reset(t.Context()); err != stop {
		t.Fatalf("reset: %v", err)
	}
	f.sync.crash = nil
	if err := f.sync.setEnabled(t.Context(), true); err != errSyncIdentityRequired {
		t.Fatalf("enable after a stopped reset: %v", err)
	}
	if _, err := f.sync.generateIdentity(t.Context()); err != errSyncIdentityInUse {
		t.Fatalf("generate after a stopped reset: %v", err)
	}
	if err := f.sync.reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sync.generateIdentity(t.Context()); err != nil {
		t.Fatalf("generate after the reset ran again: %v", err)
	}
}

// A removal of the local repository stopped part way is finished by the next reset, and leaves no history behind.
func TestSyncResetFinishesAnEmptyingStoppedPartWay(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	// As a removal stopped after renaming .git leaves it.
	if err := os.Rename(filepath.Join(f.sync.repo, ".git"), filepath.Join(f.sync.repo, syncResetGit)); err != nil {
		t.Fatal(err)
	}
	if head := f.head(t); head != "" {
		t.Fatalf("history left: %s", head)
	}
	if err := f.sync.reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(f.sync.repo); len(entries) != 0 {
		t.Fatalf("the local repository still holds %v", entries)
	}
}

// The history a removal stopped part way left is removed before a new history starts, even without a reset again.
func TestSyncNewRepositoryRemovesAStoppedResetsHistory(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	if err := os.Rename(filepath.Join(f.sync.repo, ".git"), filepath.Join(f.sync.repo, syncResetGit)); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.initRepository(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.sync.repo, syncResetGit)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old history stayed: %v", err)
	}
}

// A reset is refused while an accept is reserved or a restore is running or interrupted, and a URL change alone keeps the
// history, the identity and the accepted commit.
func TestSyncResetRefusalsAndAMoveKeepsTheHistory(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	f.sync.cycle(t.Context())
	f.result(t, f.head(t), "pushed")
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	st, _ := f.sync.load()
	id, _ := f.sync.identity()
	head := f.head(t)
	if err := f.sync.configure(t.Context(), "git@example.com:moved.git", syncTestHostKey, "a"); err != nil {
		t.Fatal(err)
	}
	moved, _ := f.sync.load()
	if now, _ := f.sync.identity(); f.head(t) != head || now.String() != id.String() || moved.Accepted != st.Accepted || moved.ExportedRecipient != st.ExportedRecipient {
		t.Fatalf("a move lost the history: head %s, accepted %q, was %+v", f.head(t), moved.Accepted, st)
	}
	reserved := moved
	reserved.Held = &syncHead{Head: head, Reservation: &syncReservation{OperationID: "op"}}
	if err := f.sync.save(reserved); err != nil {
		t.Fatal(err)
	}
	if err := f.sync.reset(t.Context()); err != errSyncAcceptInProgress {
		t.Fatalf("reset while an accept is reserved: %v", err)
	}
	if err := f.sync.save(moved); err != nil {
		t.Fatal(err)
	}
	f.sync.restoring = true
	if err := f.sync.reset(t.Context()); err != errSyncRestoreRunning {
		t.Fatalf("reset while a restore runs: %v", err)
	}
	f.sync.restoring = false
	f.git(t, "update-ref", syncRestoreRef, head)
	if err := f.sync.reset(t.Context()); err != errSyncRestoreInterrupted {
		t.Fatalf("reset during an interrupted restore: %v", err)
	}
	f.git(t, "update-ref", "-d", syncRestoreRef)
	if id, _ := f.sync.identity(); id == nil {
		t.Fatal("a refused reset removed the identity")
	}
}

// The API takes the password and backups.exportSecrets, and audits a reset as a settings change with the target reset.
func TestSyncResetAPI(t *testing.T) {
	f := newSyncFixture(t)
	f.enable(t)
	if err := f.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	audits, err := audit.Open(t.Context(), f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	api := f.api(audits)
	password := `{"password":"unique-admin-password-41"}`
	all := []authz.Capability{authz.BackupsCreate, authz.BackupsExportSecrets}
	for _, refused := range []struct {
		body string
		caps []authz.Capability
	}{{password, []authz.Capability{authz.BackupsCreate}}, {`{"password":"wrong-password"}`, all}, {`{}`, all}} {
		if w := f.call(api, http.MethodPost, "/api/v1/sync/reset", refused.body, refused.caps...); w.Code != http.StatusForbidden {
			t.Fatalf("reset with %s and %v: %d %s", refused.body, refused.caps, w.Code, w.Body)
		}
	}
	if id, _ := f.sync.identity(); id == nil {
		t.Fatal("a refused reset removed the identity")
	}
	if w := f.call(api, http.MethodPost, "/api/v1/sync/reset", password, all...); w.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	if id, _ := f.sync.identity(); id != nil {
		t.Fatal("the reset kept the identity")
	}
	events, err := audits.ListEvents(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(events, func(e audit.Event) bool {
		return e.Action == audit.ActionSyncSettingsChanged && e.Target == "reset" && e.Result == audit.ResultSuccess
	}) {
		t.Fatalf("no audited reset in %+v", events)
	}
}

// A node with a history of its own joins another repository once it starts a new history.
func TestSyncResetThenJoin(t *testing.T) {
	f := newJoinFixture(t)
	b := f.b
	if _, err := b.sync.generateIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.exportIdentity(t)
	b.probed(true)
	if err := b.sync.setEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	b.sync.cycle(t.Context())
	if err := b.sync.setEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	body := `{"allowedSigners":["` + f.a.state(t).AllowedSigners[0] + `"],"join":true}`
	if w := b.call(f.api, http.MethodPost, "/api/v1/sync/restore/fetch", body, restoreCaps...); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), string(syncRestoreCommits)) {
		t.Fatalf("join with a history of its own: %d %s", w.Code, w.Body)
	}
	if err := b.sync.reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.fetch(t)
	mapped := map[string]string{f.mgmt: f.lan}
	if code, body := f.join(t, "join-1", mapped); code != http.StatusOK {
		t.Fatalf("join after the reset: %d %s", code, body)
	}
	if st := b.state(t); !st.Enabled {
		t.Fatalf("settings after the join = %+v", st)
	}
	if lan := segmentID(t, b.store, "lan"); lan != f.lan {
		t.Fatalf("the joined node's LAN segment is %s, not the repository's %s", lan, f.lan)
	}
}

// A restore that saved the stores and stopped before its branch moved is reported until it is given up: by a move
// to another repository, or a reset; a new pin for the same repository keeps it.
func TestSyncStoppedRestoreForgottenOnMoveAndReset(t *testing.T) {
	for _, step := range []string{"move", "reset", "pin"} {
		t.Run(step, func(t *testing.T) {
			f := newSyncFixture(t)
			if err := f.sync.configure(t.Context(), "git@example.com:settings.git", syncTestHostKey, "a"); err != nil {
				t.Fatal(err)
			}
			st := f.state(t)
			st.BeforeRestore = &syncBeforeRestore{AllowedSigners: st.AllowedSigners}
			if err := f.sync.save(st); err != nil {
				t.Fatal(err)
			}
			if status, err := f.sync.status(t.Context()); err != nil || status.Unfinished == nil || status.Unfinished.Key != syncRestoreUnfinished {
				t.Fatalf("status of the stopped restore: %+v, %v", status.Unfinished, err)
			}
			var err error
			switch step {
			case "move":
				err = f.sync.configure(t.Context(), "git@example.com:moved.git", syncTestHostKey, "a")
			case "pin": // a new host key for the same repository keeps the restore to finish
				err = f.sync.configure(t.Context(), "git@example.com:settings.git", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGmU0ULK//EBrjsu3V7MJrI4LCXzTEiM45sNxEdmhDxC", "a")
			default:
				err = f.sync.reset(t.Context())
			}
			if err != nil {
				t.Fatal(err)
			}
			if status, err := f.sync.status(t.Context()); err != nil || (status.Unfinished != nil) != (step == "pin") {
				t.Fatalf("status after the %s: %+v, %v", step, status.Unfinished, err)
			}
		})
	}
}
