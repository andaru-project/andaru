package generation

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

const netDir = "/run/systemd/network/"

func deref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// create stores a generation whose files are named by basename under /run/systemd/network.
func create(t *testing.T, dir string, m Manifest, files map[string]string) int {
	t.Helper()
	contents := map[string][]byte{}
	m.Files = nil
	for name, body := range files {
		path := netDir + name
		if strings.HasPrefix(name, "/") {
			path = name // a service file outside networkd's directory
		}
		if name == filterEntry {
			path = name // the filter is a generation entry, not a file under /run
		}
		m.Files = append(m.Files, FileEntry{Path: path, Mode: modeFor(path)})
		contents[path] = []byte(body)
	}
	id, err := Create(dir, m, contents)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func numbered(t *testing.T, dir string) []string {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestCreateNumbersAndReadsBack(t *testing.T) {
	dir := Dir(t.TempDir())
	first := create(t, dir, Manifest{SavedVersion: "7", IdentityRevision: 9, ConfirmTimeoutSeconds: 120}, map[string]string{"50-andaru-a.network": "[Match]\n"})
	second := create(t, dir, Manifest{SavedVersion: "8"}, nil)
	if first != 1 || second != 2 {
		t.Fatalf("ids = %d, %d", first, second)
	}
	g, err := Read(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("[Match]\n"))
	if g.ID != 1 || g.SavedVersion != "7" || g.IdentityRevision != 9 || len(g.AuthorizationDigest) != 64 || len(g.Files) != 1 || g.Files[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("manifest = %+v", g.Manifest)
	}
	if g.State.State != Failed || !g.ReasonIs(ReasonNeverStarted) {
		t.Fatalf("state = %+v", g.State)
	}
	if err := g.verify(dir); err != nil {
		t.Fatal(err)
	}
}

func TestCreateRefusesForeignPath(t *testing.T) {
	for path, mode := range map[string]string{
		"/etc/passwd": "0644",
		"/run/systemd/network/10-netplan-eth0.network":         "0644",
		"/run/systemd/network/50-andaru-x/../../etc/y.network": "0644",
		"/run/systemd/system/sshd.service":                     "0644",
		"/run/systemd/system/andaru-pppoe-x/../sshd.service":   "0644",
		"/run/systemd/network/50-andaru-a.conf":                "0644",
		// Only the catch-all's exact path is Andaru's, not its prefix.
		"/run/systemd/network/51-andaru-other.network": "0644",
		// A session's password file is private, and only it may be.
		"/run/andaru-ppp/pp0.options":                  "0644",
		"/run/systemd/system/andaru-pppoe-pp0.service": "0600",
		"/run/andaru-ppp/pp0.started":                  "0600",
	} {
		dir := Dir(t.TempDir())
		_, err := Create(dir, Manifest{Files: []FileEntry{{Path: path, Mode: mode}}}, map[string][]byte{path: []byte("x")})
		if err == nil || len(numbered(t, dir)) != 0 {
			t.Fatalf("%s: err=%v, left %v", path, err, numbered(t, dir))
		}
	}
}

func TestCreateStoresCatchAll(t *testing.T) {
	dir := Dir(t.TempDir())
	id := create(t, dir, Manifest{}, map[string]string{"50-andaru-eth0.network": uplinkDHCP, "51-andaru-unclassified.network": string(catchAll.data)})
	if g, err := Read(dir, id); err != nil || len(g.Files) != 2 {
		t.Fatalf("%+v %v", g, err)
	}
}

func TestCreateRefusesMode(t *testing.T) {
	for _, mode := range []string{"0666", "0755", ""} {
		dir := Dir(t.TempDir())
		path := netDir + "50-andaru-a.network"
		if _, err := Create(dir, Manifest{Files: []FileEntry{{Path: path, Mode: mode}}}, map[string][]byte{path: nil}); err == nil {
			t.Fatalf("mode %q accepted", mode)
		}
	}
}

func TestVerifyDetectsCorruption(t *testing.T) {
	dir := Dir(t.TempDir())
	create(t, dir, Manifest{}, map[string]string{"50-andaru-a.network": "good"})
	g, _ := Read(dir, 1)
	stored := filepath.Join(dir, "1", "files", storedName(netDir+"50-andaru-a.network"))
	writeFile(t, stored, "evil")
	if g.verify(dir) == nil {
		t.Fatal("changed content verified")
	}
	os.Remove(stored)
	if g.verify(dir) == nil {
		t.Fatal("missing file verified")
	}
}

func TestTornFilesAreErrors(t *testing.T) {
	dir := Dir(t.TempDir())
	create(t, dir, Manifest{}, nil)
	writeFile(t, filepath.Join(dir, "1", "state.json"), "{")
	if _, err := Read(dir, 1); err == nil {
		t.Fatal("torn state.json read")
	}
	os.Remove(filepath.Join(dir, "1", "state.json"))
	writeFile(t, filepath.Join(dir, "pointers.json"), `{"confirmed":`)
	if _, _, err := List(dir); err == nil {
		t.Fatal("torn pointers.json listed")
	}
}

func TestListIgnoresStrangers(t *testing.T) {
	dir := Dir(t.TempDir())
	if p, items, err := List(dir); err != nil || len(items) != 0 || !reflect.DeepEqual(p, Pointers{}) {
		t.Fatalf("absent directory: %v %v %v", p, items, err)
	}
	create(t, dir, Manifest{}, nil)
	create(t, dir, Manifest{}, nil)
	for _, name := range []string{"abc", "0", "-1", "01", "baseline"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "7"), "")
	writeFile(t, filepath.Join(dir, "lock"), "")
	_, items, err := List(dir)
	if err != nil || len(items) != 2 || items[0].ID != 2 || items[1].ID != 1 {
		t.Fatalf("items = %+v, err = %v", items, err)
	}
}

func TestListSkipsIncompleteGeneration(t *testing.T) {
	dir := Dir(t.TempDir())
	create(t, dir, Manifest{}, nil)
	if err := os.Mkdir(filepath.Join(dir, "3"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, items, err := List(dir); err != nil || len(items) != 1 {
		t.Fatalf("items = %+v, err = %v", items, err)
	}
	if id := create(t, dir, Manifest{}, nil); id != 4 {
		t.Fatalf("id = %d, want 4", id)
	}
}

func TestReadReconcilesWithPointers(t *testing.T) {
	dir := Dir(t.TempDir())
	create(t, dir, Manifest{}, nil)
	for _, state := range []string{Awaiting, Activating} {
		writeFile(t, filepath.Join(dir, "1", "state.json"), `{"state":"`+state+`","previous":null}`)
		writeFile(t, filepath.Join(dir, "pointers.json"), `{"confirmed":null,"lastKnownGood":null,"pending":null,"live":null}`)
		if g, err := Read(dir, 1); err != nil || g.State.State != RolledBack || !g.ReasonIs(ReasonInterrupted) {
			t.Fatalf("%s without pending = %+v, %v", state, g.State, err)
		}
		writeFile(t, filepath.Join(dir, "pointers.json"), `{"confirmed":null,"lastKnownGood":null,"pending":1,"live":1}`)
		if g, _ := Read(dir, 1); g.State.State != state {
			t.Fatalf("%s while pending = %+v", state, g.State)
		}
	}
	writeFile(t, filepath.Join(dir, "pointers.json"), `{"confirmed":1,"lastKnownGood":null,"pending":null,"live":1}`)
	if g, _ := Read(dir, 1); g.State.State != Confirmed {
		t.Fatalf("confirmed pointer = %+v", g.State)
	}
}

// A reason saved as plain English before reasons had keys still loads: a rollback's code as its key, which the engine
// decides by, and any other as its text.
func TestReadLegacyReason(t *testing.T) {
	dir := Dir(t.TempDir())
	create(t, dir, Manifest{}, nil)
	writeFile(t, filepath.Join(dir, "pointers.json"), `{"confirmed":null,"lastKnownGood":null,"pending":null,"live":null}`)
	for reason, want := range map[string]msg.Key{
		`"reboot"`: ReasonReboot, `"requested"`: ReasonRequested, `"deadline (restored last-known-good)"`: ReasonDeadlineLastKnownGood,
		`"requested (restored last-known-good)"`: ReasonRequestedLastKnownGood, `"not verified in time: eth0 is degraded"`: msg.Detail,
		`{"message":"x","key":"generation.verify.linkState","params":{"interface":"eth0","state":"degraded"}}`: verifyLinkState,
	} {
		writeFile(t, filepath.Join(dir, "1", "state.json"), `{"state":"rolled_back","previous":null,"reason":`+reason+`}`)
		g, err := Read(dir, 1)
		if err != nil || !g.ReasonIs(want) {
			t.Fatalf("%s: %+v, %v", reason, g.Reason, err)
		}
		if want == msg.Detail && g.Reason.Error() != "not verified in time: eth0 is degraded" {
			t.Fatalf("legacy text = %q", g.Reason.Error())
		}
	}
	if err := (Realizer{}).Rollback(t.Context(), 1, "operator"); err == nil || !strings.Contains(err.Error(), "unknown reason") {
		t.Fatalf("an unknown rollback code = %v", err)
	}
}

// Two files that share a basename in different directories are both kept, and a generation stored before
// path-keyed storage, under basenames, still loads.
func TestStoreKeysFilesByPath(t *testing.T) {
	dir := t.TempDir()
	a, b := "/run/andaru-addons/one/certs/web.crt", "/run/andaru-addons/two/certs/web.crt"
	id, err := Create(dir, Manifest{Files: []FileEntry{{Path: a, Mode: "0400"}, {Path: b, Mode: "0400"}}}, map[string][]byte{a: []byte("one"), b: []byte("two")})
	if err != nil {
		t.Fatal(err)
	}
	g, err := Read(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Contents(dir, g)
	if err != nil {
		t.Fatal(err)
	}
	if string(got[a]) != "one" || string(got[b]) != "two" {
		t.Fatalf("contents = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, strconv.Itoa(id), "files", storedName(a))); err != nil {
		t.Fatalf("not stored path-keyed: %v", err)
	}

	legacy := filepath.Join(dir, "7")
	path := netDir + "50-andaru-lan.network"
	body := []byte("[Match]\nName=lan\n")
	writeFile(t, filepath.Join(legacy, "files", "50-andaru-lan.network"), string(body))
	sum := sha256.Sum256(body)
	writeFile(t, filepath.Join(legacy, "manifest.json"), `{"id":7,"savedVersion":"1","files":[{"path":"`+path+`","mode":"0644","sha256":"`+hex.EncodeToString(sum[:])+`"}]}`)
	old, err := Read(dir, 7)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Contents(dir, old); err != nil || string(got[path]) != string(body) {
		t.Fatalf("legacy contents = %q, %v", got, err)
	}
}
