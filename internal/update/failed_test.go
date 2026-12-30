package update

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	oldBoot = "boot-1"
	newBoot = "boot-2"
)

func failed(t *testing.T, raw string) *Failed {
	t.Helper()
	f, err := Record{Failed: json.RawMessage(raw)}.LastFailed()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func keys(messages []*msg.Error) []string {
	out := []string{}
	for _, m := range messages {
		out = append(out, string(m.Key))
	}
	return out
}

func TestReasonOfAFailedUpdate(t *testing.T) {
	for raw, want := range map[string]msg.Key{
		`{"image":"i","why":"checks","checks":[{"check":"engine"}]}`:         whyChecksText,
		`{"image":"i","why":"checks"}`:                                       whyUnknownResult,
		`{"image":"i","why":"boots"}`:                                        whyBootsText,
		`{"image":"i","why":"start"}`:                                        whyStartText,
		`{"image":"i","why":"left","checks":[{"check":"engine"}]}`:           whyLeftText,
		`{"image":"i","why":"snapshot","detail":"cp: No space left"}`:        whySnapshotText,
		`{"image":"i","why":"snapshot"}`:                                     whySnapshotText,
		`{"image":"i","why":"a reason of tomorrow"}`:                         whyOther,
		`{"image":"i","why":3,"checks":"none","version":[],"reverted":true}`: whyOther,
	} {
		f := failed(t, raw)
		if f == nil || f.Reason().Key != want {
			t.Errorf("%s: %+v, want %s", raw, f, want)
		}
	}
	if f := failed(t, `null`); f != nil {
		t.Errorf("no failed update is %+v", f)
	}
	if f, err := (Record{Failed: json.RawMessage(`{`)}).LastFailed(); f != nil || err == nil {
		t.Errorf("a damaged one is %+v, %v", f, err)
	}
}

func TestWhatTheCheckFound(t *testing.T) {
	found := func(faults ...Fault) []string { return keys(Failed{Checks: faults}.Found()) }
	for _, tc := range []struct {
		faults []Fault
		want   []string
	}{
		{nil, []string{}},
		{[]Fault{{CheckEngine, "andaru-engine.service"}, {CheckLists, ""}, {CheckNetwork, "lan0"}},
			[]string{string(foundEngine), string(foundLists), string(foundNetwork)}},
		// One that does not run gives no answer either: one line.
		{[]Fault{{CheckService, "kea-dhcp4.service"}, {CheckAnswer, "kea-dhcp4.service"}}, []string{string(foundService)}},
		{[]Fault{{CheckService, "andaru-web.service"}, {CheckWeb, "andaru-web.service"}}, []string{string(foundWeb)}},
		{[]Fault{{CheckRestart, "kea-dhcp4.service"}}, []string{string(foundRestart)}},
		{[]Fault{{CheckService, "kea-dhcp4.service"}, {CheckAnswer, "unbound.service"}}, []string{string(foundService), string(foundAnswer)}},
		{[]Fault{{CheckGeneration, "pointers"}, {CheckGeneration, "files"}}, []string{string(foundGeneration)}},
		{[]Fault{{"tomorrow", "x"}, {CheckService, ""}, {"", ""}}, []string{string(foundOther), string(foundOther)}},
	} {
		if got := found(tc.faults...); !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v, want %v", tc.faults, got, tc.want)
		}
	}
}

func TestNameOfAFailedUpdate(t *testing.T) {
	for _, tc := range []struct {
		f    Failed
		want string
	}{
		{Failed{Image: "i", OSName: "Andaru 0.6.0-a.2 (Fedora CoreOS 45.20261201.3.0)", Digest: "sha256:2"}, "0.6.0-a.2"},
		{Failed{Image: "i", OSName: "0.6.0"}, "0.6.0"},
		{Failed{Image: "i", Digest: "sha256:2"}, "sha256:2"},
		{Failed{Image: "i"}, "i"},
	} {
		if got := tc.f.Name(); got != tc.want {
			t.Errorf("%+v is named %q, want %q", tc.f, got, tc.want)
		}
	}
}

func TestStatusWithAFailedUpdate(t *testing.T) {
	old := &Deployment{Version: "1", Digest: "sha256:1"}
	bad := &Deployment{Version: "2", Digest: "sha256:2"}
	next := &Deployment{Version: "3", Digest: "sha256:3"}
	const undone = `{"image":"andaru/deploy/c.0","version":"Andaru 2 (Fedora CoreOS 45)","digest":"sha256:2","booted":"2026-12-29T10:00:00Z","at":"2026-12-29T10:10:00Z","why":"checks","reverted":true}`
	for _, tc := range []struct {
		name   string
		status Status
		record Record
		want   Status
		place  Place
	}{
		{"staged before the return",
			Status{State: StateStaged, Booted: old, Staged: bad, Available: bad, RebootNeeded: true, Boot: oldBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateUpToDate, Booted: old, Rollback: bad}, PlaceRollback},
		{"a second trial, by a rollback",
			Status{State: StateStaged, Booted: old, Rollback: bad, RollbackQueued: true, RebootNeeded: true, Boot: oldBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateUpToDate, Booted: old, Rollback: bad}, PlaceRollback},
		{"a second trial, with a newer one on offer",
			Status{State: StateStaged, Booted: old, Rollback: bad, Available: next, RollbackQueued: true, RebootNeeded: true, Boot: oldBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateAvailable, Booted: old, Rollback: bad, Available: next}, PlaceRollback},
		{"an error since, from what was known before",
			Status{State: StateError, Booted: old, Staged: bad, RebootNeeded: true, Boot: oldBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateError, Booted: old, Rollback: bad}, PlaceRollback},
		{"staged again",
			Status{State: StateStaged, Booted: old, Staged: bad, RebootNeeded: true, Boot: newBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateStaged, Booted: old, Staged: bad, RebootNeeded: true}, PlaceStaged},
		{"queued again in this boot",
			Status{State: StateStaged, Booted: old, Rollback: bad, RollbackQueued: true, RebootNeeded: true, Boot: newBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateStaged, Booted: old, Rollback: bad, RollbackQueued: true, RebootNeeded: true}, PlaceStaged},
		{"still what the registry has",
			Status{State: StateAvailable, Booted: old, Available: bad, Download: &DownloadEstimate{}, Boot: newBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateUpToDate, Booted: old}, PlaceAvailable},
		{"a newer one is offered",
			Status{State: StateAvailable, Booted: old, Rollback: bad, Available: next, Boot: newBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateAvailable, Booted: old, Rollback: bad, Available: next}, PlaceRollback},
		{"a newer one is staged",
			Status{State: StateStaged, Booted: old, Rollback: bad, Staged: next, RebootNeeded: true, Boot: oldBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateStaged, Booted: old, Rollback: bad, Staged: next, RebootNeeded: true}, PlaceRollback},
		{"a rebuild of the same version is another image",
			Status{State: StateAvailable, Booted: old, Available: &Deployment{Version: "2", Digest: "sha256:4"}, Boot: newBoot},
			Record{Failed: json.RawMessage(undone)},
			Status{State: StateAvailable, Booted: old, Available: &Deployment{Version: "2", Digest: "sha256:4"}}, ""},
		{"no way back",
			Status{State: StateUpToDate, Booted: bad, Boot: newBoot},
			Record{Failed: json.RawMessage(`{"image":"i","version":"Andaru 2 (Fedora CoreOS 45)","why":"checks","reverted":false}`)},
			Status{State: StateUpToDate, Booted: bad}, PlaceBooted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.status.WithFailed(tc.record, newBoot)
			if err != nil || got.Failed == nil || got.Failed.Place != tc.place {
				t.Fatalf("%+v, %v; want place %q", got.Failed, err, tc.place)
			}
			got.Failed, got.Boot = nil, ""
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(tc.want)
			if string(gotJSON) != string(wantJSON) {
				t.Errorf("got  %s\nwant %s", gotJSON, wantJSON)
			}
		})
	}
	// On trial again, also as another deployment of the same image, it has not failed yet.
	again := Record{Failed: json.RawMessage(undone), Trial: &Trial{Image: "andaru/deploy/c.1"}}
	if got, err := (Status{Booted: bad}).WithFailed(again, newBoot); err != nil || got.Failed != nil {
		t.Errorf("on trial: %+v, %v", got.Failed, err)
	}
	// Whatever passes later, the failure is history.
	if r := again.pass("andaru/deploy/d.0", []string{"andaru/deploy/d.0"}); r.Failed != nil || r.Trial != nil {
		t.Errorf("passed: %+v", r)
	}
}

// What a check writes names the boot, and a failure keeps the boot of what it repeats.
func TestStatusNamesItsBoot(t *testing.T) {
	broken := false
	m := Manager{Dir: t.TempDir(), BootID: func() string { return oldBoot }, Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if broken {
			return nil, errors.New("bootc does not run")
		}
		return []byte(`{"status":{"booted":{"image":{"image":{"image":"x"},"version":"1"}}}}`), nil
	}}
	boot := func() string {
		_, _ = m.Check(t.Context())
		st, err := ReadStatus(m.Dir)
		if err != nil {
			t.Fatal(err)
		}
		return st.Boot
	}
	if got := boot(); got != oldBoot {
		t.Errorf("written in %q", got)
	}
	broken, m.BootID = true, func() string { return newBoot }
	if got := boot(); got != oldBoot {
		t.Errorf("a failure names %q", got)
	}
}
