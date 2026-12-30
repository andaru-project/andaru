package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/notify"
	"github.com/andaru-project/andaru/internal/update"
)

// auditLog is an audit store in memory; fail is what its next append fails with.
type auditLog struct {
	events []audit.Event
	fail   error
}

func (l *auditLog) Append(_ context.Context, e audit.Event) (audit.Event, error) {
	if err := l.fail; err != nil {
		l.fail = nil
		return audit.Event{}, err
	}
	l.events = append([]audit.Event{e}, l.events...)
	return e, nil
}

const undoneRecord = `{"passed":["a/deploy/1.0"],"failed":{"image":"a/deploy/2.0","version":"Andaru 0.6.0 (Fedora CoreOS 45)","digest":"sha256:2",
	"booted":"2026-12-29T10:00:00Z","at":"2026-12-29T10:10:00Z","why":"checks","reverted":true,
	"checks":[{"check":"engine","target":"andaru-engine.service"},{"check":"service","target":"kea-dhcp4.service"},{"check":"answer","target":"kea-dhcp4.service"}]}}`

func writeRecord(t *testing.T, dir, record string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "record.json"), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnUndoneUpdateIsToldOnce(t *testing.T) {
	b := newNoticeBench(t)
	writeRecord(t, b.undone.dir, undoneRecord)
	r, ok := b.run(true)[undoneKey]
	if !ok || r.Severity != notify.Critical || r.Link != "/system/updates" || r.Requires != string(authz.StatusRead) || r.Subject.Error() != "The update to 0.6.0 was undone" {
		t.Fatalf("raised %+v", r)
	}
	body := r.Body("en")
	for _, want := range []string{"from before the update", "Andaru's engine did not answer", "kea-dhcp4.service was not running", "2026-12-29 10:00:00 UTC"} {
		if !strings.Contains(body, want) {
			t.Errorf("%q lacks %q", body, want)
		}
	}
	if strings.Count(body, "kea-dhcp4") != 1 {
		t.Errorf("one unit has more than one line: %q", body)
	}
	if len(b.audits.events) != 1 {
		t.Fatalf("audited %+v", b.audits.events)
	}
	if e := b.audits.events[0]; e.Action != audit.ActionUpdateReverted || e.Target != "0.6.0" || !e.At.Equal(time.Date(2026, 12, 29, 10, 10, 0, 0, time.UTC)) ||
		e.Category != audit.CategoryOf(e.Action) || !audit.ValidOrigin(e.Actor, e.Source) || !audit.ValidTarget(e.Action, e.Target) {
		t.Errorf("audited %+v", e)
	}
	// Neither a later run, nor a start that finds it raised, nor one after somebody dismissed it says it again.
	active := notify.Notification{Source: noticeSource, Raise: notify.Raise{Key: undoneKey, Severity: notify.Critical}}
	if said := b.run(false); len(said) != 0 {
		t.Errorf("said again: %v", said)
	}
	if said := b.run(true, active); said[undoneKey].Severity != notify.Critical {
		t.Errorf("a raised one is not kept: %v", said)
	}
	if _, ok := b.run(true)[undoneKey]; ok || len(b.audits.events) != 1 {
		t.Errorf("a dismissed one came back, or was audited again: %+v", b.audits.events)
	}
	// The same image fails again: another failure.
	writeRecord(t, b.undone.dir, strings.ReplaceAll(undoneRecord, "2026-12-29T", "2026-12-30T"))
	if _, ok := b.run(false)[undoneKey]; !ok || len(b.audits.events) != 2 {
		t.Errorf("a second failure is not told: %+v", b.audits.events)
	}
	// While it is on trial once more, the previous version does not run.
	writeRecord(t, b.undone.dir, strings.Replace(undoneRecord, `"failed"`, `"trial":{"image":"a/deploy/2.0"},"failed"`, 1))
	if r, ok := b.run(false)[undoneKey]; !ok || r.Severity != "" {
		t.Errorf("kept during a trial: %+v", r)
	}
	writeRecord(t, b.undone.dir, strings.ReplaceAll(undoneRecord, "2026-12-29T", "2026-12-31T"))
	b.run(false)
	// It passes at last.
	writeRecord(t, b.undone.dir, `{"passed":["a/deploy/2.0"]}`)
	if r, ok := b.run(false)[undoneKey]; !ok || r.Severity != "" {
		t.Errorf("not cleared: %+v", r)
	}
}

func TestAnUndoneUpdateIsToldWhateverFails(t *testing.T) {
	b := newNoticeBench(t)
	writeRecord(t, b.undone.dir, undoneRecord)
	b.audits.fail = audit.ErrStorage
	b.run(true)
	if _, told, _ := b.undone.last(); told || len(b.audits.events) != 0 {
		t.Fatal("noted as told without its audit event")
	}
	b.run(false)
	if _, told, _ := b.undone.last(); !told || len(b.audits.events) != 1 {
		t.Fatal("not audited at the next run")
	}
	// A note that cannot be written is tried again, without another event.
	b = newNoticeBench(t)
	writeRecord(t, b.undone.dir, undoneRecord)
	if err := os.Mkdir(filepath.Join(b.dir, undoneFile), 0o700); err != nil {
		t.Fatal(err)
	}
	b.run(true)
	if b.run(false); len(b.audits.events) != 1 {
		t.Errorf("audited %+v", b.audits.events)
	}
	// A version that the audit log would refuse.
	b = newNoticeBench(t)
	writeRecord(t, b.undone.dir, strings.Replace(undoneRecord, "Andaru 0.6.0", `Andaru 0\u0007`, 1))
	if b.run(true); len(b.audits.events) != 1 || b.audits.events[0].Target != "" {
		t.Errorf("audited %+v", b.audits.events)
	}
	// A clock that is behind the event's time.
	b = newNoticeBench(t)
	writeRecord(t, b.undone.dir, undoneRecord)
	b.audits.fail = audit.ErrInvalid
	if b.run(true); len(b.audits.events) != 1 || !b.audits.events[0].At.IsZero() {
		t.Errorf("audited %+v", b.audits.events)
	}
	// A notification that is not published is no notification.
	b = newNoticeBench(t)
	writeRecord(t, b.undone.dir, undoneRecord)
	publish := b.publish
	b.publish = func(notify.Raise) error { return errors.New("the bus is closed") }
	b.run(true)
	b.publish = publish
	if _, ok := b.run(false)[undoneKey]; !ok {
		t.Error("not published at the next run")
	}
}

func TestNoticeOfAFailedUpdate(t *testing.T) {
	for _, tc := range []struct {
		why, severity string
		reverted      bool
		subject, body string
	}{
		{"checks", notify.Critical, true, "was undone", "without a result"},
		{"boots", notify.Critical, true, "was undone", "three times"},
		{"left", notify.Warning, true, "was undone", "Someone may have chosen it"},
		{"snapshot", notify.Critical, true, "was undone", "The copy of Andaru's state"},
		{"checks", notify.Critical, false, "did not pass", "no earlier version"},
	} {
		r := undoneNotice(&update.Failed{Image: "i", OSName: "Andaru 2 (x)", Why: update.Why(tc.why), Reverted: tc.reverted})
		if body := strings.ReplaceAll(r.Body("en"), "\n", " "); r.Severity != tc.severity || !strings.Contains(r.Subject.Error(), tc.subject) || !strings.Contains(body, tc.body) {
			t.Errorf("%s: %s, %q, %q", tc.why, r.Severity, r.Subject.Error(), body)
		}
	}
	many := update.Failed{Image: "i", Why: update.WhyChecks, Booted: "2026-12-29T10:00:00Z"}
	for _, c := range slices.Repeat([]string{"x"}, 50) {
		many.Checks = append(many.Checks, update.Fault{Check: update.CheckNetwork, Target: c + strings.Repeat("y", len(many.Checks))})
	}
	// The reason, a heading, 28 of the 50 and the logs.
	if r := undoneNotice(&many); len(r.Lines) != notify.LinesMax || !strings.Contains(r.Body("en"), "22 more failed.") {
		t.Errorf("%d lines: %s", len(r.Lines), r.Body("en"))
	}
	// Without a way back nothing was reverted, so nothing says so in the audit log.
	b := newNoticeBench(t)
	writeRecord(t, b.undone.dir, strings.Replace(undoneRecord, `"reverted":true`, `"reverted":false`, 1))
	if _, ok := b.run(true)[undoneKey]; !ok || len(b.audits.events) != 0 {
		t.Errorf("audited %+v", b.audits.events)
	}
}

func TestUpdateStatusAfterAReturn(t *testing.T) {
	dir := t.TempDir()
	writeRecord(t, dir, `{"failed":{"image":"a/deploy/2.0","version":"Andaru 0.6.0 (x)","digest":"sha256:2","at":"2026-12-29T10:10:00Z","why":"snapshot","detail":"cp: hunter2-hunter2","reverted":true}}`)
	bad := &update.Deployment{Version: "0.6.0", Digest: "sha256:2"}
	if err := update.WriteStatus(dir, update.Status{Supported: true, State: update.StateStaged, Booted: &update.Deployment{Version: "0.5.0", Digest: "sha256:1"},
		Staged: bad, Available: bad, RebootNeeded: true, Boot: "the boot before"}); err != nil {
		t.Fatal(err)
	}
	h := newUpdateAPI(t.TempDir(), dir, stubUpdateRunner{})
	ask := func(method, path string) string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rootRequest(method, updateAPIPrefix+path))
		if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	get := func() string { return ask(http.MethodGet, "") }
	body := get()
	for _, want := range []string{`"rebootNeeded":false`, `"state":"up_to_date"`, `"place":"rollback"`, `"key":"update.why.snapshot"`} {
		if !strings.Contains(body, want) {
			t.Errorf("%s lacks %s", body, want)
		}
	}
	for _, not := range []string{`"staged":`, `"available":`, `"boot":`, "hunter2-hunter2"} {
		if strings.Contains(body, not) {
			t.Errorf("%s has %s", body, not)
		}
	}
	for _, path := range []string{"/check", "/stage"} {
		if answer := ask(http.MethodPost, path); !strings.Contains(answer, `"rollback":`) || strings.Contains(answer, `"failed":`) || strings.Contains(answer, `"boot":`) {
			t.Errorf("%s answers %s", path, answer)
		}
	}
	writeRecord(t, dir, `{`)
	if body = get(); strings.Contains(body, `"failed"`) {
		t.Errorf("a damaged record: %s", body)
	}
}
