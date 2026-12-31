package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// noticeBench is notices with its inputs in the test's hands and what it published in said.
type noticeBench struct {
	*notices
	dir     string
	waiting bool
	used    float64
	system  float64 // of the root file system in use
	upnp    []*msg.Error
	openvpn []string
	// openvpnFail is what the OpenVPN part fails with besides fail: a server it could not read.
	openvpnFail error
	pfbDown     []string
	pfbSays     int32
	pfbFailed   []pfblockerng.ListFailure
	pfbUnread   bool
	behind      []string
	lacking     []*msg.Error
	lost        bool
	unlisted    bool
	clock       time.Time
	fail        error
	said        []notify.Raise
	audits      auditLog
}

func newNoticeBench(t *testing.T) *noticeBench {
	b := &noticeBench{dir: t.TempDir()}
	b.notices = newNotices(nil, b.dir, func(context.Context) (bool, error) { return b.waiting, b.fail }, b.audits.Append)
	b.publish = func(r notify.Raise) error { b.said = append(b.said, r); return nil }
	b.disk = func(path string) (float64, error) {
		if path == systemDisk {
			return b.system, b.fail
		}
		if path != b.dir {
			t.Errorf("measured %s", path)
		}
		return b.used, b.fail
	}
	b.upnpWait = func(context.Context) ([]*msg.Error, error) { return b.upnp, b.fail }
	b.openvpnDown = func(context.Context) ([]string, error) { return b.openvpn, errors.Join(b.fail, b.openvpnFail) }
	b.notices.pfbDown = func(context.Context) ([]string, error) { return b.pfbDown, b.fail }
	b.pfbSays = pfbFine
	b.pfbTold = func() (int32, error) { return b.pfbSays, b.fail }
	b.pfbLists = func() ([]pfblockerng.ListFailure, bool, error) { return b.pfbFailed, !b.pfbUnread, b.fail }
	b.notices.behind = func() ([]string, error) { return b.behind, b.fail }
	b.adapters = func(context.Context) ([]*msg.Error, error) { return b.lacking, b.fail }
	b.recovery = func() generation.RecoveryStatus { return generation.RecoveryStatus{Active: b.lost} }
	b.listsEmpty = func() bool { return b.unlisted }
	b.now = func() time.Time { return b.clock }
	b.undone.dir = t.TempDir()
	return b
}

// generation writes generation id in state with reason, a message or the plain English of before messages had keys,
// and the confirmed pointer.
func (b *noticeBench) generation(t *testing.T, id int, state string, reason any, confirmed string) {
	t.Helper()
	own := filepath.Join(generation.Dir(b.dir), fmt.Sprint(id))
	if err := os.MkdirAll(own, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(own, "manifest.json"), fmt.Sprintf(`{"id":%d,"files":[]}`, id))
	if state != "" {
		record := map[string]any{"state": state, "previous": nil}
		if reason != "" {
			record["reason"] = reason
		}
		body, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(own, "state.json"), string(body))
	}
	write(filepath.Join(generation.Dir(b.dir), "pointers.json"), fmt.Sprintf(`{"confirmed":%s,"lastKnownGood":null,"pending":null,"live":null}`, confirmed))
}

// pending points the pending pointer at id, as for an apply that waits for confirmation.
func (b *noticeBench) pending(t *testing.T, id int) {
	path := filepath.Join(generation.Dir(b.dir), "pointers.json")
	if err := os.WriteFile(path, fmt.Appendf(nil, `{"confirmed":1,"lastKnownGood":null,"pending":%d,"live":%d}`, id, id), 0o600); err != nil {
		t.Fatal(err)
	}
}

// run states once, after a start that found active when start, and returns what was published, by key; a clear has no severity.
func (b *noticeBench) run(start bool, active ...notify.Notification) map[string]notify.Raise {
	b.said = nil
	if start {
		b.begin(active)
	}
	b.state(context.Background())
	out := map[string]notify.Raise{}
	for _, r := range b.said {
		out[r.Key] = r
	}
	return out
}

func TestNoticesApplies(t *testing.T) {
	b := newNoticeBench(t)
	b.generation(t, 1, generation.Confirmed, "", "1")
	b.generation(t, 2, generation.Failed, "networkctl: exit 1:\tbad\x1b[0m", "1")
	b.generation(t, 3, "", "", "1") // created, not started yet
	said := b.run(true)
	if len(said) != 12 || said["apply/2"].Severity != notify.Warning || said["apply/2"].Detail.Error() != "networkctl: exit 1: bad [0m" ||
		said["apply/2"].Requires != "configuration.read" || said[upgradeKey].Severity != "" || said[diskKey].Severity != "" || said[upnpKey].Severity != "" {
		t.Fatalf("said %+v", said)
	}
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("nothing changed, said %+v", said)
	}
	// Each later apply stands for the ones before it.
	for _, step := range []struct {
		id     int
		state  string
		reason any
		want   string
	}{{4, generation.RolledBack, msg.New(generation.ReasonDeadline), notify.Critical}, {5, generation.RolledBack, "requested", notify.Warning}, {6, generation.Awaiting, "", ""}} {
		b.generation(t, step.id, step.state, step.reason, "1")
		if step.state == generation.Awaiting {
			b.pending(t, step.id)
		}
		said = b.run(false)
		was := fmt.Sprintf("apply/%d", step.id-1)
		if said[was].Severity != "" || said[fmt.Sprintf("apply/%d", step.id)].Severity != step.want || len(said) != 1+min(1, len(step.want)) {
			t.Fatalf("apply %d: said %+v", step.id, said)
		}
	}
	// One read between two writes of its apply looks interrupted: it is raised once a second run finds it so too.
	b.generation(t, 7, generation.Activating, "", "6")
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("said %+v", said)
	}
	if said := b.run(false); said["apply/7"].Severity != notify.Critical || len(said) != 1 {
		t.Fatalf("said %+v", said)
	}
	// After a start, what is still so is said again, and what may be raised from before is cleared.
	said = b.run(true, notify.Notification{Source: noticeSource, Raise: b.sent["apply/7"]})
	if said["apply/7"].Severity != notify.Critical || said["apply/2"].Severity != "" || said["apply/5"].Severity != "" {
		t.Fatalf("said %+v", said)
	}
}

func TestNoticesUpgradeAndDisk(t *testing.T) {
	b := newNoticeBench(t)
	b.waiting, b.used = true, 0.91
	said := b.run(false)
	if said[upgradeKey].Link != "/system/upgrade" || said[diskKey].Severity != notify.Warning {
		t.Fatalf("said %+v", said)
	}
	for _, step := range []struct {
		used float64
		want string // the disk notification's severity once said, "" for cleared, "-" for nothing said
	}{{0.97, notify.Critical}, {0.96, "-"}, {0.94, notify.Warning}, {0.86, "-"}, {0.96, "-"}, {0.849, ""}, {0.89, "-"}, {0.90, notify.Warning}} {
		b.used = step.used
		r, ok := b.run(false)[diskKey]
		if step.want == "-" && ok || step.want != "-" && (!ok || r.Severity != step.want) {
			t.Fatalf("at %v: said %+v %v, want %q", step.used, r, ok, step.want)
		}
	}
	// What cannot be read is left as it was said, not cleared.
	b.fail = errors.New("unreadable")
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("said %+v", said)
	}
	b.fail, b.waiting = nil, false
	if said := b.run(false); len(said) != 1 || said[upgradeKey].Severity != "" {
		t.Fatalf("said %+v", said)
	}
}

// The root file system has a notification of its own, with the same steps, whatever the state's says.
func TestNoticesSystemDisk(t *testing.T) {
	b := newNoticeBench(t)
	b.run(true)
	for _, step := range []struct {
		used float64
		want string // as in TestNoticesUpgradeAndDisk
	}{{0.89, "-"}, {0.90, notify.Warning}, {0.97, notify.Critical}, {0.96, "-"}, {0.94, notify.Warning}, {0.86, "-"}, {0.84, ""}} {
		b.system = step.used
		said := b.run(false)
		r, ok := said[systemDiskKey]
		if step.want == "-" && ok || step.want != "-" && (!ok || r.Severity != step.want) || said[diskKey].Key != "" {
			t.Fatalf("at %v: said %+v, want %q", step.used, said, step.want)
		}
		if r.Severity != "" && (r.Subject.Key != noticeSystemDiskSubject || r.Detail.Key != noticeSystemDiskDetail) {
			t.Errorf("at %v: %v: %v", step.used, r.Subject, r.Detail)
		}
	}
	// Raised before a restart, it is kept while it cannot be read, and cleared once there is room.
	b.fail = errors.New("unreadable")
	if said := b.run(true, notify.Notification{Source: noticeSource, Raise: notify.Raise{Key: systemDiskKey, Severity: notify.Critical}}); said[systemDiskKey].Key != "" {
		t.Fatalf("said %+v", said)
	}
	b.fail, b.system = nil, 0.2
	if r, ok := b.run(false)[systemDiskKey]; !ok || r.Severity != "" {
		t.Fatalf("said %+v %v", r, ok)
	}
}

func TestNoticesRetryWhatFailedToPublish(t *testing.T) {
	b := newNoticeBench(t)
	b.waiting = true
	b.publish = func(notify.Raise) error { return errors.New("bus closed") }
	b.run(false)
	b.publish = func(r notify.Raise) error { b.said = append(b.said, r); return nil }
	if said := b.run(false); said[upgradeKey].Severity != notify.Warning {
		t.Fatalf("said %+v", said)
	}
}

// What may be raised from before a start is cleared once it can be, even when the first try cannot.
func TestNoticesStartClearsRetry(t *testing.T) {
	b := newNoticeBench(t)
	b.generation(t, 1, generation.Failed, "bad", "null")
	b.generation(t, 2, generation.Confirmed, "", "2")
	pointers := filepath.Join(generation.Dir(b.dir), "pointers.json")
	if err := os.WriteFile(pointers, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.publish = func(notify.Raise) error { return errors.New("bus closed") }
	b.run(true)
	b.publish = func(r notify.Raise) error { b.said = append(b.said, r); return nil }
	// The publish works again, the applies cannot be read yet: the upgrade, the disk, UPnP, OpenVPN, the adapters, recovery
	// the lists and pfBlockerNG are cleared.
	if said := b.run(false); len(said) != 11 || said[listsKey].Key == "" || said[upgradeKey].Severity != "" || said[diskKey].Severity != "" || said[upnpKey].Key == "" || said[upnpKey].Severity != "" {
		t.Fatalf("said %+v", said)
	}
	b.generation(t, 2, generation.Confirmed, "", "2")
	if said := b.run(false); len(said) != 1 || said["apply/1"].Key == "" || said["apply/1"].Severity != "" {
		t.Fatalf("said %+v", said)
	}
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("said %+v", said)
	}
}

// A part that cannot be read at start is neither said nor cleared until it can be.
func TestNoticesStartWaitsForUnreadable(t *testing.T) {
	b := newNoticeBench(t)
	b.fail = errors.New("unreadable")
	// Recovery and the empty lists are a file's presence, never unreadable.
	if said := b.run(true, notify.Notification{Source: noticeSource, Raise: notify.Raise{Key: diskKey, Severity: notify.Warning}}); len(said) != 2 || said[recoveryKey].Key == "" || said[listsKey].Key == "" {
		t.Fatalf("said %+v", said)
	}
	b.fail, b.used = nil, 0.88
	if said := b.run(false); len(said) != 9 || said[diskKey].Severity != notify.Warning || said[upgradeKey].Severity != "" || said[upnpKey].Severity != "" {
		t.Fatalf("said %+v", said)
	}
}

func TestNoticesUPnPWait(t *testing.T) {
	b := newNoticeBench(t)
	b.clock = time.Unix(1000, 0)
	b.run(true)
	b.upnp = []*msg.Error{plainMsg("ens19 has 192.0.2.5/24, expected 192.0.2.1/24."), plainMsg("ens20 has none.")}
	// An apply leaves networkd a moment: a wait is raised only once it lasts.
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("raised at once: %v", said)
	}
	b.clock = b.clock.Add(upnpPatience)
	said := b.run(false)
	if r := said[upnpKey]; r.Severity != notify.Warning || r.Link != "/services/upnp" || r.Requires != "configuration.read" ||
		r.Body("en") != "miniupnpd starts once each listen segment has its configured addresses.\nens19 has 192.0.2.5/24, expected 192.0.2.1/24.\nens20 has none." {
		t.Fatalf("not raised: %v", said)
	}
	// An unreadable state keeps it.
	b.fail = errors.New("boom")
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("changed while unreadable: %v", said)
	}
	b.fail, b.upnp = nil, nil
	if said := b.run(false); said[upnpKey].Severity != "" || len(said) != 1 {
		t.Fatalf("not cleared: %v", said)
	}
	// A new wait starts its patience again.
	b.upnp = []*msg.Error{plainMsg("ens19 has no IPv4 address yet, expected 192.0.2.1/24")}
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("raised at once after a clear: %v", said)
	}
}

// An OpenVPN server that does not run, after a rollback or a boot that queued its start, is raised once it lasts, in one
// notification naming each unit, and cleared once every server runs (#622).
func TestNoticesOpenVPNDown(t *testing.T) {
	b := newNoticeBench(t)
	b.clock = time.Unix(1000, 0)
	b.run(true)
	b.openvpn = []string{"andaru-openvpn-ovpn0.service", "andaru-openvpn-ovpn2.service"}
	// A queued start or a restart leaves a server down for a moment.
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("raised at once: %v", said)
	}
	b.clock = b.clock.Add(openvpnPatience)
	said := b.run(false)
	if r := said[openvpnKey]; len(said) != 1 || r.Severity != notify.Warning || r.Link != "/vpn/openvpn" || r.Requires != "vpn.read" ||
		r.Subject.In("en") != "OpenVPN servers are not running" ||
		r.Body("en") != "These servers of the running configuration have not started, or have stopped. The system log of each unit says why.\n"+
			"andaru-openvpn-ovpn0.service is not running\nandaru-openvpn-ovpn2.service is not running" {
		t.Fatalf("not raised: %v", said)
	}
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("said again: %v", said)
	}
	// One server runs again: the notification names the other only.
	b.openvpn = b.openvpn[1:]
	if said := b.run(false); len(said[openvpnKey].Lines) != 1 || said[openvpnKey].Lines[0].In("en") != "andaru-openvpn-ovpn2.service is not running" {
		t.Fatalf("not narrowed: %v", said)
	}
	b.openvpn = nil
	if said := b.run(false); len(said) != 1 || said[openvpnKey].Key == "" || said[openvpnKey].Severity != "" {
		t.Fatalf("not cleared: %v", said)
	}
	// A server down again starts its patience again.
	b.openvpn = []string{"andaru-openvpn-ovpn0.service"}
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("raised at once after a clear: %v", said)
	}
	// A server that cannot be read hides no other's outage, and alone clears nothing.
	b.openvpnFail = errors.New("ask systemd about andaru-openvpn-ovpn1.service: timeout")
	b.clock = b.clock.Add(openvpnPatience)
	if said := b.run(false); said[openvpnKey].Severity != notify.Warning {
		t.Fatalf("not raised beside an unreadable server: %v", said)
	}
	b.openvpn = nil
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("an unreadable server cleared it: %v", said)
	}
	// More servers than a notification holds lines name the first it holds.
	b.openvpnFail = nil
	for i := range notify.LinesMax + 1 {
		b.openvpn = append(b.openvpn, fmt.Sprintf("andaru-openvpn-ovpn%d.service", i))
	}
	if said := b.run(false); len(said[openvpnKey].Lines) != notify.LinesMax {
		t.Fatalf("lines not capped: %v", said)
	}
}

// An engine restart while a server stays down keeps its notification, rather than clearing it for a new patience.
func TestNoticesOpenVPNDownAcrossRestart(t *testing.T) {
	b := newNoticeBench(t)
	b.clock = time.Unix(1000, 0)
	b.openvpn = []string{"andaru-openvpn-ovpn0.service"}
	said := b.run(true, notify.Notification{Source: noticeSource, Raise: notify.Raise{Key: openvpnKey, Severity: notify.Warning}})
	if r := said[openvpnKey]; r.Severity != notify.Warning || len(r.Lines) != 1 {
		t.Fatalf("not said again: %v", said)
	}
	// One no longer down is cleared at once.
	b.openvpn = nil
	if said := b.run(true, notify.Notification{Source: noticeSource, Raise: notify.Raise{Key: openvpnKey, Severity: notify.Warning}}); said[openvpnKey].Key == "" || said[openvpnKey].Severity != "" {
		t.Fatalf("not cleared: %v", said)
	}
}

// A durable consumer an hour behind on its events is raised: an add-on's queue, with a link to it, and once for all
// Andaru's services, until it catches up; while the consumers cannot be read, what was raised stays.
func TestNoticesBusBehind(t *testing.T) {
	b := newNoticeBench(t)
	b.run(true)
	b.behind = []string{"queue/addon.sample", "client/andaru-outbound/deliveries", "engine/notifications"}
	said := b.run(false)
	addon, services := said["bus/addon/sample"], said["bus/services"]
	if len(said) != 2 || addon.Severity != notify.Warning || addon.Link != "/system/addons/sample" || addon.Subject.In("en") != "The add-on sample has not read its events for over an hour" {
		t.Fatalf("add-on not raised once: %v", said)
	}
	if services.Severity != notify.Warning || services.Link != "" || services.Subject.In("en") != "An Andaru service has not read its events for over an hour" {
		t.Fatalf("services not raised: %+v", services)
	}
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("said again: %v", said)
	}
	b.fail = errors.New("boom")
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("changed while unreadable: %v", said)
	}
	b.fail, b.behind = nil, b.behind[1:]
	if said := b.run(false); said["bus/addon/sample"].Severity != "" || len(said) != 1 {
		t.Fatalf("not cleared: %v", said)
	}
}

// Missing adapters are one warning, a line each, until they are back; recovery is critical while its file is there.
func TestNoticesAdaptersAndRecovery(t *testing.T) {
	b := newNoticeBench(t)
	b.run(true)
	b.lacking = []*msg.Error{msg.New(noticeAdapterMissing).With(map[string]any{"link": "lan", "mac": "52:54:00:aa:bb:02"})}
	b.lost = true
	said := b.run(false)
	if r := said[adaptersKey]; r.Severity != notify.Warning || r.Link != "/network/interfaces" ||
		r.Body("en") != "The running configuration names adapters this firewall does not have, or cannot tell apart. Assign them again under Interfaces.\nlan: no adapter has the MAC 52:54:00:aa:bb:02" {
		t.Fatalf("adapters not raised: %+v", said)
	}
	if r := said[recoveryKey]; r.Severity != notify.Critical || r.Subject.In("en") != "Management recovery: the management adapter is missing" {
		t.Fatalf("recovery not raised: %+v", said)
	}
	b.lacking, b.lost = nil, false
	if said := b.run(false); len(said) != 2 || said[adaptersKey].Severity != "" || said[recoveryKey].Severity != "" {
		t.Fatalf("not cleared: %v", said)
	}
}

// Lists that a boot or a rollback left empty are one warning until they are back.
func TestNoticesListsEmpty(t *testing.T) {
	b := newNoticeBench(t)
	b.run(true)
	b.unlisted = true
	if r := b.run(false)[listsKey]; r.Severity != notify.Warning || r.Subject.In("en") != "pfBlockerNG's lists are not loaded" || r.Link != "/pfblockerng/update" {
		t.Fatalf("not raised: %+v", r)
	}
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("raised again: %v", said)
	}
	b.unlisted = false
	if said := b.run(false); len(said) != 1 || said[listsKey].Severity != "" {
		t.Fatalf("not cleared: %v", said)
	}
}

// pfBlockerNG's programs are raised once they were down for half a minute, with a line each, and its failed Update at once.
func TestNoticesPfBlockerNG(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // for the timer that looks again
		b := newNoticeBench(t)
		b.clock = time.Now() // the bubble's
		b.run(true)
		b.pfbDown, b.pfbSays = []string{"pfblockerng-core.service"}, pfbFailed
		said := b.run(false)
		if len(said) != 1 || said[pfbUpdateKey].Severity != notify.Warning || said[pfbUpdateKey].Subject.In("en") != "pfBlockerNG's last Update failed" || said[pfbUpdateKey].Link != "/pfblockerng/update" {
			t.Fatalf("a failed Update: %v", said)
		}
		b.clock = b.clock.Add(pfbPatience)
		said = b.run(false)
		if r := said[pfbUnitsKey]; len(said) != 1 || r.Severity != notify.Warning || len(r.Lines) != 1 || r.Lines[0].In("en") != "pfblockerng-core.service is not running" || r.Link != "/system/logs" {
			t.Fatalf("not running: %v", said)
		}
		if said := b.run(false); len(said) != 0 {
			t.Fatalf("raised again: %v", said)
		}
		b.fail = errors.New("boom")
		if said := b.run(false); len(said) != 0 {
			t.Fatalf("changed while unreadable: %v", said)
		}
		b.fail = nil
		// At a start it is not known yet how the last Update ended: what was said before stays.
		b.pfbSays = pfbUnknown
		if said := b.run(true, notify.Notification{Source: noticeSource, Raise: notify.Raise{Key: pfbUpdateKey, Severity: notify.Warning}}); said[pfbUpdateKey].Key != "" {
			t.Fatalf("said before it is known: %v", said)
		}
		b.pfbSays = pfbFailed
		b.pfbSays = pfbUnknown
		if said := b.run(true); said[pfbUpdateKey].Key != "" {
			t.Fatalf("said before it is known, with nothing said before: %v", said)
		}
		b.pfbSays = pfbFailed
		// A new start says an outage again that is still there.
		if said := b.run(true, notify.Notification{Source: noticeSource, Raise: notify.Raise{Key: pfbUnitsKey, Severity: notify.Warning}}); said[pfbUnitsKey].Severity != notify.Warning {
			t.Fatalf("not said again: %v", said)
		}
		b.pfbSays = pfbRefused
		if r := b.run(false)[pfbUpdateKey]; r.Severity != notify.Warning || r.Subject.In("en") != "pfBlockerNG's lists cannot be updated" {
			t.Fatalf("refused: %v", r)
		}
		b.pfbDown, b.pfbSays = nil, pfbFine
		if said := b.run(false); len(said) != 2 || said[pfbUnitsKey].Severity != "" || said[pfbUpdateKey].Severity != "" {
			t.Fatalf("not cleared: %v", said)
		}
	})
}

// Lists and feeds that failed are one notification, said again only when a line changes, and as long as one may be.
func TestNoticesPfBlockerNGLists(t *testing.T) {
	b := newNoticeBench(t)
	// At a start it is not known yet: what was said before stays.
	b.pfbUnread = true
	if said := b.run(true, notify.Notification{Source: noticeSource, Raise: notify.Raise{Key: pfbListsKey, Severity: notify.Warning}}); said[pfbListsKey].Key != "" {
		t.Fatalf("said before it is known: %v", said)
	}
	b.pfbUnread = false
	partial := msg.New("pfblockerng.failed.resolve")
	b.pfbFailed = []pfblockerng.ListFailure{{Kind: "feed", ID: "a", Name: "Bad", Family: "ipv4", Since: 1, Reason: partial}, {Kind: "list", ID: "ipl_1", Name: "Bad", Family: "ipv6", Reason: partial},
		{Kind: "combined", Name: "deny", Family: "ipv4", Reason: partial}, {Kind: "combined", Name: "match", Family: "ipv6", Reason: partial}, {Kind: "combined", Name: "native", Family: "ipv4", Reason: partial},
		{Kind: "combined", Name: "permit", Family: "ipv6", Reason: partial}, {Kind: "shared", Reason: partial},
		// A feed with two failures has one line, with the first reason.
		{Kind: "feed", ID: "a", Name: "Bad", Family: "ipv4", Since: 1, Reason: msg.New("pfblockerng.failed.script")}}
	r := b.run(false)[pfbListsKey]
	if r.Severity != notify.Warning || len(r.Lines) != 7 || r.Link != "/pfblockerng/update" || r.Subject.In("en") != "Some of pfBlockerNG's lists could not be updated" ||
		r.Detail.In("en") != "A list or feed that failed stays in use with the entries it had, unless its line says otherwise. One that never worked has none yet." {
		t.Fatalf("%+v", r)
	}
	for i, start := range []string{"Feed Bad (IPv4): A domain", "Bad (IPv6): A domain", "All deny lists together (IPv4): A domain",
		"All match lists together (IPv6): A domain", "All lists combined as Other, together (IPv4): A domain", "All permit lists together (IPv6): A domain",
		"Data that all lists use: A domain"} {
		if !strings.HasPrefix(r.Lines[i].In("en"), start) {
			t.Errorf("%s", r.Lines[i].In("en"))
		}
	}
	b.pfbFailed[0].Since = 2
	if said := b.run(false); len(said) != 0 {
		t.Fatalf("said again: %v", said)
	}
	// The cut counts lines, not failures.
	feed := func(n int) pfblockerng.ListFailure {
		f := b.pfbFailed[0]
		f.ID = fmt.Sprint("f", n)
		return f
	}
	for i := 0; len(b.pfbFailed) < notify.LinesMax+1; i++ {
		b.pfbFailed = append(b.pfbFailed, feed(i))
	}
	if r = b.run(false)[pfbListsKey]; len(r.Lines) != notify.LinesMax || r.Lines[notify.LinesMax-1].Key != noticePfbListsFeed {
		t.Fatalf("%d lines", len(r.Lines))
	}
	b.pfbFailed = append(b.pfbFailed, feed(100), feed(101))
	if r = b.run(false)[pfbListsKey]; len(r.Lines) != notify.LinesMax || r.Lines[notify.LinesMax-1].In("en") != "3 more failed." {
		t.Fatalf("%d lines, the last %s", len(r.Lines), r.Lines[len(r.Lines)-1].In("en"))
	}
	b.pfbFailed = nil
	if said := b.run(false); len(said) != 1 || said[pfbListsKey].Severity != "" {
		t.Fatalf("not cleared: %v", said)
	}
}

func TestAdapterLines(t *testing.T) {
	declaration := json.RawMessage(`{"links":[
		{"id":"lnk_00000001-0000-4000-8000-000000000001","name":"lan","kind":"ethernet","enabled":true,"permanentMac":"52:54:00:aa:bb:01"},
		{"id":"lnk_00000002-0000-4000-8000-000000000002","name":"spare","kind":"ethernet","enabled":false,"permanentMac":"52:54:00:aa:bb:02"},
		{"id":"lnk_00000003-0000-4000-8000-000000000003","name":"wan","kind":"ethernet","enabled":true,"permanentMac":"52:54:00:aa:bb:03"}]}`)
	links := []host.LinkStatus{
		{Name: "ens18", LinkType: "ether", PermanentAddress: "52:54:00:aa:bb:03"},
		{Name: "ens19", LinkType: "ether", PermanentAddress: "52:54:00:aa:bb:03"},
	}
	lines, err := adapterLines(declaration, links)
	if err != nil || len(lines) != 2 || lines[0].In("en") != "lan: no adapter has the MAC 52:54:00:aa:bb:01" || lines[1].In("en") != "wan: several adapters match (ens18, ens19)" {
		t.Fatalf("lines %v: %v", lines, err)
	}
}

// A standby configuration's adapters are those of its LAN, the management segment's links: the saved version's others
// are not missing.
func TestLiveAdaptersOfAStandbyConfiguration(t *testing.T) {
	stateDir := t.TempDir()
	dir := generation.Dir(stateDir)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	id, err := generation.Create(dir, generation.Manifest{SavedVersion: "1", Standby: true}, map[string][]byte{})
	if err != nil {
		t.Fatal(err)
	}
	closure := `{"links":[{"id":"lnk_00000001-0000-4000-8000-000000000001","name":"lan","kind":"ethernet","enabled":true,"permanentMac":"52:54:00:aa:bb:01"}]}`
	if err = os.WriteFile(filepath.Join(dir, strconv.Itoa(id), "lan-closure.json"), []byte(closure), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "pointers.json"), fmt.Appendf(nil, `{"confirmed":%d,"lastKnownGood":null,"pending":null,"live":%d}`, id, id), 0o600); err != nil {
		t.Fatal(err)
	}
	// The store holds no version: the saved version is not read.
	lines, err := liveAdapters(stateDir, nil, func(context.Context) ([]host.LinkStatus, error) { return nil, nil })(t.Context())
	if err != nil || len(lines) != 1 || lines[0].In("en") != "lan: no adapter has the MAC 52:54:00:aa:bb:01" {
		t.Fatalf("lines %v: %v", lines, err)
	}
	// Nor for the LAN a factory reset keeps.
	body, live, err := liveLAN(t.Context(), dir, nil)
	if err != nil || !live || string(body) != closure {
		t.Fatalf("live LAN %s %v: %v", body, live, err)
	}
	// It is kept although the client that saved has left.
	left, leave := context.WithCancel(t.Context())
	leave()
	root := filepath.Join(t.TempDir(), "kept")
	if err = recordLiveLANIn(left, root, stateDir, nil, authz.Actor{Kind: authz.ActorAccount, ID: "acc_1"}); err != nil {
		t.Fatal(err)
	}
	if kept, err := os.ReadFile(filepath.Join(root, "last-lan", "last-lan.json")); err != nil || string(kept) != closure {
		t.Fatalf("kept LAN %s: %v", kept, err)
	}
	// The store is read for any other configuration, also then: that it has no such version is found out.
	if id, err = generation.Create(dir, generation.Manifest{SavedVersion: "1"}, map[string][]byte{}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "pointers.json"), fmt.Appendf(nil, `{"confirmed":%d,"lastKnownGood":null,"pending":null,"live":%d}`, id, id), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := config.Open(t.Context(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err = recordLiveLANIn(left, root, stateDir, store, authz.Actor{Kind: authz.ActorAccount, ID: "acc_1"}); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("the store was not read: %v", err)
	}
}

// Countries and AS numbers are named, or counted when they are many, for each reason.
func TestPfbListLinesOfCountries(t *testing.T) {
	reason := msg.New("pfblockerng.failed.unreadable")
	lines := pfbListLines([]pfblockerng.ListFailure{
		{Kind: "country", Family: "ipv4", Refs: []string{"BR", "DE"}, Reason: reason},
		{Kind: "country", Family: "ipv4", Refs: []string{"FR"}, Reason: reason},
		{Kind: "country", Family: "ipv6", Refs: []string{"BR", "DE", "FR", "JP", "NL"}, Reason: reason},
		{Kind: "country", Family: "ipv6", Refs: []string{"BR", "DE", "FR", "JP", "NL", "XK"}, Reason: reason},
		{Kind: "asn", Family: "ipv4", Refs: []string{"AS64500", "AS64501"}, Reason: reason},
		{Kind: "asn", Family: "ipv4", Refs: []string{"AS1", "AS2", "AS3", "AS4", "AS5", "AS6"}, Reason: reason},
	})
	var got []string
	for _, line := range lines {
		text, _, _ := strings.Cut(line.Error(), ":")
		got = append(got, text)
	}
	if want := []string{"Countries BR, DE (IPv4)", "Countries FR (IPv4)", "Countries BR, DE, FR, JP, NL (IPv6)", "6 countries (IPv6)", "AS numbers AS64500, AS64501 (IPv4)", "6 AS numbers (IPv4)"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}
