package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/notify"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
	"github.com/andaru-project/andaru/internal/update"
)

// noticeSource names the engine's own notifications: they travel on notification/engine.
const noticeSource = "engine"

// systemDisk is where the root file system is mounted on a box: its "/" is the image.
const systemDisk = "/sysroot"

// Each disk notification rises to a warning and to critical at these shares of its file system in use, and falls back
// below the lower mark of each, so a disk that hovers at one mark does not flip it every minute.
const (
	diskWarning  = 0.90
	diskClear    = 0.85
	diskCritical = 0.97
	diskEased    = 0.95
)

const (
	upgradeKey = "upgrade"
	diskKey    = "disk/state"
	// systemDiskKey is for the root file system, which holds the images; /var, with the state, is on another.
	systemDiskKey = "disk/system"
	upnpKey       = "upnp/listen"
	adaptersKey   = "hardware/adapters"
	recoveryKey   = "management/recovery"
	listsKey      = "firewall/lists"
	openvpnKey    = "openvpn/servers"
	pfbUnitsKey   = "pfblockerng/units"
	pfbUpdateKey  = "pfblockerng/update"
	pfbListsKey   = "pfblockerng/lists"
)

// busPatience is how long an event may wait for a durable consumer before the consumer is raised: one enabled but
// not running, or failing, for that long is broken.
const busPatience = time.Hour

// upnpPatience is how long a stopped miniupnpd may wait for addresses before it is raised: an apply that
// changes one leaves networkd a moment to put it up.
const upnpPatience = 30 * time.Second

// openvpnPatience is how long an OpenVPN server may not run before it is raised: an apply, a rollback or a boot queues
// its start, and a restart leaves it down for a moment.
const openvpnPatience = 30 * time.Second

// pfbPatience is how long pfBlockerNG may not run before it is raised: an apply restarts it, and so does systemd.
const pfbPatience = 30 * time.Second

// notices states the engine's notifications: the last apply, when it failed or was rolled back after the last
// confirmed one, saved settings that wait for upgrade decisions, a filling disk or system partition, and a stopped
// miniupnpd kept from starting by an interface without its addresses, OpenVPN servers that do not run, adapters the running
// configuration names and the host lacks, management recovery, pfBlockerNG's lists left empty, its programs
// not running, its last Update failed, and the lists and feeds it could not update, and an update of Andaru that did not
// pass its check, which is raised once. Each run works all of them out
// again and publishes what changed since the last. The first publishes them all, so one lost to a crash comes back,
// and clears every one that may be raised and is not, since what the layer shows at start may still be behind.
type notices struct {
	publish  func(notify.Raise) error
	stateDir string
	upgrade  func(context.Context) (bool, error)
	disk     func(path string) (float64, error)
	upnpWait func(context.Context) ([]*msg.Error, error)
	// openvpnDown are the units of the placed OpenVPN servers that do not run.
	openvpnDown func(context.Context) ([]string, error)
	// pfbDown are pfBlockerNG's units that do not run though they should, and pfbTold what its Updates have to
	// tell, if that is known yet.
	pfbDown func(context.Context) ([]string, error)
	pfbTold func() (int32, error)
	// pfbLists are its lists and feeds that failed, and whether that is known yet.
	pfbLists func() ([]pfblockerng.ListFailure, bool, error)
	behind   func() ([]string, error)
	// adapters are the lines of the adapters the live generation names and the host lacks or cannot tell apart.
	adapters func(context.Context) ([]*msg.Error, error)
	recovery func() generation.RecoveryStatus
	// listsEmpty says the loaded filter's lists are empty: a boot or a rollback could not load them.
	listsEmpty func() bool
	now        func() time.Time
	undone     undoneUpdate
	// lagging is the durable consumers the last read found behind, each logged once as it falls behind.
	lagging map[string]bool
	// upnpSince is when the runs began to find miniupnpd waiting, zero while it is not.
	upnpSince time.Time
	// openvpnSince is when the runs began to find an OpenVPN server down, zero while none is.
	openvpnSince time.Time
	// pfbSince is when the runs began to find one of pfBlockerNG's units down, zero while none is.
	pfbSince time.Time
	// sent is what the engine last said of each of its notifications that is raised. One with no subject is one that
	// may be raised from before this start: it is said again, or cleared, once its part is read and the publish works.
	sent map[string]notify.Raise
	// restated says whether the applies were read since this start, to mark those that may be raised from before.
	restated bool
	// interrupted is the apply the last run found interrupted: one is raised only when two runs in a row find it,
	// since an apply between two of its writes reads as interrupted for a moment.
	interrupted string
	// failing is the error each part last failed to read with, so a part that stays unreadable is logged once.
	failing map[string]string
	poke    chan struct{}
}

func newNotices(events *bus.Bus, stateDir string, upgrade func(context.Context) (bool, error), record func(context.Context, audit.Event) (audit.Event, error)) *notices {
	return &notices{
		publish:  func(r notify.Raise) error { return notify.Publish(events, noticeSource, r) },
		stateDir: stateDir,
		upgrade:  upgrade,
		disk:     diskUsed,
		upnpWait: func(ctx context.Context) ([]*msg.Error, error) {
			ctx, cancel := context.WithTimeout(ctx, systemdWait)
			defer cancel()
			return generation.UPnPWaiting(ctx, runCommand)
		},
		openvpnDown: func(ctx context.Context) ([]string, error) {
			ctx, cancel := context.WithTimeout(ctx, systemdWait)
			defer cancel()
			return generation.OpenVPNNotRunning(ctx, systemRoot, runCommand)
		},
		pfbDown:    pfbUnitsDown,
		behind:     func() ([]string, error) { return events.Behind(busPatience) },
		adapters:   func(context.Context) ([]*msg.Error, error) { return nil, nil },
		recovery:   func() generation.RecoveryStatus { return generation.ReadRecovery(systemRoot) },
		listsEmpty: func() bool { return generation.ListsEmpty(systemRoot) },
		undone:     undoneUpdate{dir: update.Root, stateDir: stateDir, record: record},
		now:        time.Now,
		sent:       map[string]notify.Raise{},
		failing:    map[string]string{},
		poke:       make(chan struct{}, 1),
	}
}

// systemdWait bounds each part that asks systemd: a stalled systemd holds up no other notification for long.
const systemdWait = 10 * time.Second

// runCommand runs a command for a part, its output its answer.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return out, ended(ctx, err)
}

// pfbUnitsDown are pfBlockerNG's units that do not run though a list or CrowdSec is on or pfB-DNS answers DNS.
func pfbUnitsDown(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, systemdWait)
	defer cancel()
	return generation.PfBlockerNGNotRunning(ctx, systemRoot, runCommand)
}

// nudge asks for a run soon: something one of the notifications depends on changed.
func (n *notices) nudge() {
	select {
	case n.poke <- struct{}{}:
	default:
	}
}

// run states everything, given what the layer shows as active, then again at each nudge and each minute. What the
// layer shows may be behind the bus at start, so whatever may be raised is said again or cleared.
func (n *notices) run(ctx context.Context, active []notify.Notification) {
	n.begin(active)
	n.state(ctx)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.poke:
		case <-tick.C:
		}
		n.state(ctx)
	}
}

// begin marks what may be raised from before this start.
func (n *notices) begin(active []notify.Notification) {
	n.sent, n.restated, n.interrupted = map[string]notify.Raise{upgradeKey: {Key: upgradeKey}, diskKey: {Key: diskKey}, systemDiskKey: {Key: systemDiskKey}, upnpKey: {Key: upnpKey},
		openvpnKey: {Key: openvpnKey}, adaptersKey: {Key: adaptersKey}, recoveryKey: {Key: recoveryKey}, listsKey: {Key: listsKey},
		pfbUnitsKey: {Key: pfbUnitsKey}, pfbUpdateKey: {Key: pfbUpdateKey}, pfbListsKey: {Key: pfbListsKey}}, false, ""
	for _, a := range active {
		if a.Source == noticeSource {
			n.sent[a.Key] = notify.Raise{Key: a.Key, Severity: a.Severity} // the severity keeps the disk's steps
			if a.Key == openvpnKey && a.Severity != "" {
				// The outage it reports outlasted its patience before this start: one still found is said again at once.
				n.openvpnSince = n.now().Add(-openvpnPatience)
			}
			if a.Key == pfbUnitsKey && a.Severity != "" {
				n.pfbSince = n.now().Add(-pfbPatience)
			}
		}
	}
}

func (n *notices) state(ctx context.Context) {
	want := map[string]notify.Raise{}
	// A part that cannot be read keeps what was said of it, rather than clearing it.
	read := func(part string, err error, match func(string) bool) bool {
		if err == nil {
			delete(n.failing, part)
			return true
		}
		if n.failing[part] != err.Error() {
			n.failing[part] = err.Error()
			slog.Warn("notifications: read "+part, "error", err)
		}
		for k, r := range n.sent {
			if match(k) {
				want[k] = r
			}
		}
		return false
	}
	ended, err := n.applies(want)
	if read("applies", err, func(k string) bool { return strings.HasPrefix(k, "apply/") }) && !n.restated {
		n.restated = true
		for _, k := range ended {
			if _, ok := n.sent[k]; !ok {
				n.sent[k] = notify.Raise{Key: k}
			}
		}
	}
	if pending, err := n.upgrade(ctx); read("upgrade decisions", err, func(k string) bool { return k == upgradeKey }) && pending {
		want[upgradeKey] = notify.Raise{Key: upgradeKey, Severity: notify.Warning,
			Subject: msg.New(noticeUpgradeSubject), Detail: msg.New(noticeUpgradeDetail),
			Link: "/system/upgrade", Requires: string(authz.ConfigurationRead)}
	}
	if used, err := n.disk(n.stateDir); read("disk use", err, func(k string) bool { return k == diskKey }) {
		switch severity := diskSeverity(used, n.sent[diskKey].Severity); severity {
		case notify.Critical:
			want[diskKey] = notify.Raise{Key: diskKey, Severity: severity, Subject: msg.New(noticeDiskFullSubject), Detail: msg.New(noticeDiskFullDetail)}
		case notify.Warning:
			want[diskKey] = notify.Raise{Key: diskKey, Severity: severity, Subject: msg.New(noticeDiskFillingSubject), Detail: msg.New(noticeDiskFillingDetail)}
		}
	}
	if used, err := n.disk(systemDisk); read("the system partition's use", err, func(k string) bool { return k == systemDiskKey }) {
		if severity := diskSeverity(used, n.sent[systemDiskKey].Severity); severity != "" {
			want[systemDiskKey] = notify.Raise{Key: systemDiskKey, Severity: severity, Subject: msg.New(noticeSystemDiskSubject), Detail: msg.New(noticeSystemDiskDetail)}
		}
	}
	if wait, err := n.upnpWait(ctx); read("UPnP addresses", err, func(k string) bool { return k == upnpKey }) {
		if n.lasting(&n.upnpSince, len(wait) > 0, upnpPatience) {
			lines := make([]*msg.Error, len(wait))
			for i, w := range wait {
				lines[i] = notify.Clip(w)
			}
			want[upnpKey] = notify.Raise{Key: upnpKey, Severity: notify.Warning,
				Subject: msg.New(noticeUPnPSubject), Detail: msg.New(noticeUPnPDetail), Lines: lines,
				Link: "/services/upnp", Requires: string(authz.ConfigurationRead)}
		}
	}
	// Rollback and boot do not wait for a server to start: a rollback must not refuse its own fallback, and boot runs
	// before networkd, which the servers follow (#622). A server found down is said even when another cannot be read.
	if down, err := n.openvpnDown(ctx); read("OpenVPN servers", err, func(k string) bool { return k == openvpnKey }) || len(down) > 0 {
		if n.lasting(&n.openvpnSince, len(down) > 0, openvpnPatience) {
			down = down[:min(len(down), notify.LinesMax)]
			lines := make([]*msg.Error, len(down))
			for i, unit := range down {
				lines[i] = msg.New(noticeOpenVPNDown).With(map[string]any{"unit": unit})
			}
			if n.sent[openvpnKey].Severity == "" {
				slog.Warn("OpenVPN servers are not running", "units", down)
			}
			want[openvpnKey] = notify.Raise{Key: openvpnKey, Severity: notify.Warning,
				Subject: msg.New(noticeOpenVPNSubject), Detail: msg.New(noticeOpenVPNDetail), Lines: lines,
				Link: "/vpn/openvpn", Requires: string(authz.VPNRead)}
		}
	}
	if lines, err := n.adapters(ctx); read("adapters", err, func(k string) bool { return k == adaptersKey }) && len(lines) > 0 {
		for i, l := range lines {
			lines[i] = notify.Clip(l)
		}
		want[adaptersKey] = notify.Raise{Key: adaptersKey, Severity: notify.Warning,
			Subject: msg.New(noticeAdaptersSubject), Detail: msg.New(noticeAdaptersDetail), Lines: lines,
			Link: "/network/interfaces", Requires: string(authz.ConfigurationRead)}
	}
	if n.recovery().Active {
		want[recoveryKey] = notify.Raise{Key: recoveryKey, Severity: notify.Critical,
			Subject: msg.New(noticeRecoverySubject), Detail: msg.New(noticeRecoveryDetail),
			Link: "/network/interfaces", Requires: string(authz.ConfigurationRead)}
	}
	if n.listsEmpty() {
		want[listsKey] = notify.Raise{Key: listsKey, Severity: notify.Warning,
			Subject: msg.New(noticeListsSubject), Detail: msg.New(noticeListsDetail),
			Link: "/pfblockerng/update", Requires: string(authz.ConfigurationRead)}
	}
	if down, err := n.pfbDown(ctx); read("pfBlockerNG's units", err, func(k string) bool { return k == pfbUnitsKey }) || len(down) > 0 {
		if n.lasting(&n.pfbSince, len(down) > 0, pfbPatience) {
			lines := make([]*msg.Error, len(down))
			for i, unit := range down {
				lines[i] = msg.New(noticePfbDown).With(map[string]any{"unit": unit})
			}
			want[pfbUnitsKey] = notify.Raise{Key: pfbUnitsKey, Severity: notify.Warning,
				Subject: msg.New(noticePfbUnitsSubject), Detail: msg.New(noticePfbUnitsDetail), Lines: lines,
				Link: "/system/logs", Requires: string(authz.ConfigurationRead)}
		}
	}
	if told, err := n.pfbTold(); read("pfBlockerNG's Updates", err, func(k string) bool { return k == pfbUpdateKey }) {
		if r, ok := n.sent[pfbUpdateKey]; ok && told == pfbUnknown {
			want[pfbUpdateKey] = r
		} else if told == pfbFailed || told == pfbRefused {
			subject, detail := msg.New(noticePfbUpdateSubject), msg.New(noticePfbUpdateDetail)
			if told == pfbRefused {
				subject, detail = msg.New(noticePfbRefusedSubject), msg.New(noticePfbRefusedDetail)
			}
			want[pfbUpdateKey] = notify.Raise{Key: pfbUpdateKey, Severity: notify.Warning, Subject: subject, Detail: detail,
				Link: "/pfblockerng/update", Requires: string(authz.ConfigurationRead)}
		}
	}
	if failed, known, err := n.pfbLists(); read("pfBlockerNG's failed lists", err, func(k string) bool { return k == pfbListsKey }) {
		if r, ok := n.sent[pfbListsKey]; ok && !known {
			want[pfbListsKey] = r
		} else if len(failed) > 0 {
			want[pfbListsKey] = notify.Raise{Key: pfbListsKey, Severity: notify.Warning,
				Subject: msg.New(noticePfbListsSubject), Detail: msg.New(noticePfbListsDetail), Lines: pfbListLines(failed),
				Link: "/pfblockerng/update", Requires: string(authz.ConfigurationRead)}
		}
	}
	failed, told, err := n.undone.last()
	if read("the update that did not pass", err, func(k string) bool { return k == undoneKey }) && failed != nil && (!told || n.sent[undoneKey].Severity != "") {
		want[undoneKey] = undoneNotice(failed)
	}
	if names, err := n.behind(); read("bus consumers", err, func(k string) bool { return strings.HasPrefix(k, "bus/") }) {
		lagging := map[string]bool{}
		for _, name := range names {
			if !n.lagging[name] {
				slog.Warn("bus consumer has not read its events for over an hour", "consumer", name)
			}
			lagging[name] = true
			r := busNotice(name)
			want[r.Key] = r
		}
		n.lagging = lagging
	}
	for k, r := range want {
		if !reflect.DeepEqual(n.sent[k], r) && n.say(r) {
			n.sent[k] = r
		}
	}
	for k := range n.sent {
		if _, ok := want[k]; !ok && n.say(notify.Raise{Key: k}) {
			delete(n.sent, k)
		}
	}
	if failed != nil && !told && reflect.DeepEqual(n.sent[undoneKey], want[undoneKey]) {
		read("note of the update that did not pass", n.undone.tell(ctx, failed), func(string) bool { return false })
	}
}

// pfbListLines are a line for each list or feed that failed, with its first reason, as many as a notification takes: the last
// one then has the number of the others. Countries, AS numbers or categories that failed alike are one line, and data that the lists share
// has one for each failure: Failed merged its equal ones before.
func pfbListLines(failures []pfblockerng.ListFailure) []*msg.Error {
	var failed []pfblockerng.ListFailure
	seen := map[[5]string]bool{}
	for _, f := range failures {
		if k := [5]string{f.Kind, f.ID, f.Name, f.Family, strings.Join(f.Refs, ", ")}; f.Kind == pfblockerng.FailedShared || !seen[k] {
			seen[k] = true
			failed = append(failed, f)
		}
	}
	var lines []*msg.Error
	for i, f := range failed {
		if left := len(failed) - i; left > 1 && i == notify.LinesMax-1 {
			return append(lines, msg.New(noticePfbListsMore).With(map[string]any{"count": left}))
		}
		family := map[string]string{"ipv4": "IPv4", "ipv6": "IPv6", pfblockerng.StatusFamilyDNS: "DNS"}[f.Family]
		refs, many := strings.Join(f.Refs, ", "), len(f.Refs) > 5
		var line *msg.Error
		switch {
		case f.Kind == pfblockerng.FailedCountry && many:
			line = msg.New(noticePfbListsCountry).With(map[string]any{"family": family, "count": len(f.Refs), "reason": f.Reason})
		case f.Kind == pfblockerng.FailedCountry:
			line = msg.New(noticePfbListsCodes).With(map[string]any{"family": family, "countries": refs, "reason": f.Reason})
		case f.Kind == pfblockerng.FailedASN && many:
			line = msg.New(noticePfbListsASN).With(map[string]any{"family": family, "count": len(f.Refs), "reason": f.Reason})
		case f.Kind == pfblockerng.FailedASN:
			line = msg.New(noticePfbListsNumbers).With(map[string]any{"family": family, "numbers": refs, "reason": f.Reason})
		case f.Kind == pfblockerng.FailedCategory && many:
			line = msg.New(noticePfbListsCategoryCount).With(map[string]any{"count": len(f.Refs), "reason": f.Reason})
		case f.Kind == pfblockerng.FailedCategory:
			names := make([]string, len(f.Refs))
			for i, ref := range f.Refs {
				names[i] = path.Base(ref) // without its provider
			}
			line = msg.New(noticePfbListsCategories).With(map[string]any{"count": len(f.Refs), "categories": strings.Join(names, ", "), "reason": f.Reason})
		case f.Kind == pfblockerng.FailedFeed:
			line = msg.New(noticePfbListsFeed).With(map[string]any{"family": family, "feed": f.Name, "reason": f.Reason})
		case f.Kind == pfblockerng.FailedList:
			line = msg.New(noticePfbListsList).With(map[string]any{"list": f.Name, "family": family, "reason": f.Reason})
		case f.Name == "deny":
			line = msg.New(noticePfbListsDeny).With(map[string]any{"family": family, "reason": f.Reason})
		case f.Name == "match":
			line = msg.New(noticePfbListsMatch).With(map[string]any{"family": family, "reason": f.Reason})
		case f.Name == "native":
			line = msg.New(noticePfbListsNative).With(map[string]any{"family": family, "reason": f.Reason})
		case f.Name == "permit":
			line = msg.New(noticePfbListsPermit).With(map[string]any{"family": family, "reason": f.Reason})
		case f.Family == pfblockerng.StatusFamilyDNS:
			line = msg.New(noticePfbListsNames).With(map[string]any{"reason": f.Reason})
		default:
			line = msg.New(noticePfbListsShared).With(map[string]any{"reason": f.Reason})
		}
		lines = append(lines, notify.Clip(line))
	}
	return lines
}

// lasting says whether what the runs find, when found, has lasted patience; since is when they began to find it, zero
// while they do not. It is looked at again once the patience is up, so two short spells never add up to a long one.
func (n *notices) lasting(since *time.Time, found bool, patience time.Duration) bool {
	if !found {
		*since = time.Time{}
		return false
	}
	now := n.now()
	if since.IsZero() {
		*since = now
		time.AfterFunc(patience, n.nudge)
	}
	return now.Sub(*since) >= patience
}

// say publishes r, a clear when it has no severity. A failure is tried again at the next run.
func (n *notices) say(r notify.Raise) bool {
	if err := n.publish(r); err != nil {
		slog.Warn("notifications: publish", "notification", r.Key, "error", err)
		return false
	}
	return true
}

// applies adds the last apply that started, when it failed or was rolled back after the last confirmed one. It
// returns the other applies that failed or were rolled back, which an earlier run may have raised.
func (n *notices) applies(want map[string]notify.Raise) ([]string, error) {
	p, gens, err := generation.List(generation.Dir(n.stateDir))
	if err != nil {
		return nil, err
	}
	var ended []string
	last, interrupted := true, ""
	for _, g := range gens { // the newest first
		// One never started is also one whose apply is starting now, and one that could not start said so to its caller.
		if g.ReasonIs(generation.ReasonNeverStarted) {
			continue
		}
		r := notify.Raise{Key: fmt.Sprintf("apply/%d", g.ID), Detail: notify.Clip(g.State.Reason), Link: "/changes", Requires: string(authz.ConfigurationRead)}
		id := map[string]any{"id": strconv.FormatInt(int64(g.ID), 10)} // a string: a number would be grouped, as 1,234
		switch g.State.State {
		case generation.Failed:
			r.Severity, r.Subject = notify.Warning, msg.New(noticeApplyFailed).With(id)
		case generation.RolledBack:
			// A rollback nobody asked for means the network did not come up as applied, or nobody confirmed it.
			r.Severity, r.Subject = notify.Critical, msg.New(noticeApplyRolledBack).With(id)
			if g.ReasonIs(generation.ReasonRequested, generation.ReasonRequestedLastKnownGood) {
				r.Severity = notify.Warning
			}
		}
		switch {
		case r.Severity == "":
		case !last || p.Confirmed != nil && g.ID <= *p.Confirmed:
			ended = append(ended, r.Key)
		case g.ReasonIs(generation.ReasonInterrupted) && n.interrupted != r.Key && n.sent[r.Key].Severity == "":
			interrupted = r.Key
		default:
			want[r.Key] = r
		}
		last = false
	}
	n.interrupted = interrupted
	return ended, nil
}

// busNotice is the notification of the durable consumer name, behind on its events: one for each add-on's queue,
// which names the add-on and links to it, and one for Andaru's own services, which the log names.
func busNotice(name string) notify.Raise {
	r := notify.Raise{Key: "bus/services", Severity: notify.Warning, Subject: msg.New(noticeBusServiceBehind),
		Detail: msg.New(noticeBusBehindDetail), Requires: string(authz.ConfigurationRead)}
	if slug, ok := strings.CutPrefix(name, "queue/addon."); ok {
		r.Key, r.Link = "bus/addon/"+slug, "/system/addons/"+slug
		r.Subject = notify.Clip(msg.New(noticeBusBehindSubject).With(map[string]any{"addon": slug}))
	}
	return r
}

// diskSeverity is the severity of a disk notification for used, the share of the file system in use, given the one it
// has now; empty for none.
func diskSeverity(used float64, now string) string {
	switch {
	case used >= diskCritical, now == notify.Critical && used >= diskEased:
		return notify.Critical
	case used >= diskWarning, now != "" && used >= diskClear:
		return notify.Warning
	}
	return ""
}

// diskUsed is the share of dir's file system in use, as df counts it: blocks kept for root count as unavailable.
func diskUsed(dir string) (float64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, err
	}
	used := s.Blocks - s.Bfree
	if used+s.Bavail == 0 {
		return 0, nil
	}
	return float64(used) / float64(used+s.Bavail), nil
}

// liveAdapters reads the adapters the live generation's settings name that the host lacks or matches more than once.
func liveAdapters(stateDir string, store *config.Store, readLinks func(context.Context) ([]host.LinkStatus, error)) func(context.Context) ([]*msg.Error, error) {
	return func(ctx context.Context) ([]*msg.Error, error) {
		dir := generation.Dir(stateDir)
		p, err := generation.ReadPointers(dir)
		if err != nil || p.Live == nil {
			return nil, err
		}
		g, err := generation.Read(dir, *p.Live)
		if err != nil || g.SavedVersion == "" {
			return nil, err
		}
		var value []byte
		if g.Standby { // the standby configuration names the management segment's links only, as its LAN does
			value, err = os.ReadFile(generation.LANClosurePath(dir, g.ID))
		} else {
			var v config.VersionView
			v, err = store.Version(ctx, config.Version(g.SavedVersion))
			value = v.Value
		}
		if err != nil {
			return nil, err
		}
		links, err := readLinks(ctx)
		if err != nil {
			return nil, err
		}
		return adapterLines(value, links)
	}
}

// adapterLines are the renderer's binding findings for declaration on links, one line each, naming the link. A
// disabled link runs nothing, so its adapter is not missed.
func adapterLines(declaration json.RawMessage, links []host.LinkStatus) ([]*msg.Error, error) {
	findings, err := render.BindingFindings(declaration, links)
	if err != nil {
		return nil, err
	}
	var d struct {
		Links []struct {
			Name         string `json:"name"`
			Enabled      bool   `json:"enabled"`
			PermanentMac string `json:"permanentMac"`
		} `json:"links"`
	}
	if err := json.Unmarshal(declaration, &d); err != nil {
		return nil, err
	}
	var lines []*msg.Error
	for _, f := range findings {
		var i int
		if _, err := fmt.Sscanf(f.Path, "/links/%d/permanentMac", &i); err != nil || i >= len(d.Links) || !d.Links[i].Enabled {
			continue
		}
		l := d.Links[i]
		switch f.Code {
		case "HARDWARE_MISSING":
			lines = append(lines, msg.New(noticeAdapterMissing).With(map[string]any{"link": l.Name, "mac": l.PermanentMac}))
		case "HARDWARE_AMBIGUOUS":
			lines = append(lines, msg.New(noticeAdapterAmbiguous).With(map[string]any{"link": l.Name, "interfaces": f.Params["interfaces"]}))
		}
	}
	return lines, nil
}
