package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/render"
	"github.com/andaru-project/andaru/internal/reset"
	"github.com/andaru-project/andaru/internal/update"
)

var generationID = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

type realizeVerbs interface {
	Activate(ctx context.Context, id int) error
	Rollback(ctx context.Context, id int, reason string) error
	Confirm(ctx context.Context, id int) error
	Boot(ctx context.Context) error
	SyncLeases(ctx context.Context) error
	SyncPrefixes(ctx context.Context) error
	FillAliases(ctx context.Context) error
	FillSchedules(ctx context.Context) error
	FillLists(ctx context.Context) error
	FollowLists(ctx context.Context, id int) error
	ReleaseAddonsHold(ctx context.Context) error
	AddonControl(ctx context.Context, action, slug string) error
	SyncAddonBusTokens(ctx context.Context, tokens map[string]string) error
	SyncCertificates(ctx context.Context, s generation.CertSync) error
	HandleAddonEvent(ctx context.Context, ev generation.AddonEvent) error
	ACMEHTTP01(ctx context.Context, ifaces []string) error
	SaveCounters(ctx context.Context) error
	Health(ctx context.Context) ([]update.Fault, map[string]string)
}

// newRealizer builds the privileged actor for the real host.
func newRealizer(stateDir, busSocket string) (realizeVerbs, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("realize requires root")
	}
	var activating func(id int)
	if busSocket != "" {
		activating = func(id int) {
			if err := tellApply(context.Background(), busSocket, id); err != nil {
				slog.Warn("event bus not told of the activation", "error", err)
			}
		}
	}
	return generation.Realizer{
		StateDir: stateDir, RenderDisaster: renderDisaster(""), Activating: activating,
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return runTool(ctx, toolLimit(name, args), name, args...)
		},
		Chown: os.Chown, Now: time.Now,
		VerifyWait: 30 * time.Second, Poll: time.Second, LockWait: 70 * time.Second, LeaseSettle: time.Second, DeprecateAfter: 5 * time.Second,
	}, nil
}

// toolLimit is how long one tool may run: one stuck tool must not hold the generations lock. A systemctl that starts,
// stops or reloads a unit waits for its job, which systemd ends within the unit's own timeouts: killed first, it leaves
// the job running, and the next stop of the unit waits on it and fails too (#604). Such a call gets as long as a verb
// may take; the verb's own limit, shorter during a restore, still bounds it, and one such call stays under LockWait.
// So does nft with a script: a set of a million addresses, as pfBlockerNG's lists can be, takes it many seconds.
func toolLimit(name string, args []string) time.Duration {
	if name == "/usr/bin/systemctl" && len(args) > 0 &&
		slices.Contains([]string{"start", "stop", "restart", "try-restart", "reload", "try-reload-or-restart"}, args[0]) {
		return time.Minute
	}
	if name == "/usr/sbin/nft" && slices.Contains(args, "-f") {
		return time.Minute
	}
	return 10 * time.Second
}

// runTool runs a host tool for the realizer within limit. ip says on standard error when the kernel interrupted a
// dump, whose output may lack links; the kernel interrupts one only when a change lands during it, so the command runs
// again at once, and fails only when every attempt was interrupted. ip address show also exits 0 with an empty listing
// when a dump failed ("Dump terminated"), which is retried the same way. Other warnings are left alone.
func runTool(ctx context.Context, limit time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for attempt := 1; ; attempt++ {
		cmd := exec.CommandContext(ctx, name, args...)
		// A descendant that keeps the tool's output open must not hold the call, and the generations lock, past the
		// tool: none of the tools run leaves one behind, so the wait is bounded rather than tuned (#596).
		cmd.WaitDelay = time.Second
		var stderr toolStderr
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		interrupted := filepath.Base(name) == "ip" && (bytes.Contains(stderr, []byte("Dump was interrupted")) ||
			bytes.Contains(stderr, []byte("Dump terminated")))
		if interrupted && attempt < 3 && ctx.Err() == nil {
			continue
		}
		if errors.As(err, new(*exec.ExitError)) {
			if ctx.Err() != nil {
				err = fmt.Errorf("%w: %w", err, ctx.Err())
			}
			if len(stderr) > 0 {
				err = fmt.Errorf("%w: %s", err, stderr)
			}
			return out, fmt.Errorf("%s %v: %w", name, args, err)
		}
		if err == nil && interrupted {
			return nil, fmt.Errorf("%s %v: every dump of %d was interrupted: %s", name, args, attempt, stderr)
		}
		return out, err
	}
}

// toolStderr keeps the first 64 KiB a tool writes to standard error.
type toolStderr []byte

func (b *toolStderr) Write(p []byte) (int, error) {
	*b = append(*b, p[:min(len(p), max(0, 64<<10-len(*b)))]...)
	return len(p), nil
}

// serialArg reports a non-negative decimal add-on catalog serial, written without leading zeros.
func serialArg(s string) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n >= 0 && strconv.FormatInt(n, 10) == s
}

// realizeArgs are the verbs, each with how many arguments it takes, -1 for one or more.
var realizeArgs = map[string]int{
	"activate": 1, "rollback": 2, "confirm": 1, "boot": 0, "leases": 0, "prefixes": 0, "aliases": 0, "schedules": 0, "lists": 0, "lists-follow": 1, "addons-release-hold": 0, "factory-reset": 0, "factory-reset-cleanup": 0,
	"addon-stage": 2, "addon-unstage": 3, "addon-ctl": 2, "addon-bus-tokens": 1, "cert-sync": 1, "addon-event": 1, "addon-log": 5, "addon-catalog-fetch": 3, "wg-status": 1, "ipsec-status": 1, "ipsec-ctl": 2, "upnp-status": 1, "rule-counters": 1, "rule-counters-save": 0, "upnp-ctl": 1, "upnp-ready": 0, "openvpn-status": 1, "openvpn-ctl": 3, "acme-http01-open": -1, "acme-http01-close": 0,
	"update-check": 0, "update-stage": 0, "update-rollback": 0, "update-reboot": 0, "update-trial": 0, "update-baseline": 0, "set-hostname": 1, "console-password": 0,
}

// realizeCommand runs one privileged verb. Usage is checked before privilege so a typo never looks like a permission problem.
func realizeCommand(ctx context.Context, args []string, stdout, stderr io.Writer, build func(stateDir, busSocket string) (realizeVerbs, error)) int {
	flags := flag.NewFlagSet("realize", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state-dir", defaultStateDir, "")
	busSocket := flags.String("bus-socket", "", "")
	// Help flags are taken out first, so one standing where a flag's value belongs does not hide the verb.
	help := helpRequested(args)
	parseErr := flags.Parse(slices.DeleteFunc(slices.Clone(args), isHelp))
	verb := flags.Arg(0)
	n, known := realizeArgs[verb]
	// A help flag anywhere is a request for help, never a rollback REASON; an unknown verb stays a usage error.
	if verb == "help" || help && (known || verb == "") {
		fmt.Fprint(stdout, realizeHelp)
		return 0
	}
	if parseErr != nil || !known || !filepath.IsAbs(*stateDir) || filepath.Clean(*stateDir) != *stateDir ||
		*busSocket != "" && (!filepath.IsAbs(*busSocket) || filepath.Clean(*busSocket) != *busSocket) {
		return usageError(stderr, realizeUsage, "andaru realize")
	}
	rest := flags.Args()[1:]
	if n >= 0 && len(rest) != n || n < 0 && (len(rest) == 0 || len(rest) > 64) {
		return usageError(stderr, realizeUsage, "andaru realize")
	}
	switch verb {
	case "activate", "rollback", "confirm", "lists-follow":
		if !generationID.MatchString(rest[0]) {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	case "addon-stage":
		if !addon.ValidSlug(rest[0]) || !addon.ValidDigest(rest[1]) {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	case "addon-unstage":
		if !addon.ValidSlug(rest[0]) || rest[1] != "root" && rest[1] != "user" || !addon.ValidDigestImage(rest[2]) {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	case "addon-ctl":
		if (rest[0] != "start" && rest[0] != "stop" && rest[0] != "restart") || !addon.ValidSlug(rest[1]) {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	case "acme-http01-open":
		for _, name := range rest {
			if !generation.ValidIfname(name) {
				return usageError(stderr, realizeUsage, "andaru realize")
			}
		}
	case "ipsec-ctl":
		if (rest[0] != "initiate" && rest[0] != "terminate") || !generation.ValidIPsecConnection(rest[1]) {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	case "upnp-ctl":
		if rest[0] != "clear" {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	case "openvpn-ctl":
		if rest[0] != "disconnect" || !generation.ValidOpenVPNClient(rest[1], rest[2]) {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	case "addon-bus-tokens", "cert-sync", "addon-event", "wg-status", "ipsec-status", "upnp-status", "rule-counters", "openvpn-status":
		if !filepath.IsAbs(rest[0]) || filepath.Clean(rest[0]) != rest[0] {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	case "addon-catalog-fetch":
		if !serialArg(rest[0]) || !serialArg(rest[1]) || !filepath.IsAbs(rest[2]) || filepath.Clean(rest[2]) != rest[2] {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	case "addon-log":
		slug, logName, outPath, digest := rest[0], rest[1], rest[3], rest[4]
		lines, err := strconv.Atoi(rest[2])
		if !addon.ValidSlug(slug) || logName == "" || err != nil || lines < 1 || lines > 1000 ||
			!filepath.IsAbs(outPath) || filepath.Clean(outPath) != outPath || !addon.ValidDigest(digest) {
			return usageError(stderr, realizeUsage, "andaru realize")
		}
	}
	switch verb {
	case "factory-reset", "factory-reset-cleanup":
		box := reset.Box{StateDir: *stateDir}
		work := func() error { return box.Cleanup(ctx) }
		if verb == "factory-reset" {
			work = func() error { return factoryResetVerb(ctx, box) }
		}
		if err := work(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	case "console-password":
		return consolePasswordVerb(ctx, os.Stdin, stderr)
	}
	switch verb {
	case "update-check", "update-stage", "update-rollback", "update-reboot":
		return updateVerb(ctx, verb, *stateDir, stderr)
	case "update-trial", "update-baseline":
		return updateTrialVerb(ctx, verb, *stateDir, build, stderr)
	case "addon-stage", "addon-unstage":
		return addonStageVerb(ctx, verb, *stateDir, rest, stderr)
	case "addon-catalog-fetch":
		floor, _ := strconv.ParseInt(rest[0], 10, 64)
		current, _ := strconv.ParseInt(rest[1], 10, 64)
		return addonCatalogFetchVerb(ctx, *stateDir, floor, current, rest[2], stderr)
	case "addon-log":
		slug, logName, outPath, digest := rest[0], rest[1], rest[3], rest[4]
		lines, _ := strconv.Atoi(rest[2])
		return addonLogVerb(*stateDir, slug, logName, lines, outPath, digest, stderr)
	case "set-hostname":
		return setHostnameVerb(ctx, rest[0], stderr)
	case "wg-status":
		// Outside the generations lock: it only reads the kernel, and must answer while an apply waits.
		return wgStatusVerb(ctx, *stateDir, rest[0], stderr)
	case "ipsec-status":
		// Outside the generations lock, as wg-status: it only asks strongSwan.
		return ipsecStatusVerb(ctx, *stateDir, rest[0], stderr)
	case "ipsec-ctl":
		return ipsecControlVerb(ctx, rest[0], rest[1], stderr)
	case "upnp-status":
		// Outside the generations lock, as wg-status: it only reads miniupnpd's table.
		return upnpStatusVerb(ctx, *stateDir, rest[0], stderr)
	case "upnp-ctl":
		return upnpClearVerb(ctx, stderr)
	case "rule-counters":
		// Outside the generations lock, as wg-status: it reads the kernel's counters and the totals' file.
		return ruleCountersVerb(ctx, *stateDir, rest[0], stderr)
	case "upnp-ready":
		// Outside the generations lock: miniupnpd's unit runs it before each start, also while an apply holds the lock.
		return upnpReadyVerb(stderr)
	case "openvpn-status":
		// Outside the generations lock, as wg-status: it only asks systemd and OpenVPN.
		return openvpnStatusVerb(ctx, *stateDir, rest[0], stderr)
	case "openvpn-ctl":
		return openvpnControlVerb(ctx, rest[1], rest[2], stderr)
	}
	id := 0
	if verb == "activate" || verb == "rollback" || verb == "confirm" || verb == "lists-follow" {
		id, _ = strconv.Atoi(rest[0])
	}
	verbs, err := build(*stateDir, *busSocket)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	switch verb {
	case "activate":
		err = verbs.Activate(ctx, id)
	case "rollback":
		err = verbs.Rollback(ctx, id, rest[1])
	case "confirm":
		err = verbs.Confirm(ctx, id)
	case "boot":
		// Past the privilege check; a failed move never fails boot. First, as a boot cut short must not leave the engine
		// without its administrator: on a box that was set up, this is one lookup.
		if err := moveSeed(*stateDir); err != nil {
			fmt.Fprintln(stderr, "install seed not moved:", err)
		}
		err = verbs.Boot(ctx)
	case "leases":
		err = verbs.SyncLeases(ctx)
	case "prefixes":
		err = verbs.SyncPrefixes(ctx)
	case "aliases":
		err = verbs.FillAliases(ctx)
	case "schedules":
		err = verbs.FillSchedules(ctx)
	case "lists":
		err = verbs.FillLists(ctx)
	case "lists-follow":
		err = verbs.FollowLists(ctx, id)
	case "addons-release-hold":
		err = verbs.ReleaseAddonsHold(ctx)
	case "addon-ctl":
		err = verbs.AddonControl(ctx, rest[0], rest[1])
	case "addon-bus-tokens":
		var tokens map[string]string
		if tokens, err = readAddonBusTokensFile(rest[0]); err == nil {
			err = verbs.SyncAddonBusTokens(ctx, tokens)
		}
	case "cert-sync":
		var payload generation.CertSync
		if payload, err = readCertSyncFile(rest[0]); err == nil {
			err = verbs.SyncCertificates(ctx, payload)
		}
	case "addon-event":
		var ev generation.AddonEvent
		if ev, err = readAddonEventFile(rest[0]); err == nil {
			err = verbs.HandleAddonEvent(ctx, ev)
		}
	case "acme-http01-open":
		err = verbs.ACMEHTTP01(ctx, rest)
	case "acme-http01-close":
		err = verbs.ACMEHTTP01(ctx, nil)
	case "rule-counters-save":
		err = verbs.SaveCounters(ctx)
	}
	// A verb on a generation may change its state even when it fails, so the bus hears of each one. lists-follow changes none,
	// and the engine, which runs it and tries again at each event, would hear itself.
	if id != 0 && verb != "lists-follow" && *busSocket != "" {
		if tellErr := tellApply(ctx, *busSocket, id); tellErr != nil {
			fmt.Fprintln(stderr, "event bus not told of the apply:", tellErr)
		}
	}
	if err == nil {
		return 0
	}
	// A verb that found nothing to do (a late timer) succeeded.
	if errors.Is(err, generation.ErrWrongState) {
		slog.Info("nothing to do", "verb", verb, "reason", err)
		return 0
	}
	fmt.Fprintln(stderr, err)
	// Boot must never hold up the boot.
	if verb == "boot" {
		return 0
	}
	return 1
}

func renderDisaster(root string) func([]byte) error {
	return func(body []byte) error {
		// Only the network: a write-once first/ from before the closure carried group members must still render,
		// so the disaster floor does not validate the allowed sources a reset apply needs.
		var doc struct {
			Links    json.RawMessage `json:"links"`
			Segments json.RawMessage `json:"segments"`
			Zones    json.RawMessage `json:"zones"`
			// Management, and the aliases its sources name, give the kept LAN its filter: without them none renders.
			Management json.RawMessage `json:"management"`
			Aliases    json.RawMessage `json:"aliases"`
			// A copy kept before the aliases had that name.
			Objects struct {
				Addresses json.RawMessage `json:"addresses"`
			} `json:"objects"`
			// A lan-closure carries the address objects its allowed sources name at the top level, not under objects.
			Addresses json.RawMessage `json:"addresses"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return err
		}
		empty := func(raw json.RawMessage) json.RawMessage {
			if len(raw) == 0 {
				return json.RawMessage("[]")
			}
			return raw
		}
		floor := map[string]any{"schemaVersion": 1, "links": empty(doc.Links), "segments": empty(doc.Segments), "zones": empty(doc.Zones)}
		if len(doc.Management) > 0 {
			floor["management"] = doc.Management
		}
		kept := doc.Objects.Addresses
		if len(kept) == 0 {
			kept = doc.Addresses
		}
		if len(doc.Aliases) > 0 {
			floor["aliases"] = doc.Aliases
		} else if len(kept) > 0 {
			floor["aliases"] = map[string]json.RawMessage{"addresses": kept}
		}
		decl, err := json.Marshal(floor)
		if err != nil {
			return err
		}
		links, facts, err := disasterHost(context.Background())
		if err != nil {
			return err
		}
		result, err := render.Network(render.Input{Declaration: decl, Links: links, Facts: facts})
		if err != nil {
			return err
		}
		if !result.Realizable {
			return errors.New("kept LAN is not realizable")
		}
		var written []restored
		rollback := func() error {
			var errs []error
			for i := len(written) - 1; i >= 0; i-- {
				item := written[i]
				if !item.existed {
					if rmErr := os.Remove(item.path); rmErr != nil && !os.IsNotExist(rmErr) {
						errs = append(errs, rmErr)
					}
					continue
				}
				if rbErr := commitRendered(item.path, item.body, item.mode); rbErr != nil {
					errs = append(errs, rbErr)
				}
			}
			return errors.Join(errs...)
		}
		// The kept LAN comes up behind its own filter, loaded before its files: never its addresses without it.
		var script []byte
		for _, file := range result.Files {
			if file.Path == generation.FilterEntry {
				script = []byte(file.Content)
			}
		}
		if script == nil {
			return errors.New("kept LAN has no packet filter")
		}
		if err = loadDisasterFilter(script); err != nil {
			return fmt.Errorf("load the kept LAN's packet filter: %w", err)
		}
		for _, file := range result.Files {
			if file.Path == generation.FilterEntry {
				continue
			}
			path := root + file.Path
			if err = os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				if rbErr := rollback(); rbErr != nil {
					return errors.Join(err, generation.ErrRenderCleanup, rbErr)
				}
				return err
			}
			prior, existed, mode, err := priorFile(path)
			if err != nil {
				if rbErr := rollback(); rbErr != nil {
					return errors.Join(err, generation.ErrRenderCleanup, rbErr)
				}
				return err
			}
			fileMode := os.FileMode(0o644)
			if file.Mode == "0600" {
				fileMode = 0o600
			}
			if err = commitRendered(path, []byte(file.Content), fileMode); err != nil {
				if rbErr := rollback(); rbErr != nil {
					return errors.Join(err, generation.ErrRenderCleanup, rbErr)
				}
				return err
			}
			written = append(written, restored{path, existed, prior, mode})
		}
		return nil
	}
}

// disasterHost reads what the kept LAN renders against: the host's links and its tools, nft among them; tests replace it.
var disasterHost = func(ctx context.Context) ([]host.LinkStatus, host.RealizerFacts, error) {
	links, err := host.ReadLinks(ctx)
	if err != nil {
		return nil, host.RealizerFacts{}, err
	}
	facts, err := host.ReadRealizerFacts()
	return links, facts, err
}

// loadDisasterFilter replaces table inet andaru with the kept LAN's filter; tests replace it.
var loadDisasterFilter = func(script []byte) error {
	cmd := exec.Command("/usr/sbin/nft", "-f", "-")
	cmd.Stdin = bytes.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

var writeRenderedBody = func(f *os.File, body []byte) error {
	_, err := f.Write(body)
	return err
}

func commitRendered(path string, body []byte, mode os.FileMode) error {
	tmp := path + ".andaru-tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return cleanupTemp(tmp, err)
	}
	if err = writeRenderedBody(f, body); err != nil {
		_ = f.Close()
		return cleanupTemp(tmp, err)
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return cleanupTemp(tmp, err)
	}
	if err = f.Close(); err != nil {
		return cleanupTemp(tmp, err)
	}
	if err = os.Rename(tmp, path); err != nil {
		return cleanupTemp(tmp, err)
	}
	return nil
}

func cleanupTemp(tmp string, err error) error {
	if rmErr := os.Remove(tmp); rmErr != nil && !os.IsNotExist(rmErr) {
		return errors.Join(err, generation.ErrRenderCleanup)
	}
	return err
}

type restored struct {
	path    string
	existed bool
	body    []byte
	mode    os.FileMode
}

func priorFile(path string) ([]byte, bool, os.FileMode, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, 0, nil
	}
	if err != nil {
		return nil, false, 0, err
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, true, info.Mode().Perm(), err
	}
	return body, true, info.Mode().Perm(), nil
}
