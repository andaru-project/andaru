package generation

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/msg"
)

const (
	addonQuadletPrefix     = "/run/containers/systemd/andaru-addon-"
	addonServicePrefix     = "/run/systemd/system/andaru-addon-"
	addonRuntimeDir        = "/run/andaru-addons/"
	addonBusSocketHostDir  = "/run/andaru-addons/bus-socket"
	defaultAddonVerifyWait = 15 * time.Second
	// addonInterfaceGrace is how long an add-on's interface must stay down before verification stops waiting for it:
	// an interface this apply creates comes up well within it.
	addonInterfaceGrace = 5 * time.Second
)

var (
	// ErrSafeModeActive is returned when manual add-on lifecycle control is attempted during safe mode or settings hold.
	ErrSafeModeActive = errors.New("SAFE_MODE_ACTIVE: add-ons are held off by safe mode")
	// ErrAddonNotApplied is returned when manual lifecycle control names an add-on not present in the live generation.
	ErrAddonNotApplied = errors.New("add-on is not enabled in the applied generation")

	addonStorageNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)

	// addonHealthClient is strictly restricted to verified 127.0.0.1 loopback URLs in probeHealthURL.
	// InsecureSkipVerify applies only to internal loopback HTTPS health endpoints (often self-signed).
	addonHealthClient = &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // loopback-only verified in probeHealthURL
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
)

func addonUnitName(slug string) string { return "andaru-addon-" + slug + ".service" }

func addonContainerName(slug string) string { return "systemd-andaru-addon-" + slug }

// addonStampPath records the files an add-on last started or reloaded on, or that it is due a reload (addonReloading).
// It is beside the add-on's runtime directory, not in it: a rootless add-on's user owns that, and could put a FIFO there
// for root to read.
func addonStampPath(slug string) string { return addonRuntimeDir + slug + ".started" }

// AddonUnit reports the add-on a generation file's path runs: a rootless add-on's service, or the Quadlet of one
// with system access.
func AddonUnit(path string) (string, bool) {
	if m := addonContainer.FindStringSubmatch(path); len(m) == 2 {
		return m[1], true
	}
	if m := addonService.FindStringSubmatch(path); len(m) == 2 {
		return m[1], true
	}
	return "", false
}

// AddonSocketUnit reports the add-on a generation file's path is a socket unit of.
func AddonSocketUnit(path string) (string, bool) {
	if m := addonSocket.FindStringSubmatch(path); len(m) >= 2 {
		return m[1], true
	}
	return "", false
}

// AddonImage is the image an add-on unit runs: a Quadlet's Image=, or the image a rootless add-on's service names.
func AddonImage(data []byte) string {
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if img, ok := strings.CutPrefix(line, "Image="); ok {
			return img
		}
		if img, ok := strings.CutPrefix(line, "# andaru-image: "); ok {
			return img
		}
	}
	return ""
}

// AddonStagedKey is the staged copy an add-on unit runs (addon.StagedKey): a Quadlet runs root's, a rootless
// add-on's service its user's.
func AddonStagedKey(path string, data []byte) (string, bool) {
	slug, ok := AddonUnit(path)
	img := AddonImage(data)
	if !ok || img == "" {
		return "", false
	}
	storage := "user"
	if addonContainer.MatchString(path) {
		storage = "root"
	}
	return addon.StagedKey(slug, storage, img), true
}

func addonSlugFromPath(path string) (string, bool) {
	if slug, ok := AddonUnit(path); ok {
		return slug, true
	}
	for _, re := range []*regexp.Regexp{addonSocket, addonDeviceDropIn} {
		if m := re.FindStringSubmatch(path); len(m) >= 2 {
			return m[1], true
		}
	}
	if m := addonEnv.FindStringSubmatch(path); len(m) == 3 && m[1] == m[2] {
		return m[1], true
	}
	if slug, ok := addonSecretSlug(path); ok {
		return slug, true
	}
	if m := addonCert.FindStringSubmatch(path); len(m) == 5 {
		return m[1], true
	}
	if m := addonSettings.FindStringSubmatch(path); len(m) == 2 {
		return m[1], true
	}
	if m := addonBundle.FindStringSubmatch(path); len(m) == 2 {
		return m[1], true
	}
	return "", false
}

func addonSlugs(set []placed) []string {
	seen := map[string]bool{}
	for _, f := range set {
		if slug, ok := AddonUnit(f.path); ok {
			seen[slug] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(seen))
}

// addonSum identifies slug's files in set by their paths and digests, so what the box holds, read without its
// content, has one too.
func addonSum(slug string, set []placed) string {
	return addonSumOf(slug, set, false)
}

// addonSumOf is addonSum, without the files a reload delivers when noSettings: the settings files, and the bundle that
// holds the context they were rendered from.
func addonSumOf(slug string, set []placed, noSettings bool) string {
	var parts []placed
	for _, f := range set {
		if s, ok := addonSlugFromPath(f.path); ok && s == slug && !(noSettings && (addonSettings.MatchString(f.path) || addonBundle.MatchString(f.path))) {
			parts = append(parts, f)
		}
	}
	slices.SortFunc(parts, func(a, b placed) int { return strings.Compare(a.path, b.path) })
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p.path))
		h.Write([]byte{0})
		h.Write([]byte(placedDigest(p)))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// addonReloading prefixes the stamp of an add-on due a reload, before the sum of the files it ran on: until a reload
// succeeds, which settings it runs is unknown.
const addonReloading = "reloading "

// addonReloads reports that slug's add-on takes to's files by a reload: it has a reload handler, it last started or
// reloaded on from's files, or is due a reload from them or from to's (started), and only its settings files and
// their context differ.
func addonReloads(slug, started string, from, to []placed) bool {
	if ran, due := strings.CutPrefix(started, addonReloading); !due && ran != addonSum(slug, from) ||
		due && ran != addonSum(slug, from) && ran != addonSum(slug, to) {
		return false
	}
	if addonSumOf(slug, from, true) != addonSumOf(slug, to, true) {
		return false
	}
	b, ok := addonBundleOf(slug, to)
	return ok && b.Scripts.Reload != ""
}

// addonBundleOf is slug's bundle in set, which must hold content.
func addonBundleOf(slug string, set []placed) (addonscript.Bundle, bool) {
	var b addonscript.Bundle
	i := slices.IndexFunc(set, func(f placed) bool { return f.path == addonscript.BundlePath(slug) })
	return b, i >= 0 && json.Unmarshal(set[i].data, &b) == nil
}

// reloadAddon makes a running add-on take its new settings files: it runs the add-on's reload(ctx) handler on to's
// context, and carries out the actions it returns. One still starting may have read the old files, so it is reloaded
// once it runs, or stopped for the apply to start if it is still starting after VerifyWait. It does nothing to an
// add-on that is not running.
func (r Realizer) reloadAddon(ctx context.Context, slug string, to []placed) error {
	for deadline := time.Now().Add(r.VerifyWait); ; {
		out, err := r.Run(ctx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--property=SubState", "--value", addonUnitName(slug))
		if err != nil {
			return fmt.Errorf("reload add-on %s: %w", slug, err)
		}
		state, sub, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		if state == "active" {
			break
		}
		// A unit waiting to restart after a crash reads the new files when it starts.
		if state != "activating" || strings.HasPrefix(sub, "auto-restart") {
			return nil
		}
		if time.Now().After(deadline) {
			// Stopped, the apply starts it on the new files.
			if err := r.stopAddon(ctx, slug); err != nil {
				return fmt.Errorf("reload add-on %s: %w", slug, err)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("reload add-on %s: %w", slug, ctx.Err())
		case <-time.After(cmp.Or(r.Poll, time.Second)):
		}
	}
	b, ok := addonBundleOf(slug, to)
	if !ok {
		return fmt.Errorf("reload add-on %s: its scripts are missing from the generation", slug)
	}
	script := r.Script
	if script == nil {
		script = addonscript.Sandboxed
	}
	answer, err := script(ctx, slug, addonscript.Request{Job: addonscript.JobReload, Entry: b.Scripts.Reload, Files: b.Files, Context: b.Context})
	if err == nil {
		err = r.AddonHost.Act(ctx, slug, b.Sockets, answer.Actions)
	}
	if err != nil {
		return fmt.Errorf("reload add-on %s: %w", slug, err)
	}
	return nil
}

// addonVolumes are the host paths an add-on unit mounts: a Quadlet's Volume= lines, or a service's -v arguments.
func addonVolumes(data []byte) []string {
	var out []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "Volume="); ok {
			src, _, _ := strings.Cut(v, ":")
			out = append(out, src)
		} else if exec, ok := strings.CutPrefix(line, "ExecStart="); ok {
			words := strings.Fields(exec)
			for i := 0; i+1 < len(words); i++ {
				if words[i] == "-v" {
					src, _, _ := strings.Cut(words[i+1], ":")
					out = append(out, src)
				}
			}
		}
	}
	return out
}

// ensureAddonDirs creates the host storage and bus directories add-on units mount. A rootless add-on's are its user's,
// as is everything in its runtime directory, so Podman, running as that user, can mount them and hand them on (:U) to
// the container's user. Directories it already gave away are left alone.
func (r Realizer) ensureAddonDirs(set []placed) error {
	for _, f := range set {
		slug, ok := AddonUnit(f.path)
		if !ok {
			continue
		}
		var owner *addon.User
		if addonService.MatchString(f.path) {
			u, found, err := addon.LookupUser(r.Root, slug)
			if err != nil || !found {
				return errors.Join(fmt.Errorf("add-on %s has no host user; download it again", slug), err)
			}
			owner = &u
		}
		if err := r.ensureAddonDirsOf(slug, owner, addonVolumes(f.data)); err != nil {
			return fmt.Errorf("prepare add-on %s directories: %w", slug, err)
		}
	}
	return nil
}

// ensureAddonDirsOf prepares one add-on's state and runtime directories and the storage and bus directories it mounts,
// owned by its user (owner), or root's for an add-on with system access (nil).
func (r Realizer) ensureAddonDirsOf(slug string, owner *addon.User, volumes []string) error {
	state, err := r.addonState(slug)
	if err != nil {
		return err
	}
	defer state.Close()
	runtime, err := r.addonRuntime(slug)
	if err != nil {
		return err
	}
	defer runtime.Close()
	if err := r.ownDir(state, ".", 0o700, owner); err != nil {
		return err
	}
	if err := r.ownDir(runtime, ".", 0o700, owner); err != nil {
		return err
	}
	for _, src := range volumes {
		if name, ok := strings.CutPrefix(src, addon.Home(slug)+"/"); ok && addonStorageNamePattern.MatchString(name) {
			if err := r.ownDir(state, name, 0o700, owner); err != nil {
				return err
			}
		} else if src == addonRuntimeDir+slug+"/bus" {
			if err := r.ownDir(runtime, "bus", 0o700, owner); err != nil {
				return err
			}
		} else if src == addonBusSocketHostDir {
			// Root's, in root's directory: the engine binds the socket there.
			if err := os.MkdirAll(r.Root+addonBusSocketHostDir, 0o755); err != nil {
				return err
			}
			if err := os.Chmod(r.Root+addonBusSocketHostDir, 0o755); err != nil {
				return err
			}
		}
	}
	if owner == nil {
		return nil
	}
	return r.giveAddonRuntime(runtime, *owner)
}

func (r Realizer) stopAddon(ctx context.Context, slug string) error {
	unit := addonUnitName(slug)
	if err := r.stopUnit(ctx, unit); err != nil {
		return fmt.Errorf("stop add-on %s: %w", unit, err)
	}
	return nil
}

// addons stops removed, disabled and changed add-ons while systemd still runs their old units, reloads systemd so it
// loads the new ones (podman-system-generator renders Quadlets then), and, unless safe mode or the settings hold is
// active, starts the add-ons concurrently. Stopping first matters for socket units: one reloaded while it listens
// keeps the sockets its new file still names and closes the rest, under a service that never learns of it. Stopping
// an add-on stops its socket units with it (PartOf=), and starting it starts them first (Requires= and After=).
// An add-on whose settings alone changed, and that reloads them, is reloaded instead. A failed reload fails the apply;
// one back to the files the add-on ran before, as while restoring them, restarts it.
func (r Realizer) addons(ctx context.Context, from, to []placed) error {
	had, has := addonSlugs(from), addonSlugs(to)
	if len(had) == 0 && len(has) == 0 {
		return nil
	}
	held := ReadSafeMode(r.Root, r.StateDir).Active

	// A changed add-on is one whose files differ from those it last started on; its stamp goes before the stop, so an
	// interruption guarantees a later activation or rollback recreates it. One to reload stays marked as due a reload
	// (place marked it) until the reload succeeds.
	var stopping []string
	restartOnFailure := map[string]bool{} // the add-ons to reload: whether a failed reload restarts it
	for _, slug := range had {
		if !slices.Contains(has, slug) {
			stopping = append(stopping, slug)
		}
	}
	for _, slug := range has {
		stamp := r.Root + addonStampPath(slug)
		started, err := os.ReadFile(stamp)
		switch {
		case err == nil && string(started) == addonSum(slug, to):
		case err == nil && !held && addonReloads(slug, string(started), from, to):
			// The apply's own reload may fail it; one back to the files the add-on ran before is the last chance.
			back := string(started) == addonReloading+addonSum(slug, to)
			restartOnFailure[slug] = r.restoring || back
			if !strings.HasPrefix(string(started), addonReloading) && writeAtomic(stamp, []byte(addonReloading+string(started)), 0o600) != nil {
				delete(restartOnFailure, slug)
				_ = os.Remove(stamp)
				stopping = append(stopping, slug)
			}
		default:
			_ = os.Remove(stamp)
			stopping = append(stopping, slug)
		}
	}
	errs := make([]error, len(stopping))
	var wg sync.WaitGroup
	for i, slug := range stopping {
		wg.Go(func() {
			if err := r.stopAddon(ctx, slug); err != nil {
				errs[i] = err
				return
			}
			if !slices.Contains(has, slug) {
				_ = os.RemoveAll(r.Root + addonRuntimeDir + slug)
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}

	if err := r.ensureAddonDirs(to); err != nil {
		return err
	}

	if _, err := r.Run(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("reload systemd for add-on units: %w", err)
	}

	// Safe mode or the settings hold keeps add-ons off: the changed ones stopped above, and the ones to reload stop
	// here if the hold began since. None of them has a stamp, so ReleaseAddonsHold starts them once it clears.
	if len(has) == 0 {
		return nil
	}
	if ReadSafeMode(r.Root, r.StateDir).Active {
		var errs []error
		for slug := range restartOnFailure {
			_ = os.Remove(r.Root + addonStampPath(slug))
			errs = append(errs, r.stopAddon(ctx, slug))
		}
		return errors.Join(errs...)
	}

	errs = make([]error, len(has))
	for i, slug := range has {
		wg.Go(func() {
			sum := addonSum(slug, to)
			stamp := r.Root + addonStampPath(slug)
			if restart, ok := restartOnFailure[slug]; ok {
				if reloadErr := r.reloadAddon(ctx, slug, to); reloadErr != nil {
					if !restart {
						errs[i] = reloadErr // still due a reload: the rollback's restarts it if it fails
						return
					}
					if err := r.stopAddon(ctx, slug); err != nil {
						errs[i] = errors.Join(reloadErr, err)
						return
					}
				}
			}
			// A socket unit an earlier start left failed would read as this start's failure: clear it first.
			if sockets := addonSocketUnits(slug, to); len(sockets) > 0 {
				_, _ = r.Run(ctx, "/usr/bin/systemctl", append([]string{"reset-failed"}, sockets...)...)
			}
			if _, err := r.Run(ctx, "/usr/bin/systemctl", "start", "--no-block", addonUnitName(slug)); err != nil {
				errs[i] = fmt.Errorf("start add-on %s: %w", addonUnitName(slug), err)
				return
			}
			if err := os.MkdirAll(filepath.Dir(stamp), 0o711); err != nil {
				errs[i] = err
				return
			}
			if err := writeAtomic(stamp, []byte(sum), 0o600); err != nil {
				errs[i] = err
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

type addonHealthSpec struct {
	slug           string
	url            string
	expectedStatus int
	timeout        time.Duration
	startPeriod    time.Duration
	hasHealthCmd   bool
	// devices are the interfaces its socket units bind to; sockets are those units.
	devices []string
	sockets []string
}

func parseAddonHealth(slug string, data []byte) addonHealthSpec {
	spec := addonHealthSpec{slug: slug, expectedStatus: 200, timeout: 2 * time.Second}
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "# andaru-health-url:"):
			fields := strings.Fields(strings.TrimPrefix(trimmed, "# andaru-health-url:"))
			if len(fields) >= 1 {
				spec.url = fields[0]
			}
			if len(fields) >= 2 {
				if code, err := strconv.Atoi(fields[1]); err == nil && code >= 100 && code <= 599 {
					spec.expectedStatus = code
				}
			}
		case strings.HasPrefix(trimmed, "# andaru-health-timeout:"):
			if sec, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(trimmed, "# andaru-health-timeout:"))); err == nil && sec > 0 && sec <= 10 {
				spec.timeout = time.Duration(sec) * time.Second
			}
		case strings.HasPrefix(trimmed, "# andaru-health-start-period:"):
			if sec, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(trimmed, "# andaru-health-start-period:"))); err == nil && sec > 0 && sec <= 30 {
				spec.startPeriod = time.Duration(sec) * time.Second
			}
		case strings.HasPrefix(trimmed, "HealthCmd="):
			spec.hasHealthCmd = true
		case strings.HasPrefix(trimmed, "HealthStartPeriod="):
			raw := strings.TrimSuffix(strings.TrimPrefix(trimmed, "HealthStartPeriod="), "s")
			if sec, err := strconv.Atoi(raw); err == nil && sec > 0 && sec <= 30 {
				spec.startPeriod = time.Duration(sec) * time.Second
			}
		}
	}
	return spec
}

func (r Realizer) probeHealthURL(ctx context.Context, rawURL string, timeout time.Duration) (int, error) {
	if r.HealthGet != nil {
		return r.HealthGet(ctx, rawURL)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() != "127.0.0.1" {
		return 0, fmt.Errorf("invalid loopback health URL %q", rawURL)
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := addonHealthClient.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// verifyAddons checks that every enabled add-on in next reaches active/healthy state within a bounded budget.
// Skipped when safe mode or settings hold is active so recovery applies succeed while add-ons are held off.
func (r Realizer) verifyAddons(ctx context.Context, next []placed) *msg.Error {
	if ReadSafeMode(r.Root, r.StateDir).Active {
		return nil
	}
	bySlug := map[string]addonHealthSpec{}
	for _, f := range next {
		if slug, ok := AddonUnit(f.path); ok {
			bySlug[slug] = parseAddonHealth(slug, f.data)
		}
	}
	if len(bySlug) == 0 {
		return nil
	}
	for _, f := range next {
		if slug, ok := AddonSocketUnit(f.path); ok {
			if spec, ok := bySlug[slug]; ok {
				spec.sockets = append(spec.sockets, filepath.Base(f.path))
				for line := range strings.SplitSeq(string(f.data), "\n") {
					if dev, ok := strings.CutPrefix(line, "BindsTo="); ok {
						spec.devices = append(spec.devices, dev)
					}
				}
				bySlug[slug] = spec
			}
		}
	}
	needed := defaultAddonVerifyWait
	for _, spec := range bySlug {
		if want := spec.startPeriod + spec.timeout + 5*time.Second; want > needed {
			needed = want
		}
	}
	if needed > 30*time.Second {
		needed = 30 * time.Second
	}
	budget := needed
	if r.VerifyWait > 0 && r.VerifyWait < budget {
		budget = r.VerifyWait
	}
	verifyCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	poll := r.Poll
	if poll <= 0 {
		poll = 200 * time.Millisecond
	}
	slugs := slices.Sorted(maps.Keys(bySlug))
	reasons := make([]*msg.Error, len(slugs))
	var wg sync.WaitGroup
	for i, slug := range slugs {
		spec := bySlug[slug]
		wg.Go(func() {
			reasons[i] = r.waitAddonReady(verifyCtx, spec, poll)
		})
	}
	wg.Wait()
	for _, reason := range reasons {
		if reason != nil {
			return reason
		}
	}
	return nil
}

// Why an add-on failed its verification. A last reason is shown once the wait for it is over.
const (
	addonNotReady          msg.Key = "generation.addon.notReady"
	addonStatusFailed      msg.Key = "generation.addon.statusFailed"
	addonFailedToStart     msg.Key = "generation.addon.failedToStart"
	addonHealthCheckFailed msg.Key = "generation.addon.healthCheckFailed"
	addonHealthCheckStatus msg.Key = "generation.addon.healthCheckStatus"
	addonInspectFailed     msg.Key = "generation.addon.inspectFailed"
	addonUnhealthy         msg.Key = "generation.addon.unhealthy"
	addonStarting          msg.Key = "generation.addon.unhealthyStarting"
	addonHealthStatus      msg.Key = "generation.addon.healthStatus"
	addonState             msg.Key = "generation.addon.state"
	addonCannotListen      msg.Key = "generation.addon.cannotListen"
	addonSocketFailed      msg.Key = "generation.addon.socketFailed"
)

func (r Realizer) waitAddonReady(ctx context.Context, spec addonHealthSpec, poll time.Duration) *msg.Error {
	unit := addonUnitName(spec.slug)
	startedAt := time.Now()
	addon := map[string]any{"addon": spec.slug}
	with := func(k string, v any) map[string]any { return map[string]any{"addon": spec.slug, k: v} }
	lastReason := msg.New(addonNotReady).With(addon)
	// downSince is when its last good polls first found it down with one of its interfaces: a PPPoE session not up
	// yet. A poll that could not ask (the deadline killed the query) changes nothing.
	var downSince time.Time
	for {
		out, err := r.Run(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", unit)
		if err != nil {
			lastReason = msg.New(addonStatusFailed).With(with("detail", err.Error()))
		} else {
			state := strings.TrimSpace(string(out))
			switch state {
			case "failed":
				return msg.New(addonFailedToStart).With(addon)
			case "active":
				downSince = time.Time{} // its interfaces are up: it must pass like any other
				switch {
				case spec.url != "":
					code, herr := r.probeHealthURL(ctx, spec.url, spec.timeout)
					if herr == nil && code == spec.expectedStatus {
						return nil
					}
					if herr != nil {
						// Its error may quote the add-on's URL, whose query can hold a credential the scrub does not
						// know: the reason, which notifications carry, leaves it out, and the journal keeps it.
						slog.Warn("add-on health check failed", "addon", spec.slug, "error", herr)
						lastReason = msg.New(addonHealthCheckFailed).With(addon)
					} else {
						lastReason = msg.New(addonHealthCheckStatus).With(map[string]any{"addon": spec.slug, "code": code, "want": spec.expectedStatus})
					}
				case spec.hasHealthCmd:
					hout, herr := r.Run(ctx, "/usr/bin/podman", "inspect", "--format", "{{if .State.Health}}{{.State.Health.Status}}{{end}}", addonContainerName(spec.slug))
					if herr != nil {
						lastReason = msg.New(addonInspectFailed).With(with("detail", herr.Error()))
					} else {
						switch status := strings.TrimSpace(string(hout)); status {
						case "healthy":
							return nil
						case "unhealthy":
							if spec.startPeriod == 0 || time.Since(startedAt) >= spec.startPeriod {
								return msg.New(addonUnhealthy).With(addon)
							}
							lastReason = msg.New(addonStarting).With(addon)
						default:
							lastReason = msg.New(addonHealthStatus).With(with("status", status))
						}
					}
				default:
					return nil
				}
			default:
				lastReason = msg.New(addonState).With(with("state", state))
				// A port the kernel would not bind (another add-on holds it) fails its socket unit; the service waits.
				if socket, why := r.failedSocket(ctx, spec.sockets); why != "" {
					return msg.New(addonCannotListen).With(with("detail", why))
				} else if socket != "" {
					return msg.New(addonSocketFailed).With(with("unit", socket))
				}
				// One of its interfaces may be down, as a PPPoE session may be: it starts when the interface comes up
				// (the device's drop-in wants it). One still down when verification ends does not refuse the apply.
				down, asked := false, true
				for _, dev := range spec.devices {
					out, err := r.Run(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", dev)
					asked = asked && err == nil
					down = down || err == nil && strings.TrimSpace(string(out)) != "active"
				}
				switch {
				case !asked:
				case !down:
					downSince = time.Time{}
				case downSince.IsZero():
					downSince = time.Now()
				case time.Since(downSince) >= addonInterfaceGrace:
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			if !downSince.IsZero() {
				return nil
			}
			return lastReason
		case <-time.After(poll):
		}
	}
}

// addonSocketUnits are the names of slug's socket units in set, sorted.
func addonSocketUnits(slug string, set []placed) []string {
	var out []string
	for _, f := range set {
		if s, ok := AddonSocketUnit(f.path); ok && s == slug {
			out = append(out, filepath.Base(f.path))
		}
	}
	slices.Sort(out)
	return out
}

// failedSocket is the first of sockets that failed, "" when none did, and what the journal says of why.
func (r Realizer) failedSocket(ctx context.Context, sockets []string) (unit, why string) {
	for _, unit := range sockets {
		out, err := r.Run(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", unit)
		if err != nil || strings.TrimSpace(string(out)) != "failed" {
			continue
		}
		journal, _ := r.Run(ctx, "/usr/bin/journalctl", "-u", unit, "-n", "20", "-o", "cat", "--no-pager")
		lines := strings.Split(string(journal), "\n")
		for _, line := range slices.Backward(lines) {
			// The newest: systemd says which address and why, e.g. "Failed to create listening socket (192.0.2.1:443): Address already in use".
			if strings.Contains(line, "Failed to create listening socket") {
				return unit, strings.TrimSpace(line)
			}
		}
		return unit, ""
	}
	return "", ""
}

// startLiveAddonsLocked starts enabled add-on units of the live generation after boot hold clears.
// Caller holds r.lock() when r.dir() exists.
func (r Realizer) startLiveAddonsLocked(ctx context.Context) error {
	if r.StateDir == "" {
		return nil
	}
	if _, err := os.Stat(r.dir()); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	p, err := readPointers(r.dir())
	if err != nil {
		return err
	}
	if p.Live == nil {
		return nil
	}
	g, err := read(r.dir(), *p.Live, p)
	if err != nil {
		return err
	}
	set, err := r.files(g)
	if err != nil {
		return err
	}
	if err := r.addons(ctx, nil, set); err != nil {
		// Use a detached bounded context and stop units concurrently so cleanup stops queued add-ons
		// even if ctx was canceled/timed out, and report any cleanup stop failures alongside err.
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreLimit)
		defer cancel()
		slugs := addonSlugs(set)
		stopErrs := make([]error, len(slugs))
		var wg sync.WaitGroup
		for i, slug := range slugs {
			wg.Go(func() {
				stopErrs[i] = r.stopAddon(stopCtx, slug)
				_ = os.Remove(r.Root + addonStampPath(slug))
			})
		}
		wg.Wait()
		return errors.Join(append([]error{err}, stopErrs...)...)
	}
	return nil
}

// AddonControl runs start, stop, or restart on an add-on unit present in the applied (live) generation.
// Refuses while safe mode or settings hold is active.
func (r Realizer) AddonControl(ctx context.Context, action, slug string) error {
	switch action {
	case "start", "stop", "restart":
	default:
		return fmt.Errorf("invalid add-on action %q", action)
	}
	if !addon.ValidSlug(slug) {
		return fmt.Errorf("invalid add-on slug %q", slug)
	}
	if ReadSafeMode(r.Root, r.StateDir).Active {
		return ErrSafeModeActive
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	// Re-check under lock in case ReleaseAddonsHold restored the hold while waiting for the lock.
	if ReadSafeMode(r.Root, r.StateDir).Active {
		return ErrSafeModeActive
	}
	p, err := readPointers(r.dir())
	if err != nil {
		return err
	}
	if p.Live == nil {
		return ErrAddonNotApplied
	}
	g, err := read(r.dir(), *p.Live, p)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(g.Files, func(f FileEntry) bool { s, ok := AddonUnit(f.Path); return ok && s == slug }) {
		return ErrAddonNotApplied
	}
	// Within the engine's wait for this verb: an add-on unit stops within 20 s (its manifest's stop timeout plus 10 s).
	ctx, cancel := context.WithTimeout(ctx, addonControlLimit)
	defer cancel()
	if _, err := r.Run(ctx, "/usr/bin/systemctl", action, addonUnitName(slug)); err != nil {
		return fmt.Errorf("%s add-on %s: %w", action, slug, err)
	}
	return nil
}

// SyncAddonBusTokens atomically writes /run/andaru-addons/<slug>/bus/token (mode 0400) for every slug in tokens
// and removes stale bus token files for slugs not present in tokens (preserving /run/andaru-addons/bus-socket).
// When Podman's :U/:Z mount options have already chowned and MCS-labeled the container's bus directory, the rotated
// token file preserves that UID/GID via fd-based Chown and copies security.selinux when present.
func (r Realizer) SyncAddonBusTokens(_ context.Context, tokens map[string]string) error {
	for slug, tok := range tokens {
		if !addon.ValidSlug(slug) {
			return fmt.Errorf("invalid add-on slug %q", slug)
		}
		if tok == "" || len(tok) > 256 || strings.ContainsAny(tok, "\x00\r\n") {
			return fmt.Errorf("invalid bus token for add-on %q", slug)
		}
	}
	if r.StateDir != "" {
		if _, err := os.Stat(r.dir()); err == nil {
			unlock, err := r.lock()
			if err != nil {
				return err
			}
			defer unlock()
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	runBase := r.Root + strings.TrimSuffix(addonRuntimeDir, "/")
	if len(tokens) > 0 {
		if err := os.MkdirAll(runBase, 0o711); err != nil {
			return fmt.Errorf("create add-on runtime directory: %w", err)
		}
		info, err := os.Lstat(runBase)
		if err != nil {
			return fmt.Errorf("inspect add-on runtime directory: %w", err)
		}
		if !info.IsDir() {
			return fmt.Errorf("add-on runtime path %s is not a directory", runBase)
		}
	}
	var errs []error
	for _, slug := range slices.Sorted(maps.Keys(tokens)) {
		if err := r.writeAddonBusToken(slug, tokens[slug]); err != nil {
			errs = append(errs, err)
		}
	}
	entries, err := os.ReadDir(runBase)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("scan add-on runtime directory: %w", err))
		}
		return errors.Join(errs...)
	}
	for _, e := range entries {
		name := e.Name()
		if name == "bus-socket" || !addon.ValidSlug(name) {
			continue
		}
		if _, keep := tokens[name]; keep {
			continue
		}
		root, err := r.addonRuntime(name)
		if err == nil {
			err = root.Remove("bus/token")
			_ = root.Close()
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove stale bus token for %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// writeAddonBusToken writes slug's bus token, owned like its bus directory (Podman's :U may have given that to the
// container's user) and labelled like it, so a running container reads the new token.
func (r Realizer) writeAddonBusToken(slug, tok string) error {
	root, err := r.addonRuntime(slug)
	if err != nil {
		return fmt.Errorf("prepare add-on directory %s: %w", slug, err)
	}
	defer root.Close()
	if err := root.Mkdir("bus", 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("prepare add-on bus directory %s: %w", slug, err)
	}
	dir, err := openIn(root, "bus", os.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return fmt.Errorf("prepare add-on bus directory %s: %w", slug, err)
	}
	_, uid, gid, err := fileOwner(dir)
	_ = dir.Close()
	if err != nil {
		return err
	}
	if err := r.writeIn(root, "bus/token", []byte(tok), 0o400, uid, gid); err != nil {
		return fmt.Errorf("replace bus token for %s: %w", slug, err)
	}
	return nil
}

// copySELinuxLabel copies the security.selinux xattr (including any Podman :Z MCS category pair) from src to dst
// when SELinux xattrs are active on the host, silently ignoring ENODATA/EOPNOTSUPP on hosts without SELinux.
func copySELinuxLabel(src, dst string) {
	buf := make([]byte, 256)
	n, err := syscall.Getxattr(src, "security.selinux", buf)
	if err != nil || n <= 0 {
		return
	}
	_ = syscall.Setxattr(dst, "security.selinux", buf[:n], 0)
}

func sameRegularFile(path string, want []byte, mode fs.FileMode) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != mode || info.Size() != int64(len(want)) {
		return false
	}
	got, err := os.ReadFile(path)
	return err == nil && string(got) == string(want)
}

// ReferencedAddonImages returns all immutable Image= digests referenced by Confirmed, LastKnownGood, Pending, Live,
// or newly created un-activated generations.
func ReferencedAddonImages(stateDir string) (map[string]bool, error) {
	var out map[string]bool
	err := WithAddonImageLock(context.Background(), stateDir, func(refs map[string]bool) error {
		out = refs
		return nil
	})
	return out, err
}

// WithAddonImageLock serializes add-on image unstaging against generation publication and activation by
// acquiring generations/lock first, collecting all referenced add-on Image= digests (Confirmed, LastKnownGood,
// Pending, Live, plus any newly created un-activated generation awaiting Activate), and invoking fn while the lock is held.
func WithAddonImageLock(ctx context.Context, stateDir string, fn func(refs map[string]bool) error) error {
	dir := Dir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lockFile, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lockFile.Close()
	for deadline := time.Now().Add(10 * time.Second); ; {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("lock generations: %w", err)
		}
		err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if (!errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR)) || time.Now().After(deadline) {
			return fmt.Errorf("lock generations: %w", err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("lock generations: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	refs, err := referencedAddonImagesLocked(dir)
	if err != nil {
		return err
	}
	return fn(refs)
}

func referencedAddonImagesLocked(dir string) (map[string]bool, error) {
	refs := map[string]bool{}
	p, err := readPointers(dir)
	if err != nil {
		return nil, err
	}
	seenID := map[int]bool{}
	collect := func(id int) error {
		if seenID[id] {
			return nil
		}
		seenID[id] = true
		g, err := read(dir, id, p)
		if err != nil {
			return err
		}
		for _, f := range g.Files {
			if _, ok := AddonUnit(f.Path); !ok {
				continue
			}
			data, err := g.content(dir, f)
			if err != nil {
				return err
			}
			if key, ok := AddonStagedKey(f.Path, data); ok {
				refs[key] = true
			}
		}
		return nil
	}
	for _, id := range []*int{p.Confirmed, p.LastKnownGood, p.Pending, p.Live} {
		if id != nil {
			if err := collect(*id); err != nil {
				return nil, err
			}
		}
	}
	// Also protect generations just published by generation.Create that have not yet been picked up by Activate.
	allIDs, err := ids(dir)
	if err != nil {
		return nil, err
	}
	for _, id := range allIDs {
		if seenID[id] {
			continue
		}
		var st State
		present, rerr := readJSON(filepath.Join(dir, strconv.Itoa(id), "state.json"), &st)
		if rerr != nil {
			continue
		}
		if !present || st.State == "" || st.State == Activating || st.State == Awaiting {
			if err := collect(id); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
		}
	}
	return refs, nil
}

// cleanupAddonsOnTeardownIfPresent runs cleanup only when orphaned add-on files or staged images exist
// (preserving Teardown's no-op behavior when p.Live == nil on a clean host).
func (r Realizer) cleanupAddonsOnTeardownIfPresent(ctx context.Context) error {
	matches := r.addonUnitFiles()
	hasRuntime := false
	if entries, err := os.ReadDir(r.Root + strings.TrimSuffix(addonRuntimeDir, "/")); err == nil {
		for _, e := range entries {
			if e.Name() != "bus-socket" {
				hasRuntime = true
				break
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("scan add-on runtime directory: %w", err)
	}
	hasStaged := false
	if r.StateDir != "" {
		_, err := os.Stat(filepath.Join(r.StateDir, addon.StagedStateFile))
		if err == nil {
			hasStaged = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("stat staged add-on index: %w", err)
		}
	}
	users, err := addon.Users(r.Root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_, stateErr := os.Stat(r.Root + addon.StateRoot)
	if len(matches) == 0 && !hasRuntime && !hasStaged && len(users) == 0 && stateErr != nil {
		return nil
	}
	return r.cleanupAddonsOnTeardown(ctx)
}

// addonUnitFiles are the add-on units under Root: Quadlets, and rootless add-ons' services, socket units and the
// drop-ins by which interfaces start them.
func (r Realizer) addonUnitFiles() []string {
	quadlets, _ := filepath.Glob(r.Root + addonQuadletPrefix + "*.container")
	services, _ := filepath.Glob(r.Root + addonServicePrefix + "*.service")
	sockets, _ := filepath.Glob(r.Root + addonServicePrefix + "*.socket")
	dropIns, _ := filepath.Glob(r.Root + "/run/systemd/system/sys-subsystem-net-devices-*.device.d/andaru-addon-*.conf")
	return slices.Concat(quadlets, services, sockets, dropIns)
}

// cleanupAddonsOnTeardown removes any stray add-on units, per-add-on runtime directories under /run/andaru-addons
// (preserving /run/andaru-addons/bus-socket for andaru-engine), tracked Podman images, and every add-on's state and
// user during factory reset.
func (r Realizer) cleanupAddonsOnTeardown(ctx context.Context) error {
	var errs []error
	matches := r.addonUnitFiles()
	removedQuadlet := false
	running := map[string]bool{} // stop failed: its unit stays for a retry
	for _, match := range matches {
		rel := strings.TrimPrefix(match, r.Root)
		if slug, ok := addonSlugFromPath(rel); ok {
			if err := r.stopAddon(ctx, slug); err != nil {
				// Keep the Quadlet on disk so a teardown retry can rediscover and stop the unit.
				errs = append(errs, err)
				running[slug] = true
				continue
			}
		}
		if err := os.Remove(match); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		removedQuadlet = true
	}
	// An add-on that did not stop may still run on its runtime files, image and state: all of them stay, and the retry
	// that stops it removes them.
	if len(running) > 0 {
		return errors.Join(errs...)
	}
	if removedQuadlet && r.Run != nil {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
			errs = append(errs, err)
		}
	}
	runBase := r.Root + strings.TrimSuffix(addonRuntimeDir, "/")
	if entries, err := os.ReadDir(runBase); err == nil {
		for _, e := range entries {
			if e.Name() == "bus-socket" {
				continue
			}
			if rerr := os.RemoveAll(filepath.Join(runBase, e.Name())); rerr != nil {
				errs = append(errs, rerr)
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, fmt.Errorf("scan add-on runtime directory: %w", err))
	}
	if r.StateDir != "" {
		if err := addon.RemoveAllManagedImages(ctx, r.StateDir, r.Run); err != nil {
			errs = append(errs, err)
		}
	}
	// Every add-on's state goes, and each rootless add-on's user, its images in its home.
	slugs, err := addon.Users(r.Root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	if entries, err := os.ReadDir(r.Root + addon.StateRoot); err == nil {
		for _, e := range entries {
			if addon.ValidSlug(e.Name()) && !slices.Contains(slugs, e.Name()) {
				slugs = append(slugs, e.Name())
			}
		}
	}
	run := addon.CommandRunner(r.Run)
	if run == nil {
		run = addon.DefaultCommandRunner
	}
	for _, slug := range slugs {
		if err := addon.RemoveState(ctx, run, r.Root, slug); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// addonEventLimit bounds an event's handler and actions, which hold the generations lock.
const addonEventLimit = 30 * time.Second

// AddonEvent is a bus event for an add-on's handler, as the engine hands it to realize: the topic filter the add-on
// subscribed it by, and the event.
type AddonEvent struct {
	Slug   string          `json:"slug"`
	Filter string          `json:"filter"`
	Topic  string          `json:"topic"`
	Event  json.RawMessage `json:"event"`
}

// HandleAddonEvent runs the live generation's on_event of the add-on for ev, on the context of its last render, and
// carries out the actions it returns. It holds the generations lock, so it never acts during an apply, and does nothing
// while safe mode or the settings hold keeps add-ons off, or to an add-on that is not running.
func (r Realizer) HandleAddonEvent(ctx context.Context, ev AddonEvent) error {
	if !addon.ValidSlug(ev.Slug) {
		return fmt.Errorf("invalid add-on slug %q", ev.Slug)
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	p, err := ReadPointers(r.dir())
	if err != nil || p.Live == nil || ReadSafeMode(r.Root, r.StateDir).Active {
		return err
	}
	g, err := Read(r.dir(), *p.Live)
	if err != nil {
		return err
	}
	// A script's actions may bring back an add-on's secret, a socket's reply echoing it, which its log would then carry.
	for _, f := range g.Files {
		if isAddonSecret(f.Path) {
			if data, err := g.content(r.dir(), f); err == nil {
				learn(string(data))
			}
		}
	}
	i := slices.IndexFunc(g.Files, func(f FileEntry) bool { return f.Path == addonscript.BundlePath(ev.Slug) })
	if i < 0 {
		return nil
	}
	raw, err := g.content(r.dir(), g.Files[i])
	if err != nil {
		return err
	}
	var b addonscript.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return fmt.Errorf("add-on %s scripts: %w", ev.Slug, err)
	}
	entry := b.Scripts.Events[ev.Filter]
	if entry == "" {
		return nil
	}
	if out, err := r.Run(ctx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", addonUnitName(ev.Slug)); err != nil || strings.TrimSpace(string(out)) != "active" {
		return err
	}
	// Well within an apply's wait for the lock.
	ctx, cancel := context.WithTimeout(ctx, addonEventLimit)
	defer cancel()
	script := r.Script
	if script == nil {
		script = addonscript.Sandboxed
	}
	answer, err := script(ctx, ev.Slug, addonscript.Request{Job: addonscript.JobEvent, Entry: entry, Files: b.Files, Context: b.Context, Topic: ev.Topic, Event: ev.Event})
	if err == nil {
		err = r.AddonHost.Act(ctx, ev.Slug, b.Sockets, answer.Actions)
	}
	if err != nil {
		return fmt.Errorf("add-on %s event %s: %w", ev.Slug, ev.Topic, err)
	}
	return nil
}
