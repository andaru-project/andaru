package generation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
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
)

const (
	addonQuadletPrefix     = "/run/containers/systemd/andaru-addon-"
	addonServicePrefix     = "/run/systemd/system/andaru-addon-"
	addonRuntimeDir        = "/run/andaru-addons/"
	addonBusSocketHostDir  = "/run/andaru-addons/bus-socket"
	defaultAddonVerifyWait = 15 * time.Second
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

func addonStampPath(slug string) string { return addonRuntimeDir + slug + "/started" }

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

func addonSlugFromPath(path string) (string, bool) {
	if slug, ok := AddonUnit(path); ok {
		return slug, true
	}
	if m := addonEnv.FindStringSubmatch(path); len(m) == 3 && m[1] == m[2] {
		return m[1], true
	}
	if m := addonSecret.FindStringSubmatch(path); len(m) == 3 && m[1] == m[2] {
		return m[1], true
	}
	if m := addonCert.FindStringSubmatch(path); len(m) == 4 {
		return m[1], true
	}
	if m := addonSettings.FindStringSubmatch(path); len(m) == 2 {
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

func addonSum(slug string, set []placed) string {
	var parts []placed
	for _, f := range set {
		if s, ok := addonSlugFromPath(f.path); ok && s == slug {
			parts = append(parts, f)
		}
	}
	slices.SortFunc(parts, func(a, b placed) int { return strings.Compare(a.path, b.path) })
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p.path))
		h.Write([]byte{0})
		h.Write(p.data)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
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
			for i, w := range words[:max(len(words)-1, 0)] {
				if w == "-v" {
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
	if err := r.addonDir(addon.StateRoot, 0o711, nil); err != nil {
		return err
	}
	for _, f := range set {
		slug, ok := AddonUnit(f.path)
		if !ok {
			continue
		}
		var owner *addon.User
		if addonService.MatchString(f.path) {
			u, found, err := addon.LookupUser(r.Root, slug)
			if err != nil || !found {
				return errors.Join(fmt.Errorf("add-on %s has no host user; stage its image again", slug), err)
			}
			owner = &u
			// Its user must pass through to its own runtime directory, which only it may read.
			if err := r.addonDir(strings.TrimSuffix(addonRuntimeDir, "/"), 0o711, nil); err != nil {
				return err
			}
			if err := r.addonDir(addonRuntimeDir+slug, 0o700, owner); err != nil {
				return err
			}
		}
		if err := r.addonDir(addon.Home(slug), 0o700, owner); err != nil {
			return err
		}
		for _, src := range addonVolumes(f.data) {
			switch name, isStorage := strings.CutPrefix(src, addon.Home(slug)+"/"); {
			case isStorage:
				if !addonStorageNamePattern.MatchString(name) {
					continue
				}
				if err := r.addonDir(src, 0o700, owner); err != nil {
					return fmt.Errorf("create add-on storage directory %s/%s: %w", slug, name, err)
				}
			case src == addonRuntimeDir+slug+"/bus":
				if err := r.addonDir(strings.TrimSuffix(addonRuntimeDir, "/"), 0o711, nil); err != nil {
					return err
				}
				if err := r.addonDir(addonRuntimeDir+slug, 0o700, owner); err != nil {
					return err
				}
				if err := r.addonDir(src, 0o700, owner); err != nil {
					return fmt.Errorf("create add-on bus token directory %s: %w", slug, err)
				}
			case src == addonBusSocketHostDir:
				if err := r.addonDir(strings.TrimSuffix(addonRuntimeDir, "/"), 0o711, nil); err != nil {
					return err
				}
				if err := r.addonDir(addonBusSocketHostDir, 0o755, nil); err != nil {
					return fmt.Errorf("create add-on bus socket directory: %w", err)
				}
			}
		}
		if owner != nil {
			if err := r.giveAddonRuntime(slug, *owner); err != nil {
				return err
			}
		}
	}
	return nil
}

// addonDir makes dir under Root a directory with mode, owned by owner (root when nil) if root owns it now.
func (r Realizer) addonDir(dir string, mode fs.FileMode, owner *addon.User) error {
	path := r.Root + dir
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid == 0 && owner != nil {
		if err := r.Chown(path, owner.UID, owner.GID); err != nil {
			return err
		}
	}
	if info.Mode().Perm() != mode {
		return os.Chmod(path, mode)
	}
	return nil
}

// giveAddonRuntime hands a rootless add-on's runtime directory to its user: every entry root owns, as placed or as
// the bus token sync wrote it. Entries Podman gave the container's user (:U) keep their owner.
func (r Realizer) giveAddonRuntime(slug string, u addon.User) error {
	base := r.Root + addonRuntimeDir + slug
	return filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && path == base {
			return nil
		}
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid == 0 {
			return r.Chown(path, u.UID, u.GID)
		}
		return nil
	})
}

func (r Realizer) stopAddon(ctx context.Context, slug string) error {
	unit := addonUnitName(slug)
	if err := r.stopUnit(ctx, unit); err != nil {
		return fmt.Errorf("stop add-on %s: %w", unit, err)
	}
	return nil
}

// addons stops removed/disabled add-on units, reloads systemd so podman-system-generator updates
// generated units, and—unless safe mode or settings hold is active—starts or restarts changed add-ons concurrently.
func (r Realizer) addons(ctx context.Context, from, to []placed) error {
	had, has := addonSlugs(from), addonSlugs(to)
	if len(had) == 0 && len(has) == 0 {
		return nil
	}

	// Stop removed/disabled add-ons concurrently before daemon-reload drops their generated units.
	var removed []string
	for _, slug := range had {
		if !slices.Contains(has, slug) {
			removed = append(removed, slug)
		}
	}
	if len(removed) > 0 {
		errs := make([]error, len(removed))
		var wg sync.WaitGroup
		for i, slug := range removed {
			wg.Go(func() {
				if err := r.stopAddon(ctx, slug); err != nil {
					errs[i] = err
					return
				}
				_ = os.RemoveAll(r.Root + addonRuntimeDir + slug)
			})
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			return err
		}
	}

	if err := r.ensureAddonDirs(to); err != nil {
		return err
	}

	if _, err := r.Run(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("reload systemd for add-on units: %w", err)
	}

	// Safe mode or settings hold keeps add-ons off; stop any previously live add-on whose files changed so it
	// never continues running stale config/secrets, and drop stale stamps so ReleaseAddonsHold starts it once cleared.
	if ReadSafeMode(r.Root, r.StateDir).Active {
		var stopErrs []error
		for _, slug := range has {
			sum := addonSum(slug, to)
			stamp := r.Root + addonStampPath(slug)
			started, err := os.ReadFile(stamp)
			changed := err != nil || string(started) != sum
			if changed && slices.Contains(had, slug) {
				if serr := r.stopAddon(ctx, slug); serr != nil {
					stopErrs = append(stopErrs, serr)
				}
			}
			if changed {
				_ = os.Remove(stamp)
			}
		}
		return errors.Join(stopErrs...)
	}

	if len(has) == 0 {
		return nil
	}

	errs := make([]error, len(has))
	var wg sync.WaitGroup
	for i, slug := range has {
		wg.Go(func() {
			sum := addonSum(slug, to)
			stamp := r.Root + addonStampPath(slug)
			if started, err := os.ReadFile(stamp); err != nil || string(started) != sum {
				// Clear stamp before stop/start so an interruption guarantees rollback recreates the container.
				_ = os.Remove(stamp)
				if err := r.stopAddon(ctx, slug); err != nil {
					errs[i] = err
					return
				}
			}
			if _, err := r.Run(ctx, "/usr/bin/systemctl", "start", "--no-block", addonUnitName(slug)); err != nil {
				errs[i] = fmt.Errorf("start add-on %s: %w", addonUnitName(slug), err)
				return
			}
			if err := os.MkdirAll(filepath.Dir(stamp), 0o700); err != nil {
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
func (r Realizer) verifyAddons(ctx context.Context, next []placed) string {
	if ReadSafeMode(r.Root, r.StateDir).Active {
		return ""
	}
	bySlug := map[string]addonHealthSpec{}
	for _, f := range next {
		if slug, ok := AddonUnit(f.path); ok {
			bySlug[slug] = parseAddonHealth(slug, f.data)
		}
	}
	if len(bySlug) == 0 {
		return ""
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
	reasons := make([]string, len(slugs))
	var wg sync.WaitGroup
	for i, slug := range slugs {
		spec := bySlug[slug]
		wg.Go(func() {
			reasons[i] = r.waitAddonReady(verifyCtx, spec, poll)
		})
	}
	wg.Wait()
	for _, reason := range reasons {
		if reason != "" {
			return reason
		}
	}
	return ""
}

func (r Realizer) waitAddonReady(ctx context.Context, spec addonHealthSpec, poll time.Duration) string {
	unit := addonUnitName(spec.slug)
	startedAt := time.Now()
	lastReason := "add-on " + spec.slug + " did not become ready"
	for {
		out, err := r.Run(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", unit)
		if err != nil {
			lastReason = fmt.Sprintf("add-on %s unit status failed: %v", spec.slug, err)
		} else {
			state := strings.TrimSpace(string(out))
			switch state {
			case "failed":
				return fmt.Sprintf("add-on %s failed to start", spec.slug)
			case "active":
				switch {
				case spec.url != "":
					code, herr := r.probeHealthURL(ctx, spec.url, spec.timeout)
					if herr == nil && code == spec.expectedStatus {
						return ""
					}
					if herr != nil {
						lastReason = fmt.Sprintf("add-on %s health check failed: %v", spec.slug, herr)
					} else {
						lastReason = fmt.Sprintf("add-on %s health check returned HTTP %d (want %d)", spec.slug, code, spec.expectedStatus)
					}
				case spec.hasHealthCmd:
					hout, herr := r.Run(ctx, "/usr/bin/podman", "inspect", "--format", "{{if .State.Health}}{{.State.Health.Status}}{{end}}", addonContainerName(spec.slug))
					if herr != nil {
						lastReason = fmt.Sprintf("add-on %s health inspection failed: %v", spec.slug, herr)
					} else {
						switch status := strings.TrimSpace(string(hout)); status {
						case "healthy":
							return ""
						case "unhealthy":
							if spec.startPeriod == 0 || time.Since(startedAt) >= spec.startPeriod {
								return fmt.Sprintf("add-on %s reported unhealthy", spec.slug)
							}
							lastReason = fmt.Sprintf("add-on %s health status is unhealthy (within start period)", spec.slug)
						default:
							lastReason = fmt.Sprintf("add-on %s health status is %q", spec.slug, status)
						}
					}
				default:
					return ""
				}
			default:
				lastReason = fmt.Sprintf("add-on %s is %s", spec.slug, state)
			}
		}
		select {
		case <-ctx.Done():
			return "not verified in time: " + lastReason
		case <-time.After(poll):
		}
	}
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
		if err := r.writeAddonBusToken(runBase, slug, tokens[slug]); err != nil {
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
		tokenPath := filepath.Join(runBase, name, "bus", "token")
		if rmErr := os.Remove(tokenPath); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove stale bus token for %s: %w", name, rmErr))
		}
	}
	return errors.Join(errs...)
}

func ensurePrivateDir(path string) (os.FileInfo, error) {
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", path)
	}
	return info, nil
}

func (r Realizer) writeAddonBusToken(runBase, slug, tok string) (err error) {
	slugDir := filepath.Join(runBase, slug)
	if _, err := ensurePrivateDir(slugDir); err != nil {
		return fmt.Errorf("prepare add-on directory %s: %w", slug, err)
	}
	busDir := filepath.Join(slugDir, "bus")
	busInfo, err := ensurePrivateDir(busDir)
	if err != nil {
		return fmt.Errorf("prepare add-on bus directory %s: %w", slug, err)
	}

	tokenPath := filepath.Join(busDir, "token")
	uid, gid := 0, 0
	if st, ok := busInfo.Sys().(*syscall.Stat_t); ok {
		uid, gid = int(st.Uid), int(st.Gid)
	}

	f, err := os.CreateTemp(busDir, ".token-*")
	if err != nil {
		return fmt.Errorf("create temporary bus token for %s: %w", slug, err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.WriteString(tok); err != nil {
		_ = f.Close()
		return fmt.Errorf("write bus token for %s: %w", slug, err)
	}
	if err = f.Chmod(0o400); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod bus token for %s: %w", slug, err)
	}
	if err = f.Chown(uid, gid); err != nil {
		_ = f.Close()
		return fmt.Errorf("chown bus token for %s: %w", slug, err)
	}
	copySELinuxLabel(busDir, tmp)
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync bus token for %s: %w", slug, err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("close bus token for %s: %w", slug, err)
	}
	if err = os.Rename(tmp, tokenPath); err != nil {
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
			if img := AddonImage(data); img != "" {
				refs[img] = true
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
	if _, err := os.Stat(r.Root + addon.StateRoot); err == nil {
		hasRuntime = true
	}
	if len(matches) == 0 && !hasRuntime && !hasStaged && len(users) == 0 {
		return nil
	}
	return r.cleanupAddonsOnTeardown(ctx)
}

// addonUnitFiles are the add-on units under Root: Quadlets and rootless add-ons' services.
func (r Realizer) addonUnitFiles() []string {
	quadlets, _ := filepath.Glob(r.Root + addonQuadletPrefix + "*.container")
	services, _ := filepath.Glob(r.Root + addonServicePrefix + "*.service")
	return append(quadlets, services...)
}

// cleanupAddonsOnTeardown removes any stray add-on units, per-add-on runtime directories under /run/andaru-addons
// (preserving /run/andaru-addons/bus-socket for andaru-engine), tracked Podman images, and every add-on's state and
// user during factory reset.
func (r Realizer) cleanupAddonsOnTeardown(ctx context.Context) error {
	var errs []error
	matches := r.addonUnitFiles()
	removedQuadlet := false
	for _, match := range matches {
		rel := strings.TrimPrefix(match, r.Root)
		if slug, ok := addonSlugFromPath(rel); ok {
			if err := r.stopAddon(ctx, slug); err != nil {
				// Keep the Quadlet on disk so a teardown retry can rediscover and stop the unit.
				errs = append(errs, err)
				continue
			}
		}
		if err := os.Remove(match); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		removedQuadlet = true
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
