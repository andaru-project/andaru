package addon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// StagedStateFile records staged add-on image digests inside StateDir so the unprivileged engine
	// and host fact probes can observe staged digests without opening Podman storage locks.
	StagedStateFile = "addons-staged.json"
	stagedLockFile  = "addons-staged.lock"
	podmanBinary    = "/usr/bin/podman"
	stageTimeout    = 10 * time.Minute
)

var (
	// ErrAddonNotFound reports an add-on neither pinned nor in the add-on catalog.
	ErrAddonNotFound = errors.New("add-on not found in catalog")
	// ErrImageReferenced reports an attempt to remove an image digest still needed by a retained generation or saved config.
	ErrImageReferenced = errors.New("staged image is referenced by a retained generation or saved configuration")
	// errImageAbsent is a non-OS sentinel for unit-test runners simulating `podman image exists` exit status 1.
	errImageAbsent = errors.New("image absent")
)

// ExitImageReferenced is how `andaru realize addon-unstage` exits when ErrImageReferenced refuses the image, so the
// engine tells that refusal from a failure.
const ExitImageReferenced = 3

// StagedImage records one verified local Podman image digest, and whose storage holds it.
type StagedImage struct {
	Digest   string    `json:"digest"`
	ImageID  string    `json:"imageId"`
	StagedAt time.Time `json:"stagedAt"`
	// Slug is the add-on the image was staged for.
	Slug string `json:"slug,omitempty"`
	// User is the rootless add-on user whose storage holds the image; empty for root's storage (system access).
	User string `json:"user,omitempty"`
}

// StagedState is the persisted index of staged add-on images, by StagedKey: add-ons share nothing, so two that use
// the same image each have their own copy, in their own user's storage, staged and dropped independently.
type StagedState struct {
	Images map[string]StagedImage `json:"images"`
}

// Storage names the Podman storage that holds an add-on's images: "root" for an add-on with system access, "user"
// for a rootless one, whose user has its own.
func Storage(m *Manifest) string {
	if m.SystemAccess != nil {
		return "root"
	}
	return "user"
}

// StagedKey names one add-on's copy of an image digest in one storage: an update that gains or drops system access
// with the same digest needs a copy in the other storage.
func StagedKey(slug, storage, image string) string { return slug + " " + storage + " " + image }

// StagedKeyOf is the copy m runs from.
func StagedKeyOf(m *Manifest) string { return StagedKey(m.Slug, Storage(m), m.Runtime.Image) }

// Has reports that slug's copy of image in storage is staged.
func (s StagedState) Has(slug, storage, image string) bool {
	_, ok := s.Images[StagedKey(slug, storage, image)]
	return ok
}

// Keys returns the sorted StagedKeys of every staged copy.
func (s StagedState) Keys() []string {
	if len(s.Images) == 0 {
		return []string{}
	}
	return slices.Sorted(maps.Keys(s.Images))
}

// ReadStagedState reads StateDir/addons-staged.json. A missing file returns an empty state.
func ReadStagedState(stateDir string) (StagedState, error) {
	empty := StagedState{Images: map[string]StagedImage{}}
	if stateDir == "" {
		return empty, nil
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, StagedStateFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return empty, nil
		}
		return empty, fmt.Errorf("read staged add-on images: %w", err)
	}
	var st StagedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return empty, fmt.Errorf("decode staged add-on images: %w", err)
	}
	if st.Images == nil {
		st.Images = map[string]StagedImage{}
	}
	return st, nil
}

// CommandRunner executes a host command and returns stdout.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// DefaultCommandRunner executes host commands directly.
func DefaultCommandRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return out, fmt.Errorf("%s %v: %w: %s", name, args, err, strings.TrimSpace(string(exit.Stderr)))
	}
	return out, err
}

// Stager manages explicit out-of-band Podman image staging and removal for catalog add-ons.
// It runs outside the generations lock during slow pulls so WAN downloads never block apply or rollback.
// WithUnstageLock serializes unstaging with generation publication (generations/lock -> addons-staged.lock);
// the engine HTTP API additionally checks the saved head in config.db.
type Stager struct {
	StateDir string
	// Root is where the host's /etc and add-on state are; empty on a host, a temporary tree in tests.
	Root             string
	Run              CommandRunner
	Now              func() time.Time
	ReferencedImages func() (map[string]bool, error)
	WithUnstageLock  func(ctx context.Context, fn func(refs map[string]bool) error) error
}

func (s Stager) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.Run != nil {
		return s.Run(ctx, name, args...)
	}
	return DefaultCommandRunner(ctx, name, args...)
}

func (s Stager) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// manifestFor is the manifest digest names, which must be slug's: the one the engine checked.
func (s Stager) manifestFor(slug, digest string) (*Manifest, error) {
	if !ValidSlug(slug) {
		return nil, fmt.Errorf("invalid add-on slug %q", slug)
	}
	return ResolveManifest(s.StateDir, slug, digest)
}

// podman runs Podman as the user whose storage holds slug's images: root ("") or a rootless add-on's user.
func (s Stager) podman(ctx context.Context, slug, user string, args ...string) ([]byte, error) {
	name, argv := PodmanArgv(slug, user, args...)
	return s.run(ctx, name, argv...)
}

func withStagedLock(ctx context.Context, stateDir string, fn func() error) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(stateDir, stagedLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := lockFile(ctx, f); err != nil {
		return fmt.Errorf("lock staged add-on state: %w", err)
	}
	return fn()
}

// imageConfirmedAbsent reports whether `podman image exists <imageRef>` confirmed the image is absent
// (exit status 1 with a non-canceled context), distinguishing confirmed absence from missing podman or canceled probes.
func imageConfirmedAbsent(ctx context.Context, run CommandRunner, entry StagedImage) bool {
	if ctx.Err() != nil {
		return false
	}
	name, argv := PodmanArgv(entry.Slug, entry.User, "image", "exists", entry.Digest)
	_, err := run(ctx, name, argv...)
	if err == nil || ctx.Err() != nil {
		return false
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode() == 1
	}
	return errors.Is(err, errImageAbsent)
}

// Stage pulls the image of slug's manifest digest (pinned, or the catalog's entry) into local Podman storage and
// records its verified image ID. A rootless add-on's image goes into its user's storage, and staging creates the user.
func (s Stager) Stage(ctx context.Context, slug, digest string) (StagedImage, error) {
	m, err := s.manifestFor(slug, digest)
	if err != nil {
		return StagedImage{}, err
	}
	imageRef := m.Runtime.Image
	pullCtx, cancel := context.WithTimeout(ctx, stageTimeout)
	defer cancel()
	user := ""
	if m.SystemAccess == nil {
		user = UserName(slug)
	}
	if user != "" {
		// Under the staged lock, so two add-ons never take the same subordinate range.
		err := withStagedLock(pullCtx, s.StateDir, func() error {
			u, err := EnsureUser(pullCtx, s.run, s.Root, slug)
			if err != nil {
				return err
			}
			// The service creates it as well; staging may come first, and Podman must see the same one.
			return ensureOwnedDir(s.Root+RuntimeDir(slug), 0o700, u.UID, u.GID)
		})
		if err != nil {
			return StagedImage{}, err
		}
	}
	if _, err := s.podman(pullCtx, slug, user, "pull", imageRef); err != nil {
		return StagedImage{}, fmt.Errorf("pull add-on image %s: %w", imageRef, err)
	}
	rawID, err := s.podman(pullCtx, slug, user, "image", "inspect", "--format", "{{.Id}}", imageRef)
	if err != nil {
		return StagedImage{}, fmt.Errorf("verify staged add-on image %s: %w", imageRef, err)
	}
	imageID := strings.TrimSpace(string(rawID))
	if imageID == "" {
		return StagedImage{}, fmt.Errorf("verify staged add-on image %s: empty image ID", imageRef)
	}
	entry := StagedImage{Digest: imageRef, ImageID: imageID, StagedAt: s.now(), Slug: slug, User: user}
	err = withStagedLock(pullCtx, s.StateDir, func() error {
		// Re-verify the image is still present under lock so a concurrent Unstage cannot leave a phantom record.
		if _, err := s.podman(pullCtx, slug, user, "image", "exists", imageRef); err != nil {
			return fmt.Errorf("staged add-on image %s vanished before recording: %w", imageRef, err)
		}
		st, err := ReadStagedState(s.StateDir)
		if err != nil {
			return err
		}
		st.Images[StagedKeyOf(m)] = entry
		return writeStagedState(s.StateDir, st)
	})
	if err != nil {
		return StagedImage{}, err
	}
	return entry, nil
}

// UnstageDigest removes slug's copy of an immutable image digest in storage if no retained or newly published generation runs it
// (refs are StagedKeys). Other add-ons' copies are untouched. Once no staged image of the add-on is left, no
// generation can run it either: its state and user go too.
func (s Stager) UnstageDigest(ctx context.Context, slug, storage, imageRef string) error {
	if !ValidSlug(slug) || (storage != "root" && storage != "user") || !validDigestImage(imageRef) {
		return fmt.Errorf("invalid add-on %q, storage %q or image digest reference %q", slug, storage, imageRef)
	}
	key := StagedKey(slug, storage, imageRef)
	removeWithRefs := func(refs map[string]bool) error {
		return withStagedLock(ctx, s.StateDir, func() error {
			if refs[key] {
				return fmt.Errorf("%w: %s", ErrImageReferenced, imageRef)
			}
			st, err := ReadStagedState(s.StateDir)
			if err != nil {
				return err
			}
			entry, ok := st.Images[key]
			if !ok {
				entry = StagedImage{Slug: slug}
				if storage == "user" {
					entry.User = UserName(slug)
				}
			}
			entry.Digest = imageRef
			delete(st.Images, key)
			last := entry.Slug != "" && !slices.ContainsFunc(slices.Collect(maps.Values(st.Images)), func(o StagedImage) bool { return o.Slug == entry.Slug })
			// A rootless add-on's last image goes with its user's home below. Podman run as that user would leave a pause
			// process behind, which keeps userdel from removing the user.
			rmi := !last || entry.User == ""
			if rmi && entry.User != "" {
				u, ok, err := LookupUser(s.Root, entry.Slug)
				if err != nil && !ok {
					return err
				}
				// Without its user, the image went with the user's home. With it, Podman needs the runtime directory
				// back that the add-on's service removed when it stopped.
				rmi = ok
				if ok {
					if err := ensureOwnedDir(s.Root+RuntimeDir(entry.Slug), 0o700, u.UID, u.GID); err != nil {
						return err
					}
				}
			}
			// Add-ons with system access share root's storage: its copy stays while another of them has the digest staged.
			if rmi && entry.User == "" && slices.ContainsFunc(slices.Collect(maps.Values(st.Images)), func(o StagedImage) bool { return o.User == "" && o.Digest == imageRef }) {
				rmi = false
			}
			if rmi {
				if _, err := s.podman(ctx, entry.Slug, entry.User, "rmi", imageRef); err != nil && !imageConfirmedAbsent(ctx, s.run, entry) {
					return fmt.Errorf("remove staged add-on image %s: %w", imageRef, err)
				}
			}
			if last {
				// Before the index forgets the image, so a failure is tried again. shortcut: a stage of the same add-on
				// pulling right now loses its user and fails; staging it again works.
				if err := RemoveState(ctx, s.run, s.Root, entry.Slug); err != nil {
					return err
				}
			}
			return writeStagedState(s.StateDir, st)
		})
	}
	if s.WithUnstageLock != nil {
		return s.WithUnstageLock(ctx, removeWithRefs)
	}
	var refs map[string]bool
	if s.ReferencedImages != nil {
		var err error
		refs, err = s.ReferencedImages()
		if err != nil {
			return fmt.Errorf("check referenced add-on images: %w", err)
		}
	}
	return removeWithRefs(refs)
}

// RemoveAllManagedImages removes every staged add-on image tracked under StateDir during a factory reset.
// Any digest whose removal fails stays recorded in addons-staged.json so a retry cleans it up.
func RemoveAllManagedImages(ctx context.Context, stateDir string, run CommandRunner) error {
	if stateDir == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(stateDir, StagedStateFile)); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if run == nil {
		run = DefaultCommandRunner
	}
	return withStagedLock(ctx, stateDir, func() error {
		st, err := ReadStagedState(stateDir)
		if err != nil {
			return err
		}
		if len(st.Images) == 0 {
			if err := os.Remove(filepath.Join(stateDir, StagedStateFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return nil
		}
		var errs []error
		remaining := StagedState{Images: map[string]StagedImage{}}
		for _, key := range st.Keys() {
			entry := st.Images[key]
			if entry.User != "" {
				continue // in its user's home, which a factory reset removes with the user
			}
			digest := entry.Digest
			if _, err := run(ctx, podmanBinary, "rmi", "-f", digest); err != nil {
				if !imageConfirmedAbsent(ctx, run, entry) {
					errs = append(errs, fmt.Errorf("remove managed image %s: %w", digest, err))
					remaining.Images[key] = entry
				}
			}
		}
		if len(remaining.Images) > 0 {
			if werr := writeStagedState(stateDir, remaining); werr != nil {
				errs = append(errs, werr)
			}
			return errors.Join(errs...)
		}
		if err := os.Remove(filepath.Join(stateDir, StagedStateFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	})
}

func writeStagedState(stateDir string, st StagedState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(stateDir, ".addons-staged-*")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(stateDir, StagedStateFile)); err != nil {
		return err
	}
	if d, err := os.Open(stateDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	ok = true
	return nil
}
