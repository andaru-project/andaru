package addon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

const (
	// StateRoot holds each add-on's state in a directory of its own: its storage and, for a rootless add-on, its
	// user's home, which holds the user's container images.
	StateRoot = "/var/lib/andaru-addons"
	// SubIDCount is how many subordinate UIDs and GIDs each rootless add-on's user gets.
	SubIDCount = 65536
	// subIDBase is where add-on users' subordinate ranges start: above the ones useradd gives regular users.
	subIDBase   = 1_000_000
	userPrefix  = "andaru-addon-"
	runuser     = "/usr/bin/runuser"
	useraddPath = "/usr/sbin/useradd"
	usermodPath = "/usr/sbin/usermod"
	userdelPath = "/usr/sbin/userdel"
)

// chown is os.Chown; unprivileged tests replace it.
var chown = os.Chown

// UserName is the host user a rootless add-on runs as.
func UserName(slug string) string { return userPrefix + slug }

// Home is the add-on's state directory, which is also its user's home.
func Home(slug string) string { return StateRoot + "/" + slug }

// RuntimeDir is a rootless add-on's runtime directory. It never changes: Podman records it in its database on first
// use and refuses another one later.
func RuntimeDir(slug string) string { return "/run/" + UserName(slug) }

// User is a rootless add-on's host user, with the first of its SubIDCount subordinate UIDs and GIDs.
type User struct {
	UID, GID       int
	SubUID, SubGID int
}

// errNoRange is a user without its subordinate ranges, which EnsureUser gives it.
var errNoRange = errors.New("no subordinate range")

// LookupUser finds slug's user in root's /etc/passwd, /etc/subuid and /etc/subgid. A user without both subordinate
// ranges is found, with an error: it cannot run a container.
func LookupUser(root, slug string) (User, bool, error) {
	name := UserName(slug)
	passwd, err := os.ReadFile(root + "/etc/passwd")
	if err != nil {
		return User{}, false, err
	}
	var u User
	found := false
	for line := range strings.SplitSeq(string(passwd), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 4 && f[0] == name {
			uid, err1 := strconv.Atoi(f[2])
			gid, err2 := strconv.Atoi(f[3])
			if err1 != nil || err2 != nil {
				return User{}, false, fmt.Errorf("user %s has an unreadable passwd entry", name)
			}
			u.UID, u.GID, found = uid, gid, true
			break
		}
	}
	if !found {
		return User{}, false, nil
	}
	for _, file := range []struct {
		path  string
		start *int
	}{{"/etc/subuid", &u.SubUID}, {"/etc/subgid", &u.SubGID}} {
		data, err := os.ReadFile(root + file.path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return User{}, false, err
		}
		*file.start = -1
		for _, r := range subRanges(data) {
			if r.name == name && r.count == SubIDCount {
				*file.start = r.start
				break
			}
		}
		if *file.start < 0 {
			return u, true, fmt.Errorf("user %s has %w of %d in %s", name, errNoRange, SubIDCount, file.path)
		}
	}
	return u, true, nil
}

// Users lists the add-on users in root's /etc/passwd, by slug.
func Users(root string) ([]string, error) {
	passwd, err := os.ReadFile(root + "/etc/passwd")
	if err != nil {
		return nil, err
	}
	var slugs []string
	for line := range strings.SplitSeq(string(passwd), "\n") {
		name, _, _ := strings.Cut(line, ":")
		if slug, ok := strings.CutPrefix(name, userPrefix); ok && ValidSlug(slug) {
			slugs = append(slugs, slug)
		}
	}
	return slugs, nil
}

type subRange struct {
	name         string
	start, count int
}

func subRanges(data []byte) []subRange {
	var out []subRange
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) != 3 {
			continue
		}
		start, err1 := strconv.Atoi(f[1])
		count, err2 := strconv.Atoi(f[2])
		if err1 == nil && err2 == nil && count > 0 {
			out = append(out, subRange{f[0], start, count})
		}
	}
	return out
}

// freeSubIDs is the lowest SubIDCount-aligned range of SubIDCount IDs from subIDBase that overlaps no range in any of
// the files: /etc/subuid and /etc/subgid, so an add-on user gets the same range in both.
func freeSubIDs(files ...[]byte) int {
	var taken []subRange
	for _, data := range files {
		taken = append(taken, subRanges(data)...)
	}
	for start := subIDBase; ; start += SubIDCount {
		free := true
		for _, r := range taken {
			if r.start < start+SubIDCount && start < r.start+r.count {
				free = false
				break
			}
		}
		if free {
			return start
		}
	}
}

// EnsureUser creates slug's user, with a fixed home and a subordinate range of its own, unless it exists, and its home
// directory. Callers serialize it: two at once could take the same range.
func EnsureUser(ctx context.Context, run CommandRunner, root, slug string) (User, error) {
	u, ok, err := LookupUser(root, slug)
	if err != nil && !errors.Is(err, errNoRange) {
		return User{}, err
	}
	name := UserName(slug)
	if !ok {
		if _, err := run(ctx, useraddPath, "--system", "--user-group", "--home-dir", Home(slug), "--no-create-home", "--shell", "/usr/sbin/nologin", name); err != nil {
			return User{}, fmt.Errorf("create add-on user %s: %w", name, err)
		}
	}
	// A new user, or one an earlier failure left without its ranges, gets them.
	if !ok || err != nil {
		subuid, _ := os.ReadFile(root + "/etc/subuid")
		subgid, _ := os.ReadFile(root + "/etc/subgid")
		start := freeSubIDs(subuid, subgid)
		ids := fmt.Sprintf("%d-%d", start, start+SubIDCount-1)
		args := []string{"--add-subuids", ids, "--add-subgids", ids, name}
		if ok && u.SubUID > 0 {
			// Only its GIDs are missing: they match the UIDs it has, which the packet filter covers.
			args = []string{"--add-subgids", fmt.Sprintf("%d-%d", u.SubUID, u.SubUID+SubIDCount-1), name}
		}
		if _, err := run(ctx, usermodPath, args...); err != nil {
			return User{}, fmt.Errorf("give add-on user %s subordinate IDs: %w", name, err)
		}
		if u, ok, err = LookupUser(root, slug); err != nil || !ok {
			return User{}, errors.Join(fmt.Errorf("add-on user %s was not created", name), err)
		}
	}
	if err := ensureOwnedDir(root+StateRoot, 0o711, 0, 0); err != nil {
		return User{}, err
	}
	if err := ensureOwnedDir(root+Home(slug), 0o700, u.UID, u.GID); err != nil {
		return User{}, err
	}
	return u, nil
}

// ensureOwnedDir makes dir a directory, never a symlink, with mode and owner.
func ensureOwnedDir(dir string, mode fs.FileMode, uid, gid int) error {
	if err := os.Mkdir(dir, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if err := chown(dir, uid, gid); err != nil {
		return err
	}
	return os.Chmod(dir, mode)
}

// RemoveState deletes slug's state directory and, for a rootless add-on, its user and subordinate ranges.
func RemoveState(ctx context.Context, run CommandRunner, root, slug string) error {
	if !ValidSlug(slug) {
		return fmt.Errorf("invalid add-on slug %q", slug)
	}
	_, ok, err := LookupUser(root, slug)
	if err != nil && !ok && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("look up add-on user %s: %w", UserName(slug), err)
	}
	if ok {
		if _, err := run(ctx, userdelPath, UserName(slug)); err != nil {
			return fmt.Errorf("remove add-on user %s: %w", UserName(slug), err)
		}
	}
	return errors.Join(os.RemoveAll(root+Home(slug)), os.RemoveAll(root+RuntimeDir(slug)))
}

// podmanArgv is the command running Podman for an add-on: as root for one with system access (user ""), or as the
// add-on's user, with its home and fixed runtime directory, and nothing else of the caller's environment.
func podmanArgv(slug, user string, args ...string) (string, []string) {
	if user == "" {
		return podmanBinary, args
	}
	return runuser, append([]string{"-u", user, "--", "/usr/bin/env", "-i", "HOME=" + Home(slug), "XDG_RUNTIME_DIR=" + RuntimeDir(slug),
		"PATH=/usr/bin:/usr/sbin", podmanBinary, "--cgroup-manager=cgroupfs"}, args...)
}
