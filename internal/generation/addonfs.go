package generation

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/andaru-project/andaru/internal/addon"
)

// A rootless add-on's user owns its runtime and state directories, so it can put a symlink anywhere in them at any
// moment. Root works there only through an os.Root opened on a directory whose parent root owns: os.Root follows a
// symlink only while it stays inside that directory, so nothing the user links to elsewhere is ever touched. Root acts
// on what it opened, never again by path.

// addonRuntime opens slug's runtime directory, /run/andaru-addons/<slug>, creating it and its 0711 parent.
func (r Realizer) addonRuntime(slug string) (*os.Root, error) {
	return openAddonDir(r.Root+strings.TrimSuffix(addonRuntimeDir, "/"), slug)
}

// addonState opens slug's state directory, /var/lib/andaru-addons/<slug>, creating it and its 0711 parent.
func (r Realizer) addonState(slug string) (*os.Root, error) {
	return openAddonDir(r.Root+addon.StateRoot, slug)
}

func openAddonDir(base, slug string) (*os.Root, error) {
	if !addon.ValidSlug(slug) {
		return nil, fmt.Errorf("invalid add-on slug %q", slug)
	}
	if err := os.MkdirAll(base, 0o711); err != nil {
		return nil, err
	}
	parent, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err := parent.Mkdir(slug, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return parent.OpenRoot(slug)
}

// openIn opens name in root without blocking on a FIFO. Like every os.Root call, it follows a symlink only inside root.
func openIn(root *os.Root, name string, flag int) (*os.File, error) {
	return root.OpenFile(name, flag|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}

// chownFile changes the owner of an open file; tests that cannot chown replace it.
func (r Realizer) chownFile(f *os.File, uid, gid int) error {
	if r.fchown != nil {
		return r.fchown(f.Name(), uid, gid)
	}
	return f.Chown(uid, gid)
}

func fileOwner(f *os.File) (fs.FileInfo, int, int, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, 0, 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return info, 0, 0, nil
	}
	return info, int(st.Uid), int(st.Gid), nil
}

// ownDir makes name in root ("." for root itself) a directory with mode, and gives it to owner if the realizer (root)
// owns it.
func (r Realizer) ownDir(root *os.Root, name string, mode fs.FileMode, owner *addon.User) error {
	if name != "." {
		if err := root.Mkdir(name, mode); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	f, err := openIn(root, name, os.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer f.Close()
	info, uid, _, err := fileOwner(f)
	if err != nil {
		return err
	}
	if owner != nil && uid == os.Geteuid() {
		if err := r.chownFile(f, owner.UID, owner.GID); err != nil {
			return err
		}
	}
	if info.Mode().Perm() != mode {
		return f.Chmod(mode)
	}
	return nil
}

// giveAddonRuntime hands everything root owns in a rootless add-on's runtime directory to its user: files as placed,
// the bus token as the token sync wrote it. Entries Podman gave the container's user (:U) keep their owner.
func (r Realizer) giveAddonRuntime(root *os.Root, u addon.User) error {
	return fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&(fs.ModeSymlink|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice) != 0 {
			return err
		}
		f, err := openIn(root, name, os.O_RDONLY)
		if err != nil {
			// Removed, or swapped for a link, since it was listed: not root's to give.
			if info, lerr := root.Lstat(name); errors.Is(lerr, fs.ErrNotExist) || lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
				return nil
			}
			return err
		}
		defer f.Close()
		info, uid, _, err := fileOwner(f)
		if err != nil || uid != os.Geteuid() {
			return err
		}
		// A hard link to a file of root's elsewhere is not the add-on's to have.
		if st, ok := info.Sys().(*syscall.Stat_t); ok && !info.IsDir() && st.Nlink > 1 {
			return nil
		}
		return r.chownFile(f, u.UID, u.GID)
	})
}

// sameIn reports that name in root is a regular file holding want with mode and, when uid >= 0, owned by uid:gid and
// labelled as its directory.
func sameIn(root *os.Root, name string, want []byte, mode fs.FileMode, uid, gid int) bool {
	f, err := openIn(root, name, os.O_RDONLY)
	if err != nil {
		return false
	}
	defer f.Close()
	info, fuid, fgid, err := fileOwner(f)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != mode || info.Size() != int64(len(want)) {
		return false
	}
	if uid >= 0 && (fuid != uid || fgid != gid || dirLabel(root, filepath.Dir(name)) != fileLabel(f)) {
		return false
	}
	got, err := io.ReadAll(f)
	return err == nil && string(got) == string(want)
}

// writeIn atomically replaces name in root with data and mode, creating its directories, and when uid >= 0 owned by
// uid:gid and labelled as its directory, so the container that mounts the directory still reads it.
func (r Realizer) writeIn(root *os.Root, name string, data []byte, mode fs.FileMode, uid, gid int) (err error) {
	dir := filepath.Dir(name)
	if err := root.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	// The dot prefix keeps a reader from taking a half-written file.
	tmp := filepath.Join(dir, ".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = root.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if uid >= 0 {
		if err = r.chownFile(f, uid, gid); err != nil {
			return err
		}
		if label := dirLabel(root, dir); label != "" {
			_ = unix.Fsetxattr(int(f.Fd()), "security.selinux", []byte(label), 0)
		}
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	// Rename replaces a symlink at name; it never writes through one.
	return root.Rename(tmp, name)
}

// dirLabel is the SELinux label of dir in root (a Podman :Z MCS pair, say), or "" without one.
func dirLabel(root *os.Root, dir string) string {
	f, err := openIn(root, dir, os.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return ""
	}
	defer f.Close()
	return fileLabel(f)
}

func fileLabel(f *os.File) string {
	buf := make([]byte, 256)
	n, err := unix.Fgetxattr(int(f.Fd()), "security.selinux", buf)
	if err != nil || n <= 0 {
		return ""
	}
	return string(buf[:n])
}

// addonRuntimePath splits a generation path under /run/andaru-addons into its add-on and the name in its directory.
func addonRuntimePath(path string) (slug, name string, ok bool) {
	rest, ok := strings.CutPrefix(path, addonRuntimeDir)
	if !ok {
		return "", "", false
	}
	slug, name, ok = strings.Cut(rest, "/")
	return slug, name, ok && addon.ValidSlug(slug) && name != ""
}

// placeAddonFile writes or removes one generation file in an add-on's runtime directory. Unchanged secrets, settings
// and certificates keep their inode, owner and label (Podman's :U and :Z), and changed settings take their directory's;
// everything else is written as root's, and ensureAddonDirs then gives it to a rootless add-on's user.
func (r Realizer) placeAddonFile(f placed, remove bool) error {
	slug, name, _ := addonRuntimePath(f.path)
	root, err := r.addonRuntime(slug)
	if err != nil {
		return err
	}
	defer root.Close()
	if remove {
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if (isAddonSecret(f.path) || addonCert.MatchString(f.path) || addonSettings.MatchString(f.path)) && sameIn(root, name, f.data, f.mode, -1, -1) {
		return nil
	}
	uid, gid := -1, -1
	if addonSettings.MatchString(f.path) {
		// A running add-on that reloads reads it as the user and label Podman gave its settings directory (:U, :Z).
		if dir, err := openIn(root, "settings", os.O_RDONLY|syscall.O_DIRECTORY); err == nil {
			_, duid, dgid, err := fileOwner(dir)
			_ = dir.Close()
			if err == nil {
				uid, gid = duid, dgid
			}
		}
	}
	return r.writeIn(root, name, f.data, f.mode, uid, gid)
}
