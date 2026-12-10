package generation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// heldRoots are the directories under /run, besides /run/andaru-*, that hold files allowed names.
var heldRoots = []string{"/run/systemd/network", "/run/systemd/system", "/run/systemd/resolved.conf.d",
	"/run/systemd/journald.conf.d", "/run/containers/systemd"}

// unsettledPath lists the files a converge changed whose daemons and devices it has not yet told: one that stopped
// part-way leaves it, so the next converge, whatever its target, treats them as changed. /run empties at boot, as do
// the daemons it speaks of.
const unsettledPath = "/run/andaru-unsettled.json"

// held is what the box holds of Andaru's files now, as the set a converge replaces: each file allowed names with its
// digest (and its content, for swanctl.conf and the CRLs), and each file an unfinished converge left unsettled with neither, so every
// step counts it as changed, present or gone.
func (r Realizer) held() ([]placed, error) {
	var unsettled []string
	_, unreadable := readJSON(r.Root+unsettledPath, &unsettled)
	dirs, err := filepath.Glob(r.Root + "/run/andaru-*")
	if err != nil {
		return nil, err
	}
	for _, dir := range heldRoots {
		dirs = append(dirs, r.Root+dir)
	}
	var out []placed
	for _, dir := range dirs {
		// Opened as a root, so a link an add-on's user put in its runtime directory never leads out of it.
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			continue // a file or link beside the directories, or a root not there
		}
		root, err := os.OpenRoot(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, fmt.Errorf("read what the box holds: %w", err)
		}
		err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(dir, r.Root) + "/" + rel
			if d.IsDir() && strings.Count(rel, "/") >= heldDepth-1 {
				return fs.SkipDir // allowed names no file this deep
			}
			if !d.Type().IsRegular() || !allowed(name) {
				return nil
			}
			// IPsec tells changed connections apart by swanctl.conf's and the CRLs' content; nothing else needs it.
			f, err := heldFile(root, rel, name == ipsecConf || isIPsecFile(name) && strings.HasSuffix(name, ".crl"))
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			} else if err != nil {
				return err
			}
			f.path = name
			if unreadable != nil || slices.Contains(unsettled, name) {
				f = placed{path: name}
			}
			out = append(out, f)
			return nil
		})
		_ = root.Close()
		if err != nil {
			return nil, fmt.Errorf("read what the box holds: %w", err)
		}
	}
	for _, name := range unsettled {
		if allowed(name) && !has(out, name) {
			out = append(out, placed{path: name})
		}
	}
	return out, nil
}

const (
	// heldDepth is how deep below its root an allowed file lies at most: an add-on's settings/<file>, an OpenVPN
	// instance's ccd/<file>.
	heldDepth = 3
	// heldLimit bounds what held hashes: a larger file, which no generation writes, counts as changed unread.
	heldLimit = 16 << 20
)

// heldFile reads one held file's digest without following a link or waiting on a FIFO an add-on put in its place.
func heldFile(root *os.Root, rel string, content bool) (placed, error) {
	file, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return placed{}, fs.ErrNotExist // a link, swapped in since the walk: not Andaru's
	} else if err != nil {
		return placed{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return placed{}, err
	} else if !info.Mode().IsRegular() {
		return placed{}, fs.ErrNotExist // not Andaru's: it writes regular files only
	} else if info.Size() > heldLimit {
		return placed{}, nil
	}
	h := sha256.New()
	var f placed
	if content {
		if f.data, err = io.ReadAll(io.LimitReader(file, heldLimit)); err != nil {
			return placed{}, err
		}
		h.Write(f.data)
	} else if _, err := io.Copy(h, io.LimitReader(file, heldLimit)); err != nil {
		return placed{}, err
	}
	f.sha256 = hex.EncodeToString(h.Sum(nil))
	return f, nil
}

// converge makes the box run target from whatever it holds: an apply, a rollback, or a retry of either after one that
// stopped part-way. Andaru's files become exactly target's, and every step moves its daemons and devices from what the
// box holds to what target names. Unchanged files leave their daemons alone.
func (r Realizer) converge(ctx context.Context, target []placed) error {
	held, err := r.held()
	if err != nil {
		return err
	}
	var unsettled []string
	for _, f := range held {
		if t, ok := find(target, f.path); !ok || placedDigest(f) == "" || placedDigest(f) != placedDigest(t) {
			unsettled = append(unsettled, f.path)
		}
	}
	for _, f := range target {
		if !has(held, f.path) {
			unsettled = append(unsettled, f.path)
		}
	}
	if len(unsettled) > 0 {
		if err := os.MkdirAll(r.Root+filepath.Dir(unsettledPath), 0o755); err != nil {
			return err
		}
		if err := writeJSON(r.Root+unsettledPath, unsettled); err != nil {
			return err
		}
	}
	recreateWG := r.changedWireGuard(held, target)
	if err := r.place(held, target); err != nil {
		return err
	}
	if err := r.settle(ctx, held, target, recreateWG); err != nil {
		return err
	}
	if err := os.Remove(r.Root + unsettledPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
