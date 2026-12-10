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
// digest (and its content, for IPsec's), and each file an unfinished converge left unsettled with neither, so every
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
	for _, root := range dirs {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(path, r.Root)
			if !d.Type().IsRegular() || !allowed(name) || has(out, name) {
				return nil
			}
			f, err := r.heldFile(name)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			} else if err != nil {
				return err
			}
			if unreadable != nil || slices.Contains(unsettled, name) {
				f = placed{path: name}
			}
			out = append(out, f)
			return nil
		})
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

// heldFile reads one held file's digest without following a link or waiting on a FIFO an add-on put in its place.
func (r Realizer) heldFile(name string) (placed, error) {
	file, err := os.OpenFile(r.Root+name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return placed{}, fs.ErrNotExist // a link, swapped in since the walk: not Andaru's
	} else if err != nil {
		return placed{}, err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil {
		return placed{}, err
	} else if !info.Mode().IsRegular() {
		return placed{}, fs.ErrNotExist // not Andaru's: it writes regular files only
	}
	h := sha256.New()
	f := placed{path: name}
	if strings.HasPrefix(name, ipsecDir+"/") {
		// IPsec tells changed connections apart by their content; its directory is root's alone.
		if f.data, err = io.ReadAll(file); err != nil {
			return placed{}, err
		}
		h.Write(f.data)
	} else if _, err := io.Copy(h, file); err != nil {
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
