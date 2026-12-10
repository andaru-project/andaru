package generation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// heldRoots are the directories under /run, besides /run/andaru-*, that hold files allowed names.
var heldRoots = []string{"/run/systemd/network", "/run/systemd/system", "/run/systemd/resolved.conf.d",
	"/run/systemd/journald.conf.d", "/run/containers/systemd"}

// held is what the box holds of Andaru's files now, as the set a converge replaces: each file allowed names with its
// digest, and its content for swanctl.conf and the CRLs.
func (r Realizer) held() ([]placed, error) {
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
			out = append(out, f)
			return nil
		})
		_ = root.Close()
		if err != nil {
			return nil, fmt.Errorf("read what the box holds: %w", err)
		}
	}
	return out, nil
}

// heldLimit bounds what held hashes: a larger file, which no generation writes, counts as changed unread.
const heldLimit = 16 << 20

// heldFile reads the digest of the regular file at rel. What an add-on's user may swap in since the walk (a link, in
// or out of the root, or a FIFO) is not Andaru's, and reads as gone.
func heldFile(root *os.Root, rel string, content bool) (placed, error) {
	file, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if there, lerr := root.Lstat(rel); lerr != nil || !there.Mode().IsRegular() {
			return placed{}, fs.ErrNotExist
		}
		return placed{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return placed{}, err
	}
	// os.Root follows a link inside it: what was opened must be the regular file at rel itself.
	if there, err := root.Lstat(rel); err != nil || !info.Mode().IsRegular() || !os.SameFile(info, there) {
		return placed{}, fs.ErrNotExist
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

// chain is what a converge may find run besides the files the box holds: the files of the stored generations ids
// name, by path and digest. Recovering from a failed converge, they are the generations the pointers name (pending,
// live, last-known-good): a rollback and its retries try the same ones, so whatever an earlier try placed or started
// was named by one of them. A generation whose record cannot be read names nothing.
func (r Realizer) chain(p Pointers, ids ...*int) [][]placed {
	var out [][]placed
	var seen []int
	for _, id := range ids {
		if id == nil || slices.Contains(seen, *id) {
			continue
		}
		seen = append(seen, *id)
		g, err := read(r.dir(), *id, p)
		if err != nil {
			slog.Warn("a generation that may run is unreadable: what only it names is not stopped", "generation", *id, "error", err)
			continue
		}
		var set []placed
		for _, f := range g.Files {
			if allowed(f.Path) && f.Path != filterEntry {
				set = append(set, placed{path: f.Path, sha256: f.SHA256})
			}
		}
		out = append(out, set)
	}
	return out
}

// converge makes the box run target from whatever it holds. Andaru's files become exactly target's, and every step
// moves its daemons and devices from what the box holds to what target names; an unchanged file leaves its daemon
// alone. An apply passes the live generation, which the box runs once it has settled, as it has unless a rollback
// stopped part-way and the apply was confirmed after all. Recovering from a failed converge (undoing an apply, a
// rollback or its retry, a teardown), the box may run what any generation of chain names instead: a file also
// counts as changed where any generation of chain has it otherwise than both target and the box, and a file only chain
// names counts as held, so its daemon or device is stopped. Add-ons go by their stamps, which record what each runs.
func (r Realizer) converge(ctx context.Context, target []placed, chain [][]placed) error {
	held, err := r.held()
	if err != nil {
		return err
	}
	for _, set := range chain {
		for _, f := range set {
			if !has(held, f.path) && !has(target, f.path) {
				held = append(held, placed{path: f.path})
			}
		}
	}
	for i, f := range held {
		if _, addon := addonSlugFromPath(f.path); addon {
			continue
		}
		t, inTarget := find(target, f.path)
		for _, set := range chain {
			c, ok := find(set, f.path)
			// Where the generation has the file as the box holds it, comparing the held file with the target's
			// already says what changes, with the content a step reads to change only part of what runs.
			otherwise := func(present bool, digest string) bool { return ok != present || ok && placedDigest(c) != digest }
			if otherwise(inTarget, placedDigest(t)) && otherwise(true, placedDigest(f)) {
				held[i] = placed{path: f.path}
				break
			}
		}
	}
	recreateWG := r.changedWireGuard(held, target)
	if err := r.place(held, target); err != nil {
		return err
	}
	return r.settle(ctx, held, target, recreateWG)
}
