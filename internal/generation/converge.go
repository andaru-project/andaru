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
	"/run/systemd/journald.conf.d", "/run/systemd/journald@firewall.conf.d", "/run/systemd/journald@dns.conf.d", "/run/containers/systemd", "/run/pfblockerng"}

// held is what the box holds of Andaru's files now, as the set a converge replaces: each file allowed names with its
// digest, and its content for swanctl.conf, the CRLs and the links' addresses. A rootless add-on's user owns its runtime directory, so that
// is never walked: of it, held reads only the files a generation of sets names.
func (r Realizer) held(sets ...[]placed) ([]placed, error) {
	dirs, err := filepath.Glob(r.Root + "/run/andaru-*")
	if err != nil {
		return nil, err
	}
	dirs = slices.DeleteFunc(dirs, func(dir string) bool { return dir+"/" == r.Root+addonRuntimeDir })
	for _, dir := range heldRoots {
		dirs = append(dirs, r.Root+dir)
	}
	out, err := r.heldAddonFiles(sets)
	if err != nil {
		return nil, err
	}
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
			// IPsec tells changed connections apart by swanctl.conf's and the CRLs' content, and syslog keeps the queue
			// rsyslog's configurations name. A link's addresses are put in order only when its file changes them.
			f, err := heldFile(root, rel, name == ipsecConf || strings.HasSuffix(name, ".network") || isSyslogConf(name) || isIPsecFile(name) && strings.HasSuffix(name, ".crl"))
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

// heldAddonFiles reads each add-on runtime file sets name, in its add-on's directory opened as a root.
func (r Realizer) heldAddonFiles(sets [][]placed) ([]placed, error) {
	var out []placed
	for _, set := range sets {
		for _, f := range set {
			slug, rel, ok := addonRuntimePath(f.path)
			if !ok || !allowed(f.path) || has(out, f.path) {
				continue
			}
			root, err := os.OpenRoot(r.Root + addonRuntimeDir + slug)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, fmt.Errorf("read what the box holds: %w", err)
			}
			got, err := heldFile(root, rel, false)
			_ = root.Close()
			if errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, fmt.Errorf("read what the box holds: %w", err)
			}
			got.path = f.path
			out = append(out, got)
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
	info, uid, gid, err := fileOwner(file)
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
	f := placed{mode: info.Mode(), uid: uid, gid: gid}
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
// name, by path and digest, with the content of the links' .network files. Recovering from a failed converge, they are the generations the pointers name (pending,
// live, last-known-good): a rollback and its retries try the same ones, so whatever an earlier try placed or started
// was named by one of them. A generation whose record cannot be read names nothing.
func (r Realizer) chain(p Pointers, ids ...*int) [][]placed {
	out := [][]placed{} // not nil: a converge given a chain is recovering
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
				ran := placed{path: f.Path, sha256: f.SHA256}
				if strings.HasSuffix(f.Path, ".network") { // for the order of its addresses; one unreadable counts as another order
					ran.data, _ = g.content(r.dir(), f)
				}
				set = append(set, ran)
			}
		}
		out = append(out, set)
	}
	return out
}

// converge makes the box run target from whatever it holds. Andaru's files become exactly target's, and every step
// moves its daemons and devices from what the box holds to what target names. An apply passes no chain: the box has
// settled, so its files are what runs, and an unchanged file leaves its daemon alone. Recovering from a failed
// converge (undoing an apply, a rollback or its retry, a teardown), chain names what the box may run instead, and
// nothing says which: every file counts as changed, so all target runs is restarted or recreated, and a file only
// chain names counts as held, so what runs it is stopped. Sessions lose their stamps and restart. Add-ons go by their
// stamps, which record what each runs; andaru-engine, which answers for the converge, restarts only where its file is
// otherwise in the box or the chain.
func (r Realizer) converge(ctx context.Context, target []placed, chain [][]placed) error {
	// An apply's add-on files that the target drops are the live generation's.
	sets := append(slices.Clone(chain), target)
	if chain == nil {
		if p, err := readPointers(r.dir()); err == nil {
			sets = append(sets, r.chain(p, p.Live)...)
		}
	}
	held, err := r.held(sets...)
	if err != nil {
		return err
	}
	reordered := changedIPv4(target, append(slices.Clone(chain), held)...) // a try that failed may have placed the files and not ordered the addresses
	if chain != nil {
		t, inTarget := find(target, engineWebConf)
		engine := false
		for _, set := range chain {
			if c, ok := find(set, engineWebConf); ok != inTarget || ok && placedDigest(c) != placedDigest(t) {
				engine = true
			}
		}
		// Add-ons and the engine the target runs go by their stamps and their files; every other path counts.
		keeps := func(path string) bool {
			_, addon := addonSlugFromPath(path)
			return has(target, path) && (addon || path == engineWebConf && !engine)
		}
		for _, set := range append(chain, target) {
			for _, f := range set {
				if !has(held, f.path) && !keeps(f.path) {
					held = append(held, placed{path: f.path})
				}
			}
		}
		for i, f := range held {
			if !keeps(f.path) {
				held[i] = placed{path: f.path}
			}
		}
		// A session may have restarted on files placed since its stamp: without one, each is restarted.
		for _, stamp := range []string{pppStamp("*"), openvpnStamp("*")} {
			matches, _ := filepath.Glob(r.Root + stamp)
			for _, m := range matches {
				if err := os.Remove(m); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return err
				}
			}
		}
	}
	if chain == nil {
		target = keepToken(held, target)
	}
	if err := r.pfblockerngStep(ctx, func(ctx context.Context) error { return r.stopPfBlockerNG(ctx, held, target) }); err != nil {
		return err
	}
	if err := r.freeUnboundPort(ctx, held, target); err != nil {
		return err
	}
	recreateWG := r.changedWireGuard(held, target)
	live, err := r.withLiveData(target)
	if err != nil {
		return err
	}
	if err := r.place(held, live); err != nil {
		return err
	}
	return r.settle(ctx, held, target, recreateWG, reordered)
}
