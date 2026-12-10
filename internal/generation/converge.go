package generation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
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

// unitFiles maps the units Andaru runs to the file each runs on, as held names it.
var unitFiles = map[string]string{
	upnpUnit: upnpConf, metricsUnit: metricsConf, nodeExporterUnit: nodeExporterEnv, sshUnit: sshConf, syslogUnit: syslogConf,
	webUnit: webConf, "kea-dhcp4.service": keaFile, "kea-dhcp6.service": kea6File, "unbound.service": unboundFile,
	strongswanUnit: ipsecConf,
}

// running is what the box runs of Andaru's, named by the files it runs on: each unit that is not stopped, and each
// device networkd made from an Andaru .netdev. A converge that stopped part-way may have removed a file whose daemon
// or device still runs; this finds them. The journald and resolved drop-ins count too: nothing says whether their
// daemons read the files there now.
func (r Realizer) running(ctx context.Context) []placed {
	set := []placed{{path: journaldDropIn}, {path: resolvedFile}}
	// What cannot be listed is not found: the files go back regardless, which any later reload or boot runs on.
	args := []string{"list-units", "--plain", "--no-legend", "--state=active,activating,deactivating,reloading,refreshing",
		"andaru-pppoe-*.service", "andaru-openvpn-*.service", "andaru-addon-*.service"}
	args = append(args, slices.Sorted(maps.Keys(unitFiles))...)
	out, err := r.Run(ctx, "/usr/bin/systemctl", args...)
	if err != nil {
		slog.Warn("list the units Andaru runs", "error", err)
	}
	for line := range strings.Lines(string(out)) {
		unit, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		path, ok := unitFiles[unit]
		if name, cut := strings.CutPrefix(unit, "andaru-addon-"); !ok && cut {
			name, ok = strings.CutSuffix(name, ".service")
			path = addonQuadletPrefix + name + ".container"
		} else if !ok && (strings.HasPrefix(unit, "andaru-pppoe-") || strings.HasPrefix(unit, "andaru-openvpn-")) {
			path, ok = "/run/systemd/system/"+unit, true
		}
		if ok && allowed(path) {
			set = append(set, placed{path: path})
		}
	}
	var reply struct{ Interfaces []struct{ NetDevFile string } }
	if links, err := r.Run(ctx, "/usr/bin/networkctl", "list", "--json=short"); err != nil || json.Unmarshal(links, &reply) != nil {
		slog.Warn("list the devices networkd runs", "error", err)
	}
	for _, l := range reply.Interfaces {
		if ownPath.MatchString(l.NetDevFile) && strings.HasSuffix(l.NetDevFile, ".netdev") {
			set = append(set, placed{path: l.NetDevFile})
		}
	}
	return set
}

// converge makes the box run target from whatever it holds. Andaru's files become exactly target's, and every step
// moves its daemons and devices from what the box holds to what target names. On the normal path, which follows a
// converge that finished, the files on the box are what runs: unchanged files leave their daemons alone. recovering is
// any other path (undoing a failed apply, a rollback or its retry, a teardown), where an earlier converge may have
// stopped part-way: every file then counts as changed, so all that target runs is restarted, and what runs without a
// file is found by running and stopped. A failed apply is an error, and the interruption is its cost. Add-ons, whose
// stamps record what each runs, keep their digests, so one whose settings alone changed is still reloaded.
func (r Realizer) converge(ctx context.Context, target []placed, recovering bool) error {
	held, err := r.held()
	if err != nil {
		return err
	}
	if recovering {
		for i, f := range held {
			// An add-on's stamp records what it started or reloaded on, which place and addons go by.
			if _, ok := addonSlugFromPath(f.path); !ok {
				held[i] = placed{path: f.path}
			}
		}
		slugs := addonSlugs(held)
		for _, f := range r.running(ctx) {
			// A rootless add-on's held unit already names it.
			if slug, ok := AddonUnit(f.path); !has(held, f.path) && !(ok && slices.Contains(slugs, slug)) {
				held = append(held, f)
			}
		}
	}
	recreateWG := r.changedWireGuard(held, target)
	if err := r.place(held, target); err != nil {
		return err
	}
	return r.settle(ctx, held, target, recreateWG)
}
