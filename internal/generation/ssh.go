package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

const (
	// sshConf is sshd's configuration; Andaru's drop-in runs sshd.service on it, and only while it exists.
	sshConf = "/run/andaru-ssh/sshd_config"
	// sshKeys is admin's authorized_keys, which sshd reads at each sign-in.
	sshKeys = "/run/andaru-ssh/authorized_keys"
	// sshListen holds the ListenAddress lines sshConf includes: the addresses no generation knows, followed at runtime.
	sshListen = "/run/andaru-ssh/listen.conf"
	sshUnit   = "sshd.service"
)

var (
	// sshInterfaces names the interfaces whose addresses sshd listens on: in sshConf those of the management segment and
	// of the segments chosen for SSH, in RecoveryEnv those of the recovery segments that have a card.
	sshInterfaces = regexp.MustCompile(`(?m)^# listen-interfaces (\[.*\])$`)
	sshDirective  = regexp.MustCompile(`(?m)^(Port|ListenAddress) (\S+)$`)
)

// ssh runs sshd while the generation turns SSH on, restarted when its configuration or its addresses changed; existing
// sessions stay, as the unit's KillMode=process ends the listening sshd alone.
func (r Realizer) ssh(ctx context.Context, from, to []placed) error {
	conf, on := find(to, sshConf)
	if !on {
		if err := os.Remove(r.Root + sshListen); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	} else if changed, err := r.placeSSHListen(ctx, conf.data); err != nil {
		return err
	} else if changed {
		// To runOn, a configuration the box did not hold: it restarts sshd.
		from = slices.DeleteFunc(slices.Clone(from), func(f placed) bool { return f.path == sshConf })
	}
	return r.runOn(ctx, sshUnit, from, to, sshConf)
}

// placeSSHListen writes sshListen for conf, sshd's configuration, and says whether it changed. While the box's addresses
// cannot be read it names the web interface's only; the next sync adds the others.
func (r Realizer) placeSSHListen(ctx context.Context, conf []byte) (bool, error) {
	want, _, err := r.sshAddresses(ctx, conf)
	if err != nil {
		slog.Warn("SSH does not listen on every address yet", "error", err)
	}
	if have, err := os.ReadFile(r.Root + sshListen); err == nil && bytes.Equal(have, want) {
		return false, nil
	}
	return true, writeAtomic(r.Root+sshListen, want, 0o644)
}

// sshAddresses returns what sshListen should hold for conf: the addresses of the interfaces conf names, whatever the
// kernel calls their cards now, those andaru-web listens on in the management zones, and in recovery those of the
// recovery segments, also of one without a static address, but for the ones conf lists itself. usable are the
// addresses of both that sshd can bind now.
func (r Realizer) sshAddresses(ctx context.Context, conf []byte) (file []byte, usable []netip.Addr, err error) {
	var named, want []netip.Addr
	for _, m := range sshDirective.FindAllSubmatch(conf, -1) {
		if a, err := netip.ParseAddr(string(m[2])); err == nil {
			named = append(named, a)
		}
	}
	zones, _ := os.ReadFile(r.Root + ZoneEnv)
	recovery, _ := os.ReadFile(r.Root + RecoveryEnv)
	want = webListenAddresses(zones)
	var held []heldAddress
	renamed, err := r.currentNames(ctx, conf)
	if err == nil {
		held, err = r.heldAddresses(ctx)
	}
	var ifaces []string
	for _, file := range [][]byte{recovery, renamed} {
		if m := sshInterfaces.FindSubmatch(file); m != nil {
			var names []string
			_ = json.Unmarshal(m[1], &names) // Andaru wrote it
			ifaces = append(ifaces, names...)
		}
	}
	for _, h := range held {
		if slices.Contains(ifaces, h.iface) {
			want = append(want, h.addr)
		}
	}
	want = slices.DeleteFunc(union(want), func(a netip.Addr) bool { return slices.Contains(named, a) })
	var b strings.Builder
	b.WriteString("# Andaru: the addresses followed at runtime.\n")
	for _, a := range want {
		b.WriteString("ListenAddress " + a.String() + "\n")
	}
	for _, h := range held {
		if !h.tentative && (slices.Contains(named, h.addr) || slices.Contains(want, h.addr)) {
			usable = append(usable, h.addr)
		}
	}
	return []byte(b.String()), usable, err
}

// followSSH has sshd listen on its interfaces' addresses as they change. sshd cannot bind an address the box does not
// hold (it has no IP_FREEBIND, which andaru-web uses), and it leaves such an address out for good and goes on with the
// others. So it is restarted once an address it should listen on is there and nothing listens on it. It runs with the
// prefix sync, after the management zones, whose addresses it takes from andaru-web's files.
func (r Realizer) followSSH(ctx context.Context) error {
	if _, err := os.Stat(r.Root + sshConf); err != nil {
		return nil // SSH is off
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	conf, err := os.ReadFile(r.Root + sshConf)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // an apply turned SSH off meanwhile
	} else if err != nil {
		return err
	}
	want, usable, err := r.sshAddresses(ctx, conf)
	if err != nil {
		return fmt.Errorf("follow SSH's addresses: %w", err)
	}
	if have, _ := os.ReadFile(r.Root + sshListen); bytes.Equal(have, want) {
		if all, err := r.sshListening(ctx, conf, usable); err != nil || all {
			return err
		}
	} else if err := writeAtomic(r.Root+sshListen, want, 0o644); err != nil {
		return err
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "restart", sshUnit); err != nil {
		// Without the file the next sync restarts sshd again, also for an address that only went: sshd would go on
		// answering on it, should it come back on an interface SSH does not listen on.
		return errors.Join(fmt.Errorf("restart %s: %w", sshUnit, err), os.Remove(r.Root+sshListen))
	}
	return nil
}

// sshListening says whether something listens on SSH's port at each of addrs. Another service there counts: sshd could
// not take the address from it, so restarting sshd would not help.
func (r Realizer) sshListening(ctx context.Context, conf []byte, addrs []netip.Addr) (bool, error) {
	port := "22"
	for _, m := range sshDirective.FindAllSubmatch(conf, -1) {
		if string(m[1]) == "Port" {
			port = string(m[2])
		}
	}
	out, err := r.Run(ctx, "/usr/bin/ss", "-Hltn", "sport = :"+port)
	if err != nil {
		return false, fmt.Errorf("read where SSH listens: %w", err)
	}
	var taken []netip.Addr
	for line := range strings.Lines(string(out)) {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		host, _, _ := net.SplitHostPort(fields[3])
		a, err := netip.ParseAddr(host)
		if err == nil {
			taken = append(taken, a)
		}
	}
	return !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !slices.Contains(taken, a) }), nil
}
