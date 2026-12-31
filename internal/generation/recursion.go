package generation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"strings"
)

const (
	// recursiveSetting is a line of the Unbound settings that the renderer writes. Those of a generation from before pfB-DNS
	// forwarded, which has Unbound do it, lack it.
	recursiveSetting = "\tprefer-ip4: yes\n"
	// recursionFile says which name servers Unbound asks: all, or without a route to the IPv6 internet those with an
	// IPv4 address only. Its clients may ask it over IPv6 either way.
	recursionFile = leasesDir + "/recursion.conf"
	recursionAll  = "server:\n"
	recursionIPv4 = "server:\n\tdo-not-query-address: ::/0\n"
	// recursionUnread starts a recursionFile that Unbound may not use: it differs from both, so the next run tells it.
	recursionUnread = "# Unbound may not use this yet.\n"
	// rootServerIPv6 is a.root-servers.net, which stands for the IPv6 internet.
	rootServerIPv6 = "2001:503:ba3e::2:30"
	// ipRefused is ip's exit status when the kernel refused what it asked.
	ipRefused = 2
)

// recursion is what recursionFile must hold for Unbound's settings conf.
//
// Unbound chooses among the name servers that answered fastest and does not learn from an address it has no route to.
// After an outage every IPv4 name server looks slow, so it could ask only IPv6 ones, which fail at once, until it
// forgets the outage, up to 15 minutes later (#791).
func (r Realizer) recursion(ctx context.Context, conf string) (string, error) {
	if !strings.Contains(conf, recursiveSetting) {
		return recursionAll, nil // Unbound forwards, and may use an IPv6 server on the LAN, without a route to the internet
	}
	_, err := r.Run(ctx, "/usr/sbin/ip", "-6", "route", "get", rootServerIPv6)
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == ipRefused {
		return recursionIPv4, nil
	}
	if err != nil {
		return "", fmt.Errorf("look up the route to the IPv6 internet: %w", err)
	}
	return recursionAll, nil
}

// startRecursion writes recursionFile for an Unbound about to start on the settings in set. Later followIPv6Route
// keeps it current, and it makes up for a failure here. The caller holds the lock.
func (r Realizer) startRecursion(ctx context.Context, set []placed) {
	conf, ok := find(set, unboundFile)
	if !ok {
		return
	}
	want, err := r.recursion(ctx, string(conf.data))
	if err == nil {
		err = writeAtomic(r.Root+recursionFile, []byte(want), 0o644)
	}
	if err != nil {
		slog.Warn("choose the name servers of the DNS service", "error", err)
	}
}

// followIPv6Route has Unbound follow the route to the IPv6 internet as it comes and goes.
func (r Realizer) followIPv6Route(ctx context.Context) error {
	if _, err := os.Stat(r.Root + unboundFile); errors.Is(err, fs.ErrNotExist) {
		return nil // Unbound does not run
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	conf, err := os.ReadFile(r.Root + unboundFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	want, err := r.recursion(ctx, string(conf))
	if err != nil {
		return err
	}
	path := r.Root + recursionFile
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if string(old) == want || err != nil && want == recursionAll {
		return nil
	}
	// Marked until Unbound was told, whatever ends this run early.
	if err := writeAtomic(path, []byte(recursionUnread+want), 0o644); err != nil {
		return err
	}
	running, err := r.active(ctx, "unbound.service")
	if err == nil && running {
		_, err = r.Run(ctx, "/usr/sbin/unbound-control", "reload_keep_cache")
		if err == nil && want == recursionAll {
			// While IPv4 name servers still look slow it would ask only IPv6 ones, which may not work.
			_, err = r.Run(ctx, "/usr/sbin/unbound-control", "flush_infra", "all")
		}
	}
	if err != nil {
		return fmt.Errorf("tell the DNS service about the IPv6 route: %w", err)
	}
	return writeAtomic(path, []byte(want), 0o644) // a stopped Unbound reads the file when it starts
}
