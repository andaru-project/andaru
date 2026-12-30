package generation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

const (
	// recursiveSetting is a line that Unbound's settings hold only in recursive mode, written by the renderer.
	recursiveSetting = "\tprefer-ip4: yes\n"
	// recursionFile says which name servers a recursive Unbound asks: all, or without a route for IPv6 those with an
	// IPv4 address only. Its clients may ask it over IPv6 either way.
	recursionFile = leasesDir + "/recursion.conf"
	recursionAll  = "server:\n"
	recursionIPv4 = "server:\n\tdo-not-query-address: ::/0\n"
)

// writeRecursion brings recursionFile in line with whether an IPv6 default route exists, for Unbound's settings conf,
// and returns what the file said before and says now.
//
// Unbound chooses among the name servers that answered fastest and does not learn from an address it has no route to.
// After an outage every IPv4 name server looks slow, so it would ask only IPv6 ones, which fail at once, until it
// forgets the outage 15 minutes later (#791).
func (r Realizer) writeRecursion(ctx context.Context, conf string) (was, now string, err error) {
	was, now = recursionAll, recursionAll
	data, err := os.ReadFile(r.Root + recursionFile)
	if err == nil {
		was = string(data)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return was, was, err
	}
	if strings.Contains(conf, recursiveSetting) { // forwarding may use an IPv6 server on the LAN, without a default route
		out, err := r.Run(ctx, "/usr/sbin/ip", "-j", "-6", "route", "show", "default")
		if err != nil {
			return was, was, fmt.Errorf("list the IPv6 default routes: %w", err)
		}
		var routes []json.RawMessage
		if err := json.Unmarshal(out, &routes); err != nil {
			return was, was, fmt.Errorf("read the IPv6 default routes: %w", err)
		}
		if len(routes) == 0 {
			now = recursionIPv4
		}
	}
	if was == now {
		return was, now, nil
	}
	return was, now, writeAtomic(r.Root+recursionFile, []byte(now), 0o644)
}

// followIPv6Route has a running Unbound follow the IPv6 default route as it comes and goes.
func (r Realizer) followIPv6Route(ctx context.Context) error {
	conf, err := os.ReadFile(r.Root + unboundFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // no DNS service
	}
	if err != nil {
		return err
	}
	was, now, err := r.writeRecursion(ctx, string(conf))
	if err != nil || was == now {
		return err
	}
	running, err := r.active(ctx, "unbound.service")
	if err == nil && running {
		_, err = r.Run(ctx, "/usr/sbin/unbound-control", "reload_keep_cache")
		if err == nil && now == recursionAll {
			// IPv4 name servers that still look slow would leave IPv6 ones alone, which may not work.
			_, err = r.Run(ctx, "/usr/sbin/unbound-control", "flush_infra", "all")
		}
	}
	if err != nil {
		// What Unbound uses is not known: the next run tries again.
		return errors.Join(fmt.Errorf("tell the DNS service about the IPv6 route: %w", err), writeAtomic(r.Root+recursionFile, []byte(was), 0o644))
	}
	return nil // a stopped Unbound reads the file when it starts
}
