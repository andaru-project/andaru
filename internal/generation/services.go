package generation

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The service files a generation may carry, and what the lease sync keeps beside them at runtime.
const (
	keaFile       = "/run/andaru-kea/kea-dhcp4.conf"
	kea6File      = "/run/andaru-kea/kea-dhcp6.conf"
	unboundFile   = "/run/andaru-unbound/andaru.conf"
	unboundAnchor = "/var/lib/unbound/root.key"
	resolvedFile  = "/run/systemd/resolved.conf.d/50-andaru.conf"
	leasesDir     = "/run/andaru-leases"
	leaseMarker   = "/run/kea/andaru-leases-changed"
)

func find(set []placed, path string) (placed, bool) {
	for _, f := range set {
		if f.path == path {
			return f, true
		}
	}
	return placed{}, false
}

// waitFor polls check until it succeeds or VerifyWait passes.
func (r Realizer) waitFor(ctx context.Context, check func() error) error {
	verify, cancel := context.WithTimeout(ctx, r.VerifyWait)
	defer cancel()
	for {
		err := check()
		if err == nil {
			return nil
		}
		select {
		case <-verify.Done():
			return err
		case <-time.After(r.Poll):
		}
	}
}

// active says whether a unit runs. is-active exits non-zero for anything but active, and prints the state it found;
// with no state printed, systemd did not answer. Neither that nor a unit starting or stopping (errUnsettled) is a
// stopped unit: both are errors (#596). A unit reloading is active.
func (r Realizer) active(ctx context.Context, unit string) (bool, error) {
	out, err := r.Run(ctx, "/usr/bin/systemctl", "is-active", unit)
	state := strings.TrimSpace(string(out))
	switch {
	case err == nil || state == "inactive" || state == "failed":
		return err == nil, nil
	case state == "":
		return false, fmt.Errorf("ask systemd whether %s runs: %w", unit, err)
	}
	return false, fmt.Errorf("%s is %s: %w", unit, state, errUnsettled)
}

var errUnsettled = errors.New("neither running nor stopped")

// runs is active for a unit a restart is harmless to: one systemd cannot say runs is restarted.
func (r Realizer) runs(ctx context.Context, unit string) bool {
	ok, _ := r.active(ctx, unit)
	return ok
}

// services moves the DHCP server, the DNS service and the host resolver from one set of files to the other,
// after networkd has the addresses they serve on. A generation without any of them touches no daemon.
func (r Realizer) services(ctx context.Context, from, to []placed) error {
	_, kea := find(to, keaFile)
	_, hadKea := find(from, keaFile)
	_, kea6 := find(to, kea6File)
	_, hadKea6 := find(from, kea6File)
	_, unbound := find(to, unboundFile)
	_, hadUnbound := find(from, unboundFile)
	if !kea && !hadKea && !kea6 && !hadKea6 && !unbound && !hadUnbound && !differs(from, to, resolvedFile) {
		return nil
	}
	// Unbound refuses an include glob over a directory that does not exist.
	if err := os.MkdirAll(r.Root+leasesDir, 0o755); err != nil {
		return err
	}
	// Kea learns its interfaces' addresses only when it starts.
	networkChanged := func(f placed) bool {
		return filepath.Dir(f.path) == "/run/systemd/network" && strings.HasSuffix(f.path, ".network") && differs(from, to, f.path)
	}
	network := slices.ContainsFunc(from, networkChanged) || slices.ContainsFunc(to, networkChanged)
	kea6Changed := differs(from, to, kea6File)
	if _, ok := find(to, kea6Template); ok {
		// Kea checks and starts on the file filled with the prefix the WAN holds now.
		if err := r.syncPrefixes(ctx, false); err != nil {
			return err
		}
		if err := r.checkTemplate(ctx); err != nil {
			return err
		}
		// Kea runs the filled file, as it ran the one the box held: that is what changed or not.
		filled, err := os.ReadFile(r.Root + kea6File)
		if err != nil {
			return err
		}
		kea6Changed = differs(from, []placed{{path: kea6File, data: filled}}, kea6File)
	}
	for _, s := range []keaServer{
		{keaFile, "/usr/sbin/kea-dhcp4", "kea-dhcp4.service", keaSocket, "DHCP server", kea, hadKea, network || differs(from, to, keaFile)},
		{kea6File, "/usr/sbin/kea-dhcp6", "kea-dhcp6.service", kea6Socket, "DHCPv6 server", kea6, hadKea6, network || kea6Changed},
	} {
		if err := r.keaServe(ctx, s); err != nil {
			return err
		}
	}
	dropped := !kea && hadKea || !kea6 && hadKea6
	if dropped {
		// No sync answers for a server that is gone, so its clients' names go now, before Unbound starts again.
		if err := writeAtomic(r.Root+leasesDir+"/leases.conf", []byte("server:\n"), 0o644); err != nil {
			return err
		}
		// Drop any stopped family's leases immediately instead of waiting for the async lease sync.
		if !kea && !kea6 {
			if err := writeLeaseView(r.Root, nil, nil); err != nil {
				return err
			}
		} else if prev, readErr := readStoredLeaseView(r.Root); readErr != nil {
			slog.Warn("read stored lease view before clearing stopped family", "error", readErr)
		} else {
			v4, v6 := prev.V4, prev.V6
			if !kea && hadKea {
				v4 = nil
			}
			if !kea6 && hadKea6 {
				v6 = nil
			}
			if err := writeLeaseView(r.Root, v4, v6); err != nil {
				return err
			}
		}
	}
	// No sync publishes a dropped server's names again: Unbound restarts on the cleared file.
	if unbound {
		conf, _ := find(to, unboundFile)
		if _, _, err := r.writeRecursion(ctx, string(conf.data)); err != nil {
			slog.Warn("choose the DNS service's name servers", "error", err) // the sync tries again
		}
	}
	if differs(from, to, unboundFile) || unbound && (dropped || r.unboundStatus(ctx) != nil) {
		if unbound {
			// Fedora's config names root.key, which only unbound-anchor.service creates. Its exit status does not say
			// whether the file exists (an update is not a failure), so the file decides.
			_, _ = r.Run(ctx, "/usr/bin/systemctl", "start", "unbound-anchor.service")
			if _, err := os.Stat(r.Root + unboundAnchor); err != nil {
				return fmt.Errorf("the DNS service has no root trust anchor: %w", err)
			}
			if _, err := r.Run(ctx, "/usr/sbin/unbound-checkconf"); err != nil {
				return fmt.Errorf("the DNS service refuses its configuration: %w", err)
			}
		}
		// A restart, not a reload: Unbound binds new interfaces only when it starts.
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "restart", "unbound.service"); err != nil {
			return fmt.Errorf("reload the DNS service: %w", err)
		}
		if unbound {
			if err := r.waitFor(ctx, func() error { return r.unboundStatus(ctx) }); err != nil {
				return fmt.Errorf("the DNS service is not answering: %w", err)
			}
		}
	}
	if differs(from, to, resolvedFile) {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-reload-or-restart", "systemd-resolved.service"); err != nil {
			return fmt.Errorf("reload the host resolver: %w", err)
		}
	}
	// Also when DHCPv6 goes: the sync removes its routes, which networkd leaves alone.
	if kea || kea6 || hadKea6 {
		// Started, not signalled: root never writes into Kea's own directory, where kea could plant a link.
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "start", "--no-block", "andaru-leases.service"); err != nil {
			slog.Warn("start the lease sync", "error", err)
		}
	}
	return nil
}

// serviceDirs are where the service files and lease names live; Unbound's includes need them at boot.
func (r Realizer) serviceDirs() error {
	for _, dir := range []string{filepath.Dir(keaFile), filepath.Dir(unboundFile), leasesDir} {
		if err := os.MkdirAll(r.Root+dir, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// unboundStatus asks Unbound over its control socket whether it runs.
func (r Realizer) unboundStatus(ctx context.Context) error {
	out, err := r.Run(ctx, "/usr/sbin/unbound-control", "status")
	if err == nil && !strings.Contains(string(out), " is running") {
		// unbound-control exits 0 when Unbound closes the connection before it answers.
		err = errors.New("the DNS service did not say it runs")
	}
	return err
}

// keaStatus asks Kea over its control socket whether it runs.
func (r Realizer) keaStatus(ctx context.Context, socket string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var args struct {
		Sockets struct {
			Status string
			Errors []string
		} `json:"sockets"`
	}
	result, text, err := r.keaCommand(ctx, socket, `{"command":"status-get"}`, &args)
	if err != nil {
		return err
	}
	if result != 0 {
		return fmt.Errorf("%d: %s", result, text)
	}
	// Kea answers while it still retries, or has failed, to bind its DHCP sockets. An interface without carrier binds
	// once a cable is plugged in, within Kea's retries or past them through rebindKea, which nothing here waits for
	// (#576).
	other := func(e string) bool {
		return !strings.HasPrefix(e, "the interface ") || !strings.HasSuffix(e, " is not running")
	}
	if len(args.Sockets.Errors) > 0 && !slices.ContainsFunc(args.Sockets.Errors, other) {
		switch args.Sockets.Status {
		case "retrying":
			return nil
		case "failed":
			// Past its retries, Kea binds a port again only once rebindKea sees it gain carrier. A port that runs
			// already had its gain missed (it came back between two samples): Kea is restarted for it.
			running, err := r.runningLinks(ctx)
			if err == nil && !slices.ContainsFunc(args.Sockets.Errors, func(e string) bool {
				return running[strings.TrimSuffix(strings.TrimPrefix(e, "the interface "), " is not running")].running
			}) {
				return nil
			}
		}
	}
	if s := args.Sockets.Status; s != "ready" {
		return fmt.Errorf("its DHCP sockets are %s", cmp.Or(s, "unknown"))
	}
	return nil
}

// keaCheck runs Kea's own checker on file, waiting while it names an interface networkd has not created yet.
func (r Realizer) keaCheck(ctx context.Context, tool, file, what string) error {
	var refused error
	if err := r.waitFor(ctx, func() error {
		_, err := r.Run(ctx, tool, "-t", file)
		if err != nil && !strings.Contains(err.Error(), "doesn't exist in the system") && !strings.Contains(err.Error(), "is not present in the system") {
			refused = err // anything else is the configuration itself: no point waiting
			return nil
		}
		return err
	}); err != nil || refused != nil {
		return fmt.Errorf("the %s refuses its configuration: %w", what, cmp.Or(refused, err))
	}
	return nil
}

// keaServer is one of Kea's two daemons, whether the generations carry its file, and whether that or a network
// file changed.
type keaServer struct {
	file, tool, unit, socket, what string
	serve, served, changed         bool
}

// keaServe checks and restarts a Kea daemon whose file changed or that does not serve, or stops one the new generation
// dropped.
func (r Realizer) keaServe(ctx context.Context, s keaServer) error {
	switch {
	case s.serve && (s.changed || r.keaStatus(ctx, s.socket) != nil):
		// Kea refuses an interface that does not exist, and networkctl reload returns before networkd has
		// created every VLAN and bridge.
		if err := r.keaCheck(ctx, s.tool, s.file, s.what); err != nil {
			return err
		}
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "restart", s.unit); err != nil {
			return fmt.Errorf("start the %s: %w", s.what, err)
		}
		// systemd reports Kea active as soon as it forks; only its own answer says it serves.
		if err := r.waitFor(ctx, func() error { return r.keaStatus(ctx, s.socket) }); err != nil {
			return fmt.Errorf("the %s is not answering: %w", s.what, err)
		}
	case !s.serve && s.served:
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "stop", s.unit); err != nil {
			return fmt.Errorf("stop the %s: %w", s.what, err)
		}
	}
	return nil
}
