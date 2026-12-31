package generation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// FollowUPnPUplink restarts miniupnpd each time the interface whose address it offers loses an IPv4 address, until ctx
// ends. miniupnpd refuses every mapping from then on, also once the address is back, until it is restarted; its unit
// holds the start until there is an address (UPnPListenWait).
func FollowUPnPUplink(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error)) error {
	f, err := addressSocket()
	if err != nil {
		return err
	}
	return followUPnPUplink(ctx, f, run)
}

// addressSocket hears of every change of an IPv4 address.
func addressSocket() (*os.File, error) {
	s, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open a netlink socket: %w", err)
	}
	if err := unix.Bind(s, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: unix.RTMGRP_IPV4_IFADDR}); err != nil {
		_ = unix.Close(s)
		return nil, fmt.Errorf("follow address changes: %w", err)
	}
	return os.NewFile(uintptr(s), "rtnetlink"), nil
}

func followUPnPUplink(ctx context.Context, f *os.File, run func(ctx context.Context, name string, args ...string) ([]byte, error)) error {
	defer f.Close()
	defer context.AfterFunc(ctx, func() { _ = f.Close() })()
	b := make([]byte, 1<<16)
	for {
		n, err := f.Read(b)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, unix.ENOBUFS): // more changes at once than the socket holds
			continue
		case err != nil:
			return fmt.Errorf("follow address changes: %w", err)
		}
		conf, err := os.ReadFile(upnpConfFile)
		if err != nil {
			continue // no miniupnpd to restart
		}
		if uplink := upnpUplink(conf); uplink != "" && lostAddress(b[:n], uplink) {
			// try-restart also restarts a unit that is still starting, and leaves a stopped one alone.
			if _, err := run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", upnpUnit); err != nil && ctx.Err() == nil {
				slog.Warn("miniupnpd is not restarted after its uplink lost an address", "component", "upnp", "error", err)
			}
		}
	}
}

// lostAddress says whether the netlink messages in b name an IPv4 address gone from the interface.
func lostAddress(b []byte, name string) bool {
	messages, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return false
	}
	for _, m := range messages {
		// ParseNetlinkRouteAttr panics on a message without its address header, which a process with CAP_NET_ADMIN can send.
		if m.Header.Type != unix.RTM_DELADDR || len(m.Data) < unix.SizeofIfAddrmsg {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		for _, a := range attrs {
			// The label is the interface's name, and still there when the interface itself is gone.
			if a.Attr.Type == unix.IFA_LABEL && strings.TrimRight(string(a.Value), "\x00") == name {
				return true
			}
		}
	}
	return false
}
