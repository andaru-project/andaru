package web

import (
	"context"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// freeBind lets the listener bind a management address the interface does not hold yet, as at boot before networkd
// configures it or while its cable is out, instead of failing until systemd gives up restarting the service.
func freeBind(network, _ string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		if network == "tcp6" {
			err = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_FREEBIND, 1)
		} else {
			err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_FREEBIND, 1)
		}
	}); cerr != nil {
		return cerr
	}
	return err
}

// listenAll binds every address, then tells systemd andaru-web is ready (Type=notify): a start whose bind fails fails
// itself, so a blocking systemctl restart reports it. Nothing is reported unless every listener is bound.
func listenAll(ctx context.Context, addresses []string) ([]net.Listener, error) {
	var listeners []net.Listener
	closeAll := func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}
	for _, address := range addresses {
		listener, err := (&net.ListenConfig{Control: freeBind}).Listen(ctx, "tcp", address)
		if err != nil {
			closeAll()
			return nil, err
		}
		listeners = append(listeners, listener)
	}
	if err := notifyReady(); err != nil {
		closeAll()
		return nil, fmt.Errorf("report readiness to systemd: %w", err)
	}
	return listeners, nil
}

// notifyReady sends READY=1 to the socket systemd names in NOTIFY_SOCKET, as sd_notify does; nothing without one.
func notifyReady() error {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return nil
	}
	// The net package maps a leading @ to Linux's abstract namespace, as sd_notify does.
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}
