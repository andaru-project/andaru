package web

import (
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
