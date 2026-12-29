package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"

	"github.com/andaru-project/andaru/internal/netplane/proxy"
)

// passedSocket is the first descriptor systemd passes (sd_listen_fds(3)).
const passedSocket = 3

// netplaneCommand runs andaru-netplane on the socket systemd passes, until it is stopped or has had nothing to do for a
// while: the next connection starts it again.
func netplaneCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && isHelp(args[0]) {
		fmt.Fprint(stdout, netplaneHelp)
		return 0
	}
	if len(args) != 0 {
		return usageError(stderr, netplaneUsage, "andaru netplane")
	}
	if pid, err := strconv.Atoi(os.Getenv("LISTEN_PID")); err != nil || pid != os.Getpid() || os.Getenv("LISTEN_FDS") != "1" {
		fmt.Fprintln(stderr, "andaru netplane: systemd passed no socket; andaru-netplane.socket starts this service")
		return 1
	}
	socket := os.NewFile(passedSocket, "socket")
	l, err := net.FileListener(socket)
	_ = socket.Close() // the listener has its own
	if err == nil {
		err = proxy.Serve(ctx, l)
	}
	if err != nil {
		fmt.Fprintln(stderr, "andaru netplane:", err)
		return 1
	}
	return 0
}
