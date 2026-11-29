package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/andaru-project/andaru/internal/generation"
)

var openvpnStatusFilename = regexp.MustCompile(`^openvpn-status-[A-Za-z0-9._-]+\.json$`)

func openvpnStatusVerb(ctx context.Context, stateDir, outPath string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "realize requires root")
		return 1
	}
	if err := writeOpenVPNStatus(ctx, stateDir, outPath, "", runBounded); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// writeOpenVPNStatus replaces outPath, an openvpn-status-*.json file directly inside stateDir, with the instances' state.
func writeOpenVPNStatus(ctx context.Context, stateDir, outPath, root string, run func(context.Context, string, ...string) ([]byte, error)) error {
	return writeStatusFile(stateDir, outPath, openvpnStatusFilename, func() (any, error) { return generation.ReadOpenVPNStatus(ctx, root, run) })
}

// openvpnControlVerb disconnects one client. It takes no lock: OpenVPN's state is all it changes.
func openvpnControlVerb(ctx context.Context, ifname, cid string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "realize requires root")
		return 1
	}
	if err := generation.DisconnectOpenVPNClient(ctx, "", ifname, cid); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
