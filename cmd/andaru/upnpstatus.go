package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/andaru-project/andaru/internal/generation"
)

var upnpStatusFilename = regexp.MustCompile(`^upnp-status-[A-Za-z0-9._-]+\.json$`)

func upnpStatusVerb(ctx context.Context, stateDir, outPath string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "realize requires root")
		return 1
	}
	if err := writeUPnPStatus(ctx, stateDir, outPath, runBounded); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// writeUPnPStatus replaces outPath, an upnp-status-*.json file directly inside stateDir, with miniupnpd's mappings.
func writeUPnPStatus(ctx context.Context, stateDir, outPath string, run func(context.Context, string, ...string) ([]byte, error)) error {
	return writeStatusFile(stateDir, outPath, upnpStatusFilename, func() (any, error) { return generation.ReadUPnPStatus(ctx, run) })
}

// upnpClearVerb restarts miniupnpd, dropping its mappings. It takes no lock: miniupnpd's state is all it changes.
func upnpClearVerb(ctx context.Context, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "realize requires root")
		return 1
	}
	if err := generation.ClearUPnP(ctx, runBounded); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// upnpReadyVerb fails, saying why, until every listen interface has the addresses miniupnpd's file names for it, and the
// uplink has an IPv4 address.
func upnpReadyVerb(stderr io.Writer) int {
	wait, err := generation.UPnPListenWait()
	if err != nil {
		fmt.Fprintln(stderr, "miniupnpd waits: "+err.Error())
		return 1
	}
	for _, w := range wait {
		fmt.Fprintln(stderr, "miniupnpd waits: "+w.Error())
	}
	if len(wait) == 0 {
		return 0
	}
	return 1
}
