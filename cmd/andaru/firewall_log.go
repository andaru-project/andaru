package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	"github.com/andaru-project/andaru/internal/firewalllog"
)

// firewallLogCommand runs andaru-firewall-log until it is stopped.
func firewallLogCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && isHelp(args[0]) {
		fmt.Fprint(stdout, firewallLogHelp)
		return 0
	}
	if len(args) > 0 {
		return usageError(stderr, firewallLogUsage, "andaru firewall-log")
	}
	if err := firewalllog.Run(ctx, slog.Default()); err != nil {
		fmt.Fprintln(stderr, "andaru firewall-log:", err)
		return 1
	}
	return 0
}
