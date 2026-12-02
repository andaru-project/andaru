package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/andaru-project/andaru/internal/metrics"
)

// metricsCommand runs andaru-metrics until it is stopped.
func metricsCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("metrics", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("credentials", os.Getenv("CREDENTIALS_DIRECTORY"), "")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, metricsHelp)
			return 0
		}
		return usageError(stderr, metricsUsage, "andaru metrics")
	}
	if flags.NArg() > 0 || !filepath.IsAbs(*dir) {
		return usageError(stderr, metricsUsage, "andaru metrics")
	}
	config, err := metrics.LoadConfig(*dir)
	if err == nil {
		err = metrics.Run(ctx, config, slog.New(slog.NewTextHandler(stderr, nil)))
	}
	if err != nil {
		fmt.Fprintln(stderr, "andaru metrics:", err)
		return 1
	}
	return 0
}
