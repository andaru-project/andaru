package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/andaru-project/andaru/internal/generation"
)

var ruleCountersFilename = regexp.MustCompile(`^rule-counters-[A-Za-z0-9._-]+\.json$`)

func ruleCountersVerb(ctx context.Context, stateDir, outPath string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "realize requires root")
		return 1
	}
	if err := writeRuleCounters(ctx, stateDir, outPath, runBounded); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// writeRuleCounters replaces outPath, a rule-counters-*.json file directly inside stateDir, with each rule's totals.
func writeRuleCounters(ctx context.Context, stateDir, outPath string, run func(context.Context, string, ...string) ([]byte, error)) error {
	return writeStatusFile(stateDir, outPath, ruleCountersFilename, func() (any, error) {
		return generation.ReadRuleCounters(ctx, "/", stateDir, run)
	})
}
