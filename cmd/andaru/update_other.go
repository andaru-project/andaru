//go:build !linux

package main

import (
	"context"
	"fmt"
	"io"
)

func updateTrialVerb(_ context.Context, verb, _ string, _ func(stateDir, busSocket string) (realizeVerbs, error), stderr io.Writer) int {
	return updateVerb(context.Background(), verb, "", stderr)
}

func updateVerb(_ context.Context, verb, _ string, stderr io.Writer) int {
	fmt.Fprintf(stderr, "%s is only supported on Linux\n", verb)
	return 1
}
