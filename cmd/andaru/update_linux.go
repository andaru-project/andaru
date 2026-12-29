//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/reset"
	"github.com/andaru-project/andaru/internal/update"
)

// updateTrialVerb runs the check of an image that has not passed yet (andaru-update-trial.service), or writes down what fails
// now, for the check of a later one.
func updateTrialVerb(ctx context.Context, verb, stateDir string, build func(stateDir, busSocket string) (realizeVerbs, error), stderr io.Writer) int {
	verbs, err := build(stateDir, "")
	if err == nil {
		box := reset.Box{StateDir: stateDir}
		confirmed := func() int {
			p, err := generation.ReadPointers(generation.Dir(stateDir))
			if err != nil || p.Confirmed == nil {
				return 0
			}
			return *p.Confirmed
		}
		if verb == "update-trial" {
			err = update.TrialCheck{Dir: update.Root, Images: box.Images, Health: verbs.Health, Generation: confirmed}.Run(ctx)
			if err != nil && ctx.Err() != nil {
				return 0 // systemd stopped the check, which says nothing about the image
			}
		} else if p, perr := generation.ReadPointers(generation.Dir(stateDir)); !update.OnTrial(update.Root) && (perr != nil || p.Pending == nil) {
			// While an apply waits to be confirmed, what the confirmed generation lacks is no fault.
			err = noteFaults(ctx, box, verbs, confirmed)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func noteFaults(ctx context.Context, box reset.Box, verbs realizeVerbs, confirmed func() int) error {
	image, _, err := box.Images(ctx)
	if err != nil {
		return err
	}
	now, err := generation.Uptime()
	if err != nil {
		return err
	}
	faults, _ := verbs.Health(ctx)
	// Asked after the look: what a shutdown stops has not failed.
	if out, _ := update.DefaultCommandRunner(ctx, "/usr/bin/systemctl", "is-system-running"); strings.TrimSpace(string(out)) == "stopping" {
		return nil
	}
	return update.NoteFaults(update.Root, image, confirmed(), now.Boot, now.Since, faults)
}

func updateVerb(ctx context.Context, verb, stateDir string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "realize requires root")
		return 1
	}
	mgr := update.Manager{
		Dir: update.Root,
		CheckIdle: func(ctx context.Context) error {
			return reset.CheckApplyIdle(ctx, stateDir, update.DefaultCommandRunner)
		},
	}
	var err error
	switch verb {
	case "update-check":
		_, err = mgr.Check(ctx)
	case "update-stage":
		_, err = mgr.Stage(ctx)
	case "update-rollback":
		_, err = mgr.Rollback(ctx)
	case "update-reboot":
		err = mgr.Reboot(ctx)
	default:
		err = fmt.Errorf("unknown update verb %q", verb)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return update.ExitCode(err)
	}
	return 0
}
