package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
)

// addonSocketsCommand puts the descriptors systemd passed in the order of the add-on's socket units, then runs the
// command in its place: systemd passes several units' descriptors in no fixed order, but the add-on's descriptor map
// numbers them in a fixed one.
func addonSocketsCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && isHelp(args[0]) {
		fmt.Fprint(stdout, addonSocketsHelp)
		return 0
	}
	sep := slices.Index(args, "--")
	if sep < 1 || sep == len(args)-1 {
		return usageError(stderr, addonSocketsUsage, "andaru addon-sockets")
	}
	order, command := args[:sep], args[sep+1:]
	if pid, err := strconv.Atoi(os.Getenv("LISTEN_PID")); err != nil || pid != os.Getpid() {
		fmt.Fprintln(stderr, "andaru addon-sockets: the passed descriptors are not for this process")
		return 1
	}
	count, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")
	if err != nil || count != len(names) {
		fmt.Fprintln(stderr, "andaru addon-sockets: LISTEN_FDS and LISTEN_FDNAMES disagree")
		return 1
	}
	perm, err := socketOrder(names, order)
	if err != nil {
		fmt.Fprintln(stderr, "andaru addon-sockets:", err)
		return 1
	}
	sorted := make([]string, len(perm))
	for i, from := range perm {
		sorted[i] = names[from]
	}
	if err := execOrdered(perm, strings.Join(sorted, ":"), command); err != nil {
		fmt.Fprintln(stderr, "andaru addon-sockets:", err)
	}
	return 1
}

// socketOrder is where each descriptor goes: perm[i] is the index, among names, of the descriptor that becomes the
// i-th. Descriptors go by their unit's place in order, and keep their order within a unit.
func socketOrder(names, order []string) ([]int, error) {
	perm := make([]int, len(names))
	for i := range perm {
		perm[i] = i
	}
	for _, n := range names {
		if !slices.Contains(order, n) {
			return nil, fmt.Errorf("socket unit %q is not one of %s", n, strings.Join(order, ", "))
		}
	}
	for _, o := range order {
		if !slices.Contains(names, o) {
			return nil, errors.New("no descriptor from socket unit " + o)
		}
	}
	slices.SortStableFunc(perm, func(a, b int) int { return slices.Index(order, names[a]) - slices.Index(order, names[b]) })
	return perm, nil
}
