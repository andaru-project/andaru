package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// systemd passes the descriptors of several socket units in no fixed order (the lab saw two orders for one service),
// but each unit's own in its Listen lines' order, all under the unit's name.
func TestSocketOrder(t *testing.T) {
	for _, tc := range []struct {
		names, order []string
		want         []int
	}{
		{[]string{"if-ens18", "if-ens19", "addresses", "addresses"}, []string{"addresses", "if-ens18", "if-ens19"}, []int{2, 3, 0, 1}},
		{[]string{"if-ens19", "if-ens18", "addresses", "addresses"}, []string{"addresses", "if-ens18", "if-ens19"}, []int{2, 3, 1, 0}},
		{[]string{"addresses", "addresses", "addresses"}, []string{"addresses"}, []int{0, 1, 2}},
	} {
		got, err := socketOrder(tc.names, tc.order)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("socketOrder(%q, %q) = %v, %v; want %v", tc.names, tc.order, got, err, tc.want)
		}
	}
	for _, tc := range []struct{ names, order []string }{
		{[]string{"addresses", "if-ens9"}, []string{"addresses", "if-ens18"}}, // a unit the service did not ask for
		{[]string{"addresses"}, []string{"addresses", "if-ens18"}},            // a unit that passed nothing
	} {
		if _, err := socketOrder(tc.names, tc.order); err == nil {
			t.Errorf("socketOrder(%q, %q) accepted", tc.names, tc.order)
		}
	}
}

func TestAddonSocketsUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(t.Context(), []string{"addon-sockets", "addresses"}, nil, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage: andaru addon-sockets") {
		t.Fatalf("code %d, stderr %q", code, errOut.String())
	}
	t.Setenv("LISTEN_PID", "1")
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", "addresses")
	errOut.Reset()
	if code := run(t.Context(), []string{"addon-sockets", "addresses", "--", "/bin/true"}, nil, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "not for this process") {
		t.Fatalf("another process's descriptors: code %d, stderr %q", code, errOut.String())
	}
	out.Reset()
	if code := run(t.Context(), []string{"addon-sockets", "--help"}, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "LISTEN_FDNAMES") {
		t.Fatalf("help: code %d, %q", code, out.String())
	}
}
