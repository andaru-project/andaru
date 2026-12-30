// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"path/filepath"
	"testing"
)

func TestIsLoopbackListen(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8099", "[::1]:8099", "localhost:8099"} {
		if !isLoopbackListen(addr) {
			t.Errorf("isLoopbackListen(%q) = false, want true", addr)
		}
	}
	for _, addr := range []string{":8099", "0.0.0.0:8099", "[::]:8099", "192.168.1.10:8099", "invalid"} {
		if isLoopbackListen(addr) {
			t.Errorf("isLoopbackListen(%q) = true, want false", addr)
		}
	}
}

func TestIngressOnlyMode(t *testing.T) {
	for _, c := range []struct {
		token, ha   string
		allow, want bool
	}{
		{"", "/data/options.json", false, true},
		{"tok", "/data/options.json", false, false},
		{"", "/data/options.json", true, false},
		{"", "", false, false}, // standalone: refused on a public listen, open on loopback, as before
	} {
		if got := ingressOnlyMode(c.token, c.ha, c.allow); got != c.want {
			t.Errorf("ingressOnlyMode(%q, %q, %v) = %v", c.token, c.ha, c.allow, got)
		}
	}
}

// The add-on starts before its configuration file is written.
func TestAddonConfig(t *testing.T) {
	dir := t.TempDir()
	written := filepath.Join(dir, "written.yaml")
	writeText(t, written, "")
	defer func(path string) { addonConfigFile = path }(addonConfigFile)
	addonConfigFile = written
	for named, want := range map[string]string{
		"":                               written,
		written:                          written,
		filepath.Join(dir, "later.yaml"): "",
		dir:                              "",
	} {
		if got := addonConfig(named); got != want {
			t.Errorf("addonConfig(%q) = %q, want %q", named, got, want)
		}
	}
}
