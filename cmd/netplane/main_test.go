// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/model"
	"github.com/andaru-project/andaru/internal/netplane/store"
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

// A target keeps what was read of it over a restart, but not when its ID now stands for another device.
func TestOnlyTheSameDeviceKeepsItsReadings(t *testing.T) {
	was := driver.TargetConfig{ID: "sw", Driver: "mock", Endpoint: "192.0.2.1", Enabled: true}
	for _, tc := range []struct {
		name   string
		change func(*driver.TargetConfig)
		want   int
	}{
		{"unchanged", func(*driver.TargetConfig) {}, 1},
		{"another name", func(c *driver.TargetConfig) { c.Name = "Attic" }, 1},
		{"another address", func(c *driver.TargetConfig) { c.Endpoint = "192.0.2.2" }, 0},
		{"another driver", func(c *driver.TargetConfig) { c.Driver = "other" }, 0},
		{"disabled", func(c *driver.TargetConfig) { c.Enabled = false }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "netplane.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if err := st.UpsertTarget(t.Context(), was); err != nil {
				t.Fatal(err)
			}
			if _, err := st.SaveSnapshot(t.Context(), &driver.Snapshot{TargetID: "sw", CollectedAt: time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC),
				Devices: []model.Device{{ID: "d", TargetID: "sw", Online: true}}}); err != nil {
				t.Fatal(err)
			}
			now := was
			tc.change(&now)
			if err := pruneTargets(t.Context(), st, []driver.TargetConfig{now}); err != nil {
				t.Fatal(err)
			}
			if state, err := st.LoadState(t.Context()); err != nil || len(state.Devices) != tc.want {
				t.Errorf("state = %+v, %v, want %d devices", state, err, tc.want)
			}
		})
	}
}
