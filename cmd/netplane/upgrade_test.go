// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

var oldDatabase = []string{"netplane.db", "netplane.db-wal", "netplane.db-shm"}

// asAddon makes dir the add-on's folder, and is the path of its options there.
func asAddon(t *testing.T, dir string) string {
	was := addonOptions
	t.Cleanup(func() { addonOptions = was })
	addonOptions = filepath.Join(dir, "options.json")
	return addonOptions
}

// The add-on deletes the old database even when its options are refused.
func TestAddonDeletesOldDatabaseFirst(t *testing.T) {
	dir := t.TempDir()
	options := asAddon(t, dir)
	writeText(t, options, `{"secrets":[{"name":"","value":"x"}]}`)
	for _, file := range oldDatabase {
		writeText(t, filepath.Join(dir, file), "of an older version")
	}
	if err := runServe([]string{"--ha-options", options}); err == nil {
		t.Error("the options were taken")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Errorf("files %v, %v", files, err)
	}
}

// The devices are in the configuration file, and their credentials in the environment or the add-on's options, as they
// were in every older version: the devices are read with them, and no file changes. The old database stays too, but in
// the add-on, whose folder it is in.
func TestUpgradeKeepsDevicesAndCredentials(t *testing.T) {
	const name, credential = "NETPLANE_TEST_UPGRADE_TOKEN", "TEST_ONLY"
	device := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+credential {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"items":[]}`)
	}))
	defer device.Close()
	for _, tc := range []struct {
		name string
		args func(t *testing.T, dir, cfg string) []string // that say where the configuration and the credential are
		gone []string
	}{
		{"standalone", func(t *testing.T, _, cfg string) []string {
			t.Setenv(name, credential)
			return []string{"--config", cfg}
		}, nil},
		{"add-on", func(t *testing.T, dir, cfg string) []string {
			unset(t, name)
			options := asAddon(t, dir)
			writeText(t, options, `{"config_file":"`+cfg+`","api_token":"","secrets":[{"name":"`+name+`","value":"`+credential+`"}]}`)
			// The add-on without a token serves only Home Assistant's proxy, which no test can be.
			return []string{"--ha-options", options, "--allow-unauthenticated"}
		}, oldDatabase},
		{"options that are not the add-on's, which --config overrides", func(t *testing.T, dir, cfg string) []string {
			unset(t, name)
			asAddon(t, dir)
			options, other := filepath.Join(dir, "other.json"), filepath.Join(dir, "other.yaml")
			writeText(t, other, "targets: none")
			writeText(t, options, `{"config_file":"`+other+`","secrets":[{"name":"`+name+`","value":"`+credential+`"}]}`)
			return []string{"--ha-options", options, "--config", cfg, "--allow-unauthenticated"}
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg, database := filepath.Join(dir, "netplane.yaml"), filepath.Join(dir, "netplane.db")
			args := tc.args(t, dir, cfg)
			writeText(t, cfg, `targets: [{id: fw, driver: andaru, endpoint: "`+device.URL+`", settings: {allow_insecure_http: true}, secrets: {api_token: "${`+name+`}"}}]`)
			for _, file := range oldDatabase {
				writeText(t, filepath.Join(dir, file), "of an older version")
			}
			kept := map[string]string{}
			files, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				if slices.Contains(tc.gone, file.Name()) {
					continue
				}
				path := filepath.Join(dir, file.Name())
				kept[path] = readText(t, path)
			}

			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := listener.Addr().String()
			_ = listener.Close()
			ended := make(chan error, 1)
			go func() { ended <- runServe(append(args, "--db", database, "--listen", address)) }()
			var answer *http.Response
			for answer == nil {
				select {
				case err := <-ended:
					t.Fatalf("ended: %v", err)
				default:
				}
				request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+address+"/api/v1/targets/fw/poll", nil)
				if err != nil {
					t.Fatal(err)
				}
				answer, err = http.DefaultClient.Do(request)
				if err != nil && !errors.Is(err, syscall.ECONNREFUSED) { // not listening yet
					t.Fatal(err)
				}
			}
			body, _ := io.ReadAll(answer.Body)
			_ = answer.Body.Close()
			if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if err := <-ended; err != nil {
				t.Fatal(err)
			}
			if answer.StatusCode != http.StatusOK {
				t.Errorf("the device was not read: %d %s", answer.StatusCode, body)
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != len(kept) {
				t.Errorf("files %v, %v", files, err)
			}
			for path, was := range kept {
				if now := readText(t, path); now != was {
					t.Errorf("%s changed from %s to %s", path, was, now)
				}
			}
		})
	}
}

func writeText(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
