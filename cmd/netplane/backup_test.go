// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/config"
	"github.com/andaru-project/andaru/internal/netplane/devices"
	"github.com/andaru-project/andaru/internal/secret"
)

func TestBackupAndRestore(t *testing.T) {
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	const source = `
server: {listen: "127.0.0.1:8099"}
targets:
  - {id: sw-1, driver: snmp, endpoint: 192.0.2.1, poll_interval: 1500ms, settings: {version: "2c", limit: 9007199254740993, more: [{port: 161}]}, secrets: {community: "${COMMUNITY}"}}
  - {id: sw.1, name: Other, driver: snmp, endpoint: 192.0.2.2, enabled: false, secrets: {community: "${SAME}", missing: "${UNSET}"}}
`
	if err := os.WriteFile(at("netplane.yaml"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COMMUNITY", `p'w "x" #$1 = `)
	t.Setenv("SAME", "two")
	unset(t, "UNSET")
	backUp := func() error {
		return runBackup([]string{"--config", at("netplane.yaml"), "--output", at("backup.age")})
	}
	t.Setenv(passphraseEnv, "short")
	if err := backUp(); err == nil {
		t.Fatal("encrypted with a short passphrase")
	}
	t.Setenv(passphraseEnv, "a long enough passphrase")
	if err := backUp(); err != nil {
		t.Fatal(err)
	}
	if err := backUp(); err == nil {
		t.Fatal("overwrote a backup")
	}
	restore := func(cfg, env string) error {
		return runRestore([]string{"--input", at("backup.age"), "--config", at(cfg), "--env-file", at(env)})
	}
	if err := restore("netplane.yaml", "new.env"); err == nil {
		t.Fatal("overwrote a configuration file")
	}
	if _, err := os.Stat(at("new.env")); !os.IsNotExist(err) {
		t.Fatal("left credentials behind")
	}
	if err := restore("new.yaml", "new.env"); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(at("new.yaml"))
	if err != nil || strings.Contains(string(written), "two") {
		t.Fatalf("configuration %v: %s", err, written)
	}
	info, err := os.Stat(at("new.env"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("environment file %v %v", info, err)
	}
	raw, err := os.ReadFile(at("new.env"))
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for line := range strings.Lines(string(raw)) {
		name, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		env[name] = value
	}
	got, err := config.Parse(written, func(name string) (string, bool) { v, ok := env[name]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Targets) != 2 {
		t.Fatalf("targets %+v", got.Targets)
	}
	one, two := got.Targets[0], got.Targets[1]
	if one.ID != "sw-1" || one.Driver != "snmp" || one.Endpoint != "192.0.2.1" || one.PollInterval.Seconds() != 2 || !one.Enabled || !reflect.DeepEqual(one.Settings, map[string]any{"version": "2c", "limit": 9007199254740993, "more": []any{map[string]any{"port": 161}}}) || one.ResolvedSecrets["community"] != `p'w "x" #$1 = ` {
		t.Errorf("first %+v", one)
	}
	if two.Name != "Other" || two.Enabled || two.ResolvedSecrets["community"] != "two" {
		t.Errorf("second %+v", two)
	}
	t.Setenv(passphraseEnv, "another passphrase")
	if err := restore("third.yaml", "third.env"); err == nil || !strings.Contains(err.Error(), passphraseEnv) {
		t.Errorf("a wrong passphrase: %v", err)
	}
}

// unset takes name out of the environment, and what the test sets there goes with the test.
func unset(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
}

// The Home Assistant add-on's credentials are in its options file, and in no other process's environment.
func TestBackupReadsTheAddOnsCredentials(t *testing.T) {
	const name = "NETPLANE_TEST_ADDON_COMMUNITY"
	unset(t, name)
	t.Setenv(passphraseEnv, "a long enough passphrase")
	dir := t.TempDir()
	cfg, options, output := filepath.Join(dir, "netplane.yaml"), filepath.Join(dir, "options.json"), filepath.Join(dir, "backup.age")
	for path, content := range map[string]string{
		cfg:     `targets: [{id: sw, driver: snmp, endpoint: 192.0.2.1, secrets: {community: "${` + name + `}"}}]`,
		options: `{"secrets":[{"name":"` + name + `","value":"one"},{"name":"` + passphraseEnv + `","value":"a device's credential"}]}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := runBackup([]string{"--config", cfg, "--output", output}); err == nil {
		t.Fatal("backed up without the credential")
	}
	if err := runBackup([]string{"--config", cfg, "--output", output, "--ha-options", options}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = restored(raw, "a long enough passphrase"); err != nil {
		t.Errorf("an option replaced the passphrase: %v", err)
	}
}

// A credential written where the name of its variable belongs is not printed.
func TestBackupPrintsNoCredential(t *testing.T) {
	t.Setenv(passphraseEnv, "a long enough passphrase")
	dir := t.TempDir()
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	was := os.Stderr
	os.Stderr = stderr
	defer func() { os.Stderr = was }()
	for name, enabled := range map[string]string{"on": "true", "off": "false"} {
		cfg := filepath.Join(dir, name)
		if err := os.WriteFile(cfg, []byte(`targets: [{id: sw-1, driver: snmp, endpoint: 192.0.2.1, enabled: `+enabled+`, secrets: {community: hunter2}}]`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runBackup([]string{"--config", cfg, "--output", cfg + ".age"}); err != nil {
			fmt.Fprintln(stderr, err)
		}
	}
	printed, err := os.ReadFile(stderr.Name())
	if err != nil || strings.Contains(string(printed), "hunter2") || strings.Count(string(printed), `"sw-1"`) != 2 || strings.Count(string(printed), "community") != 2 {
		t.Errorf("printed %v: %s", err, printed)
	}
}

func TestBackupOfTheLongestInterval(t *testing.T) {
	t.Setenv(passphraseEnv, "a long enough passphrase")
	dir := t.TempDir()
	cfg, output := filepath.Join(dir, "netplane.yaml"), filepath.Join(dir, "backup.age")
	if err := os.WriteFile(cfg, []byte(`targets: [{id: sw-1, driver: snmp, endpoint: 192.0.2.1, poll_interval: 9223372036854775807ns}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runBackup([]string{"--config", cfg, "--output", output}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	written, _, err := restored(raw, "a long enough passphrase")
	if err != nil {
		t.Fatal(err)
	}
	got, err := config.Parse(written, os.LookupEnv)
	if err != nil || got.Targets[0].PollInterval < math.MaxInt64-time.Second {
		t.Errorf("%v: %s", err, written)
	}
}

func TestBackupNamesTheSettingItCannotHold(t *testing.T) {
	dir := t.TempDir()
	for setting, value := range map[string]string{"note": "", "retry_factor": "1.5"} {
		cfg := filepath.Join(dir, setting)
		source := "targets:\n  - {id: sw-1, driver: snmp, endpoint: 192.0.2.1, settings: {version: 2c, " + setting + ": " + value + "}}\n"
		if err := os.WriteFile(cfg, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		err := runBackup([]string{"--config", cfg, "--output", cfg + ".age"})
		if err == nil || !strings.Contains(err.Error(), `device "sw-1"`) || !strings.Contains(err.Error(), `setting "`+setting+`"`) {
			t.Errorf("%s: %v", setting, err)
		}
	}
}

func TestBackupRefusesWhatCouldNotBeRestored(t *testing.T) {
	t.Setenv(passphraseEnv, "a long enough passphrase")
	t.Setenv("LINES", "one\ntwo")
	t.Setenv("LATIN1", "caf\xe9")
	dir := t.TempDir()
	for name, c := range map[string]struct{ target, want string }{
		"no address":   {`{id: sw-1, driver: snmp, enabled: false}`, "address"},
		"a line break": {`{id: sw-1, driver: snmp, endpoint: 192.0.2.1, secrets: {community: "${LINES}"}}`, "community"},
		"not UTF-8":    {`{id: sw-1, driver: snmp, endpoint: 192.0.2.1, secrets: {community: "${LATIN1}"}}`, "community"},
	} {
		cfg, output := filepath.Join(dir, "netplane.yaml"), filepath.Join(dir, "backup.age")
		if err := os.WriteFile(cfg, []byte("targets: ["+c.target+"]"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := runBackup([]string{"--config", cfg, "--output", output})
		if err == nil || !strings.Contains(err.Error(), `device "sw-1"`) || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "two") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(output); !os.IsNotExist(err) {
			t.Errorf("%s: a backup was written", name)
		}
	}
}

func TestRestoreRefusesALineBreak(t *testing.T) {
	_, _, err := configurationOf([]devices.Device{{ID: "sw", Secrets: map[string]secret.SecretValue{"key": "one\ntwo=three"}}})
	if err == nil || strings.Contains(err.Error(), "three") {
		t.Fatal(err)
	}
}
