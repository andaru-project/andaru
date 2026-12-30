// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/andaru-project/andaru/internal/backup"
	"github.com/andaru-project/andaru/internal/jsonprofile"
	"github.com/andaru-project/andaru/internal/netplane/config"
	"github.com/andaru-project/andaru/internal/netplane/devices"
	"github.com/andaru-project/andaru/internal/secret"
)

// passphraseEnv names the variable a backup's passphrase is read from, as every secret of Netplane is.
const passphraseEnv = "NETPLANE_BACKUP_PASSPHRASE"

// runBackup writes the devices of a configuration file, with their credentials, as an Andaru backup that holds only
// Netplane's part.
func runBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to the netplane YAML configuration file to back up")
	output := fs.String("output", "", "Backup file to create; it must not exist")
	haOptions := fs.String("ha-options", "", "Options file of the Home Assistant add-on, for the credentials kept there (optional)")
	if err := parseAll(fs, args, "ha-options"); err != nil {
		return err
	}
	passphrase := os.Getenv(passphraseEnv) // before the options, which may set a variable of any name
	if *haOptions != "" {
		if _, err := config.ApplyHAOptions(*haOptions); err != nil {
			return err
		}
	}
	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}
	list := make([]devices.Device, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		if key, unfit := jsonprofile.Unfit(t.Settings); unfit {
			return fmt.Errorf("device %q: a backup cannot hold its setting %q, which has an empty value, or a number that is not whole or is too long", t.ID, key)
		}
		for key := range t.SecretRefs {
			if t.ResolvedSecrets[key] == "" { // a device that is on fails to load without it
				// Not the variable's name: a credential may be written in its place.
				fmt.Fprintf(os.Stderr, "device %q goes without its %s: the environment variable it names is not set\n", t.ID, key)
			}
		}
		secrets := make(map[string]secret.SecretValue, len(t.ResolvedSecrets))
		for key, v := range t.ResolvedSecrets {
			if !utf8.ValidString(v) {
				return fmt.Errorf("device %q: a backup cannot hold its %s, which is not UTF-8 text", t.ID, key)
			}
			secrets[key] = secret.SecretValue(v)
		}
		list = append(list, devices.Device{ID: t.ID, Name: t.Name, Driver: t.Driver, Endpoint: t.Endpoint, Enabled: t.Enabled,
			// Rounded up, within what a time.Duration holds.
			PollInterval: int64(min((t.PollInterval-1)/time.Second+1, math.MaxInt64/time.Second)), Settings: t.Settings, Secrets: secrets})
	}
	document, err := devices.Encode(list)
	if err != nil {
		return err
	}
	if backup.ValidateNewPassphrase(passphrase) != nil {
		return fmt.Errorf("set %s to a passphrase of at least %d characters: the backup is encrypted with it", passphraseEnv, backup.MinPassphraseChars)
	}
	raw, err := backup.Encode(context.Background(), backup.Source{AndaruVersion: Version, SavedVersion: "0", CapturedAt: time.Now()}, backup.Documents{Netplane: document}, passphrase)
	if err != nil {
		return fmt.Errorf("make the backup: %w", err)
	}
	if _, _, err = restored(raw, passphrase); err != nil {
		return fmt.Errorf("no backup is written, as it could not be restored: %w", err)
	}
	return createFile(*output, raw)
}

// runRestore writes the devices of a backup, of Netplane or of Andaru, as a new configuration file, and their
// credentials as a file of environment variables, which docker and podman read with --env-file.
func runRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	input := fs.String("input", "", "Backup file to read")
	cfgPath := fs.String("config", "", "Configuration file to create; it must not exist")
	envPath := fs.String("env-file", "", "File of environment variables to create for the credentials; it must not exist")
	if err := parseAll(fs, args); err != nil {
		return err
	}
	file, err := os.Open(*input)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(file, backup.MaxArchiveSize+1))
	_ = file.Close()
	if err != nil {
		return err
	}
	cfg, env, err := restored(raw, os.Getenv(passphraseEnv))
	if err != nil {
		return err
	}
	if err = createFile(*envPath, env); err != nil {
		return err
	}
	if err = createFile(*cfgPath, cfg); err != nil {
		return errors.Join(err, os.Remove(*envPath))
	}
	return nil
}

// restored is the configuration file and the environment file of the backup raw.
func restored(raw []byte, passphrase string) (cfg, env []byte, err error) {
	archive, err := backup.Decode(context.Background(), raw, passphrase)
	if err != nil {
		var refused *backup.Error
		if errors.As(err, &refused) && (refused.Code == "PASSPHRASE_INVALID" || refused.Code == "DECRYPTION_FAILED") {
			return nil, nil, fmt.Errorf("%s does not open this backup", passphraseEnv)
		}
		return nil, nil, fmt.Errorf("read the backup: %w", err)
	}
	if archive.Documents.Netplane == nil {
		return nil, nil, errors.New("this backup holds no Netplane devices")
	}
	list, err := devices.Decode(archive.Documents.Netplane)
	if err != nil {
		return nil, nil, err
	}
	return configurationOf(list)
}

var notInVariable = regexp.MustCompile(`[^A-Z0-9]+`)

// configurationOf is a configuration file of list, and the environment file its credentials are in.
func configurationOf(list []devices.Device) (cfg, env []byte, err error) {
	var file struct {
		Targets []config.TargetYAML `yaml:"targets"`
	}
	var variables strings.Builder
	used := map[string]bool{config.TokenEnv: true, passphraseEnv: true}
	for _, d := range list {
		target := config.TargetYAML{ID: d.ID, Name: d.Name, Driver: d.Driver, Endpoint: d.Endpoint, Enabled: &d.Enabled,
			PollInterval: (time.Duration(d.PollInterval) * time.Second).String(), Secrets: map[string]string{}}
		if len(d.Settings) > 0 {
			target.Settings = yamlNumbers(d.Settings).(map[string]any)
		}
		keys := make([]string, 0, len(d.Secrets))
		for key := range d.Secrets {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			value := string(d.Secrets[key])
			if strings.ContainsAny(value, "\r\n\x00") {
				return nil, nil, fmt.Errorf("the %s of device %q has a line break, which a file of environment variables cannot hold", key, d.ID)
			}
			base := "NETPLANE_" + notInVariable.ReplaceAllString(strings.ToUpper(d.ID+"_"+key), "_")
			name := base
			for i := 2; used[name]; i++ {
				name = fmt.Sprintf("%s_%d", base, i)
			}
			used[name] = true
			target.Secrets[key] = "${" + name + "}"
			variables.WriteString(name + "=" + value + "\n")
		}
		file.Targets = append(file.Targets, target)
	}
	cfg, err = yaml.Marshal(file)
	return cfg, []byte(variables.String()), err
}

// yamlNumbers is v with its numbers as YAML writes them, digit for digit; a json.Number alone would become a string.
func yamlNumbers(v any) any {
	switch v := v.(type) {
	case json.Number:
		return &yaml.Node{Kind: yaml.ScalarNode, Value: string(v)}
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = yamlNumbers(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = yamlNumbers(item)
		}
		return out
	}
	return v
}

// parseAll parses args, and refuses to go on without every flag of fs that is not optional.
func parseAll(fs *flag.FlagSet, args []string, optional ...string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	var missing []string
	fs.VisitAll(func(f *flag.Flag) {
		if f.Value.String() == "" && !slices.Contains(optional, f.Name) {
			missing = append(missing, "--"+f.Name)
		}
	})
	if len(missing) > 0 || fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("needs %s and nothing else", strings.Join(missing, ", "))
	}
	return nil
}

// createFile writes a new file only its owner can read, and leaves none behind when it fails.
func createFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}
