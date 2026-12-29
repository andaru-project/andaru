package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/securefs"
)

const (
	maxAddonBusTokensBytes = 1 << 20
	maxCertSyncBytes       = generation.MaxCertSyncBytes
	maxAddonEventBytes     = 1 << 20 // a bus event is at most 512 KiB
	maxAddonLogBytes       = 256 << 10
)

// readStagedJSON strictly reads a root-owned 0600 JSON document the engine staged, without following symlinks, into v.
// When removeAfterValidate is true, the file is unlinked only AFTER all path, ancestor, symlink, ownership, and 0600
// regular-file checks succeed, so an unvalidated target is never removed.
func readStagedJSON(path, what string, maxBytes int, v any, removeAfterValidate bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New(what + " path must be canonical and absolute")
	}
	if err := securefs.CheckAncestors(filepath.Dir(path)); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", what, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", what, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !securefs.RootOwned(info) {
		return errors.New(what + " must be a root-owned 0600 regular file")
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if removeAfterValidate {
		if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) && readErr == nil {
			readErr = fmt.Errorf("remove %s: %w", what, rmErr)
		}
	}
	if readErr != nil {
		return fmt.Errorf("read %s: %w", what, readErr)
	}
	if len(raw) > maxBytes {
		return fmt.Errorf("%s exceeds maximum size (%d bytes)", what, maxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("decode %s: %w", what, err)
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("unexpected trailing data in " + what)
	}
	return nil
}

// readCertSyncFile reads the engine's staged cert-sync payload and removes it once validated: it holds private keys.
func readCertSyncFile(path string) (generation.CertSync, error) {
	base := filepath.Base(path)
	if !strings.HasPrefix(base, "cert-sync-") || !strings.HasSuffix(base, ".json") {
		return generation.CertSync{}, errors.New("cert-sync file name must match cert-sync-*.json")
	}
	var payload generation.CertSync
	if err := readStagedJSON(path, "cert-sync file", maxCertSyncBytes, &payload, true); err != nil {
		return generation.CertSync{}, err
	}
	return payload, payload.Validate()
}

// readAddonEventFile reads the engine's staged add-on event and removes it.
func readAddonEventFile(path string) (generation.AddonEvent, error) {
	base := filepath.Base(path)
	if !strings.HasPrefix(base, "addon-event-") || !strings.HasSuffix(base, ".json") {
		return generation.AddonEvent{}, errors.New("addon-event file name must match addon-event-*.json")
	}
	var ev generation.AddonEvent
	err := readStagedJSON(path, "addon-event file", maxAddonEventBytes, &ev, true)
	return ev, err
}

// readAddonBusTokensFile strictly reads a root-owned 0600 JSON map of slug -> bus token without following symlinks.
func readAddonBusTokensFile(path string) (map[string]string, error) {
	var tokens map[string]string
	if err := readStagedJSON(path, "bus tokens file", maxAddonBusTokensBytes, &tokens, false); err != nil {
		return nil, err
	}
	if tokens == nil {
		return nil, errors.New("bus tokens file must be a JSON object")
	}
	for slug, tok := range tokens {
		if !addon.ValidSlug(slug) {
			return nil, fmt.Errorf("invalid add-on slug %q in bus tokens file", slug)
		}
		if tok == "" || len(tok) > 256 || strings.ContainsAny(tok, "\x00\r\n") {
			return nil, fmt.Errorf("invalid bus token for add-on %q", slug)
		}
	}
	return tokens, nil
}

// addonStageVerb stages the image of slug's manifest digest, or unstages an image digest.
func addonStageVerb(ctx context.Context, verb, stateDir string, args []string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "realize requires root")
		return 1
	}
	stager := addon.Stager{
		StateDir: stateDir,
		WithUnstageLock: func(ctx context.Context, fn func(map[string]bool) error) error {
			return generation.WithAddonImageLock(ctx, stateDir, fn)
		},
	}
	var err error
	switch verb {
	case "addon-stage":
		_, err = stager.Stage(ctx, args[0], args[1])
	case "addon-unstage":
		err = stager.UnstageDigest(ctx, args[0], args[1], args[2])
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		if errors.Is(err, addon.ErrImageReferenced) {
			return addon.ExitImageReferenced
		}
		return 1
	}
	return 0
}

// addonLogVerb reads a manifest-declared file log with privileged DAC capabilities (needed when
// container storage directories are owned by a non-root container UID while andaru-engine runs without
// CAP_DAC_READ_SEARCH) and writes the bounded JSON result into a pre-created root-owned 0600 file inside stateDir.
func addonLogVerb(stateDir, slug, logName string, lines int, outPath, digest string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "realize requires root")
		return 1
	}
	load := func() (*addon.Manifest, error) { return addon.ResolveManifest(stateDir, slug, digest) }
	if err := writeAddonLogOutput(load, "", stateDir, slug, logName, lines, outPath); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// writeAddonLogOutput reads the log of the manifest load returns: slug's, the one the engine checked
// (addon.ResolveManifest).
func writeAddonLogOutput(load func() (*addon.Manifest, error), root, stateDir, slug, logName string, lines int, outPath string) error {
	if !filepath.IsAbs(outPath) || filepath.Clean(outPath) != outPath || filepath.Dir(outPath) != stateDir {
		return errors.New("log output path must be directly inside state-dir")
	}
	if err := securefs.CheckAncestors(stateDir); err != nil {
		return err
	}
	m, err := load()
	if err != nil {
		return fmt.Errorf("load add-on manifest: %w", err)
	}
	idx := slices.IndexFunc(m.Logs, func(l addon.LogSpec) bool { return l.Name == logName && l.Source.Type == addon.LogSourceFile })
	if idx < 0 {
		return fmt.Errorf("unknown file log %q for add-on %q", logName, slug)
	}
	spec := m.Logs[idx]

	// Open and validate the output file before writing so we never follow a symlink or clobber another file.
	out, err := os.OpenFile(outPath, os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open log output file: %w", err)
	}
	defer out.Close()
	info, err := out.Stat()
	if err != nil {
		return fmt.Errorf("stat log output file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !securefs.RootOwned(info) {
		return errors.New("log output file must be a root-owned 0600 regular file")
	}

	entries, truncated, err := addon.ReadBoundedLogFile(root, slug, spec.Source.Storage, spec.Source.Path, lines, maxAddonLogBytes)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		Lines     []string `json:"lines"`
		Truncated bool     `json:"truncated"`
	}{Lines: entries, Truncated: truncated})
	if err != nil {
		return err
	}
	if _, err := out.Write(payload); err != nil {
		return err
	}
	return out.Sync()
}

var addonCatalogFetchFilename = regexp.MustCompile(`^addon-catalog-fetch-[A-Za-z0-9._-]+\.json$`)

// addonCatalogFetchVerb downloads the published add-on catalog into the engine's cache unless it is serial current
// or older than floor (addon.DownloadCatalog), and writes the result into outPath, a file the engine created inside
// stateDir. The engine, which has no network, verifies the download and makes it current; this verb never changes the
// catalog in use.
func addonCatalogFetchVerb(ctx context.Context, stateDir string, floor, current int64, outPath string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "realize requires root")
		return 1
	}
	var result addon.CatalogFetchResult
	err := writeStatusFile(stateDir, outPath, addonCatalogFetchFilename, func() (any, error) {
		pub, err := addon.ReadCatalogPublicKey()
		if err == nil {
			result.Serial, err = addon.DownloadCatalog(ctx, &http.Client{}, addon.CatalogURL, pub, addon.CatalogCacheDir(stateDir), floor, current)
		}
		if err != nil {
			result.Error = addon.CatalogFetchError(err)
		}
		return result, nil
	})
	if err == nil && result.Error != nil {
		err = result.Error
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
