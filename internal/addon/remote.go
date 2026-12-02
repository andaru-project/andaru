package addon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the remote catalog's download.
const (
	catalogFetchFailed      msg.Key = "addon.catalog.fetchFailed"
	catalogFileMismatch     msg.Key = "addon.catalog.fileMismatch"
	catalogFileStatus       msg.Key = "addon.catalog.fileStatus"
	catalogSerialOlder      msg.Key = "addon.catalog.serialOlder"
	catalogSignatureInvalid msg.Key = "addon.catalog.signatureInvalid"
	catalogURLInvalid       msg.Key = "addon.catalog.urlInvalid"
)

// The signed remote catalog: catalog.json lists every file with its size and SHA-256, and catalog.json.sig is a
// raw Ed25519 signature over catalog.json's exact bytes, made with the key whose public half the image ships.
const (
	CatalogURL           = "https://addons.andaru.io/"
	CatalogPublicKeyPath = "/usr/share/andaru/addon-catalog.pub"
	CatalogIndexFile     = "catalog.json"
	CatalogSignatureFile = CatalogIndexFile + ".sig"
	CatalogFormatVersion = 1
	MaxCatalogIndexBytes = 1 << 20
	MaxCatalogBytes      = 16 << 20

	catalogCurrent      = "current"
	catalogHighWater    = "high-water"
	catalogTempPrefix   = ".tmp-"
	catalogFetchTimeout = 30 * time.Second
	catalogMaxRedirects = 5
)

// CatalogIndex is catalog.json.
type CatalogIndex struct {
	FormatVersion int           `json:"formatVersion"`
	Serial        int64         `json:"serial"`
	Files         []CatalogFile `json:"files"`
}

// CatalogFile is one file of the catalog, at <base>/<Path> remotely and <serial dir>/<Path> in the cache.
type CatalogFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// CatalogFetchResult is what the fetch verb reports: the serial it downloaded (0 when the held one is current),
// or why it failed.
type CatalogFetchResult struct {
	Serial int64      `json:"serial"`
	Error  *msg.Error `json:"error,omitempty"`
}

// CatalogFetchError is err as the fetch verb reports it: its own message, else its text as the detail of a failed
// download.
func CatalogFetchError(err error) *msg.Error {
	if m, ok := err.(*msg.Error); ok {
		return m
	}
	return msg.Wrap(catalogFetchFailed, err)
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// matches reports whether body is the file f lists.
func (f CatalogFile) matches(body []byte) bool {
	return int64(len(body)) == f.Size && sha256Hex(body) == f.SHA256
}

// CatalogCacheDir is where the engine keeps the downloaded catalogs: one directory per serial and a current symlink.
func CatalogCacheDir(stateDir string) string { return filepath.Join(stateDir, "addon-catalog") }

// CatalogSource holds the catalog in use. An operation takes one Current snapshot and uses only that, so it never
// mixes two catalogs when a refresh swaps one in.
type CatalogSource struct{ p atomic.Pointer[Catalog] }

func NewCatalogSource(c *Catalog) *CatalogSource {
	s := &CatalogSource{}
	s.p.Store(c)
	return s
}

// Current returns the catalog in use; a nil source has none.
func (s *CatalogSource) Current() *Catalog {
	if s == nil {
		return nil
	}
	return s.p.Load()
}

func (s *CatalogSource) Store(c *Catalog) { s.p.Store(c) }

// catalogFileLimit checks that p is <slug>/manifest.json, <slug>/icon.svg, <slug>/CHANGELOG.md,
// <slug>/i18n/<locale>.json, <slug>/scripts/<name>.star or <slug>/data/<name>, and returns the size limit LoadCatalog applies to it.
func catalogFileLimit(p string) (int64, error) {
	parts := strings.Split(p, "/")
	if ValidSlug(parts[0]) {
		switch {
		case len(parts) == 2 && parts[1] == "manifest.json":
			return MaxManifestBytes, nil
		case len(parts) == 2 && parts[1] == IconFile:
			return MaxIconBytes, nil
		case len(parts) == 2 && parts[1] == ChangelogFile:
			return MaxChangelogBytes, nil
		case len(parts) == 3 && parts[1] == i18nDir:
			if locale, ok := strings.CutSuffix(parts[2], ".json"); ok && localePattern.MatchString(locale) {
				return MaxLocaleBytes, nil
			}
		case len(parts) == 3 && parts[1] == scriptsDir && ScriptFileName.MatchString(parts[2]),
			len(parts) == 3 && parts[1] == dataDir && DataFileName.MatchString(parts[2]):
			return MaxScriptBytes, nil
		}
	}
	return 0, fmt.Errorf("catalog path %q is not <slug>/manifest.json, <slug>/%s, <slug>/%s, <slug>/%s/<locale>.json, <slug>/%s/<name>.star or <slug>/%s/<name>", p, IconFile, ChangelogFile, i18nDir, scriptsDir, dataDir)
}

func parseCatalogIndex(raw []byte) (*CatalogIndex, error) {
	if err := checkStrictJSON(raw); err != nil {
		return nil, fmt.Errorf("%s: %w", CatalogIndexFile, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var idx CatalogIndex
	if err := dec.Decode(&idx); err != nil {
		return nil, fmt.Errorf("%s: %w", CatalogIndexFile, err)
	}
	if idx.FormatVersion != CatalogFormatVersion {
		return nil, fmt.Errorf("%s: unsupported formatVersion %d", CatalogIndexFile, idx.FormatVersion)
	}
	if idx.Serial <= 0 {
		return nil, fmt.Errorf("%s: serial must be positive", CatalogIndexFile)
	}
	var total int64
	for i, f := range idx.Files {
		limit, err := catalogFileLimit(f.Path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", CatalogIndexFile, err)
		}
		// Strictly ascending paths: sorted as published, and no path twice.
		if i > 0 && f.Path <= idx.Files[i-1].Path {
			return nil, fmt.Errorf("%s: files are not sorted by path or repeat %q", CatalogIndexFile, f.Path)
		}
		if f.Size < 0 || f.Size > limit {
			return nil, fmt.Errorf("%s: %s: size %d out of bounds (limit %d)", CatalogIndexFile, f.Path, f.Size, limit)
		}
		if !sha256Pattern.MatchString(f.SHA256) {
			return nil, fmt.Errorf("%s: %s: sha256 must be 64 lowercase hex digits", CatalogIndexFile, f.Path)
		}
		if total += f.Size; total > MaxCatalogBytes {
			return nil, fmt.Errorf("%s: files exceed %d bytes in total", CatalogIndexFile, MaxCatalogBytes)
		}
	}
	return &idx, nil
}

// VerifyCatalogIndex checks sig over raw with pub before it parses and validates raw.
func VerifyCatalogIndex(pub ed25519.PublicKey, raw, sig []byte) (*CatalogIndex, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("no add-on catalog public key")
	}
	if len(raw) > MaxCatalogIndexBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", CatalogIndexFile, MaxCatalogIndexBytes)
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, raw, sig) {
		return nil, msg.New(catalogSignatureInvalid).With(map[string]any{"file": CatalogIndexFile})
	}
	return parseCatalogIndex(raw)
}

// ParseCatalogPublicKey reads a PEM SPKI Ed25519 public key.
func ParseCatalogPublicKey(raw []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("add-on catalog key: expected a PEM PUBLIC KEY block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("add-on catalog key: %w", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("add-on catalog key: not an Ed25519 key")
	}
	return pub, nil
}

// ReadCatalogPublicKey reads the key the image ships at CatalogPublicKeyPath.
func ReadCatalogPublicKey() (ed25519.PublicKey, error) {
	raw, err := readBoundedFile(CatalogPublicKeyPath, 4<<10)
	if err != nil {
		return nil, fmt.Errorf("read add-on catalog key: %w", err)
	}
	return ParseCatalogPublicKey(raw)
}

// BuildCatalogIndex writes catalog.json for every file of every add-on cat loaded from dir.
func BuildCatalogIndex(dir string, cat *Catalog, serial int64) ([]byte, error) {
	idx := CatalogIndex{FormatVersion: CatalogFormatVersion, Serial: serial, Files: []CatalogFile{}}
	for _, m := range cat.All() {
		err := fs.WalkDir(os.DirFS(dir), m.Slug, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
			if err != nil {
				return err
			}
			idx.Files = append(idx.Files, CatalogFile{Path: p, Size: int64(len(raw)), SHA256: sha256Hex(raw)})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(idx.Files, func(a, b CatalogFile) int { return strings.Compare(a.Path, b.Path) })
	raw, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	// The reader's checks, so a catalog the appliances would refuse is never published.
	if len(raw) > MaxCatalogIndexBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", CatalogIndexFile, MaxCatalogIndexBytes)
	}
	if _, err := parseCatalogIndex(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// DownloadCatalog fetches the catalog published at baseURL into <cacheRoot>/<serial>, verified and loaded, without
// making it current. It refuses a serial below floor, the highest ever made current, and returns 0 for current, the
// serial in use. They differ only when the cache in use was refused or lost: a catalog of serial floor is then
// downloaded again.
func DownloadCatalog(ctx context.Context, client *http.Client, baseURL string, pub ed25519.PublicKey, cacheRoot string, floor, current int64) (int64, error) {
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || !strings.HasSuffix(base.Path, "/") || base.RawQuery != "" {
		return 0, msg.New(catalogURLInvalid).With(map[string]any{"url": baseURL})
	}
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// via holds the requests made so far: the first redirect sees 1, so > allows catalogMaxRedirects of them.
		if len(via) > catalogMaxRedirects {
			return fmt.Errorf("more than %d redirects", catalogMaxRedirects)
		}
		if req.URL.Scheme != "https" || req.URL.Host != base.Host {
			return fmt.Errorf("redirect off https://%s refused", base.Host)
		}
		return nil
	}
	get := func(name string, maxBytes int64) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, catalogFetchTimeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String()+name, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, msg.New(catalogFileStatus).With(map[string]any{"file": name, "status": resp.StatusCode})
		}
		body, err := readBounded(resp.Body, maxBytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return body, nil
	}
	raw, err := get(CatalogIndexFile, MaxCatalogIndexBytes)
	if err != nil {
		return 0, err
	}
	sig, err := get(CatalogSignatureFile, ed25519.SignatureSize)
	if err != nil {
		return 0, err
	}
	idx, err := VerifyCatalogIndex(pub, raw, sig)
	if err != nil {
		return 0, err
	}
	switch {
	case idx.Serial < floor:
		return 0, msg.New(catalogSerialOlder).With(map[string]any{"serial": idx.Serial, "held": floor})
	case idx.Serial == current:
		return 0, nil
	}
	if err := os.MkdirAll(cacheRoot, 0o700); err != nil {
		return 0, err
	}
	tmp, err := os.MkdirTemp(cacheRoot, catalogTempPrefix)
	if err != nil {
		return 0, err
	}
	done := false
	defer func() {
		if !done {
			os.RemoveAll(tmp)
		}
	}()
	for _, f := range idx.Files {
		body, err := get(f.Path, f.Size)
		if err != nil {
			return 0, err
		}
		if !f.matches(body) {
			return 0, msg.New(catalogFileMismatch).With(map[string]any{"file": f.Path, "index": CatalogIndexFile})
		}
		if err := writeSynced(filepath.Join(tmp, filepath.FromSlash(f.Path)), body); err != nil {
			return 0, err
		}
	}
	if err := writeSynced(filepath.Join(tmp, CatalogIndexFile), raw); err != nil {
		return 0, err
	}
	if err := writeSynced(filepath.Join(tmp, CatalogSignatureFile), sig); err != nil {
		return 0, err
	}
	if _, err := LoadCatalog(tmp); err != nil {
		return 0, err
	}
	if err := syncDirs(tmp); err != nil {
		return 0, err
	}
	final := filepath.Join(cacheRoot, strconv.FormatInt(idx.Serial, 10))
	// A leftover of an earlier download that was never made current: newer than anything current or kept.
	if err := os.RemoveAll(final); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, final); err != nil {
		return 0, err
	}
	done = true
	return idx.Serial, syncDir(cacheRoot)
}

// ActivateCatalog verifies and loads <cacheRoot>/<serial>, points current at it, and removes every other download
// except the one current pointed at before.
func ActivateCatalog(cacheRoot string, pub ed25519.PublicKey, serial int64) (*Catalog, error) {
	name := strconv.FormatInt(serial, 10)
	cat, err := loadVerifiedCatalog(cacheRoot, name, pub)
	if err != nil {
		return nil, err
	}
	link := filepath.Join(cacheRoot, catalogCurrent)
	prev, _ := os.Readlink(link)
	tmpLink := filepath.Join(cacheRoot, catalogTempPrefix+catalogCurrent)
	if err := os.Remove(tmpLink); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := os.Symlink(name, tmpLink); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpLink, link); err != nil {
		return nil, err
	}
	if err := syncDir(cacheRoot); err != nil {
		return nil, err
	}
	if serial > CatalogHighWater(cacheRoot) {
		if err := replaceSynced(filepath.Join(cacheRoot, catalogHighWater), []byte(name+"\n")); err != nil {
			return nil, err
		}
	}
	// The previous catalog stays: an operation that took it before the swap may still read its changelogs.
	entries, _ := os.ReadDir(cacheRoot)
	for _, e := range entries {
		n := e.Name()
		if n == name || n == prev {
			continue
		}
		if _, err := strconv.ParseInt(n, 10, 64); err == nil || strings.HasPrefix(n, catalogTempPrefix) {
			_ = os.RemoveAll(filepath.Join(cacheRoot, n)) // best effort: the next activation retries
		}
	}
	return cat, nil
}

// CatalogHighWater is the highest serial made current here, 0 for none. It lies outside the verified directories, so
// a cache that is refused or lost at startup does not lower the floor a published catalog must reach.
func CatalogHighWater(cacheRoot string) int64 {
	raw, err := readBoundedFile(filepath.Join(cacheRoot, catalogHighWater), 32)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// LoadCachedCatalog loads the current catalog, verifying its signature and every file again, and returns it with
// its serial. A cache with no current catalog is an empty catalog of serial 0.
func LoadCachedCatalog(cacheRoot string, pub ed25519.PublicKey) (*Catalog, int64, error) {
	name, err := os.Readlink(filepath.Join(cacheRoot, catalogCurrent))
	if errors.Is(err, fs.ErrNotExist) {
		return EmptyCatalog(), 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	serial, err := strconv.ParseInt(name, 10, 64)
	if err != nil || serial <= 0 || strconv.FormatInt(serial, 10) != name {
		return nil, 0, fmt.Errorf("%s: current points at %q, not a serial", cacheRoot, name)
	}
	cat, err := loadVerifiedCatalog(cacheRoot, name, pub)
	return cat, serial, err
}

// LoadInstalledCatalog loads the current catalog of the engine whose state directory is stateDir.
func LoadInstalledCatalog(stateDir string) (*Catalog, error) {
	pub, err := ReadCatalogPublicKey()
	if err != nil {
		return nil, err
	}
	cat, _, err := LoadCachedCatalog(CatalogCacheDir(stateDir), pub)
	return cat, err
}

// loadVerifiedCatalog loads <cacheRoot>/<name> after checking that catalog.json is signed, is serial name, and
// lists exactly the files the directory holds, each with its size and hash.
func loadVerifiedCatalog(cacheRoot, name string, pub ed25519.PublicKey) (*Catalog, error) {
	dir := filepath.Join(cacheRoot, name)
	raw, err := readBoundedFile(filepath.Join(dir, CatalogIndexFile), MaxCatalogIndexBytes)
	if err != nil {
		return nil, err
	}
	sig, err := readBoundedFile(filepath.Join(dir, CatalogSignatureFile), ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	idx, err := VerifyCatalogIndex(pub, raw, sig)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	if strconv.FormatInt(idx.Serial, 10) != name {
		return nil, fmt.Errorf("%s: holds serial %d", dir, idx.Serial)
	}
	want := map[string]CatalogFile{}
	for _, f := range idx.Files {
		want[f.Path] = f
	}
	err = fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			return nil
		case p == CatalogIndexFile || p == CatalogSignatureFile:
			return nil
		case !d.Type().IsRegular():
			return fmt.Errorf("%s is not a regular file", p)
		}
		f, ok := want[p]
		if !ok {
			return fmt.Errorf("%s is not listed in %s", p, CatalogIndexFile)
		}
		delete(want, p)
		body, err := readBoundedFile(filepath.Join(dir, filepath.FromSlash(p)), f.Size)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if !f.matches(body) {
			return fmt.Errorf("%s does not match %s", p, CatalogIndexFile)
		}
		return nil
	})
	if err == nil && len(want) > 0 {
		err = fmt.Errorf("%d files listed in %s are missing", len(want), CatalogIndexFile)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	return LoadCatalog(dir)
}

func writeSynced(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// replaceSynced writes path in full, durably, or leaves it as it was.
func replaceSynced(path string, data []byte) error {
	tmp := filepath.Join(filepath.Dir(path), catalogTempPrefix+filepath.Base(path))
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := writeSynced(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// syncDirs syncs every directory under root, so the entries of the files written there survive a crash.
func syncDirs(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		return syncDir(p)
	})
}
