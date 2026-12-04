// Package generation holds rendered network generations on disk and the
// privileged verbs that make one live. Boot and rollback read these files
// alone: no database, no engine.
package generation

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/redact"
	"github.com/andaru-project/andaru/internal/secret"
)

const (
	Activating = "activating"
	Awaiting   = "awaiting_confirmation"
	Confirmed  = "confirmed"
	RolledBack = "rolled_back"
	Failed     = "failed"
)

type FileEntry struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	SHA256 string `json:"sha256"`
}

// Manifest is written once by the engine and never changed.
type Manifest struct {
	// Baseline and Takeover are what older generations say of a takeover: read and ignored, and never written.
	Baseline              json.RawMessage `json:"baseline,omitempty"`
	ID                    int             `json:"id"`
	SavedVersion          string          `json:"savedVersion"`
	AuthorizationDigest   string          `json:"authorizationDigest"`
	IdentityRevision      int64           `json:"identityRevision"`
	CreatedAt             time.Time       `json:"createdAt"`
	Takeover              json.RawMessage `json:"takeover,omitempty"`
	ConfirmTimeoutSeconds int             `json:"confirmTimeoutSeconds"`
	Files                 []FileEntry     `json:"files"`
}

// State is the record realize keeps; the pointers decide.
type State struct {
	State string `json:"state"`
	// Previous is what was live when this generation was activated; nil is no generation.
	Previous *int       `json:"previous"`
	Deadline *time.Time `json:"deadline,omitempty"`
	Reason   *msg.Error `json:"reason,omitempty"`
}

// Why a generation is not running, as its Reason's key; the engine decides by these.
const (
	ReasonNeverStarted msg.Key = "generation.neverStarted"
	ReasonInterrupted  msg.Key = "generation.interrupted"
	ReasonReboot       msg.Key = "generation.reboot"
	// A rollback by its code, and by what it restored when not the generation's previous one.
	ReasonDeadline                  msg.Key = "generation.deadline"
	ReasonDeadlineLastKnownGood     msg.Key = "generation.deadlineLastKnownGood"
	ReasonDeadlineBaseline          msg.Key = "generation.deadlineBaseline"
	ReasonRequested                 msg.Key = "generation.requested"
	ReasonRequestedLastKnownGood    msg.Key = "generation.requestedLastKnownGood"
	ReasonRequestedBaseline         msg.Key = "generation.requestedBaseline"
	ReasonFactoryReset              msg.Key = "generation.factoryReset"
	ReasonFactoryResetLastKnownGood msg.Key = "generation.factoryResetLastKnownGood"
	ReasonFactoryResetBaseline      msg.Key = "generation.factoryResetBaseline"
)

// rollbackReasons are a rollback's reasons by its code, then by what it restored: the previous generation,
// last-known-good or the baseline.
var rollbackReasons = map[string]map[string]*msg.Error{
	"deadline":      {"": msg.New(ReasonDeadline), "last-known-good": msg.New(ReasonDeadlineLastKnownGood), "baseline": msg.New(ReasonDeadlineBaseline)},
	"requested":     {"": msg.New(ReasonRequested), "last-known-good": msg.New(ReasonRequestedLastKnownGood), "baseline": msg.New(ReasonRequestedBaseline)},
	"factory-reset": {"": msg.New(ReasonFactoryReset), "last-known-good": msg.New(ReasonFactoryResetLastKnownGood), "baseline": msg.New(ReasonFactoryResetBaseline)},
}

// ReasonIs says whether the reason's key is one of keys.
func (s State) ReasonIs(keys ...msg.Key) bool {
	return s.Reason != nil && slices.Contains(keys, s.Reason.Key)
}

// legacyReason is the keyed reason for one saved as plain English before reasons had keys, when it was a rollback's
// code ("requested (restored last-known-good)"), which the engine decides by; any other stays as written.
func legacyReason(r *msg.Error) *msg.Error {
	if r == nil || r.Key != msg.Detail {
		return r
	}
	text, _ := r.Params["detail"].(string)
	if text == "reboot" {
		return msg.New(ReasonReboot)
	}
	code, what, _ := strings.Cut(text, " (restored ")
	if reason, ok := rollbackReasons[code][strings.TrimSuffix(what, ")")]; ok {
		return reason
	}
	return r
}

// Pointers is the single commit point. A nil Live means no generation is in /run.
type Pointers struct {
	Confirmed     *int `json:"confirmed"`
	LastKnownGood *int `json:"lastKnownGood"`
	Pending       *int `json:"pending"`
	Live          *int `json:"live"`
	// Takeover is a key older trees carry, from when a confirmed takeover set it: read and ignored, and never written.
	Takeover json.RawMessage `json:"takeover,omitempty"`
}

type Generation struct {
	Manifest
	State
}

var (
	ownPath = regexp.MustCompile(`^/run/systemd/network/50-andaru-[^/]+\.(network|netdev|link)$`)
	// A WireGuard interface's private key, and each peer's pre-shared key, beside its .netdev; networkd reads them.
	wireguardKey = regexp.MustCompile(`^/run/systemd/network/50-andaru-wg(0|[1-9][0-9]?)(\.key|-wgp_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.psk)$`)
	// A PPPoE session is pppd's options and the unit that runs pppd on them, named after the session's interface.
	pppOptions = regexp.MustCompile(`^` + pppDir + `[A-Za-z0-9_.:-]+\.options$`)
	pppUnit    = regexp.MustCompile(`^` + pppUnitPrefix + `[A-Za-z0-9_.:-]+\.service$`)
	// Add-on Quadlets, non-secret env files, and per-secret files (generation-flat unique basenames).
	addonContainer = regexp.MustCompile(`^` + addonQuadletPrefix + `([a-z][a-z0-9-]{0,31})\.container$`)
	// A rootless add-on's unit, which runs Podman as the add-on's user.
	addonService = regexp.MustCompile(`^` + addonServicePrefix + `([a-z][a-z0-9-]{0,31})\.service$`)
	// A rootless add-on's socket units: one for its ports on addresses, and one per interface, named after it.
	addonSocket = regexp.MustCompile(`^` + addonServicePrefix + `([a-z][a-z0-9-]{0,31})(@[A-Za-z0-9_][A-Za-z0-9_.-]{0,14})?\.socket$`)
	// The drop-in by which an interface's device starts the add-on that listens on it.
	addonDeviceDropIn = regexp.MustCompile(`^/run/systemd/system/sys-subsystem-net-devices-[A-Za-z0-9_.\\]{1,60}\.device\.d/andaru-addon-([a-z][a-z0-9-]{0,31})\.conf$`)
	addonEnv          = regexp.MustCompile(`^` + addonRuntimeDir + `([a-z][a-z0-9-]{0,31})/andaru-addon-([a-z][a-z0-9-]{0,31})\.env$`)
	addonSecret       = regexp.MustCompile(`^` + addonRuntimeDir + `([a-z][a-z0-9-]{0,31})/secrets/andaru-addon-([a-z][a-z0-9-]{0,31})-[A-Za-z][A-Za-z0-9_]{0,63}\.secret$`)
	// An add-on's certificate-reference files: PEM certificate, key or bundle under its certs directory, named after
	// the binding or, for a certificate a settings list names, cert-<id>.
	addonCert = regexp.MustCompile(`^` + addonRuntimeDir + `([a-z][a-z0-9-]{0,31})/certs/([A-Za-z][A-Za-z0-9_]{0,63}|cert-crt_[0-9a-f-]{36})\.(crt|key|pem)$`)
	// An add-on's settings files under its settings directory: its settings lists, as JSON, and what its render script
	// writes.
	addonSettings = regexp.MustCompile(`^` + addonRuntimeDir + `([a-z][a-z0-9-]{0,31})/settings/[A-Za-z0-9][A-Za-z0-9_.-]{0,68}$`)
	// An add-on's scripts and the context of its last render, which its event and reload handlers run on.
	addonBundle = regexp.MustCompile(`^` + addonscript.BundleDir + `([a-z][a-z0-9-]{0,31})\.json$`)
	idName      = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
)

// Dir is where generations live under the engine's state directory.
func Dir(stateDir string) string { return filepath.Join(stateDir, "generations") }

func isAddonEnv(path string) bool {
	m := addonEnv.FindStringSubmatch(path)
	return len(m) == 3 && m[1] == m[2]
}

func isAddonSecret(path string) bool {
	m := addonSecret.FindStringSubmatch(path)
	return len(m) == 3 && m[1] == m[2]
}

func allowed(path string) bool {
	return ownPath.MatchString(path) || wireguardKey.MatchString(path) || pppOptions.MatchString(path) || pppUnit.MatchString(path) ||
		addonContainer.MatchString(path) || addonService.MatchString(path) || addonSocket.MatchString(path) || addonDeviceDropIn.MatchString(path) || isAddonEnv(path) || isAddonSecret(path) || addonCert.MatchString(path) || addonSettings.MatchString(path) || addonBundle.MatchString(path) || isIPsecFile(path) || openvpnFile.MatchString(path) || openvpnUnit.MatchString(path) ||
		path == catchAllPath || path == filterEntry || path == keaFile || path == kea6File || path == kea6Template || path == unboundFile || path == resolvedFile || path == upnpConf ||
		path == journaldDropIn || path == metricsConf || path == metricsCert || path == metricsKey || path == nodeExporterEnv || path == syslogConf || path == syslogCA || path == webConf || path == engineWebConf
}

// modeFor is the one mode a generation file may have: secrets are 0400; pppd options, Quadlets and add-on env files are
// 0600; WireGuard keys 0640, for the systemd-network group; swanctl.conf, which holds pre-shared keys, 0600 and the
// IPsec certificates' keys 0400, as are OpenVPN's keys and passwords.
func modeFor(path string) string {
	switch {
	case wireguardKey.MatchString(path):
		return "0640"
	case isAddonSecret(path), addonCert.MatchString(path), addonSettings.MatchString(path), ipsecKey(path), openvpnSecret(path), path == metricsKey:
		return "0400"
	case pppOptions.MatchString(path), addonContainer.MatchString(path), isAddonEnv(path), addonBundle.MatchString(path), path == ipsecConf, path == metricsConf:
		return "0600"
	default:
		return "0644"
	}
}

// placedSecrets are the secrets a generation file holds: a PEM file's private keys (a bundle's too, not its
// certificates), the whole of another key, pre-shared key or add-on secret, the password of OpenVPN's auth.txt and
// of pppd's options, and swanctl.conf's secrets.
func placedSecrets(path string, data []byte) []string {
	text := string(data)
	if keys := privateKeys(text); keys != nil && (addonCert.MatchString(path) || ipsecKey(path) || path == metricsKey || openvpnSecret(path)) {
		return keys
	}
	switch {
	case wireguardKey.MatchString(path) || isAddonSecret(path) || ipsecKey(path) || path == metricsKey ||
		(addonCert.MatchString(path) || openvpnFile.MatchString(path)) && strings.HasSuffix(path, ".key"):
		return []string{text}
	case openvpnSecret(path): // auth.txt: the user name, then the password
		_, password, _ := strings.Cut(text, "\n")
		return []string{password}
	}
	var out []string
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, `password "`); ok && pppOptions.MatchString(path) {
			out = append(out, strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(strings.TrimSuffix(v, `"`)))
		} else if v, ok := strings.CutPrefix(line, "secret = 0s"); ok && path == ipsecConf {
			if b, err := base64.StdEncoding.DecodeString(v); err == nil {
				out = append(out, string(b))
			}
		}
	}
	return out
}

// privateKeys are the bodies of the PEM private keys in text, as their lines appear in it, without the armour and
// the certificates beside them, which a log may quote and are no secret.
func privateKeys(text string) []string {
	var keys []string
	for rest := []byte(text); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return keys
		}
		if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			body := base64.StdEncoding.EncodeToString(b.Bytes)
			var lines []string
			for len(body) > 64 {
				lines, body = append(lines, body[:64]), body[64:]
			}
			keys = append(keys, strings.Join(append(lines, body), "\n"))
		}
	}
}

// learn adds secrets a helper read (keys, passwords, tokens it places) to those its logs are scrubbed of
// (redact.Add): a tool it runs on one may print it in an error.
func learn(values ...string) {
	learnt := make([]secret.SecretValue, len(values))
	for i, v := range values {
		learnt[i] = secret.SecretValue(v)
	}
	redact.Add(learnt...)
}

// storedName is where a generation keeps one file: keyed by its whole path, so two files that share a basename in
// different directories never overwrite each other.
func storedName(path string) string {
	return sum([]byte(path))[:16] + "-" + filepath.Base(path)
}

func is(p *int, id int) bool { return p != nil && *p == id }

func sum(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

func normalizeAuthorization(m *Manifest) error {
	if m.AuthorizationDigest == "" {
		var err error
		m.AuthorizationDigest, err = authz.Digest(nil)
		if err != nil {
			return err
		}
	}
	raw, err := hex.DecodeString(m.AuthorizationDigest)
	if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != m.AuthorizationDigest || m.IdentityRevision < 0 {
		return errors.New("invalid generation authorization metadata")
	}
	return nil
}

// writeAtomic leaves either the old file or the whole new one, also across a power loss.
func writeAtomic(path string, data []byte, mode fs.FileMode) error {
	return writeAtomicOwned(path, data, mode, nil)
}

// writeAtomicOwned is writeAtomic with an optional ownership step applied to the temporary file before rename.
func writeAtomicOwned(path string, data []byte, mode fs.FileMode, chown func(string) error) (err error) {
	dir := filepath.Dir(path)
	// The dot prefix keeps networkd from parsing a half-written file.
	tmp, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Chmod(mode); err != nil {
		return err
	}
	if chown != nil {
		if err = chown(tmp.Name()); err != nil {
			return err
		}
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func writeJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeAtomic(path, append(data, '\n'), 0o600)
}

// readJSON reports whether the file exists; unparsable content is an error, never a guess.
func readJSON(path string, v any) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return true, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

func ids(dir string) ([]int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var out []int
	for _, e := range entries {
		if e.IsDir() && idName.MatchString(e.Name()) {
			n, _ := strconv.Atoi(e.Name())
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}

// Create allocates the next number and stores the files and manifest. It writes no state and no pointer.
func Create(dir string, m Manifest, contents map[string][]byte) (int, error) {
	if err := normalizeAuthorization(&m); err != nil {
		return 0, err
	}
	for i, f := range m.Files {
		data, ok := contents[f.Path]
		if !ok || !allowed(f.Path) || f.Mode != modeFor(f.Path) {
			return 0, fmt.Errorf("generation file %q (mode %q) is not one Andaru may write", f.Path, f.Mode)
		}
		m.Files[i].SHA256 = sum(data)
	}
	if m.Files == nil {
		m.Files = []FileEntry{}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	for {
		existing, err := ids(dir)
		if err != nil {
			return 0, err
		}
		m.ID = 1
		if len(existing) > 0 {
			m.ID = existing[len(existing)-1] + 1
		}
		own := filepath.Join(dir, strconv.Itoa(m.ID))
		// Mkdir is the claim: whoever creates the directory owns the number.
		if err := os.Mkdir(own, 0o700); errors.Is(err, fs.ErrExist) {
			continue
		} else if err != nil {
			return 0, err
		}
		if err := fill(own, m, contents); err != nil {
			_ = os.RemoveAll(own)
			return 0, err
		}
		return m.ID, syncDir(dir)
	}
}

func fill(own string, m Manifest, contents map[string][]byte) error {
	if err := os.Mkdir(filepath.Join(own, "files"), 0o700); err != nil {
		return err
	}
	for _, f := range m.Files {
		if err := writeAtomic(filepath.Join(own, "files", storedName(f.Path)), contents[f.Path], 0o600); err != nil {
			return err
		}
	}
	return writeJSON(filepath.Join(own, "manifest.json"), m)
}

func readPointers(dir string) (Pointers, error) {
	var p Pointers
	_, err := readJSON(filepath.Join(dir, "pointers.json"), &p)
	return p, err
}

// ReadPointers returns the generation commit point without loading generation history.
func ReadPointers(dir string) (Pointers, error) { return readPointers(dir) }

func read(dir string, id int, p Pointers) (Generation, error) {
	var g Generation
	own := filepath.Join(dir, strconv.Itoa(id))
	found, err := readJSON(filepath.Join(own, "manifest.json"), &g.Manifest)
	if err != nil {
		return g, err
	}
	if !found || g.ID != id {
		return g, fmt.Errorf("generation %d: %w", id, fs.ErrNotExist)
	}
	if err := normalizeAuthorization(&g.Manifest); err != nil {
		return g, fmt.Errorf("generation %d: %w", id, err)
	}
	found, err = readJSON(filepath.Join(own, "state.json"), &g.State)
	if err != nil {
		return g, err
	}
	g.Reason = legacyReason(g.Reason)
	switch {
	case !found:
		g.State = State{State: Failed, Reason: msg.New(ReasonNeverStarted)}
	case is(p.Confirmed, id):
		// A kill between confirm's two writes leaves the record behind the pointer.
		g.State.State = Confirmed
	case (g.State.State == Activating || g.State.State == Awaiting) && !is(p.Pending, id):
		g.State.State, g.Reason = RolledBack, msg.New(ReasonInterrupted)
	}
	return g, nil
}

// Read returns one generation as the pointers say it stands; fs.ErrNotExist when there is none.
func Read(dir string, id int) (Generation, error) {
	p, err := readPointers(dir)
	if err != nil {
		return Generation{}, err
	}
	return read(dir, id, p)
}

// List returns the pointers and every complete generation, newest first.
func List(dir string) (Pointers, []Generation, error) {
	p, err := readPointers(dir)
	if err != nil {
		return p, nil, err
	}
	all, err := ids(dir)
	if err != nil {
		return p, nil, err
	}
	items := []Generation{}
	for _, id := range slices.Backward(all) {
		g, err := read(dir, id, p)
		if errors.Is(err, fs.ErrNotExist) {
			continue // claimed but never filled
		}
		if err != nil {
			return p, nil, err
		}
		items = append(items, g)
	}
	return p, items, nil
}

// content returns one stored file after checking it against the manifest.
func (g Generation) content(dir string, f FileEntry) ([]byte, error) {
	if !allowed(f.Path) || f.Mode != modeFor(f.Path) {
		return nil, fmt.Errorf("generation %d names %q, which Andaru may not write", g.ID, f.Path)
	}
	data, err := os.ReadFile(g.stored(dir, f))
	if err != nil {
		return nil, err
	}
	if sum(data) != f.SHA256 {
		return nil, fmt.Errorf("generation %d: %s does not match its manifest", g.ID, f.Path)
	}
	return data, nil
}

// stored is where the generation keeps f: under its path-keyed name, or under its basename in a generation created
// before path-keyed storage.
func (g Generation) stored(dir string, f FileEntry) string {
	files := filepath.Join(dir, strconv.Itoa(g.ID), "files")
	keyed := filepath.Join(files, storedName(f.Path))
	if _, err := os.Lstat(keyed); errors.Is(err, fs.ErrNotExist) {
		return filepath.Join(files, filepath.Base(f.Path))
	}
	return keyed
}

func (g Generation) verify(dir string) error {
	for _, f := range g.Files {
		if _, err := g.content(dir, f); err != nil {
			return err
		}
	}
	return nil
}

// Contents returns a generation's files by destination path, each checked against the manifest.
func Contents(dir string, g Generation) (map[string][]byte, error) {
	out := make(map[string][]byte, len(g.Files))
	for _, f := range g.Files {
		data, err := g.content(dir, f)
		if err != nil {
			return nil, err
		}
		out[f.Path] = data
	}
	return out, nil
}
