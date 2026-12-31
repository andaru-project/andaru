// Package backup reads and writes bounded logical backups; it never extracts files.
package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/andaru-project/andaru/internal/jsonprofile"
	"github.com/andaru-project/andaru/internal/netplane/devices"
)

const (
	// MaxArchiveSize leaves room for the encryption. The page's upload limit in web/src/backup.ts is the same.
	MaxArchiveSize  = 22 << 20
	MaxZIPSize      = MaxExpandedSize
	MaxManifestSize = 64 << 10
	MaxDocumentSize = 4 << 20
	// MaxExpandedSize holds every part (parts) at its largest, with 1 MiB for the manifest and the ZIP itself.
	MaxExpandedSize   = (MaxMembers-1)*MaxDocumentSize + 1<<20
	MaxMembers        = 6 // the manifest and the parts
	MaxExpansionRatio = 100
)

type Error struct{ Code string }

func (e *Error) Error() string { return e.Code }

// Documents are an archive's. Configuration and Users come together. Netplane, the devices Netplane polls with their
// credentials (internal/netplane/devices), may be the only one, as in a backup of standalone Netplane.
type Documents struct {
	Configuration, ConfigurationSecrets, Users, UserCredentials, Netplane json.RawMessage
}

// Scope names a part of an archive.
type Scope string

const (
	ScopeConfiguration        Scope = "configuration"
	ScopeUsers                Scope = "users"
	ScopeConfigurationSecrets Scope = "configurationSecrets"
	ScopeUserCredentials      Scope = "userCredentials"
	ScopeNetplane             Scope = "netplane"
)

// Member is the name of a file in an archive.
type Member string

const (
	memberManifest Member = "manifest.json"
	memberConfig   Member = "config.json"
	memberUsers    Member = "users.json"
)

// part is a part of an archive.
type part struct {
	scope    Scope
	member   Member // the file that holds it
	document func(*Documents) *json.RawMessage
	maximum  int  // the newest form
	secret   bool // only ever in an encrypted archive
}

// parts are in their order.
var parts = []part{
	{ScopeConfiguration, memberConfig, func(d *Documents) *json.RawMessage { return &d.Configuration }, MaximumConfigSchema, false},
	{ScopeUsers, memberUsers, func(d *Documents) *json.RawMessage { return &d.Users }, 1, false},
	{ScopeConfigurationSecrets, "configuration-secrets.json", func(d *Documents) *json.RawMessage { return &d.ConfigurationSecrets }, 1, true},
	{ScopeUserCredentials, "user-credentials.json", func(d *Documents) *json.RawMessage { return &d.UserCredentials }, 1, true},
	{ScopeNetplane, "netplane.json", func(d *Documents) *json.RawMessage { return &d.Netplane }, devices.SchemaVersion, true},
}

// whole says which parts make an archive: the configuration and the users, with any others, or the devices alone.
func whole(scopes []Scope) bool {
	return len(scopes) >= 2 && scopes[0] == ScopeConfiguration && scopes[1] == ScopeUsers || slices.Equal(scopes, []Scope{ScopeNetplane})
}

type NetworkObservation struct {
	Live             *int   `json:"live"`
	Pending          *int   `json:"pending"`
	LiveSavedVersion string `json:"liveSavedVersion"`
	// LiveStandby says the live generation is a standby configuration (#565): it realizes no saved version, not
	// even the one it was derived from (#566).
	LiveStandby bool `json:"liveStandby"`
	// LiveRealizesSaved says the live generation, made from an older saved version, realizes the saved one: what
	// changed since takes effect when saved, as notifications do (#233). It is the engine's finding.
	LiveRealizesSaved bool `json:"liveRealizesSaved"`
}

type Source struct {
	AndaruVersion, SavedVersion string
	CapturedAt                  time.Time
	Network                     NetworkObservation
}

type Payload struct {
	SchemaVersion int    `json:"schemaVersion"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
}

type Manifest struct {
	FormatVersion          int                `json:"formatVersion"`
	BackupID               string             `json:"backupId"`
	CreatedAt              time.Time          `json:"createdAt"`
	AndaruVersion          string             `json:"andaruVersion"`
	SavedVersion           string             `json:"savedVersion"`
	Scopes                 []Scope            `json:"scopes"`
	Payloads               map[Member]Payload `json:"payloads"`
	Network                NetworkObservation `json:"network"`
	SavedButUnappliedAreas []string           `json:"savedButUnappliedAreas"`
}

type Archive struct {
	Manifest  Manifest
	Documents Documents
}

func validVersion(version string) bool {
	n, err := strconv.ParseInt(version, 10, 64)
	return err == nil && n >= 0 && strconv.FormatInt(n, 10) == version
}

func validSource(source Source) bool {
	if source.CapturedAt.IsZero() || len(source.AndaruVersion) == 0 || len(source.AndaruVersion) > 128 || !validVersion(source.SavedVersion) {
		return false
	}
	for _, c := range source.AndaruVersion {
		if c < 33 || c > 126 {
			return false
		}
	}
	if source.Network.Pending != nil && *source.Network.Pending <= 0 {
		return false
	}
	network := source.Network
	if network.Live == nil {
		return network.LiveSavedVersion == "" && !network.LiveStandby && !network.LiveRealizesSaved
	}
	return *network.Live > 0 && validVersion(network.LiveSavedVersion) &&
		!(network.LiveRealizesSaved && (network.LiveStandby || network.LiveSavedVersion == source.SavedVersion))
}

// unapplied are the areas whose saved settings were not live. The devices Netplane polls need no apply.
func unapplied(source Source, scopes []Scope) []string {
	network := source.Network
	if slices.Contains(scopes, ScopeConfiguration) && (network.Live == nil || network.LiveStandby || network.LiveSavedVersion != source.SavedVersion && !network.LiveRealizesSaved) {
		return []string{"network"}
	}
	return []string{}
}

// MaximumConfigSchema is the newest form of the saved configuration a backup may hold. An engine that knows
// only an older form refuses the archive as unsupported.
const MaximumConfigSchema = 5

func documentSchema(raw []byte, maximum int) (int, error) {
	if len(raw) > MaxDocumentSize {
		return 0, &Error{Code: "ARCHIVE_LIMIT"}
	}
	if !jsonprofile.Valid(raw, false) {
		return 0, &Error{Code: "INVALID_ARCHIVE"}
	}
	var version struct {
		SchemaVersion int `json:"schemaVersion"`
	}
	if json.Unmarshal(raw, &version) != nil {
		return 0, &Error{Code: "INVALID_ARCHIVE"}
	}
	if version.SchemaVersion < 1 || version.SchemaVersion > maximum {
		return 0, &Error{Code: "UNSUPPORTED_SCHEMA"}
	}
	return version.SchemaVersion, nil
}

func Encode(ctx context.Context, source Source, docs Documents, passphrase string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	scopes, secret := []Scope{}, false
	for _, part := range parts {
		if *part.document(&docs) != nil {
			scopes, secret = append(scopes, part.scope), secret || part.secret
		}
	}
	if !validSource(source) || !whole(scopes) {
		return nil, &Error{Code: "INVALID_ARCHIVE"}
	}
	if secret {
		if err := ValidateNewPassphrase(passphrase); err != nil {
			return nil, err
		}
	} else if passphrase != "" {
		return nil, &Error{Code: "PASSPHRASE_INVALID"}
	}
	manifest := Manifest{FormatVersion: 1, CreatedAt: source.CapturedAt.UTC(), AndaruVersion: source.AndaruVersion, SavedVersion: source.SavedVersion, Scopes: scopes, Payloads: map[Member]Payload{}, Network: source.Network, SavedButUnappliedAreas: unapplied(source, scopes)}
	var identity [16]byte
	if _, err := rand.Read(identity[:]); err != nil {
		return nil, &Error{Code: "ENCRYPTION_FAILED"}
	}
	manifest.BackupID = hex.EncodeToString(identity[:])
	size := 1024
	for _, part := range parts {
		data := *part.document(&docs)
		if data == nil {
			continue
		}
		schema, err := documentSchema(data, part.maximum)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(data)
		manifest.Payloads[part.member] = Payload{SchemaVersion: schema, Size: int64(len(data)), SHA256: hex.EncodeToString(digest[:])}
		size += len(data)
	}
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		return nil, &Error{Code: "INVALID_ARCHIVE"}
	}
	if len(rawManifest) > MaxManifestSize {
		return nil, &Error{Code: "ARCHIVE_LIMIT"}
	}
	var buffer bytes.Buffer
	buffer.Grow(len(rawManifest) + size)
	writer := zip.NewWriter(&buffer)
	for i := -1; i < len(parts); i++ {
		name, data := memberManifest, rawManifest
		if i >= 0 {
			name, data = parts[i].member, *parts[i].document(&docs)
		}
		if data == nil {
			continue
		}
		header := &zip.FileHeader{Name: string(name), Method: zip.Store}
		header.SetMode(0600)
		file, err := writer.CreateHeader(header)
		if err != nil {
			return nil, &Error{Code: "INVALID_ARCHIVE"}
		}
		if _, err = file.Write(data); err != nil {
			return nil, &Error{Code: "INVALID_ARCHIVE"}
		}
	}
	if err = writer.Close(); err != nil {
		return nil, &Error{Code: "INVALID_ARCHIVE"}
	}
	if buffer.Len() > MaxZIPSize {
		return nil, &Error{Code: "ARCHIVE_LIMIT"}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if !secret {
		return buffer.Bytes(), nil
	}
	return Encrypt(ctx, buffer.Bytes(), passphrase)
}

func exactObject(raw []byte, names ...string) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(names) {
		return nil, false
	}
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return nil, false
		}
	}
	return fields, true
}

// CheckParts refuses a manifest whose parts are not those of an archive, in their order, each with its payload.
func (m Manifest) CheckParts() error {
	invalid := &Error{Code: "INVALID_ARCHIVE"}
	if len(m.Payloads) != len(m.Scopes) || !whole(m.Scopes) {
		return invalid
	}
	last := -1
	for _, scope := range m.Scopes {
		at := slices.IndexFunc(parts, func(p part) bool { return p.scope == scope })
		if at <= last {
			return &Error{Code: "UNSUPPORTED_SCHEMA"}
		}
		last = at
		payload, exists := m.Payloads[parts[at].member]
		if !exists {
			return invalid
		}
		digest, err := hex.DecodeString(payload.SHA256)
		if err != nil || len(digest) != sha256.Size || payload.Size <= 0 {
			return invalid
		}
		if payload.Size > MaxDocumentSize {
			return &Error{Code: "ARCHIVE_LIMIT"}
		}
		if payload.SchemaVersion < 1 || payload.SchemaVersion > parts[at].maximum {
			return &Error{Code: "UNSUPPORTED_SCHEMA"}
		}
	}
	return nil
}

func decodeManifest(raw []byte) (Manifest, error) {
	var manifest Manifest
	invalid := &Error{Code: "INVALID_ARCHIVE"}
	if !jsonprofile.Valid(raw, true) {
		return manifest, invalid
	}
	fields, ok := exactObject(raw, "formatVersion", "backupId", "createdAt", "andaruVersion", "savedVersion", "scopes", "payloads", "network", "savedButUnappliedAreas")
	if !ok {
		return manifest, invalid
	}
	network, ok := exactObject(fields["network"], "live", "pending", "liveSavedVersion", "liveStandby", "liveRealizesSaved")
	if !ok {
		return manifest, invalid
	}
	for _, name := range []string{"liveSavedVersion", "liveStandby", "liveRealizesSaved"} {
		if bytes.Equal(bytes.TrimSpace(network[name]), []byte("null")) {
			return manifest, invalid
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&manifest) != nil {
		return Manifest{}, invalid
	}
	if manifest.FormatVersion != 1 {
		return Manifest{}, &Error{Code: "UNSUPPORTED_SCHEMA"}
	}
	id, err := hex.DecodeString(manifest.BackupID)
	source := Source{AndaruVersion: manifest.AndaruVersion, SavedVersion: manifest.SavedVersion, CapturedAt: manifest.CreatedAt, Network: manifest.Network}
	_, offset := manifest.CreatedAt.Zone()
	if err != nil || len(id) != 16 || !validSource(source) || offset != 0 || manifest.Scopes == nil || manifest.SavedButUnappliedAreas == nil ||
		!slices.Equal(manifest.SavedButUnappliedAreas, unapplied(source, manifest.Scopes)) {
		return Manifest{}, invalid
	}
	if err := manifest.CheckParts(); err != nil {
		return Manifest{}, err
	}
	var rawPayloads map[string]json.RawMessage
	if json.Unmarshal(fields["payloads"], &rawPayloads) != nil {
		return Manifest{}, invalid
	}
	for _, payload := range rawPayloads {
		if _, ok := exactObject(payload, "schemaVersion", "size", "sha256"); !ok {
			return Manifest{}, invalid
		}
	}
	return manifest, nil
}

type zipLayout struct {
	localOffsets     [MaxMembers]uint32
	count, directory int
}

// Check directory cardinality before zip.NewReader can materialize untrusted entries.
func preflightZIP(raw []byte) (zipLayout, error) {
	var layout zipLayout
	invalid := &Error{Code: "INVALID_ARCHIVE"}
	if len(raw) > MaxZIPSize {
		return layout, &Error{Code: "ARCHIVE_LIMIT"}
	}
	if len(raw) < 22 || !bytes.HasPrefix(raw, []byte("PK\x03\x04")) {
		return layout, invalid
	}
	for end := len(raw) - 22; end >= max(0, len(raw)-22-65535); end-- {
		if binary.LittleEndian.Uint32(raw[end:]) != 0x06054b50 {
			continue
		}
		// Match archive/zip's last-signature selection; never skip trailing or truncated data.
		if end+22+int(binary.LittleEndian.Uint16(raw[end+20:])) != len(raw) {
			return layout, invalid
		}
		if binary.LittleEndian.Uint16(raw[end+4:]) != 0 || binary.LittleEndian.Uint16(raw[end+6:]) != 0 {
			return layout, invalid
		}
		count := binary.LittleEndian.Uint16(raw[end+10:])
		if binary.LittleEndian.Uint16(raw[end+8:]) != count {
			return layout, invalid
		}
		if count == 0 {
			return layout, invalid
		}
		if count > MaxMembers {
			return layout, &Error{Code: "ARCHIVE_LIMIT"}
		}
		size, offset := binary.LittleEndian.Uint32(raw[end+12:]), binary.LittleEndian.Uint32(raw[end+16:])
		// shortcut: ZIP64 directories are unsupported within the bounded portable format; extend only for a qualified producer.
		if size == ^uint32(0) || offset == ^uint32(0) {
			return layout, &Error{Code: "UNSUPPORTED_ARCHIVE"}
		}
		if uint64(size)+uint64(offset) != uint64(end) {
			return layout, invalid
		}
		layout.count, layout.directory = int(count), int(offset)
		at := layout.directory
		for i := range layout.count {
			if at+46 > end || binary.LittleEndian.Uint32(raw[at:]) != 0x02014b50 || binary.LittleEndian.Uint16(raw[at+34:]) != 0 {
				return layout, invalid
			}
			layout.localOffsets[i] = binary.LittleEndian.Uint32(raw[at+42:])
			at += 46 + int(binary.LittleEndian.Uint16(raw[at+28:])) + int(binary.LittleEndian.Uint16(raw[at+30:])) + int(binary.LittleEndian.Uint16(raw[at+32:]))
			if at > end {
				return layout, invalid
			}
		}
		if at != end {
			return layout, invalid
		}
		return layout, nil
	}
	return layout, invalid
}

func localHeaderAgrees(raw []byte, directory int, file *zip.File, offset uint32) bool {
	const fixedSize = 30
	start := uint64(offset)
	if start+fixedSize > uint64(directory) {
		return false
	}
	at := int(offset)
	if binary.LittleEndian.Uint32(raw[at:]) != 0x04034b50 {
		return false
	}
	nameSize := uint64(binary.LittleEndian.Uint16(raw[at+26:]))
	extraSize := uint64(binary.LittleEndian.Uint16(raw[at+28:]))
	body := start + fixedSize + nameSize + extraSize
	if body > uint64(directory) {
		return false
	}
	dataOffset, err := file.DataOffset()
	if err != nil || dataOffset < 0 || uint64(dataOffset) != body {
		return false
	}
	name := raw[at+fixedSize : at+fixedSize+int(nameSize)]
	if len(name) != len(file.Name) {
		return false
	}
	for i := range name {
		if name[i] != file.Name[i] {
			return false
		}
	}
	if binary.LittleEndian.Uint16(raw[at+8:]) != file.Method {
		return false
	}
	const relevantFlags = 1 | 2 | 4 | 8 | 0x40 | 0x800 | 0x2000
	if (binary.LittleEndian.Uint16(raw[at+6:])^file.Flags)&relevantFlags != 0 {
		return false
	}
	if file.Flags&8 != 0 {
		return true
	}
	const maxUint32 = uint64(^uint32(0))
	if file.CompressedSize64 >= maxUint32 || file.UncompressedSize64 >= maxUint32 {
		return false
	}
	return binary.LittleEndian.Uint32(raw[at+14:]) == file.CRC32 &&
		uint64(binary.LittleEndian.Uint32(raw[at+18:])) == file.CompressedSize64 &&
		uint64(binary.LittleEndian.Uint32(raw[at+22:])) == file.UncompressedSize64
}

func memberBytes(ctx context.Context, file *zip.File, limit int) ([]byte, error) {
	reader, err := file.Open()
	if err != nil {
		return nil, &Error{Code: "INVALID_ARCHIVE"}
	}
	raw, err := io.ReadAll(io.LimitReader(contextReader{ctx: ctx, reader: reader}, int64(limit)+1))
	closeErr := reader.Close()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(raw) > limit {
		return nil, &Error{Code: "ARCHIVE_LIMIT"}
	}
	if err != nil || closeErr != nil || uint64(len(raw)) != file.UncompressedSize64 {
		return nil, &Error{Code: "INVALID_ARCHIVE"}
	}
	return raw, nil
}

func Decode(ctx context.Context, raw []byte, passphrase string) (Archive, error) {
	if err := ctx.Err(); err != nil {
		return Archive{}, err
	}
	if len(raw) > MaxArchiveSize {
		return Archive{}, &Error{Code: "ARCHIVE_LIMIT"}
	}
	encrypted := bytes.HasPrefix(raw, []byte("age-encryption.org/"))
	zipBytes := raw
	if encrypted {
		var err error
		zipBytes, err = Decrypt(ctx, raw, passphrase)
		if err != nil {
			return Archive{}, err
		}
	} else if passphrase != "" {
		return Archive{}, &Error{Code: "PASSPHRASE_INVALID"}
	}
	layout, err := preflightZIP(zipBytes)
	if err != nil {
		return Archive{}, err
	}
	reader, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
	}
	if len(reader.File) != layout.count {
		return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
	}
	files := make(map[Member]*zip.File, len(reader.File))
	var expanded uint64
	for i, file := range reader.File {
		if !localHeaderAgrees(zipBytes, layout.directory, file, layout.localOffsets[i]) {
			return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
		}
		name := Member(file.Name)
		if name != memberManifest && !slices.ContainsFunc(parts, func(p part) bool { return p.member == name }) {
			return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
		}
		if files[name] != nil || !file.Mode().IsRegular() || file.Flags&1 != 0 {
			return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
		}
		// FileMode does not represent every possible Unix type encoded in ZIP attributes.
		if file.CreatorVersion>>8 == 3 {
			kind := (file.ExternalAttrs >> 16) & 0170000
			if kind != 0 && kind != 0100000 {
				return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
			}
		}
		if file.Method != zip.Store && file.Method != zip.Deflate {
			return Archive{}, &Error{Code: "UNSUPPORTED_ARCHIVE"}
		}
		limit := uint64(MaxDocumentSize)
		if name == memberManifest {
			limit = MaxManifestSize
		}
		if file.UncompressedSize64 > limit || file.CompressedSize64 > uint64(len(zipBytes)) {
			return Archive{}, &Error{Code: "ARCHIVE_LIMIT"}
		}
		if file.UncompressedSize64 > MaxExpansionRatio*file.CompressedSize64 {
			return Archive{}, &Error{Code: "ARCHIVE_LIMIT"}
		}
		expanded += file.UncompressedSize64
		if expanded > MaxExpandedSize {
			return Archive{}, &Error{Code: "ARCHIVE_LIMIT"}
		}
		files[name] = file
	}
	manifestFile := files[memberManifest]
	if manifestFile == nil {
		return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
	}
	rawManifest, err := memberBytes(ctx, manifestFile, MaxManifestSize)
	if err != nil {
		return Archive{}, err
	}
	manifest, err := decodeManifest(rawManifest)
	if err != nil {
		return Archive{}, err
	}
	if len(files) != len(manifest.Payloads)+1 {
		return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
	}
	for _, part := range parts {
		if _, held := manifest.Payloads[part.member]; held && part.secret && !encrypted {
			return Archive{}, &Error{Code: "SECRET_ENCRYPTION_REQUIRED"}
		}
	}
	var docs Documents
	for _, part := range parts {
		name := part.member
		payload, declared := manifest.Payloads[name]
		file := files[name]
		if !declared {
			if file != nil {
				return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
			}
			continue
		}
		if file == nil || uint64(payload.Size) != file.UncompressedSize64 {
			return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
		}
		data, err := memberBytes(ctx, file, MaxDocumentSize)
		if err != nil {
			return Archive{}, err
		}
		digest := sha256.Sum256(data)
		expected, _ := hex.DecodeString(payload.SHA256)
		if !bytes.Equal(digest[:], expected) {
			return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
		}
		version, err := documentSchema(data, part.maximum)
		if err != nil {
			return Archive{}, err
		}
		if version != payload.SchemaVersion {
			return Archive{}, &Error{Code: "INVALID_ARCHIVE"}
		}
		*part.document(&docs) = data
	}
	return Archive{Manifest: manifest, Documents: docs}, nil
}
