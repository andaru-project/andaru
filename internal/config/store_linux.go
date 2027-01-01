package config

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/secret"
	"github.com/andaru-project/andaru/internal/securefs"
	"golang.org/x/sys/unix"
)

// Message keys of the configuration store.
const (
	addonsGrantsNotConfirmed msg.Key = "config.addons.grantsNotConfirmed"
	addonsUpdateWithdrawn    msg.Key = "config.addons.updateWithdrawn"
	storeActorInvalid        msg.Key = "config.store.actorInvalid"
	storeUnavailable         msg.Key = "config.store.unavailable"
)

const markerText = "ANDARU_CONFIGURATION_V1\n"

type Store struct {
	root               string
	configDB, secretDB *sql.DB
	lock               *os.File
	gate               chan struct{}
	failure            chan error
	fenced, closed     atomic.Bool
	closeOnce          sync.Once
	closeErr           error
	// saved is told of each new head once it is committed.
	saved           func(Version)
	catalog         *addon.CatalogSource
	managementHosts []string
	coreCheck       CoreCheck
	dohServers      string // the file of pfblockerng.ReadDoHServers
}

// CoreCheck has pfBlockerNG's Core judge the settings that a declaration makes of its section, as pfblockerng.Checker does.
type CoreCheck func(ctx context.Context, declaration json.RawMessage, secrets map[string]secret.SecretValue) (*pfblockerng.Report, error)

// SetCoreCheck has each save that changes pfBlockerNG's section judged by check. A restore and a sync are not: the
// preflight judges what they saved, but for the DNS over HTTPS servers, which only a save looks up. It must be called
// before the store is shared across goroutines.
func (s *Store) SetCoreCheck(check CoreCheck) { s.coreCheck = check }

// SetCatalog attaches the add-on catalog source so add-on writes are checked against their manifests.
// It must be called before the store is shared across goroutines.
func (s *Store) SetCatalog(src *addon.CatalogSource) { s.catalog = src }

// SetManagementOrigins records the configured HTTPS management origins so add-on WebUI hostname validation
// rejects any hostname matching any configured management origin (regardless of port).
// It must be called before the store is shared across goroutines.
func (s *Store) SetManagementOrigins(origins []string) {
	s.managementHosts = extractOriginHosts(origins)
}

// checkPfBlockerNG is what Core refuses of d's section, by its paths in d, and the DNS over HTTPS servers beyond old that it does
// not know. A check that cannot be made refuses it too.
func (s *Store) checkPfBlockerNG(ctx context.Context, old *pfbSettings, d *declaration, secrets secretDocument) []FieldError {
	raw, err := json.Marshal(map[string]any{"pfblockerng": d.PfBlockerNG})
	values := map[string]secret.SecretValue{}
	for _, h := range d.PfBlockerNG.coreSecrets() {
		values[h.ref.Secret] = coreValue(secrets, h.ref.Secret)
	}
	var report *pfblockerng.Report
	if err == nil {
		report, err = s.coreCheck(ctx, raw, values)
	}
	if err != nil {
		return []FieldError{fieldError("/pfblockerng", msg.Keep(msg.Detail, err))}
	}
	var out []FieldError
	if report != nil {
		for _, p := range report.Problems {
			out = append(out, fieldError(p.Path, p.Message))
		}
	}
	return append(out, s.unknownDoHServers(ctx, old, &d.PfBlockerNG)...)
}

// unknownDoHServers are the DNS over HTTPS servers that settings add to those of old and that Core's list lacks: Core would block
// nothing for them. One of old stays, as Core may have known it before. A list that does not read refuses none.
func (s *Store) unknownDoHServers(ctx context.Context, old, settings *pfbSettings) (out []FieldError) {
	saved := map[string]bool{}
	for _, server := range old.dohServers() {
		saved[server] = true
	}
	added := settings.dohServers()
	maps.DeleteFunc(added, func(_, server string) bool { return saved[server] })
	if len(added) == 0 {
		return nil
	}
	known, err := pfblockerng.ReadDoHServers(cmp.Or(s.dohServers, pfblockerng.DoHServersFile))
	if err != nil {
		slog.WarnContext(ctx, "the DNS over HTTPS servers of pfBlockerNG's settings were not checked", "error", err)
		return nil
	}
	for _, path := range slices.Sorted(maps.Keys(added)) {
		if !slices.Contains(known, added[path]) {
			out = append(out, fieldError(path, msg.New(pfblockerngDoHServerUnknown).With(map[string]any{"server": added[path]})))
		}
	}
	return out
}

// Catalog returns a snapshot of the attached add-on catalog, or nil if unset. An operation takes it once.
func (s *Store) Catalog() *addon.Catalog { return s.catalog.Current() }

// StateDir returns the state directory backing this store.
func (s *Store) StateDir() string { return s.root }

func unavailable() *Fault {
	return fault("STORE_UNAVAILABLE", "", msg.New(storeUnavailable))
}

// cancelledFault is storage unavailable to a caller that cancelled ctx, unwrapping to why (context.Cause): the
// caller's logs tell it from storage failing.
func cancelledFault(ctx context.Context) *Fault {
	f := unavailable()
	f.cause = context.Cause(ctx)
	return f
}
func (s *Store) Failure() <-chan error { return s.failure }

// Failed says whether the store failed: it saves nothing more until the engine restarts.
func (s *Store) Failed() bool { return s.fenced.Load() }

// OnSave calls fn with each version saved as the head, after its commit and while the store is still held, so the
// calls come in the order of the saves. fn must not block. It is set before the store is shared.
func (s *Store) OnSave(fn func(Version)) { s.saved = fn }
func (s *Store) fail(stage string, cause error) error {
	if s.fenced.CompareAndSwap(false, true) {
		diagnostic(context.Background(), stage, cause) // a fence is a failure, never a caller giving up
		s.failure <- unavailable()
	}
	return unavailable()
}
func (s *Store) acquire(ctx context.Context) (func(), error) {
	if s.closed.Load() || s.fenced.Load() {
		return nil, unavailable()
	}
	select {
	case <-ctx.Done():
		return nil, cancelledFault(ctx)
	case <-s.gate:
	}
	release := func() { s.gate <- struct{}{} }
	if s.closed.Load() || s.fenced.Load() {
		release()
		return nil, unavailable()
	}
	return release, nil
}
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		<-s.gate
		s.closeErr = errors.Join(s.configDB.Close(), s.secretDB.Close(), s.lock.Close())
		s.gate <- struct{}{}
	})
	return s.closeErr
}
func Open(ctx context.Context, stateDir string) (*Store, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("configuration engine requires root")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lock, e := lockStateDir(stateDir)
	if e != nil {
		return nil, e
	}
	success := false
	defer func() {
		if !success {
			lock.Close()
		}
	}()
	final := filepath.Join(stateDir, "configuration")
	if _, e = os.Lstat(final); os.IsNotExist(e) {
		stage, e := newStaging(stateDir)
		if e != nil {
			return nil, e
		}
		if e = initializePair(ctx, stage); e != nil {
			return nil, diagnostic(ctx, "initialize-pair", e)
		}
		if e = publishInitial(stage, final); e != nil {
			return nil, e
		}
	} else if e != nil {
		return nil, e
	}
	if e = checkMembers(final, true); e != nil {
		return nil, e
	}
	for _, role := range []struct {
		name string
		app  int
	}{{"config.db", configApp}, {"secrets.db", secretApp}} {
		if e = probeDatabase(ctx, filepath.Join(final, role.name), role.app); e != nil {
			return nil, diagnostic(ctx, "probe-"+role.name, e)
		}
	}
	cfg, e := openDatabase(ctx, filepath.Join(final, "config.db"), "rw", false)
	if e != nil {
		return nil, diagnostic(ctx, "open-config", e)
	}
	sec, e := openDatabase(ctx, filepath.Join(final, "secrets.db"), "rw", true)
	if e != nil {
		cfg.Close()
		return nil, diagnostic(ctx, "open-secret", e)
	}
	// Additive history tables let older stores accept newer configuration collections.
	if _, e = cfg.ExecContext(ctx, additiveDDL); e != nil {
		cfg.Close()
		sec.Close()
		return nil, diagnostic(ctx, "open-config-policy-table", e)
	}
	s := &Store{root: stateDir, configDB: cfg, secretDB: sec, lock: lock, gate: make(chan struct{}, 1), failure: make(chan error, 1)}
	s.gate <- struct{}{}
	var headSchema int
	if e = s.configDB.QueryRowContext(ctx, "SELECT v.schema_version FROM versions v JOIN pointers p ON p.version_id=v.id WHERE p.name='saved'").Scan(&headSchema); e != nil {
		s.Close()
		return nil, diagnostic(ctx, "open-config-head", e)
	}
	if headSchema > schemaVersion {
		if e = s.fallBack(ctx); e != nil {
			s.Close()
			return nil, e
		}
	}
	conn, e := s.configDB.Conn(ctx)
	if e != nil {
		s.Close()
		return nil, diagnostic(ctx, "open-config-connect", e)
	}
	_, _, e = s.loadState(ctx, conn, "", nil)
	conn.Close()
	if e != nil {
		s.Close()
		return nil, e
	}
	success = true
	return s, nil
}
func lockStateDir(path string) (*os.File, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("state path requires root and a canonical absolute directory")
	}
	if e := securefs.CheckAncestors(filepath.Dir(path)); e != nil {
		return nil, e
	}
	if e := os.Mkdir(path, 0700); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if e := privateDirectory(path); e != nil {
		return nil, e
	}
	fd, e := unix.Open(filepath.Join(path, "engine.lock"), unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "engine.lock")
	info, e := f.Stat()
	if e != nil || !privateFile(info) {
		f.Close()
		return nil, errors.New("unsafe state lock")
	}
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("state is already owned by an engine")
	}
	return f, nil
}
func privateDirectory(path string) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.IsDir() || !securefs.RootOwned(st) || st.Mode().Perm() != 0700 {
		return errors.New("state directory must be root-owned 0700 without symlinks")
	}
	return nil
}
func privateFile(st os.FileInfo) bool {
	if st == nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !securefs.RootOwned(st) {
		return false
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}
func allowedMember(name string) bool {
	if name == "init.marker" {
		return true
	}
	for _, base := range []string{"config.db", "secrets.db"} {
		if name == base || name == base+"-wal" || name == base+"-shm" || name == base+"-journal" {
			return true
		}
	}
	return false
}
func checkMembers(path string, complete bool) error {
	if e := privateDirectory(path); e != nil {
		return e
	}
	entries, e := os.ReadDir(path)
	if e != nil {
		return e
	}
	present := map[string]bool{}
	for _, entry := range entries {
		if !allowedMember(entry.Name()) {
			return errors.New("unexpected state member; refusing to modify it")
		}
		st, e := os.Lstat(filepath.Join(path, entry.Name()))
		if e != nil || !privateFile(st) {
			return errors.New("unsafe state member")
		}
		present[entry.Name()] = true
	}
	if !present["init.marker"] {
		return errors.New("state ownership marker is missing")
	}
	raw, e := os.ReadFile(filepath.Join(path, "init.marker"))
	if e != nil || string(raw) != markerText {
		return errors.New("invalid state ownership marker")
	}
	if complete && (!present["config.db"] || !present["secrets.db"]) {
		return errors.New("configuration store pair is incomplete")
	}
	return nil
}
func newStaging(root string) (string, error) {
	stage := filepath.Join(root, ".configuration-init")
	if _, e := os.Lstat(filepath.Join(root, "configuration")); e == nil {
		return "", errors.New("published state already exists")
	} else if !os.IsNotExist(e) {
		return "", e
	}
	if _, e := os.Lstat(stage); e == nil {
		if e = privateDirectory(stage); e != nil {
			return "", e
		}
		entries, e := os.ReadDir(stage)
		if e != nil {
			return "", e
		}
		emptyMarker := false
		if len(entries) == 1 && entries[0].Name() == "init.marker" {
			st, err := os.Lstat(filepath.Join(stage, "init.marker"))
			emptyMarker = err == nil && privateFile(st) && st.Size() == 0
		}
		if len(entries) > 0 && !emptyMarker {
			if e = checkMembers(stage, false); e != nil {
				return "", e
			}
		}
		if e = os.RemoveAll(stage); e != nil {
			return "", e
		}
	} else if !os.IsNotExist(e) {
		return "", e
	}
	if e := os.Mkdir(stage, 0700); e != nil {
		return "", e
	}
	marker, e := os.OpenFile(filepath.Join(stage, "init.marker"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return "", e
	}
	_, e = marker.WriteString(markerText)
	e = errors.Join(e, marker.Sync(), marker.Close())
	if e != nil {
		return "", e
	}
	return stage, syncDirectory(stage)
}
func publishInitial(stage, final string) error {
	if e := unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, final, unix.RENAME_NOREPLACE); e != nil {
		return e
	}
	return syncDirectory(filepath.Dir(final))
}
func syncDirectory(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

type pendingSave struct {
	s                           *Store
	conn                        *sql.Conn
	release                     func()
	prepared                    preparedChange
	actor                       string
	active, secretReady, closed bool
	deadline                    time.Time
	// base are the pins of the version the save builds on and live the catalog it read once; update is the add-on
	// the save moves to its live entry (Changes.ConfirmAddon).
	base   map[string]string
	live   *addon.Catalog
	update string
	addons []addonConfig // those of the version the save builds on
}

func (s *Store) startSave(ctx context.Context, actor authz.Actor, requested []objectKey) (*pendingSave, savedState, Version, error) {
	return s.startSaveFrom(ctx, actor, "", requested)
}

// startSaveFrom prepares a save on top of the saved head, reading version from as the current state; "" is the head.
func (s *Store) startSaveFrom(ctx context.Context, actor authz.Actor, from Version, requested []objectKey) (*pendingSave, savedState, Version, error) {
	var empty savedState
	actorLabel, e := actor.CanonicalLabel()
	if e != nil {
		return nil, empty, "", fault("INVALID_REQUEST", "", msg.New(storeActorInvalid))
	}
	release, e := s.acquire(ctx)
	if e != nil {
		return nil, empty, "", e
	}
	p := &pendingSave{s: s, release: release, actor: actorLabel, deadline: time.Now().Add(2 * time.Second)}
	success := false
	defer func() {
		if !success {
			p.Close()
		}
	}()
	p.conn, e = s.configDB.Conn(ctx)
	if e != nil {
		return nil, empty, "", unavailable()
	}
	if e = verifyPragmas(ctx, p.conn, false); e != nil {
		return nil, empty, "", unavailable()
	}
	if _, e = p.conn.ExecContext(ctx, "BEGIN IMMEDIATE"); e != nil {
		p.conn.Raw(func(any) error { return driver.ErrBadConn })
		return nil, empty, "", unavailable()
	}
	p.active = true
	current, _, e := s.loadState(ctx, p.conn, from, requested)
	if e != nil {
		return nil, empty, "", e
	}
	p.base, p.live, p.addons = current.pins, s.Catalog(), current.Config.Addons
	var n int64
	if e = p.conn.QueryRowContext(ctx, "SELECT version_id FROM pointers WHERE name='saved'").Scan(&n); e != nil || n < 0 || n == int64(^uint64(0)>>1) {
		return nil, empty, "", unavailable()
	}
	success = true
	return p, current, Version(fmt.Sprint(n + 1)), nil
}

// systemActor is the actor of the saves the store makes on its own when it opens.
var systemActor = authz.Actor{Kind: authz.ActorSystem, ID: "root"}

// MigrateHead saves a head of an older schema as a new version of the current one, so this Andaru loads its
// settings directly. The version it came from stays in the history, for a rollback to the Andaru that saved it
// (settings design, rule 6). It returns the new version, or "" when the head is already of the current schema.
func (s *Store) MigrateHead(ctx context.Context) (Version, error) {
	p, current, next, err := s.startSave(ctx, systemActor, nil)
	if err != nil {
		return "", err
	}
	defer p.Close()
	// A head that needs decisions waits for them: saving it now would make its provisional choices permanent.
	if current.stored == schemaVersion || len(current.questions) > 0 {
		return "", p.Close()
	}
	// A restore of nothing saves the head as it reads now: in the current form, with the rules and aliases it
	// renamed recorded as changed.
	if p.prepared, _, err = prepareRestoration(&current, decodedBackup{}, next, time.Now().UTC(), p.catalog(), s.managementHosts); err != nil {
		return "", err
	}
	saved, err := p.publish(ctx)
	if err == nil {
		err = p.Close()
	}
	return saved.SavedVersion, err
}

// fallBack opens a store whose head is of a schema newer than this Andaru knows, as after a rollback to an older
// image: it saves a copy of the newest version this Andaru can read as the new head. The newer versions stay in the
// history, and the changes saved in them are not carried back (settings design, "Downgrades").
func (s *Store) fallBack(ctx context.Context) error {
	var newest sql.NullInt64
	if e := s.configDB.QueryRowContext(ctx, "SELECT max(id) FROM versions WHERE schema_version<=?", schemaVersion).Scan(&newest); e != nil {
		return diagnostic(ctx, "open-config-fallback", e)
	}
	if !newest.Valid {
		return diagnostic(ctx, "open-config-newer-schema", nil)
	}
	p, current, next, err := s.startSaveFrom(ctx, systemActor, Version(strconv.FormatInt(newest.Int64, 10)), nil)
	if err != nil {
		return err
	}
	defer p.Close()
	prepared, _, err := prepareRestoration(&current, decodedBackup{}, next, time.Now().UTC(), p.catalog(), s.managementHosts)
	if err != nil {
		return err
	}
	// The versions in between changed objects this copy holds as they were, so every object and list is recorded
	// as changed here and none reads its version from a newer one.
	changed := map[objectKey]bool{}
	for _, c := range prepared.Changed {
		changed[objectKey{c.Collection, c.ID}] = true
	}
	keys := slices.Collect(maps.Keys(objects(&prepared.State.Config)))
	for _, col := range append(slices.Clone(orderedCollections), singletons...) {
		keys = append(keys, listKey(col))
	}
	for _, key := range keys {
		if !changed[key] {
			changed[key] = true
			prepared.Changed = append(prepared.Changed, objectChange{Collection: key.Collection, ID: key.ID})
			prepared.State.Versions[key] = objectVersion{Version: next}
		}
	}
	// An object the newer versions created, and the copy does not hold, is deleted here.
	for _, col := range collections {
		rows, e := p.conn.QueryContext(ctx, "SELECT object_id,deleted FROM "+changeTable(col)+" WHERE collection=? ORDER BY version_id", col)
		if e != nil {
			return diagnostic(ctx, "open-config-fallback-objects", e)
		}
		alive := map[string]bool{}
		for rows.Next() {
			var id string
			var deleted bool
			if e = rows.Scan(&id, &deleted); e != nil {
				rows.Close()
				return diagnostic(ctx, "open-config-fallback-objects", e)
			}
			alive[id] = !deleted
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return diagnostic(ctx, "open-config-fallback-objects", e)
		}
		for id, live := range alive {
			if key := (objectKey{col, id}); live && !changed[key] {
				prepared.Changed = append(prepared.Changed, objectChange{Collection: col, ID: id, Deleted: true})
				prepared.State.Versions[key] = objectVersion{Version: next, Deleted: true}
			}
		}
	}
	slices.SortFunc(prepared.Changed, func(a, b objectChange) int {
		return compareKeys(objectKey{a.Collection, a.ID}, objectKey{b.Collection, b.ID})
	})
	p.prepared = prepared
	if _, err = p.publish(ctx); err != nil {
		return err
	}
	slog.Warn("settings of a newer Andaru set aside: the saved head is now a copy of the newest version this Andaru reads", "copied", current.Version, "head", next)
	return p.Close()
}

// recordGrants gives each add-on entry that the save writes its record of confirmed grants (addonConfig.ConfirmedGrants),
// which is the store's to keep, whatever the client sent. An installed add-on has the one it had, or the grants of the
// catalog's entry when the save confirms that entry, which grantsConfirmed refuses unless each of them is confirmed.
// One that is not installed has none: the record ends with the install that it was confirmed for.
func (p *pendingSave) recordGrants(current *savedState, input Changes) []Operation {
	ops := slices.Clone(input.Operations)
	for i, op := range ops {
		var entry map[string]json.RawMessage
		var written addonConfig
		if op.Collection != CollectionAddons || json.Unmarshal(op.Value, &entry) != nil || entry == nil || json.Unmarshal(op.Value, &written) != nil {
			continue // a delete, or a value that validation refuses
		}
		id := op.ID
		if op.Op == OpCreate {
			id = strings.TrimSpace(written.ID)
		}
		var record []string
		if m, ok := p.live.ByID(id); !written.installed() {
			// none
		} else if ok && input.addonUpdate != "" {
			record = m.Grants()
		} else if j := slices.IndexFunc(current.Config.Addons, func(a addonConfig) bool { return a.ID == id }); j >= 0 {
			record = current.Config.Addons[j].ConfirmedGrants
		}
		delete(entry, "confirmedGrants")
		if len(record) > 0 {
			entry["confirmedGrants"], _ = json.Marshal(record)
		}
		ops[i].Value, _ = json.Marshal(entry)
	}
	return ops
}

// grantsConfirmed refuses a save that installs or updates an add-on whose catalog entry, which nextPins pins, declares
// a grant that the add-on did not have and that the save does not confirm for that entry (Changes.ConfirmAddon). The
// add-on had the grants of its pinned entry; one that was not installed, or that has no pin that loads, as after a
// restore, had none, so its confirmation names every grant of the entry, as the dialog shows them.
func (p *pendingSave) grantsConfirmed(current *savedState, input Changes) error {
	installed := map[string]bool{}
	for _, a := range current.Config.Addons {
		installed[a.ID] = a.installed()
	}
	for _, a := range p.prepared.State.Config.Addons {
		m, listed := p.live.ByID(a.ID)
		if !listed || !a.installed() || installed[a.ID] && a.ID != p.update {
			continue
		}
		var had []string
		if old, err := addon.LoadPinned(p.s.root, p.base[a.ID]); installed[a.ID] && err == nil && old.ID == a.ID {
			had = old.Grants()
		}
		confirmed := had
		if input.addonUpdate == m.Digest() {
			confirmed = append(slices.Clone(had), input.addonGrants...)
		}
		if missing := slices.DeleteFunc(m.Grants(), func(g string) bool { return slices.Contains(confirmed, g) }); len(missing) > 0 {
			return fault("PRECONDITION_REQUIRED", "", msg.New(addonsGrantsNotConfirmed).With(map[string]any{"addon": a.ID, "grants": strings.Join(missing, ", ")}))
		}
	}
	return nil
}

func (s *Store) prepareSave(ctx context.Context, actor authz.Actor, input Changes) (*pendingSave, error) {
	// Core's check of pfBlockerNG's settings (checkPfBlockerNG) is within this limit too.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	requested := make([]objectKey, 0, len(input.Operations))
	for _, op := range input.Operations {
		if op.Op != OpCreate {
			requested = append(requested, objectKey{op.Collection, op.ID})
		}
	}
	p, current, next, e := s.startSave(ctx, actor, requested)
	if e != nil {
		return nil, e
	}
	success := false
	defer func() {
		if !success {
			p.Close()
		}
	}()
	// The hold (settings safe mode): a save on top of a provisional reading would make its choices permanent.
	if len(current.questions) > 0 {
		return nil, ErrUpgradePending
	}
	if input.addonUpdate != "" {
		id := input.Operations[0].ID
		// An update to the pin the add-on already holds, which loads, changes nothing.
		if digest, ok := p.base[id]; ok && digest == input.addonUpdate && !p.catalog().PinUnavailable(id) {
			input.addonUpdate = ""
		}
	}
	if op := input.Operations; input.addonUpdate != "" {
		id := op[0].ID
		if op[0].Op == OpCreate {
			var created struct{ ID string }
			_ = json.Unmarshal(op[0].Value, &created) // an id that the catalog does not list is refused below
			id = strings.TrimSpace(created.ID)
		}
		if m, ok := p.live.ByID(id); !ok || m.Digest() != input.addonUpdate {
			return nil, fault("PRECONDITION_FAILED", "", msg.New(addonsUpdateWithdrawn))
		}
		if op[0].Op == OpReplace {
			p.update = id
		}
	}
	if s.coreCheck != nil {
		input.checkLists = func(d *declaration, secrets secretDocument) []FieldError {
			return s.checkPfBlockerNG(ctx, &current.Config.PfBlockerNG, d, secrets)
		}
	}
	input.Operations = p.recordGrants(&current, input)
	p.prepared, e = prepareChangesWithCatalog(&current, input, next, time.Now().UTC(), p.catalog(), s.managementHosts)
	if e != nil {
		return nil, e
	}
	if e = p.grantsConfirmed(&current, input); e != nil {
		return nil, e
	}
	if ctx.Err() != nil {
		return nil, cancelledFault(ctx)
	}
	p.deadline = time.Now().Add(2 * time.Second)
	success = true
	return p, nil
}
func (p *pendingSave) commitSecrets(ctx context.Context) error {
	if p.closed || !p.active {
		return unavailable()
	}
	ctx, cancel := context.WithDeadline(ctx, p.deadline)
	defer cancel()
	conn, e := p.s.secretDB.Conn(ctx)
	if e != nil {
		return p.s.fail("publish-secret-connect", e)
	}
	defer conn.Close()
	if e = verifyPragmas(ctx, conn, true); e != nil {
		return p.s.fail("publish-secret-pragmas", e)
	}
	if _, e = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); e != nil {
		return p.s.fail("publish-secret-begin", e)
	}
	ok := false
	defer func() {
		if !ok {
			conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	if e = putDocument(ctx, conn, p.prepared.SecretBody); e != nil {
		return p.s.fail("publish-secret-document", e)
	}
	if _, e = conn.ExecContext(ctx, "COMMIT"); e != nil {
		return p.s.fail("publish-secret-commit", e)
	}
	ok = true
	p.secretReady = true
	return nil
}
func (p *pendingSave) commitConfiguration(ctx context.Context) (SaveResult, error) {
	if p.closed || !p.active || !p.secretReady {
		return SaveResult{}, unavailable()
	}
	ctx, cancel := context.WithDeadline(ctx, p.deadline)
	defer cancel()
	if e := publishVersion(ctx, p.conn, p.prepared, p.actor); e != nil {
		return SaveResult{}, p.s.fail("publish-config-version", e)
	}
	if _, e := p.conn.ExecContext(ctx, "COMMIT"); e != nil {
		return SaveResult{}, p.s.fail("publish-config-commit", e)
	}
	p.active = false
	if p.s.saved != nil {
		p.s.saved(p.prepared.State.Version)
	}
	return resultView(p.prepared)
}
func (p *pendingSave) Close() error {
	if p.closed {
		return nil
	}
	p.closed = true
	var result error
	if p.conn != nil {
		if p.active {
			if p.s.fenced.Load() {
				p.conn.Raw(func(any) error { return driver.ErrBadConn })
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_, e := p.conn.ExecContext(ctx, "ROLLBACK")
				cancel()
				if e != nil {
					p.conn.Raw(func(any) error { return driver.ErrBadConn })
					result = p.s.fail("prepare-rollback", e)
				}
			}
		}
		p.conn.Close()
	}
	if p.release != nil {
		p.release()
	}
	return result
}
func (s *Store) Save(ctx context.Context, actor authz.Actor, input Changes) (result SaveResult, err error) {
	p, e := s.prepareSave(ctx, actor, input)
	if e != nil {
		return result, e
	}
	defer func() {
		if e := p.Close(); e != nil {
			result = SaveResult{}
			err = e
		}
	}()
	if p.prepared.Noop {
		return resultView(p.prepared)
	}
	return p.publish(ctx)
}

func (p *pendingSave) publish(ctx context.Context) (SaveResult, error) {
	var err error
	if p.prepared.Pins, err = p.nextPins(); err != nil {
		return SaveResult{}, err
	}
	pub, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := p.commitSecrets(pub); err != nil {
		return SaveResult{}, err
	}
	return p.commitConfiguration(pub)
}
