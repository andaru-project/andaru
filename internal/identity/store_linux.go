package identity

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/securefs"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

type store struct {
	db         *sql.DB
	limiterKey [32]byte
	// prompts is held while a password prompt's answer is checked and counted (VerifyPassword).
	prompts  sync.Mutex
	onChange func()
}

func Open(ctx context.Context, stateDir string) (*store, error) {
	return openStore(ctx, stateDir, nil, nil)
}

func openStore(ctx context.Context, stateDir string, beforeInitCommit, beforeCheckpoint func() error) (*store, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir {
		return nil, errors.New("identity store requires root and canonical absolute state directory")
	}
	// The driver creates -wal and -shm with the umask's mode, not the database's, and the store refuses any but 0600.
	// In a process not already at 0077, as the units set it, another goroutine's open may put the umask back while this
	// one holds it: its files stay in the store's 0700 directory, and the next open refuses them.
	defer syscall.Umask(syscall.Umask(0o077))
	if err := securefs.CheckAncestors(filepath.Dir(stateDir)); err != nil {
		return nil, err
	}
	if err := os.Mkdir(stateDir, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	if err := privateDirectory(stateDir); err != nil {
		return nil, err
	}
	finalPath := filepath.Join(stateDir, "identity.db")
	_, err := os.Lstat(finalPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	fresh := os.IsNotExist(err)
	path := finalPath
	published := false
	if fresh {
		tmp, e := os.CreateTemp(stateDir, ".identity.db-init-*")
		if e != nil {
			return nil, e
		}
		path = tmp.Name()
		if e = tmp.Close(); e != nil {
			os.Remove(path)
			return nil, e
		}
		defer func() {
			if !published {
				os.Remove(path)
				os.Remove(path + "-wal")
				os.Remove(path + "-shm")
			}
		}()
	}
	if err = checkPrivateDBFiles(path); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	q := url.Values{"mode": {"rw"}, "_txlock": {"deferred"}, "_pragma": {"busy_timeout(2000)", "foreign_keys(1)", "journal_mode(WAL)", "synchronous(FULL)", "secure_delete(1)"}}
	uri := (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String()
	db, err := sql.Open("sqlite3", uri)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	fail := func(e error) (*store, error) { db.Close(); return nil, e }
	if err = db.PingContext(ctx); err != nil {
		return fail(err)
	}
	if err = checkPrivateDBFiles(path); err != nil {
		return fail(err)
	}
	var app, version int
	if err = db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
		return fail(err)
	}
	if err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fail(err)
	}
	if fresh {
		if app != 0 || version != 0 {
			return fail(errors.New("fresh identity database has invalid identifiers"))
		}
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			return fail(e)
		}
		_, e = tx.ExecContext(ctx, schema)
		if e == nil {
			_, e = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d", applicationID))
		}
		if e == nil {
			_, e = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", LayoutVersion))
		}
		if e == nil && beforeInitCommit != nil {
			e = beforeInitCommit()
		}
		if e != nil {
			tx.Rollback()
			return fail(e)
		}
		if e = tx.Commit(); e != nil {
			return fail(e)
		}
	} else if app != applicationID {
		return fail(errors.New("identity database application mismatch"))
	} else if version != LayoutVersion {
		return fail(errors.New("identity database layout mismatch"))
	}
	if err = verifySchema(ctx, db); err != nil {
		return fail(err)
	}
	if err = verifyPragmas(ctx, db); err != nil {
		return fail(err)
	}
	key, err := loadLimiterKey(ctx, db, false)
	if err != nil {
		return fail(err)
	}
	if err = checkPrivateDBFiles(path); err != nil {
		return fail(err)
	}
	if fresh {
		if beforeCheckpoint != nil {
			if err = beforeCheckpoint(); err != nil {
				return fail(err)
			}
		}
		if err = checkpointStagingWAL(ctx, db, path); err != nil {
			return fail(err)
		}
		if err = db.Close(); err != nil {
			return nil, err
		}
		if err = unix.Renameat2(unix.AT_FDCWD, path, unix.AT_FDCWD, finalPath, unix.RENAME_NOREPLACE); err != nil {
			return nil, err
		}
		published = true
		dir, syncErr := os.Open(stateDir)
		if syncErr == nil {
			syncErr = dir.Sync()
			if closeErr := dir.Close(); syncErr == nil {
				syncErr = closeErr
			}
		}
		if syncErr != nil {
			return nil, syncErr
		}
		uri = (&url.URL{Scheme: "file", Path: finalPath, RawQuery: q.Encode()}).String()
		db, err = sql.Open("sqlite3", uri)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		if err = db.PingContext(ctx); err != nil {
			db.Close()
			return nil, err
		}
		if err = checkPrivateDBFiles(finalPath); err != nil {
			db.Close()
			return nil, err
		}
	}
	return &store{db: db, limiterKey: key}, nil
}

func checkPrivateDBFiles(path string) error {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		p := path + suffix
		st, err := os.Lstat(p)
		if os.IsNotExist(err) && suffix != "" {
			continue
		}
		if err != nil {
			return err
		}
		if !privateFile(st) {
			return fmt.Errorf("unsafe identity database file %s", filepath.Base(p))
		}
	}
	return nil
}

func checkpointStagingWAL(ctx context.Context, db *sql.DB, path string) error {
	var busy, logFrames, checkpointed int
	if err := db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed); err != nil {
		return err
	}
	if busy != 0 || logFrames < 0 || checkpointed != logFrames {
		return fmt.Errorf("identity staging WAL checkpoint incomplete: busy=%d log=%d checkpointed=%d", busy, logFrames, checkpointed)
	}
	st, err := os.Lstat(path + "-wal")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !privateFile(st) || st.Size() != 0 {
		return errors.New("identity staging WAL still contains database state")
	}
	return nil
}

func verifyPragmas(ctx context.Context, db *sql.DB) error {
	var journal string
	var syncMode, foreign, secure int
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&syncMode); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreign); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, "PRAGMA secure_delete").Scan(&secure); err != nil {
		return err
	}
	if journal != "wal" || syncMode != 2 || foreign != 1 || secure != 1 {
		return errors.New("identity SQLite pragmas mismatch")
	}
	return nil
}

func verifySchema(ctx context.Context, db *sql.DB) error {
	expected := make(map[string]string)
	for _, statement := range strings.Split(schema, ";") {
		fields := strings.Fields(statement)
		if len(fields) < 3 || !strings.EqualFold(fields[0], "CREATE") {
			continue
		}
		kind := strings.ToLower(fields[1])
		if kind != "table" && kind != "index" {
			continue
		}
		name := strings.Trim(fields[2], "`\"[]")
		expected[kind+":"+name] = strings.Join(fields, " ")
	}
	rows, err := db.QueryContext(ctx, "SELECT type,name,sql FROM sqlite_master WHERE type IN ('table','index') AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		return err
	}
	for rows.Next() {
		var kind, name, statement string
		if err = rows.Scan(&kind, &name, &statement); err != nil {
			rows.Close()
			return err
		}
		key := kind + ":" + name
		want, ok := expected[key]
		if !ok || strings.Join(strings.Fields(statement), " ") != want {
			rows.Close()
			return fmt.Errorf("identity schema object %s mismatches current layout", name)
		}
		delete(expected, key)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if len(expected) != 0 {
		for key := range expected {
			return fmt.Errorf("identity schema missing object %s", key)
		}
	}
	var count int64
	if err = db.QueryRowContext(ctx, "SELECT value FROM metadata WHERE key='revision'").Scan(new(int64)); err != nil {
		return err
	}
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM revisions WHERE revision=0").Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return errors.New("identity initial revision missing")
	}
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM limiter_key WHERE id=1").Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return errors.New("identity limiter key missing")
	}
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM limiter_overload WHERE id=1").Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return errors.New("identity limiter overload state missing")
	}
	return nil
}

func (s *store) Close() error { return s.db.Close() }
func (s *store) Revision(ctx context.Context) (int64, error) {
	var revision int64
	err := s.db.QueryRowContext(ctx, "SELECT value FROM metadata WHERE key='revision'").Scan(&revision)
	return revision, err
}
func privateDirectory(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() || !securefs.RootOwned(st) || st.Mode().Perm() != 0700 {
		return errors.New("identity state directory must be root-owned 0700")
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
func (s *store) BootstrapAdmin(ctx context.Context, login, displayName string, password []byte) (Account, int64, error) {
	var err error
	login, err = canonicalLogin(login)
	if err != nil {
		return Account{}, 0, err
	}
	if err = validateAccountFields(login, displayName, Human); err != nil {
		return Account{}, 0, err
	}
	encoded, err := hashPasswordWithPolicy(ctx, password, login, displayName)
	if err != nil {
		return Account{}, 0, err
	}
	var console []byte
	if login == AdminLogin {
		console = ConsoleHash(password)
	}
	return s.bootstrap(ctx, login, displayName, encoded, console)
}

// AdminLogin is the first administrator's login, on a new or factory reset box.
const AdminLogin = "admin"

// ResetAdminPassword gives admin the password whose verifier HashAdminPassword made: on a box with no account it
// creates admin, the first administrator; otherwise it sets admin's password, enables it, gives it the administrator
// role if it lost it, and ends its sessions and revokes every API token of its own. It recreates admin if no account
// has that login. created says which.
func (s *store) ResetAdminPassword(ctx context.Context, hashes AdminHashes) (account Account, created bool, revision int64, err error) {
	if !hashes.Valid() {
		return Account{}, false, 0, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Account{}, false, 0, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	account, err = accountByLogin(ctx, tx, AdminLogin)
	switch {
	case errors.Is(err, ErrNotFound):
		account, created = Account{ID: uuid.NewString(), Login: AdminLogin, Kind: Human, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}, CreatedAt: now, UpdatedAt: now}, true
		if err = insertAccount(ctx, tx, account); err != nil {
			return Account{}, false, 0, accountWriteError(err)
		}
		if err = insertAccountRoles(ctx, tx, account.ID, account.RoleIDs); err != nil {
			return Account{}, false, 0, err
		}
		for _, key := range []string{"password_epoch:", "account_epoch:"} {
			if _, err = tx.ExecContext(ctx, "INSERT INTO metadata(key,value) VALUES(?,0)", key+account.ID); err != nil {
				return Account{}, false, 0, err
			}
		}
	case err != nil:
		return Account{}, false, 0, err
	case account.Kind != Human:
		return Account{}, false, 0, ErrInvalid
	default:
		if !slices.Contains(account.RoleIDs, authz.AdministratorRoleID) {
			if err = insertAccountRoles(ctx, tx, account.ID, []string{authz.AdministratorRoleID}); err != nil {
				return Account{}, false, 0, err
			}
			account.RoleIDs, _ = canonicalRoleIDs(append(account.RoleIDs, authz.AdministratorRoleID))
		}
		account.Enabled, account.UpdatedAt = true, now
		if _, err = tx.ExecContext(ctx, "UPDATE accounts SET enabled=1,updated_at=? WHERE id=?", now, account.ID); err != nil {
			return Account{}, false, 0, err
		}
		for _, key := range []string{"password_epoch:", "account_epoch:"} {
			if _, err = tx.ExecContext(ctx, "UPDATE metadata SET value=value+1 WHERE key=?", key+account.ID); err != nil {
				return Account{}, false, 0, err
			}
		}
		if err = revokeAccountAuth(ctx, tx, account.ID, now, false); err != nil {
			return Account{}, false, 0, err
		}
	}
	if err = insertCredential(ctx, tx, account.ID, hashes.Verifier, hashes.Console, now); err != nil {
		return Account{}, false, 0, err
	}
	setOperationTarget(ctx, account.ID)
	if revision, err = s.finishMutation(ctx, tx); err != nil {
		return Account{}, false, 0, err
	}
	return account, created, revision, nil
}

func (s *store) bootstrap(ctx context.Context, login, displayName string, encoded, console []byte) (Account, int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Account{}, 0, err
	}
	defer tx.Rollback()
	var count int
	var revision int64
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM accounts").Scan(&count); err != nil {
		return Account{}, 0, err
	}
	if err = tx.QueryRowContext(ctx, "SELECT value FROM metadata WHERE key='revision'").Scan(&revision); err != nil {
		return Account{}, 0, err
	}
	if count != 0 || revision != 0 {
		return Account{}, 0, ErrConflict
	}
	now := time.Now().Unix()
	account := Account{ID: uuid.NewString(), Login: login, DisplayName: displayName, Kind: Human, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}, CreatedAt: now, UpdatedAt: now}
	if err = insertAccount(ctx, tx, account); err != nil {
		return Account{}, 0, accountWriteError(err)
	}
	if err = insertAccountRoles(ctx, tx, account.ID, account.RoleIDs); err != nil {
		return Account{}, 0, err
	}
	if err = insertCredential(ctx, tx, account.ID, encoded, console, now); err != nil {
		return Account{}, 0, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO metadata(key,value) VALUES(?,0)", "password_epoch:"+account.ID); err != nil {
		return Account{}, 0, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO metadata(key,value) VALUES(?,0)", "account_epoch:"+account.ID); err != nil {
		return Account{}, 0, err
	}
	setOperationTarget(ctx, account.ID)
	revision, err = s.finishMutation(ctx, tx)
	if err != nil {
		return Account{}, 0, err
	}
	return account, revision, nil
}

func (s *store) CreateAccount(ctx context.Context, input CreateAccountInput, expectedRevision int64) (Account, int64, error) {
	var err error
	input.Login, err = canonicalLogin(input.Login)
	if err != nil {
		return Account{}, 0, err
	}
	input.RoleIDs, err = canonicalRoleIDs(input.RoleIDs)
	if err != nil {
		return Account{}, 0, err
	}
	if err = validateAccountFields(input.Login, input.DisplayName, input.Kind); err != nil {
		return Account{}, 0, err
	}
	tx, err := s.beginMutation(ctx, expectedRevision)
	if err != nil {
		return Account{}, 0, err
	}
	defer tx.Rollback()
	return s.createAccount(ctx, tx, Account{Login: input.Login, DisplayName: input.DisplayName, Kind: input.Kind, Enabled: input.Enabled, RoleIDs: input.RoleIDs})
}

// createAccount gives account its ID and times, stores it and commits tx.
func (s *store) createAccount(ctx context.Context, tx *sql.Tx, account Account) (Account, int64, error) {
	var count int
	err := tx.QueryRowContext(ctx, "SELECT count(*) FROM accounts").Scan(&count)
	if err != nil {
		return Account{}, 0, err
	}
	if count >= MaxAccounts {
		return Account{}, 0, ErrAccountLimit
	}
	account.ID, account.CreatedAt = uuid.NewString(), time.Now().Unix()
	account.UpdatedAt = account.CreatedAt
	if err = insertAccount(ctx, tx, account); err != nil {
		return Account{}, 0, accountWriteError(err)
	}
	if err = insertAccountRoles(ctx, tx, account.ID, account.RoleIDs); err != nil {
		return Account{}, 0, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO metadata(key,value) VALUES(?,0)", "password_epoch:"+account.ID); err != nil {
		return Account{}, 0, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO metadata(key,value) VALUES(?,0)", "account_epoch:"+account.ID); err != nil {
		return Account{}, 0, err
	}
	setOperationTarget(ctx, account.ID)

	revision, err := s.finishMutation(ctx, tx)
	if err != nil {
		return Account{}, 0, err
	}
	return account, revision, nil
}

func (s *store) UpdateAccount(ctx context.Context, id string, expectedRevision int64, input UpdateAccountInput) (Account, int64, error) {
	tx, err := s.beginMutation(ctx, expectedRevision)
	if err != nil {
		return Account{}, 0, err
	}
	defer tx.Rollback()
	account, err := accountByID(ctx, tx, id)
	if err != nil {
		return Account{}, 0, err
	}
	if account.External != nil && changesProviderAccount(account, input) {
		return Account{}, 0, ErrProviderAccount
	}
	return s.updateAccount(ctx, tx, account, input)
}

// changesProviderAccount reports whether input changes what a provider account's sign-ins decide: anything but whether
// it is enabled.
func changesProviderAccount(account Account, input UpdateAccountInput) bool {
	if input.RoleIDs != nil {
		roleIDs, err := canonicalRoleIDs(*input.RoleIDs)
		if err != nil || !slices.Equal(roleIDs, account.RoleIDs) {
			return true
		}
	}
	return input.Login != nil && *input.Login != account.Login || input.DisplayName != nil && *input.DisplayName != account.DisplayName ||
		input.Kind != nil && *input.Kind != account.Kind
}

// updateAccount applies input to account, as tx read it, and commits tx.
func (s *store) updateAccount(ctx context.Context, tx *sql.Tx, account Account, input UpdateAccountInput) (Account, int64, error) {
	var err error
	id := account.ID
	if input.Login != nil {
		account.Login, err = canonicalLogin(*input.Login)
		if err != nil {
			return Account{}, 0, err
		}
	}
	if input.DisplayName != nil {
		account.DisplayName = *input.DisplayName
	}
	if input.Kind != nil {
		account.Kind = *input.Kind
	}
	if input.Enabled != nil {
		account.Enabled = *input.Enabled
	}
	rolesChanged := false
	if input.RoleIDs != nil {
		roleIDs, err := canonicalRoleIDs(*input.RoleIDs)
		if err != nil {
			return Account{}, 0, err
		}
		rolesChanged = !slices.Equal(account.RoleIDs, roleIDs)
		if rolesChanged {
			if _, err = tx.ExecContext(ctx, "DELETE FROM account_roles WHERE account_id=?", id); err != nil {
				return Account{}, 0, err
			}
			if err = insertAccountRoles(ctx, tx, id, roleIDs); err != nil {
				return Account{}, 0, err
			}
		}
		account.RoleIDs = roleIDs
	}
	if err = validateAccountFields(account.Login, account.DisplayName, account.Kind); err != nil {
		return Account{}, 0, err
	}
	if account.Kind == Service {
		var hasPassword int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM password_credentials WHERE account_id=?", id).Scan(&hasPassword); err != nil {
			return Account{}, 0, err
		}
		if hasPassword != 0 {
			return Account{}, 0, ErrInvalid
		}
	}
	if err = keepConsoleBinding(ctx, tx, account); err != nil {
		return Account{}, 0, err
	}
	account.UpdatedAt = time.Now().Unix()
	if _, err = tx.ExecContext(ctx, "UPDATE accounts SET login=?,display_name=?,kind=?,enabled=?,updated_at=? WHERE id=?", account.Login, account.DisplayName, account.Kind, account.Enabled, account.UpdatedAt, id); err != nil {
		return Account{}, 0, accountWriteError(err)
	}
	if _, err = tx.ExecContext(ctx, "UPDATE metadata SET value=value+1 WHERE key=?", "account_epoch:"+id); err != nil {
		return Account{}, 0, err
	}
	if rolesChanged && account.Enabled {
		if _, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE account_id=?", id); err != nil {
			return Account{}, 0, err
		}
	}
	if !account.Enabled {
		if err = revokeAccountAuth(ctx, tx, id, account.UpdatedAt, false); err != nil {
			return Account{}, 0, err
		}
	}
	revision, err := s.finishMutation(ctx, tx)
	if err != nil {
		return Account{}, 0, err
	}
	return account, revision, nil
}

// SetPassword sets an account's password, with console, its ConsoleHash, which the account admin's password needs and
// no other's takes (#538, consoleAccount). The caller hashes console outside the authorization lock.
func (s *store) SetPassword(ctx context.Context, id string, expectedRevision int64, password, console []byte) (int64, error) {
	account, err := s.GetAccount(ctx, id)
	if err != nil {
		return 0, err
	}
	if account.External != nil {
		return 0, ErrProviderAccount
	}
	if account.Kind != Human {
		return 0, ErrInvalid
	}
	encoded, err := hashPasswordWithPolicy(ctx, password, account.Login, account.DisplayName)
	if err != nil {
		return 0, err
	}
	tx, err := s.beginMutation(ctx, expectedRevision)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	current, err := accountByID(ctx, tx, id)
	if err != nil {
		return 0, err
	}
	if current.Kind != Human {
		return 0, ErrInvalid
	}
	if current.Login != account.Login || current.DisplayName != account.DisplayName {
		return 0, ErrConflict
	}
	if (console != nil) != consoleAccount(current.Login, current.Kind) || console != nil && !ValidConsoleHash(console) {
		return 0, ErrInvalid
	}
	now := time.Now().Unix()
	if err = insertCredential(ctx, tx, id, encoded, console, now); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE accounts SET updated_at=? WHERE id=?", now, id); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE metadata SET value=value+1 WHERE key=?", "password_epoch:"+id); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE metadata SET value=value+1 WHERE key=?", "account_epoch:"+id); err != nil {
		return 0, err
	}
	if err = revokeAccountAuth(ctx, tx, id, now, true); err != nil {
		return 0, err
	}
	return s.finishMutation(ctx, tx)
}

func (s *store) GetAccount(ctx context.Context, id string) (Account, error) {
	return accountByID(ctx, s.db, id)
}

// AccountByLogin returns the account with that login.
func (s *store) AccountByLogin(ctx context.Context, login string) (Account, error) {
	return accountByLogin(ctx, s.db, login)
}

func (s *store) ListAccounts(ctx context.Context, afterLogin string, limit int) (AccountPage, error) {
	if limit < 1 || limit > MaxAccountPageSize {
		return AccountPage{}, ErrInvalid
	}
	cursor := ""
	if afterLogin != "" {
		var err error
		cursor, err = canonicalLogin(afterLogin)
		if err != nil {
			return AccountPage{}, err
		}
	}
	rows, err := s.db.QueryContext(ctx, "SELECT "+accountColumns+" WHERE a.login>? ORDER BY a.login LIMIT ?", cursor, limit+1)
	if err != nil {
		return AccountPage{}, err
	}
	accounts := make([]Account, 0, limit+1)
	for rows.Next() {
		account, err := scanAccount(rows.Scan)
		if err != nil {
			rows.Close()
			return AccountPage{}, err
		}
		accounts = append(accounts, account)
	}
	err = rows.Err()
	if closeErr := rows.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return AccountPage{}, err
	}
	hasNext := len(accounts) > limit
	if hasNext {
		accounts = accounts[:limit]
	}
	page := AccountPage{Items: accounts}
	if len(accounts) == 0 {
		return page, nil
	}
	if hasNext {
		page.NextCursor = accounts[len(accounts)-1].Login
	}
	indices := make(map[string]int, len(accounts))
	var query strings.Builder
	query.WriteString("SELECT account_id,role_id FROM account_roles WHERE account_id IN (")
	args := make([]any, len(accounts))
	for i := range accounts {
		if i != 0 {
			query.WriteByte(',')
		}
		query.WriteByte('?')
		args[i] = accounts[i].ID
		accounts[i].RoleIDs = make([]string, 0)
		indices[accounts[i].ID] = i
	}
	query.WriteString(") ORDER BY account_id,role_id")
	roleRows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return AccountPage{}, err
	}
	for roleRows.Next() {
		var accountID, roleID string
		if err = roleRows.Scan(&accountID, &roleID); err != nil {
			roleRows.Close()
			return AccountPage{}, err
		}
		accounts[indices[accountID]].RoleIDs = append(accounts[indices[accountID]].RoleIDs, roleID)
	}
	err = roleRows.Err()
	if closeErr := roleRows.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return AccountPage{}, err
	}
	return page, nil
}

func (s *store) DeleteAccount(ctx context.Context, id string, expectedRevision int64) error {
	tx, err := s.beginMutation(ctx, expectedRevision)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = accountByID(ctx, tx, id); err != nil {
		return err
	}
	now := time.Now().Unix()
	if _, err = tx.ExecContext(ctx, "INSERT INTO tombstones(account_id,deleted_at) VALUES(?,?)", id, now); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM accounts WHERE id=?", id); err != nil {
		return err
	}
	_, err = s.finishMutation(ctx, tx)
	return err
}

func (s *store) DisableAccount(ctx context.Context, id string, expectedRevision int64) error {
	disabled := false
	_, _, err := s.UpdateAccount(ctx, id, expectedRevision, UpdateAccountInput{Enabled: &disabled})
	return err
}

func (s *store) VerifyPassword(ctx context.Context, id string, candidate []byte) (bool, error) {
	// One prompt at a time, so that answers given at once are limited as those given in turn.
	s.prompts.Lock()
	defer s.prompts.Unlock()
	bucket := s.bucketHash("prompt", []byte(id))
	if err := s.beginPrompt(ctx, bucket, time.Now().Unix()); err != nil {
		return false, err
	}
	valid := false
	if len(candidate) <= 512 { // longer than any password the policy stores: wrong, not a policy refusal of a new one
		var err error
		if valid, err = s.verifyPasswordForAccount(ctx, id, nil, candidate); err != nil {
			return false, err
		}
	}
	// An answer checked counts, whether or not its client is still there.
	if err := s.recordPrompt(context.WithoutCancel(ctx), bucket, valid, time.Now().Unix()); err != nil {
		return false, err
	}
	return valid, nil
}

func (s *store) verifyPasswordForAccount(ctx context.Context, id string, known *Account, candidate []byte) (bool, error) {
	var enabled int
	var kind AccountKind
	if known != nil {
		kind = known.Kind
		if known.Enabled {
			enabled = 1
		}
	} else {
		if id == "" {
			return verifyPasswordHash(ctx, dummyPasswordHash, candidate)
		}
		err := s.db.QueryRowContext(ctx, "SELECT enabled,kind FROM accounts WHERE id=?", id).Scan(&enabled, &kind)
		if err == sql.ErrNoRows {
			return verifyPasswordHash(ctx, dummyPasswordHash, candidate)
		}
		if err != nil {
			return false, err
		}
	}
	if enabled != 1 || kind != Human {
		return verifyPasswordHash(ctx, dummyPasswordHash, candidate)
	}
	var salt, digest []byte
	var memory, timeCost, parallel, version int
	err := s.db.QueryRowContext(ctx, `SELECT salt,hash,memory_kib,time_cost,parallelism,algorithm_version FROM password_credentials WHERE account_id=?`, id).
		Scan(&salt, &digest, &memory, &timeCost, &parallel, &version)
	if err == sql.ErrNoRows {
		return verifyPasswordHash(ctx, dummyPasswordHash, candidate)
	}
	if err != nil {
		return false, err
	}
	encoded := []byte(fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", version, memory, timeCost, parallel, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(digest)))
	ok, err := verifyPasswordHash(ctx, encoded, candidate)
	if err != nil || !ok || !hashNeedsUpgrade(encoded) {
		return ok, err
	}
	rehash, err := hashPassword(ctx, candidate)
	if err != nil {
		return false, err
	}
	s.rehashCredential(ctx, id, salt, digest, rehash)
	return true, nil
}

func (s *store) rehashCredential(ctx context.Context, id string, oldSalt, oldHash, encoded []byte) {
	p, err := parsePasswordHash(encoded)
	if err != nil {
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE password_credentials SET salt=?,hash=?,algorithm_version=?,memory_kib=?,time_cost=?,parallelism=?,updated_at=unixepoch()
		WHERE account_id=? AND salt=? AND hash=?`, p.salt, p.hash, argonVersion, p.memory, p.time, p.threads, id, oldSalt, oldHash)
	if err != nil {
		return
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return
	}
	_, _ = s.finishMutation(ctx, tx)
}

var dummyPasswordHash = []byte("$argon2id$v=19$m=65536,t=3,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
var customRoleIDPattern = regexp.MustCompile(`^rol_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func canonicalLogin(login string) (string, error) {
	if len(login) < 3 || len(login) > 64 {
		return "", ErrInvalid
	}
	var canonical []byte
	for i := 0; i < len(login); i++ {
		c := login[i]
		if c >= 'A' && c <= 'Z' {
			if canonical == nil {
				canonical = []byte(login)
			}
			c += 'a' - 'A'
			canonical[i] = c
		}
		if i == 0 && !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return "", ErrInvalid
		}
		if i > 0 && !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", rune(c))) {
			return "", ErrInvalid
		}
	}
	if canonical == nil {
		return login, nil
	}
	return string(canonical), nil
}

func validateAccountFields(login, display string, kind AccountKind) error {
	if len(login) < 3 || len(login) > 64 || !utf8.ValidString(display) || utf8.RuneCountInString(display) > 128 || strings.IndexByte(display, 0) >= 0 || (kind != Human && kind != Service) {
		return ErrInvalid
	}
	if !(login[0] >= 'a' && login[0] <= 'z' || login[0] >= '0' && login[0] <= '9') {
		return ErrInvalid
	}
	for i := 1; i < len(login); i++ {
		c := login[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", rune(c))) {
			return ErrInvalid
		}
	}
	return nil
}

func insertAccount(ctx context.Context, tx *sql.Tx, a Account) error {
	var tombstoned int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM tombstones WHERE account_id=?", a.ID).Scan(&tombstoned); err != nil {
		return err
	}
	if tombstoned != 0 {
		return ErrConflict
	}
	enabled := 0
	if a.Enabled {
		enabled = 1
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO accounts(id,login,display_name,kind,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?)", a.ID, a.Login, a.DisplayName, a.Kind, enabled, a.CreatedAt, a.UpdatedAt)
	if err != nil || a.External == nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO external_identities(account_id,issuer,subject) VALUES(?,?,?)", a.ID, a.External.Issuer, a.External.Subject)
	return err
}

type accountQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// accountColumns are what scanAccount reads, and the tables they come from.
const accountColumns = `a.id,a.login,a.display_name,a.kind,a.enabled,a.created_at,a.updated_at,e.issuer,e.subject
	FROM accounts a LEFT JOIN external_identities e ON e.account_id=a.id`

// scanAccount reads an account without its roles.
func scanAccount(scan func(...any) error) (Account, error) {
	var a Account
	var issuer, subject sql.NullString
	err := scan(&a.ID, &a.Login, &a.DisplayName, &a.Kind, &a.Enabled, &a.CreatedAt, &a.UpdatedAt, &issuer, &subject)
	if issuer.Valid {
		a.External = &ExternalIdentity{Issuer: issuer.String, Subject: subject.String}
	}
	return a, err
}

func accountByID(ctx context.Context, q accountQueryer, id string) (Account, error) {
	a, err := scanAccount(q.QueryRowContext(ctx, "SELECT "+accountColumns+" WHERE a.id=?", id).Scan)
	if err == sql.ErrNoRows {
		return Account{}, ErrNotFound
	}
	if err != nil {
		return Account{}, err
	}
	a.RoleIDs, err = accountRoleIDs(ctx, q, id)
	return a, err
}

func accountRoleIDs(ctx context.Context, q accountQueryer, id string) ([]string, error) {
	rows, err := q.QueryContext(ctx, "SELECT role_id FROM account_roles WHERE account_id=? ORDER BY role_id", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var roleID string
		if err = rows.Scan(&roleID); err != nil {
			return nil, err
		}
		ids = append(ids, roleID)
	}
	return ids, rows.Err()
}

func (s *store) beginMutation(ctx context.Context, expected int64) (*sql.Tx, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	var current int64
	if err = tx.QueryRowContext(ctx, "SELECT value FROM metadata WHERE key='revision'").Scan(&current); err != nil {
		tx.Rollback()
		return nil, err
	}
	if current != expected {
		tx.Rollback()
		return nil, ErrConflict
	}
	return tx, nil
}

// validateAdministratorInvariant is the check of the whole store that every change of accounts, passwords and tokens
// ends in: an enabled administrator with a password remains, and a provider account is human, is not named admin, and
// has no password, hence no console credential, and no API token.
func validateAdministratorInvariant(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) error {
	var valid int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM accounts a JOIN account_roles r ON r.account_id=a.id AND r.role_id=?
		JOIN password_credentials c ON c.account_id=a.id WHERE a.kind='human' AND a.enabled=1`, authz.AdministratorRoleID).Scan(&valid)
	if err != nil {
		return err
	}
	if valid < 1 {
		return ErrInvariant
	}
	var broken int
	err = q.QueryRowContext(ctx, `SELECT count(*) FROM external_identities e JOIN accounts a ON a.id=e.account_id WHERE a.kind<>'human' OR a.login=?
		OR EXISTS (SELECT 1 FROM password_credentials c WHERE c.account_id=a.id) OR EXISTS (SELECT 1 FROM api_tokens t WHERE t.account_id=a.id)`, AdminLogin).Scan(&broken)
	if err != nil {
		return err
	}
	if broken != 0 {
		return ErrInvalid
	}
	return nil
}

func canonicalRoleIDs(roleIDs []string) ([]string, error) {
	if len(roleIDs) > MaxRoleAssignments {
		return nil, ErrInvalid
	}
	ids := slices.Clone(roleIDs)
	slices.Sort(ids)
	for i, id := range ids {
		if id != authz.AdministratorRoleID && id != authz.ReadOnlyRoleID && !customRoleIDPattern.MatchString(id) {
			return nil, ErrInvalid
		}
		if i > 0 && ids[i-1] == id {
			return nil, ErrInvalid
		}
	}
	return ids, nil
}

func insertAccountRoles(ctx context.Context, tx *sql.Tx, accountID string, roleIDs []string) error {
	for _, roleID := range roleIDs {
		if _, err := tx.ExecContext(ctx, "INSERT INTO account_roles(account_id,role_id) VALUES(?,?)", accountID, roleID); err != nil {
			return err
		}
	}
	return nil
}

func (s *store) ValidateAdministratorInvariant(ctx context.Context) error {
	return validateAdministratorInvariant(ctx, s.db)
}

// finishMutation commits a change of the accounts or their credentials, and tells OnChange.
func (s *store) finishMutation(ctx context.Context, tx *sql.Tx) (int64, error) {
	revision, err := finishTokenMutation(ctx, tx)
	if err == nil {
		s.changed()
	}
	return revision, err
}

// finishTokenMutation commits a change of the API tokens alone, which the settings repository leaves out.
func finishTokenMutation(ctx context.Context, tx *sql.Tx) (int64, error) {
	if err := validateAdministratorInvariant(ctx, tx); err != nil {
		return 0, err
	}
	var revision int64
	if err := tx.QueryRowContext(ctx, "SELECT value+1 FROM metadata WHERE key='revision'").Scan(&revision); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE metadata SET value=? WHERE key='revision'", revision); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO revisions(revision,created_at) VALUES(?,unixepoch())", revision); err != nil {
		return 0, err
	}
	if err := persistOperation(ctx, tx, revision); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

// OnChange calls fn after each commit that changes the accounts or their credentials, not API tokens alone. fn must
// not block. It is set before the store is shared.
func (s *store) OnChange(fn func()) { s.onChange = fn }

func (s *store) changed() {
	if s.onChange != nil {
		s.onChange()
	}
}

// insertCredential sets an account's password, and its console hash: console, or none when nil, so a hash never
// outlives the password it was made from.
func insertCredential(ctx context.Context, tx *sql.Tx, id string, encoded, console []byte, now int64) error {
	p, err := parsePasswordHash(encoded)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO password_credentials(account_id,salt,hash,algorithm_version,memory_kib,time_cost,parallelism,updated_at)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(account_id) DO UPDATE SET salt=excluded.salt,hash=excluded.hash,algorithm_version=excluded.algorithm_version,memory_kib=excluded.memory_kib,time_cost=excluded.time_cost,parallelism=excluded.parallelism,updated_at=excluded.updated_at`,
		id, p.salt, p.hash, argonVersion, p.memory, p.time, p.threads, now)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM console_credentials WHERE account_id=?", id); err != nil || console == nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO console_credentials(account_id,hash) VALUES(?,?)", id, string(console))
	return err
}

// consoleAccount reports the account whose password carries a console hash (#538): the human account admin, whatever
// its roles, so taking its administrator role away and giving it back keeps the hash its password needs.
func consoleAccount(login string, kind AccountKind) bool { return login == AdminLogin && kind == Human }

// keepConsoleBinding keeps account's console hash where consoleAccount needs it: an account that gives up the login
// admin drops its hash, and one with a password cannot take the login without one, which only a new password makes.
func keepConsoleBinding(ctx context.Context, tx *sql.Tx, account Account) error {
	if !consoleAccount(account.Login, account.Kind) {
		_, err := tx.ExecContext(ctx, "DELETE FROM console_credentials WHERE account_id=?", account.ID)
		return err
	}
	var missing int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM password_credentials p WHERE p.account_id=? AND NOT EXISTS (SELECT 1 FROM console_credentials k WHERE k.account_id=p.account_id)", account.ID).Scan(&missing); err != nil {
		return err
	}
	if missing != 0 {
		return ErrInvalid
	}
	return nil
}

// MainAdmin reports the web interface's main administrator, whose password is also the console account admin's
// (#535): the human account with the login admin, while it holds the administrator role. Any other account, even one
// that took the login, never reaches the console.
func MainAdmin(account Account) bool {
	return account.Login == AdminLogin && account.Kind == Human && slices.Contains(account.RoleIDs, authz.AdministratorRoleID)
}

func (s *store) ConsolePasswordHash(ctx context.Context) ([]byte, error) {
	account, err := accountByLogin(ctx, s.db, AdminLogin)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil || !MainAdmin(account) {
		return nil, err
	}
	var hash []byte
	err = s.db.QueryRowContext(ctx, "SELECT hash FROM console_credentials WHERE account_id=?", account.ID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return hash, err
}

func revokeAccountAuth(ctx context.Context, tx *sql.Tx, id string, now int64, passwordOnly bool) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE account_id=?", id); err != nil {
		return err
	}
	query := "UPDATE api_tokens SET revoked_at=? WHERE account_id=? AND revoked_at IS NULL"
	if passwordOnly {
		query += " AND revoke_on_password_change=1"
	}
	_, err := tx.ExecContext(ctx, query, now, id)
	return err
}

func accountWriteError(err error) error {
	if errors.Is(err, sqlite3.CONSTRAINT_UNIQUE) || errors.Is(err, sqlite3.CONSTRAINT_PRIMARYKEY) {
		return ErrDuplicate
	}
	return err
}
