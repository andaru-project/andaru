package config

import (
	"context"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

// PruneHistory removes the saved versions older than the newest keep, but those protect holds, with what only they
// recorded: their object versions no kept version reads, their pins, and the documents no kept version names
// (#402). keep 0 is the saved head's setting. With dryRun it removes nothing. It returns how many versions it
// removes and the versions the store holds afterwards.
func (s *Store) PruneHistory(ctx context.Context, keep int, protect func(Version) bool, dryRun bool) (removed int, held map[Version]bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	release, e := s.acquire(ctx)
	if e != nil {
		return 0, nil, e
	}
	defer release()
	conn, e := s.configDB.Conn(ctx)
	if e != nil {
		return 0, nil, diagnostic("prune-config-connect", e)
	}
	defer conn.Close()
	if e = verifyPragmas(ctx, conn, false); e != nil {
		return 0, nil, e
	}
	if _, e = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); e != nil {
		conn.Raw(func(any) error { return driver.ErrBadConn })
		return 0, nil, diagnostic("prune-config-begin", e)
	}
	committed := false
	defer func() {
		if !committed {
			if _, e := conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK"); e != nil {
				conn.Raw(func(any) error { return driver.ErrBadConn })
			}
		}
	}()
	if keep == 0 {
		var body []byte
		if e = conn.QueryRowContext(ctx, "SELECT d.body FROM pointers p JOIN versions v ON v.id=p.version_id JOIN documents d ON d.sha256=v.config_sha256 WHERE p.name='saved'").Scan(&body); e != nil {
			return 0, nil, diagnostic("prune-config-head", e)
		}
		var head struct {
			System *systemSettings `json:"system"`
		}
		if e = json.Unmarshal(body, &head); e != nil {
			return 0, nil, diagnostic("prune-config-setting", e)
		}
		keep = DefaultKeepSavedVersions
		if head.System != nil {
			keep = head.System.History.KeepSavedVersions
		}
	}
	rows, e := conn.QueryContext(ctx, "SELECT id FROM versions ORDER BY id DESC")
	if e != nil {
		return 0, nil, diagnostic("prune-config-versions", e)
	}
	held = map[Version]bool{}
	pruned, kept := []int64{}, []int64{}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return 0, nil, diagnostic("prune-config-versions", e)
		}
		v := Version(strconv.FormatInt(id, 10))
		if len(kept) < keep || protect(v) {
			kept = append(kept, id)
			held[v] = true
		} else {
			pruned = append(pruned, id)
		}
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return 0, nil, diagnostic("prune-config-versions", e)
	}
	if dryRun || len(pruned) == 0 {
		return len(pruned), held, nil
	}
	gone, _ := json.Marshal(pruned)
	stay, _ := json.Marshal(kept)
	statements := []string{}
	for _, table := range changeTables {
		// A pruned version's object version stays while a kept version reads it: one from it up to the object's
		// next version.
		statements = append(statements, `DELETE FROM `+table+` WHERE version_id IN (SELECT value FROM json_each(?1)) AND NOT EXISTS (SELECT 1 FROM json_each(?2) k WHERE k.value>=`+table+`.version_id AND k.value<coalesce((SELECT min(n.version_id) FROM `+table+` n WHERE n.collection=`+table+`.collection AND n.object_id=`+table+`.object_id AND n.version_id>`+table+`.version_id),9223372036854775807))`)
	}
	statements = append(statements,
		"DELETE FROM version_writers WHERE version_id IN (SELECT value FROM json_each(?1))",
		"DELETE FROM addon_pins WHERE version_id IN (SELECT value FROM json_each(?1))",
		"UPDATE versions SET parent_id=NULL WHERE parent_id IN (SELECT value FROM json_each(?1))",
		"DELETE FROM versions WHERE id IN (SELECT value FROM json_each(?1))")
	for i, statement := range statements {
		args := []any{string(gone)}
		if i < len(changeTables) {
			args = append(args, string(stay))
		}
		if _, e = conn.ExecContext(ctx, statement, args...); e != nil {
			return 0, nil, diagnostic("prune-config-delete", e)
		}
	}
	if _, e = conn.ExecContext(ctx, "DELETE FROM documents WHERE sha256 NOT IN (SELECT config_sha256 FROM versions)"); e != nil {
		return 0, nil, diagnostic("prune-config-documents", e)
	}
	secrets := []string{}
	rows, e = conn.QueryContext(ctx, "SELECT DISTINCT secrets_sha256 FROM versions")
	if e != nil {
		return 0, nil, diagnostic("prune-config-secrets", e)
	}
	for rows.Next() {
		var sum []byte
		if e = rows.Scan(&sum); e != nil {
			rows.Close()
			return 0, nil, diagnostic("prune-config-secrets", e)
		}
		secrets = append(secrets, hex.EncodeToString(sum))
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return 0, nil, diagnostic("prune-config-secrets", e)
	}
	if _, e = conn.ExecContext(ctx, "COMMIT"); e != nil {
		return 0, nil, diagnostic("prune-config-commit", e)
	}
	committed = true
	// The secrets go after the versions that named them: a crash between leaves documents the next prune removes.
	// secure_delete overwrites them.
	names, _ := json.Marshal(secrets)
	sec, e := s.secretDB.Conn(ctx)
	if e != nil {
		return 0, nil, diagnostic("prune-secrets-connect", e)
	}
	defer sec.Close()
	if e = verifyPragmas(ctx, sec, true); e != nil {
		return 0, nil, e
	}
	if _, e = sec.ExecContext(ctx, "DELETE FROM documents WHERE lower(hex(sha256)) NOT IN (SELECT value FROM json_each(?))", string(names)); e != nil {
		return 0, nil, diagnostic("prune-secrets-delete", e)
	}
	return len(pruned), held, nil
}
