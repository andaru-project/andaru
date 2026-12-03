package config

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
)

// PruneHistory removes the saved versions older than the newest keep, but those protect holds, with what only they
// recorded: their object versions no kept version reads, their pins, and the documents no kept version names
// (#402). keep 0 is the saved head's setting. With dryRun it removes nothing. It returns how many versions it
// removes and the versions the store holds afterwards.
func (s *Store) PruneHistory(ctx context.Context, keep int, protect func(id int64) bool, dryRun bool) (removed int, held map[Version]bool, err error) {
	err = s.withConfig(ctx, func(ctx context.Context, conn *sql.Conn) error {
		begin := "BEGIN IMMEDIATE"
		if dryRun {
			begin = "BEGIN" // a count only reads
		}
		if _, e := conn.ExecContext(ctx, begin); e != nil {
			conn.Raw(func(any) error { return driver.ErrBadConn })
			return diagnostic("prune-config-begin", e)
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
			if e := conn.QueryRowContext(ctx, "SELECT d.body FROM pointers p JOIN versions v ON v.id=p.version_id JOIN documents d ON d.sha256=v.config_sha256 WHERE p.name='saved'").Scan(&body); e != nil {
				return diagnostic("prune-config-head", e)
			}
			var head struct {
				System *systemSettings `json:"system"`
			}
			if e := json.Unmarshal(body, &head); e != nil {
				return diagnostic("prune-config-setting", e)
			}
			keep = DefaultKeepSavedVersions
			if head.System != nil {
				keep = head.System.History.KeepSavedVersions
			}
		}
		ids, e := column[int64](ctx, conn, "SELECT id FROM versions ORDER BY id DESC")
		if e != nil {
			return diagnostic("prune-config-versions", e)
		}
		// The newest version of each schema stays, for an older Andaru to fall back to (fallBack).
		newest, e := column[int64](ctx, conn, "SELECT max(id) FROM versions GROUP BY schema_version")
		if e != nil {
			return diagnostic("prune-config-schemas", e)
		}
		held = map[Version]bool{}
		pruned, kept := []int64{}, []int64{}
		for _, id := range ids {
			if len(kept) < keep || protect(id) || slices.Contains(newest, id) {
				kept = append(kept, id)
				held[Version(strconv.FormatInt(id, 10))] = true
			} else {
				pruned = append(pruned, id)
			}
		}
		removed = len(pruned)
		if dryRun {
			return nil
		}
		if removed > 0 {
			gone, _ := json.Marshal(pruned)
			for _, q := range []string{
				"DELETE FROM version_writers WHERE version_id IN (SELECT value FROM json_each(?))",
				"DELETE FROM addon_pins WHERE version_id IN (SELECT value FROM json_each(?))",
				"UPDATE versions SET parent_id=NULL WHERE parent_id IN (SELECT value FROM json_each(?))",
				"DELETE FROM versions WHERE id IN (SELECT value FROM json_each(?))",
			} {
				if _, e = conn.ExecContext(ctx, q, string(gone)); e != nil {
					return diagnostic("prune-config-versions", e)
				}
			}
			for _, t := range changeTables {
				// An object version of a version gone stays while a kept version reads it: one from it up to the
				// object's next version. This also finishes what an earlier prune left.
				if _, e = conn.ExecContext(ctx, `DELETE FROM `+t+` WHERE version_id NOT IN (SELECT id FROM versions) AND NOT EXISTS (SELECT 1 FROM versions k WHERE k.id>=`+t+`.version_id AND k.id<coalesce((SELECT min(n.version_id) FROM `+t+` n WHERE n.collection=`+t+`.collection AND n.object_id=`+t+`.object_id AND n.version_id>`+t+`.version_id),9223372036854775807))`); e != nil {
					return diagnostic("prune-config-changes", e)
				}
			}
			if _, e = conn.ExecContext(ctx, "DELETE FROM documents WHERE sha256 NOT IN (SELECT config_sha256 FROM versions)"); e != nil {
				return diagnostic("prune-config-documents", e)
			}
		}
		secrets, e := column[string](ctx, conn, "SELECT DISTINCT lower(hex(secrets_sha256)) FROM versions")
		if e != nil {
			return diagnostic("prune-config-secrets", e)
		}
		if _, e = conn.ExecContext(ctx, "COMMIT"); e != nil {
			return diagnostic("prune-config-commit", e)
		}
		committed = true
		// The secrets go after the versions that named them, on every prune, still holding the store, so no save's
		// document is half-written: what a crash or failure between leaves, the next prune removes. secure_delete
		// overwrites them.
		names, _ := json.Marshal(secrets)
		sec, e := s.secretDB.Conn(ctx)
		if e != nil {
			return diagnostic("prune-secrets-connect", e)
		}
		defer sec.Close()
		if e = verifyPragmas(ctx, sec, true); e != nil {
			return e
		}
		if _, e = sec.ExecContext(ctx, "DELETE FROM documents WHERE lower(hex(sha256)) NOT IN (SELECT value FROM json_each(?))", string(names)); e != nil {
			return diagnostic("prune-secrets-delete", e)
		}
		// secure_delete leaves the pages' old images in the WAL until a checkpoint.
		var busy, frames, done int
		if e = sec.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &done); e == nil && busy != 0 {
			e = errors.New("checkpoint busy") // the next prune checkpoints again
		}
		if e != nil {
			return diagnostic("prune-secrets-checkpoint", e)
		}
		return nil
	})
	return removed, held, err
}

// column reads a query's single column.
func column[T any](ctx context.Context, conn *sql.Conn, query string) ([]T, error) {
	rows, e := conn.QueryContext(ctx, query)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var v T
		if e = rows.Scan(&v); e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
