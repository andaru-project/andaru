-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Results of diagnostics are not kept, and those saved before are erased. VACUUM writes the database anew without the
-- pages of deleted rows, those an older version pruned included, and the checkpoint moves that from the write-ahead log
-- to the database file. The table goes last: while it exists, an erasure that failed is tried again at the next open.
DELETE FROM diagnostic_runs;
VACUUM;
PRAGMA wal_checkpoint(TRUNCATE);
DROP TABLE diagnostic_runs;
