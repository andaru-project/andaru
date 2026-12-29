-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Results of diagnostics are not kept, and those saved before are erased: secure_delete overwrites them with zeros.
PRAGMA secure_delete = ON;
DROP TABLE IF EXISTS diagnostic_runs;
PRAGMA secure_delete = OFF;
