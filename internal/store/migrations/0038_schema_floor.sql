-- SPDX-License-Identifier: Apache-2.0
-- The oldest schema version a Varde binary must know to run on this
-- database. A binary whose newest migration is at least this version
-- starts on a database a newer Varde has migrated, so going back to the
-- previous release needs no restore. Migrations are additive and leave the
-- floor alone; one that an older binary could not run on carries the line
-- "-- varde: breaks-rollback" and raises the floor to its own version.
CREATE TABLE schema_floor (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
) STRICT;
-- 0037 stores advisories compressed, which a binary before it cannot read.
INSERT INTO schema_floor (id, version) VALUES (1, 37);
