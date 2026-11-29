-- SPDX-License-Identifier: Apache-2.0
-- The OSV document of an advisory compressed with zstd. Rows written from
-- here on keep osv_json empty and the document in osv_zstd; older rows keep
-- their plain JSON. The data package alone holds some tens of megabytes of
-- OSV JSON, which compresses about tenfold.
ALTER TABLE advisories ADD COLUMN osv_zstd BLOB;
