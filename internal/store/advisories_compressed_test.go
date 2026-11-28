// SPDX-License-Identifier: Apache-2.0

package store

import (
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/varde/internal/advisory"
)

// New advisories are stored compressed; rows written before migration
// 0037 keep their plain JSON and read the same.
func TestAdvisoriesCompressedAndPlain(t *testing.T) {
	s, _ := openTest(t)
	ctx := t.Context()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	details := strings.Repeat("A long description that repeats. ", 200)
	rec := AdvisoryRecord{AppID: "immich", Vuln: advisory.Vulnerability{ID: "GHSA-new", Modified: now, Details: details}, CVSS: 7.5, SeverityLabel: "high"}
	if err := s.ReplaceAdvisories(ctx, "immich", "github", []AdvisoryRecord{rec}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO advisories (app_id, source, id, osv_json, modified, aliases_json, severity_label, fetched_at)
		VALUES ('immich', 'osv', 'GHSA-old', '{"id":"GHSA-old","modified":"2026-01-01T00:00:00Z","summary":"plain"}', 0, '[]', '', 0)`); err != nil {
		t.Fatal(err)
	}
	var plain string
	var packed []byte
	if err := s.db.QueryRowContext(ctx, `SELECT osv_json, osv_zstd FROM advisories WHERE id = 'GHSA-new'`).Scan(&plain, &packed); err != nil {
		t.Fatal(err)
	}
	if plain != "" || len(packed) == 0 || len(packed) > len(details)/5 {
		t.Errorf("stored %d plain bytes and %d compressed bytes for %d bytes of text", len(plain), len(packed), len(details))
	}
	recs, err := s.Advisories(ctx, "immich")
	if err != nil || len(recs) != 2 {
		t.Fatalf("read: %v %d", err, len(recs))
	}
	byID := map[string]AdvisoryRecord{}
	for _, r := range recs {
		byID[r.Vuln.ID] = r
	}
	if r := byID["GHSA-new"]; r.Vuln.Details != details || r.CVSS != 7.5 {
		t.Errorf("compressed advisory read back as %+v", r.Vuln.ID)
	}
	if byID["GHSA-old"].Vuln.Summary != "plain" {
		t.Errorf("plain advisory read back as %+v", byID["GHSA-old"].Vuln)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE advisories SET osv_zstd = x'00010203' WHERE id = 'GHSA-new'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Advisories(ctx, "immich"); err == nil {
		t.Error("a corrupt compressed document was accepted")
	}
}
