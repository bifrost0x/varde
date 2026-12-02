// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/varde/internal/advisory"
	"github.com/bifrost0x/varde/internal/inventory"
)

func openTest(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "varde.db")
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func container(id, name, image string) inventory.Workload {
	return inventory.Workload{
		Kind: inventory.KindContainer, RuntimeID: id, Name: name, State: "running",
		Container: &inventory.Container{ImageRef: image, ImageID: "sha256:" + id, Labels: map[string]string{"a": "b"}},
	}
}

func localHost(now time.Time) inventory.Host {
	return inventory.Host{ID: inventory.LocalHostID, Name: "nas", Kind: inventory.HostDocker, Source: inventory.SourceLocal, LastContact: now}
}

func TestOpenCreatesPrivateFileAndIsIdempotent(t *testing.T) {
	s, path := openTest(t)
	if err := s.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Errorf("database mode %o, want 600", perm)
		}
	}
	_ = s.Close()
	s2, err := Open(t.Context(), path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	_ = s2.Close()
}

// A database a newer Varde migrated additively still opens: the previous
// release starts after an upgrade, works on the data, and the newer
// release takes the database back afterwards.
func TestOpenRunsOnAdditiveNewerSchema(t *testing.T) {
	s, path := openTest(t)
	ctx := t.Context()
	for _, q := range []string{
		"ALTER TABLE advisories ADD COLUMN future_note TEXT NOT NULL DEFAULT ''",
		"CREATE TABLE future_things (id INTEGER PRIMARY KEY) STRICT",
		"INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, '9999_future.sql', 0)",
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()

	old, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("the older binary refused an additive newer schema: %v", err)
	}
	if old.NewerSchema() != 9999 {
		t.Errorf("NewerSchema() = %d", old.NewerSchema())
	}
	now := time.Now()
	rec := AdvisoryRecord{AppID: "immich", Vuln: advisory.Vulnerability{ID: "GHSA-a", Modified: now}}
	if err := old.ReplaceAdvisories(ctx, "immich", "github", []AdvisoryRecord{rec}, now); err != nil {
		t.Fatalf("write on the newer schema: %v", err)
	}
	if recs, err := old.Advisories(ctx, "immich"); err != nil || len(recs) != 1 {
		t.Fatalf("read on the newer schema: %v %d", err, len(recs))
	}
	var n int
	if err := old.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version = 9999").Scan(&n); err != nil || n != 1 {
		t.Fatalf("the newer migration record was touched: %v %d", err, n)
	}
	_ = old.Close()

	again, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	_ = again.Close()
}

// A newer migration that an older binary cannot run on raises the floor,
// and the older binary refuses the database instead of misreading it.
func TestOpenRefusesNewerSchemaAboveFloor(t *testing.T) {
	s, path := openTest(t)
	ctx := t.Context()
	for _, q := range []string{
		"INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, '9999_future.sql', 0)",
		"UPDATE schema_floor SET version = 9999 WHERE id = 1",
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	if _, err := Open(ctx, path); err == nil || !strings.Contains(err.Error(), "restore the backup") {
		t.Fatalf("expected a refusal that names the way back, got %v", err)
	}
}

// Without the floor table (a database from before migration 0038) a newer
// schema is refused, as before.
func TestOpenRefusesNewerSchemaWithoutFloor(t *testing.T) {
	s, path := openTest(t)
	ctx := t.Context()
	for _, q := range []string{
		"DROP TABLE schema_floor",
		"INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, '9999_future.sql', 0)",
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	if _, err := Open(ctx, path); err == nil {
		t.Fatal("expected refusal of a newer schema without a floor")
	}
}

// The marker raises the floor when its migration is applied; the floor
// starts at 37, the compressed advisories.
func TestBreaksRollbackMarker(t *testing.T) {
	if !hasLine("-- a\n  -- varde: breaks-rollback  \nALTER TABLE x ADD y;", breaksRollback) || hasLine("-- varde: breaks-rollback-not", breaksRollback) {
		t.Fatal("marker detection")
	}
	s, _ := openTest(t)
	var floor int
	if err := s.db.QueryRowContext(t.Context(), "SELECT version FROM schema_floor WHERE id = 1").Scan(&floor); err != nil || floor != 37 {
		t.Fatalf("floor = %d, %v", floor, err)
	}
	migs, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migs {
		if m.breaks && m.version > floor {
			t.Errorf("migration %s breaks the way back but the floor is %d", m.name, floor)
		}
	}
}

func TestPragmas(t *testing.T) {
	s, _ := openTest(t)
	var mode string
	var fk int
	if err := s.db.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(t.Context(), "PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" || fk != 1 {
		t.Fatalf("journal_mode=%s foreign_keys=%d", mode, fk)
	}
}

func TestApplySnapshotLifecycle(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	t0 := time.Date(2026, 11, 8, 10, 0, 0, 0, time.UTC)
	if err := s.UpsertHost(ctx, localHost(t0)); err != nil {
		t.Fatal(err)
	}

	res, err := s.ApplySnapshot(ctx, inventory.LocalHostID, inventory.KindContainer,
		[]inventory.Workload{container("aaa", "immich", "ghcr.io/immich-app/immich-server:v1"), container("bbb", "jellyfin", "jellyfin/jellyfin:10")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if res != (inventory.Changes{Added: 2}) {
		t.Fatalf("first snapshot: %+v", res)
	}

	// Same content again: nothing changes.
	t1 := t0.Add(time.Minute)
	res, err = s.ApplySnapshot(ctx, inventory.LocalHostID, inventory.KindContainer,
		[]inventory.Workload{container("aaa", "immich", "ghcr.io/immich-app/immich-server:v1"), container("bbb", "jellyfin", "jellyfin/jellyfin:10")}, t1)
	if err != nil || res.Any() {
		t.Fatalf("identical snapshot: %+v, %v", res, err)
	}

	// jellyfin disappears, immich changes image.
	t2 := t1.Add(time.Minute)
	res, err = s.ApplySnapshot(ctx, inventory.LocalHostID, inventory.KindContainer,
		[]inventory.Workload{container("aaa", "immich", "ghcr.io/immich-app/immich-server:v2")}, t2)
	if err != nil {
		t.Fatal(err)
	}
	if res != (inventory.Changes{Changed: 1, Removed: 1}) {
		t.Fatalf("third snapshot: %+v", res)
	}

	active, err := s.Workloads(ctx, WorkloadFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].Container.ImageRef != "ghcr.io/immich-app/immich-server:v2" {
		t.Fatalf("active: %+v", active)
	}
	if !active[0].FirstSeen.Equal(t0) || !active[0].LastSeen.Equal(t2) {
		t.Fatalf("timestamps first=%v last=%v", active[0].FirstSeen, active[0].LastSeen)
	}
	if active[0].Container.Labels["a"] != "b" {
		t.Fatalf("labels lost: %+v", active[0].Container)
	}

	all, err := s.Workloads(ctx, WorkloadFilter{IncludeRemoved: true})
	if err != nil || len(all) != 2 {
		t.Fatalf("all: %d, %v", len(all), err)
	}

	// jellyfin comes back: restored, counted as added.
	res, err = s.ApplySnapshot(ctx, inventory.LocalHostID, inventory.KindContainer,
		[]inventory.Workload{container("aaa", "immich", "ghcr.io/immich-app/immich-server:v2"), container("bbb", "jellyfin", "jellyfin/jellyfin:10")}, t2.Add(time.Minute))
	if err != nil || res != (inventory.Changes{Added: 1}) {
		t.Fatalf("restore: %+v, %v", res, err)
	}
	w, err := s.Workload(ctx, inventory.WorkloadID(inventory.LocalHostID, inventory.KindContainer, "bbb"))
	if err != nil || w.RemovedAt != nil {
		t.Fatalf("restored workload: %+v, %v", w, err)
	}

	// Purge only affects removed workloads older than the cutoff.
	if _, err := s.ApplySnapshot(ctx, inventory.LocalHostID, inventory.KindContainer, nil, t2.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	n, err := s.PurgeRemoved(ctx, t2.Add(3*time.Minute))
	if err != nil || n != 2 {
		t.Fatalf("purge: %d, %v", n, err)
	}
}

func TestApplySnapshotRejectsBadInput(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now()
	if err := s.UpsertHost(ctx, localHost(now)); err != nil {
		t.Fatal(err)
	}
	dup := []inventory.Workload{container("aaa", "a", "x"), container("aaa", "b", "y")}
	if _, err := s.ApplySnapshot(ctx, inventory.LocalHostID, inventory.KindContainer, dup, now); err == nil {
		t.Error("duplicate runtime id accepted")
	}
	wrong := []inventory.Workload{{Kind: inventory.KindManual, RuntimeID: "m", Manual: &inventory.Manual{}}}
	if _, err := s.ApplySnapshot(ctx, inventory.LocalHostID, inventory.KindContainer, wrong, now); err == nil {
		t.Error("kind mismatch accepted")
	}
	if _, err := s.ApplySnapshot(ctx, "missing-host", inventory.KindContainer, []inventory.Workload{container("ccc", "c", "z")}, now); err == nil {
		t.Error("foreign key not enforced")
	}
	ws, err := s.Workloads(ctx, WorkloadFilter{IncludeRemoved: true})
	if err != nil || len(ws) != 0 {
		t.Fatalf("failed snapshots left data behind: %d, %v", len(ws), err)
	}
}

func TestManualWorkloads(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	h := inventory.Host{ID: "nas", Name: "Synology", Kind: inventory.HostAppliance, Source: inventory.SourceManual, LastContact: now}
	if err := s.UpsertHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	w, err := s.AddManual(ctx, inventory.Workload{
		HostID: "nas", Kind: inventory.KindManual, RuntimeID: "dsm", Name: "DSM",
		Manual: &inventory.Manual{AppID: "synology-dsm", Version: "7.2.2", Exposure: inventory.ExposureLAN},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if w.Manual.Version != "7.2.2" || w.HostID != "nas" {
		t.Fatalf("round trip: %+v", w)
	}
	if _, err := s.AddManual(ctx, w, now); err == nil {
		t.Error("duplicate manual entry accepted")
	}
	if err := s.RemoveWorkload(ctx, w.ID, inventory.KindContainer, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("kind guard: %v", err)
	}
	if err := s.RemoveWorkload(ctx, w.ID, inventory.KindManual, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveWorkload(ctx, w.ID, inventory.KindManual, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("second removal: %v", err)
	}
	if _, err := s.Workload(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing workload: %v", err)
	}
	hosts, err := s.Hosts(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].Kind != inventory.HostAppliance {
		t.Fatalf("hosts: %+v, %v", hosts, err)
	}
	if _, err := s.Host(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing host: %v", err)
	}
}

// Temporary tables and sorts stay in memory: the container's read-only
// file system gives SQLite no temp directory it accepts.
func TestTempStoreInMemory(t *testing.T) {
	s, _ := openTest(t)
	var mode int
	if err := s.db.QueryRowContext(t.Context(), `PRAGMA temp_store`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != 2 {
		t.Errorf("temp_store %d, want 2 (memory)", mode)
	}
}

// A package's tag list replaces an older or failed local answer, never a
// fresher one.
func TestMergeRepositoryTags(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	t0 := time.Date(2026, 11, 12, 4, 0, 0, 0, time.UTC)
	for _, r := range []RepositoryTags{
		{Repository: "docker.io/a/old", Tags: []string{"1.0.0"}, Checked: t0.Add(-time.Hour)},
		{Repository: "docker.io/a/new", Tags: []string{"1.0.0"}, Checked: t0.Add(time.Hour)},
		{Repository: "docker.io/a/failed", Tags: []string{"1.0.0"}, Checked: t0.Add(-2 * time.Hour)},
		{Repository: "docker.io/a/failed", Checked: t0.Add(time.Hour), Error: "registry refused"},
	} {
		if err := s.RecordRepositoryTags(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	var lists []RepositoryTags
	for _, repo := range []string{"docker.io/a/old", "docker.io/a/new", "docker.io/a/failed", "docker.io/a/unknown"} {
		lists = append(lists, RepositoryTags{Repository: repo, Tags: []string{"2.0.0", "1.0.0"}, Checked: t0})
	}
	lists = append(lists, RepositoryTags{Repository: "docker.io/a/empty", Checked: t0})
	if err := s.MergeRepositoryTags(ctx, lists); err != nil {
		t.Fatal(err)
	}
	known, err := s.RepositoryTags(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for repo, want := range map[string]int{"docker.io/a/old": 2, "docker.io/a/new": 1, "docker.io/a/failed": 2, "docker.io/a/unknown": 2} {
		if got := known[repo]; len(got.Tags) != want || got.Error != "" {
			t.Errorf("%s: %d tags, error %q; want %d", repo, len(got.Tags), got.Error, want)
		}
	}
	if _, ok := known["docker.io/a/empty"]; ok {
		t.Error("an empty list was stored")
	}
}
