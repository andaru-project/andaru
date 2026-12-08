package audit

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
)

// A LayoutVersion 2 audit database migrates to LayoutVersion, keeping its events and accepting the Slice 7
// certificate, ACME and VPN actions, the UPnP mappings clear, dynamic DNS's Update now, the settings repository's
// actions, the factory reset's start and a certificate's revocation.
func TestAuditV2MigratesAndAcceptsLaterActions(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("audit store requires root")
	}
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "audit.db")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", databaseURI(dbPath, false))
	if err != nil {
		t.Fatal(err)
	}
	v2Events := layoutDDL("events")
	cut := strings.Index(v2Events, ",'certificate.created'")
	end := strings.Index(v2Events, "'certificate.revoked'") + len("'certificate.revoked'")
	if cut < 0 || end < cut {
		t.Fatal("events DDL lacks the v3 actions")
	}
	v2Events = beforeV7(v2Events[:cut] + v2Events[end:])
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, stmt, args...); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	exec(v2Events)
	for _, obj := range layoutObjects[1:] {
		exec(beforeV7(obj.ddl))
	}
	exec(seedSchema)
	exec(`INSERT INTO events(id,at,actor_kind,actor_id,source,action,target,result,operation_id,category,coalesced_count) VALUES(7,?,'system','root','local','addon.staged','tailscale','success','','general',1)`, time.Now().UnixMilli())
	exec(`UPDATE retention SET total_inserted_general=7 WHERE id=1`)
	exec(`UPDATE sqlite_sequence SET seq=7 WHERE name='events'`)
	exec("PRAGMA application_id=1095648321")
	exec("PRAGMA user_version=2")
	if _, err := db.ExecContext(ctx, `INSERT INTO events(at,actor_kind,actor_id,source,action,target,result,operation_id,category,coalesced_count) VALUES(1,'system','root','local','certificate.created','','success','','general',1)`); err == nil {
		db.Close()
		t.Fatal("v2 events table accepted a v3 action")
	}
	_ = db.Close()
	for _, suf := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(dbPath + suf); err == nil {
			_ = os.Chmod(dbPath+suf, 0o600)
		}
	}

	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open v2 audit db: %v", err)
	}
	defer s.Close()
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != LayoutVersion {
		t.Fatalf("user_version = %d, %v; want %d", version, err, LayoutVersion)
	}
	if _, err := s.Append(ctx, Event{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: ActionUPnPMappingsCleared, Result: ResultSuccess, Category: CategoryGeneral}); err != nil {
		t.Fatalf("Append upnp.mappings_cleared after migration: %v", err)
	}
	if _, err := s.Append(ctx, Event{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: ActionDDNSUpdate, Target: "ddn_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", Result: ResultSuccess, Category: CategoryGeneral}); err != nil {
		t.Fatalf("Append ddns.update after migration: %v", err)
	}
	if _, err := s.Append(ctx, Event{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: ActionSyncEnabled, Result: ResultSuccess, Category: CategoryProtected}); err != nil {
		t.Fatalf("Append sync.enabled after migration: %v", err)
	}
	if _, err := s.Append(ctx, Event{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: ActionFactoryResetStarted, Result: ResultSuccess, Category: CategoryProtected}); err != nil {
		t.Fatalf("Append factory_reset.started after migration: %v", err)
	}
	appended, err := s.Append(ctx, Event{
		Actor:    authz.Actor{Kind: authz.ActorSystem, ID: "root"},
		Source:   "local",
		Action:   ActionCertificateCreated,
		Target:   "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f",
		Result:   ResultSuccess,
		Category: CategoryGeneral,
	})
	if err != nil {
		t.Fatalf("Append certificate.created after migration: %v", err)
	}
	if appended.ID != 12 {
		t.Fatalf("next event id = %d, want 12", appended.ID)
	}
	if _, err := s.Append(ctx, Event{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: ActionCertificateRevoked, Target: "crt_00000001-0000-4000-8000-000000000001", Result: ResultSuccess, Category: CategoryProtected}); err != nil {
		t.Fatalf("Append certificate.revoked after migration: %v", err)
	}
	items, err := s.ListEvents(ctx, 0, 10)
	if err != nil || len(items) != 7 {
		t.Fatalf("events after migration = %d, %v; want 7", len(items), err)
	}
	// An event kept from before v7 last occurred at its time.
	var at, lastAt int64
	if err := s.db.QueryRow("SELECT at,latest_at FROM events WHERE id=7").Scan(&at, &lastAt); err != nil || lastAt != at {
		t.Fatalf("migrated latest_at = %d, at %d, %v", lastAt, at, err)
	}
}

// beforeV7 is a layout statement as it was before v7 added latest_at.
func beforeV7(ddl string) string {
	ddl = strings.Replace(ddl, ",\n\tlatest_at INTEGER NOT NULL CHECK(latest_at>=0)", "", 1)
	return strings.Replace(ddl, "ON events(action,source,result,latest_at)", "ON events(action,source,result,at)", 1)
}

func TestCertificateActionTargets(t *testing.T) {
	for _, tc := range []struct {
		action Action
		target string
		ok     bool
	}{
		{ActionCertificateCreated, "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", true},
		{ActionCertificateImported, "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", true},
		{ActionCertificateDeleted, "tck_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", true},
		{ActionCertificateDeleted, "aco_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", false},
		{ActionCertificateCreated, "", false},
		{ActionACMEOrderTriggered, "aco_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", true},
		{ActionWireGuardPSKExported, "wg_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", false},
		{ActionWireGuardPSKExported, "wgp_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", true},
		{ActionIPsecInitiated, "ips_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", true},
		{ActionOpenVPNProfileExported, "ovp_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", true},
		{ActionOpenVPNDisconnected, "ovp_not-a-uuid", false},
		{ActionUPnPMappingsCleared, "", true},
		{ActionUPnPMappingsCleared, "seg_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", false},
		{ActionDDNSUpdate, "ddn_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", true},
		{ActionDDNSUpdate, "", false},
		{ActionSecretExported, "", true},
		{ActionSecretExported, "sync-identity", true},
		{ActionSecretExported, "ddn_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", false},
		{ActionSyncSettingsChanged, "", true},
		{ActionSyncSettingsChanged, "standby", true},
		{ActionSyncSettingsChanged, "active", true},
		{ActionSyncSettingsChanged, "reset", true},
		{ActionSyncSettingsChanged, "leader", false},
		{ActionSyncSettingsChanged, "+node:b SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", true},
		{ActionSyncSettingsChanged, "-admin:ops@example SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", true},
		{ActionSyncSettingsChanged, "node:b SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", false},
		{ActionSyncSettingsChanged, "+node:B SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", false},
		{ActionSyncSettingsChanged, "+node:b SHA256:47DEQ", false},
		{ActionBackupRestored, "0123456789abcdef0123456789abcdef", true},
		{ActionBackupRestored, "sync:0123456789abcdef0123456789abcdef01234567", true},
		{ActionBackupRestored, "sync:0123456789ABCDEF0123456789abcdef01234567", false},
		{ActionBackupRestored, "sync:0123456789abcdef0123456789abcdef", false},
		{ActionBackupRestored, "sync:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false}, // SHA-256: the repository is SHA-1
	} {
		if got := validTarget(tc.action, tc.target); got != tc.ok {
			t.Errorf("validTarget(%s, %q) = %v, want %v", tc.action, tc.target, got, tc.ok)
		}
	}
}

// A LayoutVersion 4 audit database, as every box before dynamic DNS has, opens and migrates to LayoutVersion.
func TestAuditV4Migrates(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("audit store requires root")
	}
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "audit.db")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", databaseURI(dbPath, false))
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{strings.Replace(layoutDDL("events"), ",'ddns.update','sync.settings_changed','sync.identity_generated','sync.enabled','sync.disabled'", "", 1)}
	for _, obj := range layoutObjects[1:] {
		stmts = append(stmts, obj.ddl)
	}
	for _, stmt := range append(stmts, seedSchema, "PRAGMA application_id=1095648321", "PRAGMA user_version=4") {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open v4 audit db: %v", err)
	}
	defer s.Close()
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != LayoutVersion {
		t.Fatalf("user_version = %d, %v; want %d", version, err, LayoutVersion)
	}
	if _, err := s.Append(ctx, Event{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: ActionDDNSUpdate, Target: "ddn_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", Result: ResultSuccess, Category: CategoryGeneral}); err != nil {
		t.Fatalf("Append ddns.update after migration: %v", err)
	}
	if _, err := s.Append(ctx, Event{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: ActionSyncEnabled, Result: ResultSuccess, Category: CategoryProtected}); err != nil {
		t.Fatalf("Append sync.enabled after migration: %v", err)
	}
}

// A layout 7 database keeps each coalesced event's latest occurrence through the rebuild to the current layout.
func TestMigrateLayout7KeepsLatestAt(t *testing.T) {
	s, dir := openTestStore(t)
	if _, err := s.db.Exec(`INSERT INTO events(at,actor_kind,actor_id,source,action,target,result,operation_id,category,coalesced_count,latest_at)
		VALUES(1000,'system','root','unix',?,'',?,'','general',3,5000)`, string(ActionLoginSuccess), string(ResultSuccess)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("PRAGMA user_version=7"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var latest int64
	if err := s.db.QueryRow("SELECT latest_at FROM events WHERE coalesced_count=3").Scan(&latest); err != nil || latest != 5000 {
		t.Fatalf("latest_at = %d, %v; want 5000", latest, err)
	}
}
