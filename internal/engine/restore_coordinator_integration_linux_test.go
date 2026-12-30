//go:build integration

package engine

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/identity"
)

func init() {
	for i, argument := range os.Args {
		if argument != "--restore-crash-helper" || i+3 >= len(os.Args) {
			continue
		}
		stateDir, sourceDir, crashPoint := os.Args[i+1], os.Args[i+2], os.Args[i+3]
		ctx := context.Background()
		configuration, err := config.Open(ctx, stateDir)
		if err != nil {
			panic(err)
		}
		defer configuration.Close()
		identities, err := identity.Open(ctx, stateDir)
		if err != nil {
			panic(err)
		}
		defer identities.Close()
		audits, err := audit.Open(ctx, stateDir)
		if err != nil {
			panic(err)
		}
		defer audits.Close()
		source, err := identity.Open(ctx, sourceDir)
		if err != nil {
			panic(err)
		}
		defer source.Close()
		configurationDocuments, err := configuration.Export(ctx, "", true)
		if err != nil {
			panic(err)
		}
		identityDocuments, err := source.ExportBackup(ctx, true)
		if err != nil {
			panic(err)
		}
		revision, err := identities.Revision(ctx)
		if err != nil {
			panic(err)
		}
		security := newSecurityCoordinator(identities, audits, stateDir)
		coordinator := newRestoreCoordinator(configuration, identities, security, stateDir)
		coordinator.crash = func(point string) error {
			if point == crashPoint {
				os.Exit(79)
			}
			return nil
		}
		_, err = coordinator.Execute(ctx, coordinatedRestoreRequest{
			OperationID: "restore-crash-operation", Fingerprint: []byte("fixed-restore-request"), Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0", Target: "0123456789abcdef0123456789abcdef",
			ExpectedSavedVersion: configurationDocuments.SavedVersion, ExpectedIdentityRevision: revision,
			// A secret, so the journal records secrets in the store's own form, which a restore prepared again must read.
			Configuration: config.RestoreDocuments{Configuration: configurationDocuments.Configuration, ConfigurationSecrets: []byte(`{"schemaVersion":1,"secrets":{"core":{"WAN_PASSWORD":{"kind":"password","value":"restored"}}}}`)},
			Identity:      identity.RestoreDocuments{Users: identityDocuments.Users, UserCredentials: identityDocuments.UserCredentials},
		})
		if err != nil {
			panic(err)
		}
		os.Exit(78)
	}
}

func TestRestoreCoordinatorCrashRecoveryAndReplay(t *testing.T) {
	requireRoot(t)
	for _, crashPoint := range []string{"after-journal", "before-config-publication", "after-config-publication", "before-identity-publication", "after-identity-publication", "after-journal-then-rollback", "after-config-publication-then-rollback", "after-identity-publication-then-rollback"} {
		t.Run(crashPoint, func(t *testing.T) {
			// A rollback before the restore settled: the head then (the expected or the restored version) is of a schema
			// newer than this Andaru knows, and the store opens on a copy of an older version.
			rollback := strings.HasSuffix(crashPoint, "-then-rollback")
			crashPoint = strings.TrimSuffix(crashPoint, "-then-rollback")
			root := privateTestDir(t)
			stateDir, sourceDir := filepath.Join(root, "state"), filepath.Join(root, "source")
			ctx := context.Background()
			configuration, err := config.Open(ctx, stateDir)
			if err != nil {
				t.Fatal(err)
			}
			identities, err := identity.Open(ctx, stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = identities.BootstrapAdmin(ctx, "destinationadmin", "Destination", []byte("correct-horse-battery-9")); err != nil {
				t.Fatal(err)
			}
			audits, err := audit.Open(ctx, stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if err = errors.Join(configuration.Close(), identities.Close(), audits.Close()); err != nil {
				t.Fatal(err)
			}
			source, err := identity.Open(ctx, sourceDir)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = source.BootstrapAdmin(ctx, "sourceadmin", "Source", []byte("staple-battery-horse-9")); err != nil {
				t.Fatal(err)
			}
			if err = source.Close(); err != nil {
				t.Fatal(err)
			}

			if rollback {
				// A version before the one the restore expects, for the older Andaru to fall back to.
				configuration, err = config.Open(ctx, stateDir)
				if err != nil {
					t.Fatal(err)
				}
				zone, err := config.DecodeChanges([]byte(`{"operations":[{"op":"create","collection":"zones","localId":"z","value":{"name":"guest"}}]}`))
				if err == nil {
					_, err = configuration.Save(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, zone)
				}
				if err = errors.Join(err, configuration.Close()); err != nil {
					t.Fatal(err)
				}
			}
			command := exec.Command(os.Args[0], "-test.run=^$", "--restore-crash-helper", stateDir, sourceDir, crashPoint)
			output, runErr := command.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(runErr, &exit) || exit.ExitCode() != 79 {
				t.Fatalf("helper exit=%v output=%s", runErr, output)
			}

			if rollback {
				db, err := sql.Open("sqlite3", "file:"+filepath.Join(stateDir, "configuration", "config.db")+"?mode=rw")
				if err != nil {
					t.Fatal(err)
				}
				_, err = db.Exec("UPDATE versions SET schema_version=schema_version+1 WHERE id=(SELECT version_id FROM pointers WHERE name='saved')")
				if err = errors.Join(err, db.Close()); err != nil {
					t.Fatal(err)
				}
			}
			configuration, err = config.Open(ctx, stateDir)
			if err != nil {
				t.Fatal(err)
			}
			defer configuration.Close()
			identities, err = identity.Open(ctx, stateDir)
			if err != nil {
				t.Fatal(err)
			}
			defer identities.Close()
			audits, err = audit.Open(ctx, stateDir)
			if err != nil {
				t.Fatal(err)
			}
			defer audits.Close()
			security := newSecurityCoordinator(identities, audits, stateDir)
			coordinator := newRestoreCoordinator(configuration, identities, security, stateDir)
			// The crash left the journal prepared, with the documents recovery publishes.
			prepared, found, err := coordinator.readJournal("restore-crash-operation")
			if err != nil || !found || prepared.State != "prepared" || prepared.Configuration.Configuration == nil || prepared.Identity.Users == nil {
				t.Fatalf("journal after the crash=%+v found=%v err=%v", prepared, found, err)
			}
			if err = coordinator.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			journal, found, err := coordinator.readJournal("restore-crash-operation")
			// Settled, it keeps its record alone: no documents, no secrets.
			if raw, readErr := os.ReadFile(coordinator.journalPath("restore-crash-operation")); readErr != nil || strings.Contains(string(raw), `"configuration"`) || strings.Contains(string(raw), `"identity"`) {
				t.Fatalf("settled journal: %v\n%s", readErr, raw)
			}
			if rollback && crashPoint != "after-journal" {
				// The configuration was published, then set aside with every newer version: that half is done, and the
				// identities are still restored.
				if err != nil || !found || journal.State != "committed" {
					t.Fatalf("journal=%+v found=%v err=%v", journal, found, err)
				}
				if newer, err := configuration.Newer(ctx, prepared.TargetSavedVersion); err != nil || !newer {
					t.Fatalf("restored version not set aside: %v %v", newer, err)
				}
				if matches, err := identities.RestoreMatches(ctx, identity.BackupDocuments{IdentityRevision: prepared.TargetIdentityRevision, Users: prepared.Identity.Users, UserCredentials: prepared.Identity.UserCredentials}); err != nil || !matches {
					t.Fatalf("identity target=%v err=%v", matches, err)
				}
				return
			}
			if rollback {
				// The configuration must still be published, against a version a rollback set aside: abandoned, and its
				// replay says so.
				if err != nil || !found || journal.State != "abandoned" {
					t.Fatalf("journal=%+v found=%v err=%v", journal, found, err)
				}
				_, err = coordinator.Execute(ctx, coordinatedRestoreRequest{OperationID: journal.OperationID, Fingerprint: []byte("fixed-restore-request"), Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0", Target: "0123456789abcdef0123456789abcdef", Configuration: prepared.Configuration, Identity: prepared.Identity})
				if !errors.Is(err, errRestoreAbandoned) {
					t.Fatalf("replay of an abandoned restore: %v", err)
				}
				// The next start leaves an abandoned journal alone.
				if err = coordinator.Reconcile(ctx); err != nil {
					t.Fatalf("a second start: %v", err)
				}
				return
			}
			if err != nil || !found || journal.State != "committed" {
				t.Fatalf("journal=%+v found=%v err=%v", journal, found, err)
			}
			if matches, err := configuration.RestoreMatches(ctx, prepared.TargetSavedVersion, prepared.Configuration); err != nil || !matches {
				t.Fatalf("config target=%v err=%v", matches, err)
			}
			if matches, err := identities.RestoreMatches(ctx, identity.BackupDocuments{IdentityRevision: prepared.TargetIdentityRevision, Users: prepared.Identity.Users, UserCredentials: prepared.Identity.UserCredentials}); err != nil || !matches {
				t.Fatalf("identity target=%v err=%v", matches, err)
			}
			if _, err := os.Stat(filepath.Join(generation.Dir(stateDir), "pointers.json")); !os.IsNotExist(err) {
				t.Fatalf("restore activated networking: %v", err)
			}

			result, err := coordinator.Execute(ctx, coordinatedRestoreRequest{OperationID: journal.OperationID, Fingerprint: []byte("fixed-restore-request"), Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0", Target: "0123456789abcdef0123456789abcdef", Configuration: prepared.Configuration, Identity: prepared.Identity})
			if err != nil || !result.Replayed {
				t.Fatalf("replay=%+v err=%v", result, err)
			}
			if _, err = coordinator.Execute(ctx, coordinatedRestoreRequest{OperationID: journal.OperationID, Fingerprint: []byte("changed-restore-request"), Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0", Target: "0123456789abcdef0123456789abcdef", Configuration: prepared.Configuration}); !errors.Is(err, errRestoreOperationConflict) && !errors.Is(err, audit.ErrOperationConflict) {
				t.Fatalf("changed replay: %v", err)
			}
		})
	}
}

// A journal of a format a newer Andaru wrote is left for that Andaru: it neither stops this one's start nor is
// changed.
func TestNewerRestoreJournalIsLeftAlone(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	stateDir := filepath.Join(privateTestDir(t), "state")
	configuration, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer configuration.Close()
	identities, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer identities.Close()
	audits, err := audit.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	coordinator := newRestoreCoordinator(configuration, identities, newSecurityCoordinator(identities, audits, stateDir), stateDir)
	if err = coordinator.ensureJournalDir(); err != nil {
		t.Fatal(err)
	}
	// The newer Andaru began its audit operation before it wrote the journal, and was interrupted.
	if _, err = audits.Begin(ctx, audit.Intent{OperationID: "restore-newer-operation", Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0", Action: audit.ActionBackupRestored, Target: "0123456789abcdef0123456789abcdef", RequestHash: strings.Repeat("a", 64), Category: audit.CategoryProtected}); err != nil {
		t.Fatal(err)
	}
	newer := filepath.Join(coordinator.journalDir(), "restore-newer-operation.json")
	body := []byte(`{"schemaVersion":3,"operationId":"restore-newer-operation","state":"something-new"}`)
	if err = os.WriteFile(newer, body, 0o600); err != nil {
		t.Fatal(err)
	}
	// The start after the rollback: a fresh audit store and coordinator.
	if err = audits.Close(); err != nil {
		t.Fatal(err)
	}
	if audits, err = audit.Open(ctx, stateDir); err != nil {
		t.Fatal(err)
	}
	coordinator = newRestoreCoordinator(configuration, identities, newSecurityCoordinator(identities, audits, stateDir), stateDir)
	if err = coordinator.Reconcile(ctx); err != nil {
		t.Fatalf("a newer journal stopped reconciliation: %v", err)
	}
	if kept, err := os.ReadFile(newer); err != nil || string(kept) != string(body) {
		t.Fatalf("the newer journal changed: %s %v", kept, err)
	}
}

// A settled journal an earlier Andaru wrote with the stores' documents and secrets keeps its record alone after a
// start, which reads past the payload without decoding it.
func TestSettledRestoreJournalDropsItsPayload(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	stateDir := filepath.Join(privateTestDir(t), "state")
	configuration, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer configuration.Close()
	identities, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer identities.Close()
	audits, err := audit.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	coordinator := newRestoreCoordinator(configuration, identities, newSecurityCoordinator(identities, audits, stateDir), stateDir)
	if err = coordinator.ensureJournalDir(); err != nil {
		t.Fatal(err)
	}
	record := `"schemaVersion":1,"requestHash":"` + strings.Repeat("a", 64) + `","state":"committed","actor":{"kind":"system","id":"root"},"source":"unix:uid:0","target":"0123456789abcdef0123456789abcdef","result":{"savedVersion":"7","identityRevision":3,"unresolvedSecrets":[],"replayed":false}`
	journals := map[string]string{
		"restore-old-operation":       `{"operationId":"restore-old-operation",` + record + `,"expectedSavedVersion":"6","targetSavedVersion":"7","configuration":{"Configuration":{},"ConfigurationSecrets":{"TEST_ONLY_SECRET":"TEST_ONLY_SECRET_VALUE"}},"expectedIdentityRevision":2,"targetIdentityRevision":3,"identity":{"Users":[],"UserCredentials":[{"hash":"TEST_ONLY_SECRET_VALUE"}]}}`,
		"restore-undecoded-operation": `{"operationId":"restore-undecoded-operation",` + record + `,"configuration":5,"identity":"not documents"}`,
	}
	for id, body := range journals {
		if err = os.WriteFile(coordinator.journalPath(id), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = coordinator.readJournals(); err != nil {
		t.Fatal(err)
	}
	for id := range journals {
		raw, err := os.ReadFile(coordinator.journalPath(id))
		if err != nil || strings.Contains(string(raw), "TEST_ONLY_SECRET") || strings.Contains(string(raw), `"configuration"`) || strings.Contains(string(raw), `"identity"`) {
			t.Fatalf("%s after a start: %v\n%s", id, err, raw)
		}
		journal, found, err := coordinator.readJournal(id)
		if err != nil || !found || journal.State != "committed" || journal.Result.SavedVersion != "7" || journal.Result.IdentityRevision != 3 || journal.RequestHash != strings.Repeat("a", 64) {
			t.Fatalf("%s record = %+v %v %v", id, journal, found, err)
		}
	}
}

// A restore that brings back the main administrator's password gives the console its hash too (#538).
func TestRestoreGivesTheConsoleTheRestoredPassword(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	root := privateTestDir(t)
	stateDir := filepath.Join(root, "state")
	source, err := identity.Open(ctx, filepath.Join(root, "source"))
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	hashes, err := identity.HashAdminPassword(ctx, []byte("restored-console-secret-2026"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = source.ResetAdminPassword(ctx, hashes); err != nil {
		t.Fatal(err)
	}
	documents, err := source.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer configuration.Close()
	identities, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer identities.Close()
	audits, err := audit.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	revision, err := identities.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := newRestoreCoordinator(configuration, identities, newSecurityCoordinator(identities, audits, stateDir), stateDir)
	var given [][]byte
	coordinator.consolePassword = func(_ context.Context, hash []byte) error {
		given = append(given, hash)
		return nil
	}
	if _, err = coordinator.Execute(ctx, coordinatedRestoreRequest{
		OperationID: "restore-console-operation", Fingerprint: []byte("console-restore-request"), Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0", Target: "0123456789abcdef0123456789abcdef",
		ExpectedIdentityRevision: revision,
		Identity:                 identity.RestoreDocuments{Users: documents.Users, UserCredentials: documents.UserCredentials},
	}); err != nil {
		t.Fatal(err)
	}
	if len(given) != 1 || !identity.MatchConsoleHash(given[0], []byte("restored-console-secret-2026")) {
		t.Fatalf("the console was given %d hashes", len(given))
	}
}

// A restore interrupted before its identity documents were published gives the console the hash once the start's
// reconciliation publishes them (#538).
func TestReconciledRestoreGivesTheConsoleTheRestoredPassword(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	root := privateTestDir(t)
	stateDir := filepath.Join(root, "state")
	source, err := identity.Open(ctx, filepath.Join(root, "source"))
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	hashes, err := identity.HashAdminPassword(ctx, []byte("reconciled-console-secret-2026"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = source.ResetAdminPassword(ctx, hashes); err != nil {
		t.Fatal(err)
	}
	documents, err := source.ExportBackup(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer configuration.Close()
	identities, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer identities.Close()
	audits, err := audit.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	revision, err := identities.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var given [][]byte
	consolePassword := func(_ context.Context, hash []byte) error {
		given = append(given, hash)
		return nil
	}
	interrupted := errors.New("interrupted")
	coordinator := newRestoreCoordinator(configuration, identities, newSecurityCoordinator(identities, audits, stateDir), stateDir)
	coordinator.consolePassword = consolePassword
	coordinator.crash = func(point string) error {
		if point == "before-identity-publication" {
			return interrupted
		}
		return nil
	}
	if _, err = coordinator.Execute(ctx, coordinatedRestoreRequest{
		OperationID: "restore-console-reconciled", Fingerprint: []byte("console-restore-reconciled"), Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0", Target: "0123456789abcdef0123456789abcdef",
		ExpectedIdentityRevision: revision,
		Identity:                 identity.RestoreDocuments{Users: documents.Users, UserCredentials: documents.UserCredentials},
	}); !errors.Is(err, interrupted) || len(given) != 0 {
		t.Fatalf("interrupted restore: %v, %d hashes given", err, len(given))
	}
	coordinator = newRestoreCoordinator(configuration, identities, newSecurityCoordinator(identities, audits, stateDir), stateDir)
	coordinator.consolePassword = consolePassword
	if err = coordinator.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if len(given) != 1 || !identity.MatchConsoleHash(given[0], []byte("reconciled-console-secret-2026")) {
		t.Fatalf("the console was given %d hashes", len(given))
	}
}

// A restore whose client goes away once it publishes is finished: left half done, the next save of anything, such as a
// device, would keep the engine from starting.
func TestRestoreIsFinishedWithoutItsClient(t *testing.T) {
	requireRoot(t)
	root := privateTestDir(t)
	stateDir := filepath.Join(root, "state")
	configuration, err := config.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer configuration.Close()
	identities, err := identity.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer identities.Close()
	if _, _, err = identities.BootstrapAdmin(t.Context(), "someadmin", "Some", []byte("correct-horse-battery-9")); err != nil {
		t.Fatal(err)
	}
	audits, err := audit.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	settings, err := configuration.Export(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := identities.ExportBackup(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	coordinator := newRestoreCoordinator(configuration, identities, newSecurityCoordinator(identities, audits, stateDir), stateDir)
	coordinator.crash = func(point string) error {
		if point == "after-config-publication" {
			leave()
		}
		return nil
	}
	if _, err = coordinator.Execute(ctx, coordinatedRestoreRequest{
		OperationID: "restore-client-gone", Fingerprint: []byte("restore-client-gone"), Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "unix:uid:0", Target: "0123456789abcdef0123456789abcdef",
		ExpectedSavedVersion: settings.SavedVersion, ExpectedIdentityRevision: accounts.IdentityRevision,
		Configuration: config.RestoreDocuments{Configuration: settings.Configuration},
		Identity:      identity.RestoreDocuments{Users: accounts.Users, UserCredentials: accounts.UserCredentials},
	}); err != nil {
		t.Errorf("the restore was left half done: %v", err)
	}
	if err := configuration.SaveNetplaneDevices(t.Context(), config.SystemActor(), config.NetplaneDevice{ID: "sw", Driver: "snmp", Endpoint: "192.0.2.7", PollInterval: time.Minute, Version: "0"}); err != nil {
		t.Fatal(err)
	}
	if err := newRestoreCoordinator(configuration, identities, newSecurityCoordinator(identities, audits, stateDir), stateDir).Reconcile(t.Context()); err != nil {
		t.Fatalf("the engine does not start again: %v", err)
	}
}
