//go:build integration

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

var errCut = errors.New("cut")

// cutBeforeAdmin is an identity store on a start that is cut before admin is created.
type cutBeforeAdmin struct{ identity.Store }

func (cutBeforeAdmin) ResetAdminPassword(context.Context, identity.AdminHashes) (identity.Account, bool, int64, error) {
	return identity.Account{}, false, 0, errCut
}

// A factory reset's seed on the real stores: the new audit store's first event names who asked, once, also when a
// start is cut before admin is there; the kept LAN is saved as the first version, and once when its save is made again.
func TestFactoryResetSeedOnTheStores(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned stores require root")
	}
	ctx := context.Background()
	stateDir := t.TempDir() + "/state"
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
	// A box whose clock is far behind the reset's time still records it, at its own.
	at := time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC)
	raw := []byte(strings.Replace(resetSeed, "2026-12-19T12:00:00Z", at.Format(time.RFC3339), 1))
	seed, refused := config.ReadInstallSeed(raw)
	if refused != nil || !seed.Reset.At.Equal(at) {
		t.Fatal(refused, seed.Reset)
	}
	s := &installSeed{stateDir: stateDir, keptRoot: t.TempDir(), resetDir: t.TempDir(), restore: configuration.Restore, audits: audits}
	if err = os.WriteFile(s.path(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = ensureInitialAdmin(ctx, stateDir, cutBeforeAdmin{identities}, audits); !errors.Is(err, errCut) {
		t.Fatal(err)
	}
	if err = ensureInitialAdmin(ctx, stateDir, identities, audits); err != nil {
		t.Fatal(err)
	}
	events, err := audits.ListEvents(ctx, 0, 100)
	want := authz.Actor{Kind: authz.ActorAccount, ID: "11111111-1111-4111-8111-111111111111"}
	if err != nil || len(events) != 2 || events[0].Action != audit.ActionFactoryResetStarted || events[0].Actor != want || events[0].Source != "192.0.2.50" || !events[0].At.Before(at) ||
		events[0].Metadata[audit.MetadataReasonCode] != audit.ReasonFactoryResetBackupWritten || events[1].Action != audit.ActionAccountCreated {
		t.Fatalf("events %+v, %v", events, err)
	}
	s.save(ctx)
	// The start was cut after the store's commit, before the version was recorded.
	if err = os.WriteFile(s.record(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s.save(ctx)
	record, _, err := s.readRecord()
	if err != nil || record != (seedRecord{SavedVersion: "1", FactoryReset: true}) || s.refused != nil {
		t.Fatalf("record %+v, %v, refused %v", record, err, s.refused)
	}
	lan, err := configuration.ManagementLAN(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if dhcp, err := config.KeptDHCP(lan); err != nil || dhcp != *seed.DHCP {
		t.Fatalf("the saved LAN's DHCP server: %+v, %v", dhcp, err)
	}
	if _, err = os.Stat(filepath.Join(stateDir, seedFile)); !os.IsNotExist(err) {
		t.Fatalf("the seed is still there: %v", err)
	}
}
