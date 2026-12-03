//go:build integration

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"
)

func TestBackupExportScopes(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, ownedDir(t))
	initial, err := s.Save(ctx, systemRootActor, networkInput(t))
	if err != nil {
		t.Fatal(err)
	}
	body := json.RawMessage(fmt.Sprintf(`{"name":"unused-ppp","kind":"pppoe","mtu":1492,"enabled":true,"parent":%q,"username":"TEST_ONLY","password":{"secret":"UNUSED","set":"TEST_ONLY_UNUSED","expectedVersion":"0"}}`, initial.Created["l1"]))
	create, err := ObjectChange("create", "links", "", nil, body)
	if err != nil {
		t.Fatal(err)
	}
	made, err := s.Save(ctx, systemRootActor, create)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s.OutboundSecrets(ctx); err != nil || len(out.Values) != 0 {
		t.Fatalf("secrets no channel references reach andaru-outbound: %v %v", out.Values, err)
	}
	remove, err := ObjectChange("delete", "links", made.Created["object"], &made.SavedVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Save(ctx, systemRootActor, remove); err != nil {
		t.Fatal(err)
	}
	ordinary, err := s.Export(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if ordinary.SavedVersion != "3" || ordinary.ConfigurationSecrets != nil {
		t.Fatal("default export included a secret scope or wrong saved head")
	}
	for _, forbidden := range []string{"TEST_ONLY_FIRST", "TEST_ONLY_UNUSED", `"isSet"`, `"updatedAt"`, `"expectedVersion"`} {
		if bytes.Contains(ordinary.Configuration, []byte(forbidden)) {
			t.Fatalf("declaration export included %s", forbidden)
		}
	}
	exported, err := s.Export(ctx, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(exported.Configuration, ordinary.Configuration) {
		t.Fatal("secret selection changed the declaration")
	}
	var portable struct {
		SchemaVersion int
		Secrets       struct{ Core map[string]map[string]string }
	}
	if err = json.Unmarshal(exported.ConfigurationSecrets, &portable); err != nil {
		t.Fatal(err)
	}
	if portable.SchemaVersion != 1 || portable.Secrets.Core["WAN_PASSWORD"]["value"] != "TEST_ONLY_FIRST" || portable.Secrets.Core["UNUSED"]["value"] != "TEST_ONLY_UNUSED" {
		t.Fatal("explicit export lost referenced or unused core secrets")
	}
	for _, value := range portable.Secrets.Core {
		if len(value) != 2 || value["kind"] != "password" {
			t.Fatal("portable secrets include local history metadata")
		}
	}
}

func TestBackupDocumentsRejectMalformedScopes(t *testing.T) {
	for _, input := range []RestoreDocuments{
		{},
		{Configuration: json.RawMessage(`{"schemaVersion":3,"links":[],"segments":[],"zones":[]}`)},
		{Configuration: json.RawMessage(`{"schemaVersion":1,"schemaVersion":2,"links":[],"segments":[],"zones":[]}`)},
		{ConfigurationSecrets: json.RawMessage(`{"schemaVersion":1,"secrets":{"core":{},"extension":{}}}`)},
		{ConfigurationSecrets: json.RawMessage(`{"schemaVersion":1,"secrets":{"core":{"BAD":{"kind":"password","value":"x","version":"99"}}}}`)},
		{ConfigurationSecrets: json.RawMessage(`{"schemaVersion":1,"secrets":{"core":{"BAD":{"kind":"token","value":"x"}}}}`)},
		{ConfigurationSecrets: json.RawMessage(`{"schemaVersion":1,"secrets":{"core":{"BAD":{"kind":"password","value":"\u0000"}}}}`)},
	} {
		if err := ValidateBackupDocuments(input); err == nil {
			t.Fatal("accepted malformed portable documents")
		}
	}
}

// Notification channels persist, and a backup carries their secrets or, without them, restores them unresolved.
func TestNotificationChannelsPersistAndBackUp(t *testing.T) {
	ctx := context.Background()
	path := ownedDir(t)
	s := openTestStore(t, path)
	create, err := ObjectChange("create", "notifications.channels", "", nil, []byte(opsChannel))
	if err != nil {
		t.Fatal(err)
	}
	saved, err := s.Save(ctx, systemRootActor, create)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.Version(ctx, saved.SavedVersion); err != nil || len(v.Changes) != 1 || v.Changes[0].Collection != "notifications.channels" || !v.Changes[0].Created {
		t.Fatalf("changes %+v %v", v.Changes, err)
	}
	s.Close()
	s = openTestStore(t, path)
	list, err := s.List(ctx, "notifications.channels")
	if err != nil || len(list.Items) != 1 || !bytes.Contains(list.Items[0].Value, []byte(`"url":{"secret":"OPS_URL","isSet":true`)) {
		t.Fatalf("reopened list %+v %v", list, err)
	}
	exported, err := s.Export(ctx, "", true)
	if err != nil {
		t.Fatal(err)
	}
	var portable struct {
		Secrets struct{ Core map[string]map[string]string }
	}
	if err = json.Unmarshal(exported.ConfigurationSecrets, &portable); err != nil || portable.Secrets.Core["OPS_URL"]["value"] != "https://hooks.example/CHANNEL_SECRET_TOKEN" || portable.Secrets.Core["OPS_AUTH"]["value"] != "Bearer CHANNEL_SECRET_AUTH" {
		t.Fatalf("backup secrets %s %v", exported.ConfigurationSecrets, err)
	}

	whole := openTestStore(t, ownedDir(t))
	if _, err = whole.Restore(ctx, rootRestoreActor, "0", RestoreDocuments{Configuration: exported.Configuration, ConfigurationSecrets: exported.ConfigurationSecrets}); err != nil {
		t.Fatal(err)
	}
	if list, err = whole.List(ctx, "notifications.channels"); err != nil || len(list.Items) != 1 || bytes.Contains(list.Items[0].Value, []byte("unresolved")) {
		t.Fatalf("restored with secrets %+v %v", list, err)
	}
	bare := openTestStore(t, ownedDir(t))
	result, err := bare.Restore(ctx, rootRestoreActor, "0", RestoreDocuments{Configuration: exported.Configuration})
	if err != nil || !slices.Equal(result.UnresolvedSecrets, []string{"OPS_AUTH", "OPS_URL"}) {
		t.Fatalf("restored without secrets %+v %v", result, err)
	}
	if snap, err := bare.Snapshot(ctx); err != nil || !bytes.Contains(snap.Value, []byte(`"unresolved":true`)) {
		t.Fatalf("snapshot %v", err)
	}
	if got, err := bare.NotificationChannels(ctx); err != nil || len(got) != 1 || !got[0].Unresolved {
		t.Fatalf("restored without secrets, channels %+v %v", got, err)
	}
	if out, err := bare.OutboundSecrets(ctx); err != nil || len(out.Values) != 0 {
		t.Fatalf("restored without secrets, notification secrets %v %v", out.Values, err)
	}

	// The engine reads the channels with their secrets, and the defaults saved.
	off, err := ObjectChange("create", "notifications.channels", "", nil, []byte(`{"name":"off","enabled":false,"kind":"webhook","webhook":{"url":{"secret":"OPS_URL"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Save(ctx, systemRootActor, off); err != nil {
		t.Fatal(err)
	}
	got, err := s.NotificationChannels(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("channels %+v %v", got, err)
	}
	ops, second := got[0], got[1]
	if ops.Name != "ops" {
		ops, second = second, ops
	}
	if ops.Name != "ops" || !ops.Enabled || ops.Kind != "webhook" || ops.Language != "en" || ops.MinSeverity != "warning" || !slices.Equal(ops.Sources, []string{"apply", "upgrade"}) ||
		!maps.Equal(ops.Secrets, map[string]string{"/webhook/url": "OPS_URL", "/webhook/authorization": "OPS_AUTH"}) || ops.Unresolved || ops.ID == "" {
		t.Fatalf("ops %+v", ops)
	}
	if second.Name != "off" || second.Enabled || second.MinSeverity != "info" || !maps.Equal(second.Secrets, map[string]string{"/webhook/url": "OPS_URL"}) || second.Unresolved {
		t.Fatalf("off %+v", second)
	}

	// ntfy, Pushover, Telegram and e-mail channels are read with their own targets.
	for _, body := range []string{
		`{"name":"n","kind":"ntfy","ntfy":{"server":"https://ntfy.example","topic":"alerts","token":{"secret":"N_TOKEN","set":"tk","expectedVersion":"0"}}}`,
		`{"name":"p","kind":"pushover","pushover":{"token":{"secret":"P_APP","set":"app","expectedVersion":"0"},"user":{"secret":"P_USER","set":"usr","expectedVersion":"0"}}}`,
		`{"name":"t","kind":"telegram","language":"en","telegram":{"token":{"secret":"T_BOT","set":"1:bot","expectedVersion":"0"},"chatId":"-100"}}`,
		`{"name":"e","kind":"email","email":{"host":"smtp.example","port":465,"security":"tls","username":"u","password":{"secret":"E_PASS","set":"pw","expectedVersion":"0"},"from":"a@example.com","to":["ops@example.com"]}}`,
	} {
		c, err := ObjectChange("create", "notifications.channels", "", nil, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Save(ctx, systemRootActor, c); err != nil {
			t.Fatal(err)
		}
	}
	if got, err = s.NotificationChannels(ctx); err != nil || len(got) != 6 {
		t.Fatalf("channels %+v %v", got, err)
	}
	byName := map[string]NotificationChannel{}
	for _, c := range got {
		c.ID, c.Sources = "", nil
		byName[c.Name] = c
	}
	for name, want := range map[string]NotificationChannel{
		"n": {Name: "n", Enabled: true, Kind: "ntfy", Language: "en", MinSeverity: "info", Server: "https://ntfy.example", Topic: "alerts", Secrets: map[string]string{"/ntfy/token": "N_TOKEN"}},
		"p": {Name: "p", Enabled: true, Kind: "pushover", Language: "en", MinSeverity: "info", Secrets: map[string]string{"/pushover/token": "P_APP", "/pushover/user": "P_USER"}},
		"t": {Name: "t", Enabled: true, Kind: "telegram", Language: "en", MinSeverity: "info", Secrets: map[string]string{"/telegram/token": "T_BOT"}, ChatID: "-100"},
		"e": {Name: "e", Enabled: true, Kind: "email", Language: "en", MinSeverity: "info", Host: "smtp.example", Port: 465, Security: "tls",
			Username: "u", Secrets: map[string]string{"/email/password": "E_PASS"}, From: "a@example.com", To: []string{"ops@example.com"}},
	} {
		if !reflect.DeepEqual(byName[name], want) {
			t.Errorf("%s: %+v", name, byName[name])
		}
	}
	// andaru-outbound is given the values of the secrets channels reference, and no other secret.
	if out, err := s.OutboundSecrets(ctx); err != nil || len(out.Channels) != 6 || !maps.Equal(plainSecrets(out.Values), map[string]string{
		"OPS_URL": "https://hooks.example/CHANNEL_SECRET_TOKEN", "OPS_AUTH": "Bearer CHANNEL_SECRET_AUTH",
		"N_TOKEN": "tk", "P_APP": "app", "P_USER": "usr", "T_BOT": "1:bot", "E_PASS": "pw"}) {
		t.Fatalf("notification secrets %v %v", out.Values, err)
	}
	// The notifications layer is given every secret's value, to keep them all out of what it records and sends.
	if values, err := s.SecretValues(ctx); err != nil || !slices.Contains(values, "https://hooks.example/CHANNEL_SECRET_TOKEN") || !slices.Contains(values, "pw") {
		t.Fatalf("secret values %v %v", values, err)
	}
}

// A WireGuard interface restored without its private key exports no peer configuration: the public key it kept names a
// key the appliance no longer holds.
func TestWireGuardRestoredWithoutItsKey(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, ownedDir(t))
	changes, err := DecodeChanges([]byte(`{"operations":[{"op":"create","collection":"zones","localId":"z","value":{"name":"vpn"}},` +
		`{"op":"create","collection":"vpn.wireguard","localId":"wg","value":{"name":"road","ifname":"wg0","enabled":true,"zone":"@z","listenPort":51820,` +
		`"addresses":["10.200.0.1/24"],"privateKeyRef":{"secret":"WG0_KEY","set":"` + wgKey(1) + `","expectedVersion":"0"},` +
		`"peers":[{"name":"laptop","enabled":true,"publicKey":"` + wgKey(9) + `","allowedIps":["10.200.0.2/32"]}]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	saved, err := s.Save(ctx, systemRootActor, changes)
	if err != nil {
		t.Fatal(err)
	}
	id := saved.Created["wg"]
	iface, err := s.WireGuardInterfaces(ctx)
	if err != nil || len(iface) != 1 || len(iface[0].Peers) != 1 {
		t.Fatalf("interfaces %+v %v", iface, err)
	}
	peer := iface[0].Peers[0].ID
	if _, _, _, err = s.WireGuardPeerExport(ctx, id, peer, false); err != nil {
		t.Fatalf("export before the restore: %v", err)
	}
	exported, err := s.Export(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	bare := openTestStore(t, ownedDir(t))
	if _, err = bare.Restore(ctx, rootRestoreActor, "0", RestoreDocuments{Configuration: exported.Configuration}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = bare.WireGuardPeerExport(ctx, id, peer, false); !errors.Is(err, ErrWireGuardKeyUnresolved) {
		t.Fatalf("export after a restore without the key: %v", err)
	}
}

// A restored interface whose stored publicKey is not its private key's is refused.
func TestWireGuardRestoreRefusesMismatchedPublicKey(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, ownedDir(t))
	changes, err := DecodeChanges([]byte(`{"operations":[{"op":"create","collection":"zones","localId":"z","value":{"name":"vpn"}},` +
		`{"op":"create","collection":"vpn.wireguard","localId":"wg","value":{"name":"road","ifname":"wg0","enabled":true,"zone":"@z","listenPort":51820,` +
		`"addresses":["10.200.0.1/24"],"privateKeyRef":{"secret":"WG0_KEY","set":"` + wgKey(1) + `","expectedVersion":"0"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Save(ctx, systemRootActor, changes); err != nil {
		t.Fatal(err)
	}
	exported, err := s.Export(ctx, "", true)
	if err != nil {
		t.Fatal(err)
	}
	public := `"publicKey":"` + wgPublic(t, wgKey(1)) + `"`
	if !bytes.Contains(exported.Configuration, []byte(public)) {
		t.Fatalf("no %s in %s", public, exported.Configuration)
	}
	tampered := bytes.Replace(exported.Configuration, []byte(public), []byte(`"publicKey":"`+wgKey(7)+`"`), 1)
	_, err = openTestStore(t, ownedDir(t)).Restore(ctx, rootRestoreActor, "0", RestoreDocuments{Configuration: tampered, ConfigurationSecrets: exported.ConfigurationSecrets})
	var f *Fault
	if !errors.As(err, &f) || f.Code != "VALIDATION_FAILED" || len(f.Details) != 1 || f.Details[0].Key != string(wireguardPublicKeyMismatch) {
		t.Fatalf("a mismatched public key restored: %v %+v", err, f)
	}
}
