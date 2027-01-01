package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
)

const configApp = 0x414e4443
const secretApp = 0x414e4453
const additiveDDL = policyDDL + serviceDDL + natDDL + dhcp6DDL + vipDDL + roleDDL + firewallDDL + writerDDL + notificationDDL + addonDDL + pkiDDL + acmeDDL + routeDDL + wireguardDDL + ipsecDDL + upnpDDL + openvpnDDL + ddnsDDL + metricsDDL + logsDDL + systemDDL + oidcDDL + scheduleDDL + pfblockerngDDL + netplaneDDL + pinDDL

const configDDL = `CREATE TABLE documents(sha256 BLOB PRIMARY KEY CHECK(length(sha256)=32),body BLOB NOT NULL);
CREATE TABLE versions(id INTEGER PRIMARY KEY,parent_id INTEGER REFERENCES versions(id),schema_version INTEGER NOT NULL,config_sha256 BLOB NOT NULL REFERENCES documents(sha256),secrets_sha256 BLOB NOT NULL CHECK(length(secrets_sha256)=32),created_at TEXT NOT NULL,actor TEXT NOT NULL,changed_object_count INTEGER NOT NULL);
CREATE TABLE pointers(name TEXT PRIMARY KEY CHECK(name='saved'),version_id INTEGER NOT NULL REFERENCES versions(id));
CREATE TABLE object_changes(collection TEXT NOT NULL CHECK(collection IN ('links','segments','zones')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX creation_identity ON object_changes(object_id) WHERE created=1;
` + additiveDDL

// policyDDL holds the versions of the filter's objects, lists and singletons. It is added beside
// object_changes rather than widening that table's CHECK, so an existing store gains it with one
// CREATE and an older engine, which never reads it, still opens the store.
const policyDDL = `CREATE TABLE IF NOT EXISTS policy_changes(collection TEXT NOT NULL CHECK(collection IN ('addresses','services','policy.input','policy.forward','management','nat.outbound')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS policy_creation_identity ON policy_changes(object_id) WHERE created=1;`

// serviceDDL holds the versions of the DHCP and DNS sections, added beside the others as policy_changes was.
const serviceDDL = `CREATE TABLE IF NOT EXISTS service_changes(collection TEXT NOT NULL CHECK(collection IN ('dhcp','dns')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS service_creation_identity ON service_changes(object_id) WHERE created=1;`

// natDDL holds the versions of the inbound NAT lists, added beside the others as policy_changes was.
const natDDL = `CREATE TABLE IF NOT EXISTS nat_changes(collection TEXT NOT NULL CHECK(collection IN ('nat.portForwards','nat.oneToOne')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS nat_creation_identity ON nat_changes(object_id) WHERE created=1;`

// vipDDL holds the versions of the virtual addresses, added beside the others as dhcp6_changes was.
const vipDDL = `CREATE TABLE IF NOT EXISTS vip_changes(collection TEXT NOT NULL CHECK(collection IN ('virtualAddresses')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS vip_creation_identity ON vip_changes(object_id) WHERE created=1;`

// notificationDDL holds the versions of the notification channels, added beside the others as vip_changes was.
const notificationDDL = `CREATE TABLE IF NOT EXISTS notification_changes(collection TEXT NOT NULL CHECK(collection IN ('notifications.channels')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS notification_creation_identity ON notification_changes(object_id) WHERE created=1;`

// addonDDL holds the versions of configured add-ons. Unlike UUID-keyed objects, a catalog add-on may be
// uninstalled and reinstalled later under the same catalog id, so created=1 is not unique across history.
const addonDDL = `CREATE TABLE IF NOT EXISTS addon_changes(collection TEXT NOT NULL CHECK(collection IN ('addons')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));`

// pkiDDL holds the versions of the certificate authorities, certificates and tls-crypt keys, added beside the
// others as notification_changes was.
const pkiDDL = `CREATE TABLE IF NOT EXISTS pki_ca_changes(collection TEXT NOT NULL CHECK(collection IN ('pki.cas')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS pki_ca_creation_identity ON pki_ca_changes(object_id) WHERE created=1;
CREATE TABLE IF NOT EXISTS pki_certificate_changes(collection TEXT NOT NULL CHECK(collection IN ('pki.certificates')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS pki_certificate_creation_identity ON pki_certificate_changes(object_id) WHERE created=1;
CREATE TABLE IF NOT EXISTS pki_tlscrypt_changes(collection TEXT NOT NULL CHECK(collection IN ('pki.tlsCryptKeys')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS pki_tlscrypt_creation_identity ON pki_tlscrypt_changes(object_id) WHERE created=1;`

// acmeDDL holds the versions of the ACME accounts and orders, added beside the others as pki_ca_changes was.
const acmeDDL = `CREATE TABLE IF NOT EXISTS acme_account_changes(collection TEXT NOT NULL CHECK(collection IN ('acme.accounts')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS acme_account_creation_identity ON acme_account_changes(object_id) WHERE created=1;
CREATE TABLE IF NOT EXISTS acme_order_changes(collection TEXT NOT NULL CHECK(collection IN ('acme.orders')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS acme_order_creation_identity ON acme_order_changes(object_id) WHERE created=1;`

// routeDDL holds the versions of the static routes, added beside the others as pkiDDL was.
const routeDDL = `CREATE TABLE IF NOT EXISTS route_changes(collection TEXT NOT NULL CHECK(collection IN ('routes')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS route_creation_identity ON route_changes(object_id) WHERE created=1;`

// wireguardDDL holds the versions of the WireGuard interfaces, added beside the others as routeDDL was.
const wireguardDDL = `CREATE TABLE IF NOT EXISTS vpn_wireguard_changes(collection TEXT NOT NULL CHECK(collection IN ('vpn.wireguard')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS vpn_wireguard_creation_identity ON vpn_wireguard_changes(object_id) WHERE created=1;`

// ipsecDDL holds the versions of the IPsec connections, added beside the others as wireguardDDL was.
const ipsecDDL = `CREATE TABLE IF NOT EXISTS vpn_ipsec_changes(collection TEXT NOT NULL CHECK(collection IN ('vpn.ipsec')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS vpn_ipsec_creation_identity ON vpn_ipsec_changes(object_id) WHERE created=1;`

// upnpDDL holds the versions of the UPnP service singleton, added beside the others as ipsecDDL was.
const upnpDDL = `CREATE TABLE IF NOT EXISTS upnp_changes(collection TEXT NOT NULL CHECK(collection IN ('upnp')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS upnp_creation_identity ON upnp_changes(object_id) WHERE created=1;`

// ddnsDDL holds the versions of the dynamic DNS entries, added beside the others as openvpnDDL was.
const ddnsDDL = `CREATE TABLE IF NOT EXISTS ddns_changes(collection TEXT NOT NULL CHECK(collection IN ('ddns')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS ddns_creation_identity ON ddns_changes(object_id) WHERE created=1;`

// metricsDDL holds the versions of the metrics listener singleton, added beside the others as upnpDDL was.
const metricsDDL = `CREATE TABLE IF NOT EXISTS metrics_changes(collection TEXT NOT NULL CHECK(collection IN ('metrics')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS metrics_creation_identity ON metrics_changes(object_id) WHERE created=1;`

// logsDDL holds the versions of the log settings singleton, added beside the others as metricsDDL was.
const logsDDL = `CREATE TABLE IF NOT EXISTS logs_changes(collection TEXT NOT NULL CHECK(collection IN ('logs')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS logs_creation_identity ON logs_changes(object_id) WHERE created=1;`

// systemDDL holds the versions of the system settings singleton, added beside the others as metricsDDL was.
const systemDDL = `CREATE TABLE IF NOT EXISTS system_changes(collection TEXT NOT NULL CHECK(collection IN ('system')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS system_creation_identity ON system_changes(object_id) WHERE created=1;`

// oidcDDL holds the versions of the OpenID Connect provider singleton, added beside the others as metricsDDL was.
const oidcDDL = `CREATE TABLE IF NOT EXISTS oidc_changes(collection TEXT NOT NULL CHECK(collection IN ('oidc')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS oidc_creation_identity ON oidc_changes(object_id) WHERE created=1;`

// scheduleDDL holds the versions of the Schedules and of the clock singleton, added beside the others as metricsDDL was.
const scheduleDDL = `CREATE TABLE IF NOT EXISTS schedule_changes(collection TEXT NOT NULL CHECK(collection IN ('schedules','clock')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS schedule_creation_identity ON schedule_changes(object_id) WHERE created=1;`

// pfblockerngDDL holds the versions of pfBlockerNG's feeds, lists, scripts, hooks, credentials and settings, added beside the others as
// metricsDDL was. A feed of the catalog has the catalog's ID each time it is added, as an add-on has.
const pfblockerngDDL = `CREATE TABLE IF NOT EXISTS pfblockerng_changes(collection TEXT NOT NULL CHECK(collection IN ('pfblockerng.ipFeeds','pfblockerng.ipLists','pfblockerng.dnsFeeds','pfblockerng.dnsLists','pfblockerng.users','pfblockerng.userGroups','pfblockerng.policies','pfblockerng.scripts','pfblockerng.hooks','pfblockerng.credentials','pfblockerng.ipSettings','pfblockerng.dnsSettings')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS pfblockerng_creation_identity ON pfblockerng_changes(object_id) WHERE created=1 AND collection NOT IN ('pfblockerng.ipFeeds','pfblockerng.dnsFeeds');`

// netplaneDDL holds the versions of the devices Netplane polls. Their IDs are their callers', so a removed one can be
// added again, as an add-on can: created=1 is not unique across history.
const netplaneDDL = `CREATE TABLE IF NOT EXISTS netplane_changes(collection TEXT NOT NULL CHECK(collection IN ('netplane.devices')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));`

// openvpnDDL holds the versions of the OpenVPN instances, added beside the others as ipsecDDL was.
const openvpnDDL = `CREATE TABLE IF NOT EXISTS vpn_openvpn_changes(collection TEXT NOT NULL CHECK(collection IN ('vpn.openvpn')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS vpn_openvpn_creation_identity ON vpn_openvpn_changes(object_id) WHERE created=1;`

// dhcp6DDL holds the versions of the DHCPv6 entries, added beside the others as policy_changes was.
const dhcp6DDL = `CREATE TABLE IF NOT EXISTS dhcp6_changes(collection TEXT NOT NULL CHECK(collection IN ('dhcp6')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS dhcp6_creation_identity ON dhcp6_changes(object_id) WHERE created=1;`

// roleDDL keeps schema-3 role history compatible with stores created by older engines.
const roleDDL = `CREATE TABLE IF NOT EXISTS role_changes(collection TEXT NOT NULL CHECK(collection='roles'),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS role_creation_identity ON role_changes(object_id) WHERE created=1;`

// firewallDDL holds the versions of the aliases and the rules since schema 4, added beside the others as
// policy_changes was. The versions of the forms before stay in policy_changes under the names they had.
const firewallDDL = `CREATE TABLE IF NOT EXISTS firewall_changes(collection TEXT NOT NULL CHECK(collection IN ('aliases.addresses','aliases.ports','rules')),object_id TEXT NOT NULL,version_id INTEGER NOT NULL,created INTEGER NOT NULL CHECK(created IN (0,1)),deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),CHECK(NOT(created AND deleted)),PRIMARY KEY(collection,object_id,version_id));
CREATE UNIQUE INDEX IF NOT EXISTS firewall_creation_identity ON firewall_changes(object_id) WHERE created=1;`

// writerDDL records which Andaru wrote each saved version, added beside the others as policy_changes was. A
// version has no row when the Andaru that saved it did not record one: every engine up to 0.5.0-a.4, also when
// it comes back after a rollback. It is what lets an engine that finds versions a newer Andaru wrote tell them
// from its own, and offer the latest it wrote itself (#121).
const writerDDL = `CREATE TABLE IF NOT EXISTS version_writers(version_id INTEGER PRIMARY KEY REFERENCES versions(id),andaru_version TEXT NOT NULL);`

// pinDDL names, for each saved version, the pinned catalog entry (addon.PinManifest) each of its add-ons renders and
// validates with, added beside the others as version_writers was. A version has no row for an add-on saved before
// pins, nor for one whose entry the catalog did not hold: it uses the catalog's entry, as before pins. An engine
// before pins ignores the table.
const pinDDL = `CREATE TABLE IF NOT EXISTS addon_pins(version_id INTEGER NOT NULL REFERENCES versions(id),addon_id TEXT NOT NULL,digest TEXT NOT NULL CHECK(length(digest)=64),PRIMARY KEY(version_id,addon_id));`

// Writer is the Andaru version this process writes saved versions as. The engine sets it from its build. The
// store takes whatever it is: a build with no version must never stop a save, and reads back as one that did
// not record its writer.
var Writer = "development"

// changeTables are all the tables object versions are recorded in. Their version_id has no foreign key: it is the
// version an object last changed in, which the pruned history may no longer hold (#402).
var changeTables = []string{"object_changes", "policy_changes", "service_changes", "nat_changes", "dhcp6_changes", "vip_changes", "role_changes", "firewall_changes", "notification_changes", "addon_changes", "pki_ca_changes", "pki_certificate_changes", "pki_tlscrypt_changes", "acme_account_changes", "acme_order_changes", "route_changes", "vpn_wireguard_changes", "vpn_ipsec_changes", "upnp_changes", "vpn_openvpn_changes", "ddns_changes", "metrics_changes", "logs_changes", "system_changes", "oidc_changes", "schedule_changes", "pfblockerng_changes", "netplane_changes"}

// changeTable is where a collection's object versions are recorded.
func changeTable(collection Collection) string {
	if legacyCollections[collection] != nil {
		return "firewall_changes"
	}
	if collection == CollectionLinks || collection == CollectionSegments || collection == CollectionZones {
		return "object_changes"
	}
	if collection == CollectionDHCP || collection == CollectionDNS {
		return "service_changes"
	}
	if collection == CollectionVirtualAddresses {
		return "vip_changes"
	}
	if collection == CollectionChannels {
		return "notification_changes"
	}
	if collection == CollectionAddons {
		return "addon_changes"
	}
	if t, ok := map[Collection]string{
		CollectionCAs:          "pki_ca_changes",
		CollectionCertificates: "pki_certificate_changes",
		CollectionTLSCryptKeys: "pki_tlscrypt_changes",
		CollectionACMEAccounts: "acme_account_changes",
		CollectionACMEOrders:   "acme_order_changes",
	}[collection]; ok {
		return t
	}
	if collection == CollectionRoutes {
		return "route_changes"
	}
	if collection == CollectionWireGuard {
		return "vpn_wireguard_changes"
	}
	if collection == CollectionIPsec {
		return "vpn_ipsec_changes"
	}
	if collection == CollectionUPnP {
		return "upnp_changes"
	}
	if collection == CollectionOpenVPN {
		return "vpn_openvpn_changes"
	}
	if collection == CollectionDDNS {
		return "ddns_changes"
	}
	if collection == CollectionMetrics {
		return "metrics_changes"
	}
	if collection == CollectionLogs {
		return "logs_changes"
	}
	if collection == CollectionSystem {
		return "system_changes"
	}
	if collection == CollectionOIDC {
		return "oidc_changes"
	}
	switch collection {
	case CollectionSchedules, CollectionClock:
		return "schedule_changes"
	case CollectionPfBlockerNGIPFeeds, CollectionPfBlockerNGIPLists, CollectionPfBlockerNGDNSFeeds, CollectionPfBlockerNGDNSLists, CollectionPfBlockerNGUsers, CollectionPfBlockerNGUserGroups, CollectionPfBlockerNGPolicies, CollectionPfBlockerNGScripts, CollectionPfBlockerNGHooks, CollectionPfBlockerNGCredentials, CollectionPfBlockerNGIPSettings, CollectionPfBlockerNGDNSSettings:
		return "pfblockerng_changes"
	case CollectionNetplaneDevices:
		return "netplane_changes"
	}
	if collection == CollectionDHCP6 {
		return "dhcp6_changes"
	}
	if collection == CollectionRoles {
		return "role_changes"
	}
	if collection == CollectionPortForwards || collection == CollectionOneToOneNAT {
		return "nat_changes"
	}
	return "policy_changes"
}

const secretDDL = `CREATE TABLE documents(sha256 BLOB PRIMARY KEY CHECK(length(sha256)=32),body BLOB NOT NULL);`

func databaseURI(path, mode string, secret bool) string {
	// A read-only open sets busy_timeout too: without one the driver waits a minute.
	q := url.Values{"mode": {mode}, "_txlock": {"deferred"}, "_pragma": {"busy_timeout(2000)"}}
	if mode != "ro" {
		q["_pragma"] = append(q["_pragma"], "foreign_keys(1)", "journal_mode(WAL)", "synchronous(FULL)")
		if secret {
			q["_pragma"] = append(q["_pragma"], "secure_delete(1)")
		}
	}
	return (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String()
}
func openDatabase(ctx context.Context, path, mode string, secret bool) (*sql.DB, error) {
	// The driver creates -wal and -shm with the umask's mode, not the database's, and the store refuses any but 0600.
	// In a process not already at 0077, as the units set it, another goroutine's open may put the umask back while this
	// one holds it: its files stay in the store's 0700 directory, and the next open refuses them.
	defer syscall.Umask(syscall.Umask(0o077))
	db, e := sql.Open("sqlite3", databaseURI(path, mode, secret))
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	// A connection maps -shm at its first read: read here, under the umask.
	if e = db.QueryRowContext(ctx, "PRAGMA schema_version").Scan(new(int)); e != nil {
		db.Close()
		return nil, e
	}
	if mode != "ro" {
		c, e := db.Conn(ctx)
		if e != nil {
			db.Close()
			return nil, e
		}
		e = verifyPragmas(ctx, c, secret)
		c.Close()
		if e != nil {
			db.Close()
			return nil, e
		}
	}
	return db, nil
}
func verifyPragmas(ctx context.Context, c *sql.Conn, secret bool) error {
	for _, p := range []struct{ name, want, stage string }{
		{"journal_mode", "wal", "pragma-journal-mode"},
		{"synchronous", "2", "pragma-synchronous"},
		{"foreign_keys", "1", "pragma-foreign-keys"},
		{"busy_timeout", "2000", "pragma-busy-timeout"},
	} {
		var value string
		if e := c.QueryRowContext(ctx, "PRAGMA "+p.name).Scan(&value); e != nil {
			return diagnostic(ctx, p.stage+"-query", e)
		}
		if value != p.want {
			return diagnostic(ctx, p.stage+"-mismatch", nil)
		}
	}
	if secret {
		var v int
		if e := c.QueryRowContext(ctx, "PRAGMA secure_delete").Scan(&v); e != nil {
			return diagnostic(ctx, "pragma-secure-delete-query", e)
		}
		if v != 1 {
			return diagnostic(ctx, "pragma-secure-delete-mismatch", nil)
		}
	}
	return nil
}
func probeDatabase(ctx context.Context, path string, app int) error {
	db, e := openDatabase(ctx, path, "ro", false)
	if e != nil {
		return e
	}
	defer db.Close()
	var actual, version int
	if e = db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&actual); e != nil {
		return e
	}
	if e = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); e != nil {
		return e
	}
	if actual != app {
		return diagnostic(ctx, "probe-application-id-mismatch", nil)
	}
	if version != 1 {
		return diagnostic(ctx, "probe-layout-version-incompatible", nil)
	}
	return nil
}
func initializePair(ctx context.Context, stage string) (result error) {
	for _, name := range []string{"config.db", "secrets.db"} {
		f, e := os.OpenFile(filepath.Join(stage, name), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			return e
		}
		if e = f.Close(); e != nil {
			return e
		}
	}
	cfg, e := openDatabase(ctx, filepath.Join(stage, "config.db"), "rwc", false)
	if e != nil {
		return e
	}
	defer func() { result = errors.Join(result, cfg.Close()) }()
	sec, e := openDatabase(ctx, filepath.Join(stage, "secrets.db"), "rwc", true)
	if e != nil {
		return e
	}
	defer func() { result = errors.Join(result, sec.Close()) }()
	if _, e = cfg.ExecContext(ctx, configDDL+fmt.Sprintf("PRAGMA application_id=%d; PRAGMA user_version=1;", configApp)); e != nil {
		return e
	}
	if _, e = sec.ExecContext(ctx, secretDDL+fmt.Sprintf("PRAGMA application_id=%d; PRAGMA user_version=1;", secretApp)); e != nil {
		return e
	}
	cb, e := canonical(emptyDeclaration())
	if e != nil {
		return e
	}
	sb, e := canonical(emptySecrets())
	if e != nil {
		return e
	}
	ch := sha256.Sum256(cb)
	sh := sha256.Sum256(sb)
	if _, e = sec.ExecContext(ctx, "INSERT INTO documents VALUES(?,?)", sh[:], sb); e != nil {
		return e
	}
	tx, e := cfg.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "INSERT INTO documents VALUES(?,?)", ch[:], cb); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO versions VALUES(0,NULL,?,?,?,?,?,0)", schemaVersion, ch[:], sh[:], time.Now().UTC().Format(time.RFC3339Nano), "system.root"); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO version_writers(version_id,andaru_version) VALUES(0,?)", Writer); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO pointers VALUES('saved',0)"); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	if _, e = cfg.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); e != nil {
		return e
	}
	if _, e = sec.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); e != nil {
		return e
	}
	if e = cfg.Close(); e != nil {
		return e
	}
	if e = sec.Close(); e != nil {
		return e
	}
	for _, name := range []string{"config.db", "secrets.db"} {
		f, e := os.OpenFile(filepath.Join(stage, name), os.O_RDWR, 0)
		if e != nil {
			return e
		}
		e = errors.Join(f.Sync(), f.Close())
		if e != nil {
			return e
		}
	}
	return syncDirectory(stage)
}
func putDocument(ctx context.Context, c *sql.Conn, body []byte) error {
	hash := sha256.Sum256(body)
	if _, e := c.ExecContext(ctx, "INSERT OR IGNORE INTO documents(sha256,body) VALUES(?,?)", hash[:], body); e != nil {
		return e
	}
	var existing []byte
	if e := c.QueryRowContext(ctx, "SELECT body FROM documents WHERE sha256=?", hash[:]).Scan(&existing); e != nil {
		return e
	}
	if !bytes.Equal(body, existing) {
		return unavailable()
	}
	return nil
}
func publishVersion(ctx context.Context, c *sql.Conn, p preparedChange, actor string) error {
	next, e := strconvVersion(p.State.Version)
	if e != nil {
		return e
	}
	var parent int64
	if e = c.QueryRowContext(ctx, "SELECT version_id FROM pointers WHERE name='saved'").Scan(&parent); e != nil {
		return e
	}
	if next != parent+1 {
		return unavailable()
	}
	if e = putDocument(ctx, c, p.ConfigBody); e != nil {
		return e
	}
	ch := sha256.Sum256(p.ConfigBody)
	sh := sha256.Sum256(p.SecretBody)
	if _, e = c.ExecContext(ctx, "INSERT INTO versions(id,parent_id,schema_version,config_sha256,secrets_sha256,created_at,actor,changed_object_count) VALUES(?,?,?,?,?,?,?,?)", next, parent, p.State.Config.SchemaVersion, ch[:], sh[:], time.Now().UTC().Format(time.RFC3339Nano), actor, len(p.Changed)); e != nil {
		return e
	}
	if _, e = c.ExecContext(ctx, "INSERT INTO version_writers(version_id,andaru_version) VALUES(?,?)", next, Writer); e != nil {
		return e
	}
	for _, change := range p.Changed {
		if _, e = c.ExecContext(ctx, "INSERT INTO "+changeTable(change.Collection)+" VALUES(?,?,?,?,?)", change.Collection, change.ID, next, change.Created, change.Deleted); e != nil {
			return e
		}
	}
	for id, digest := range p.Pins {
		if _, e = c.ExecContext(ctx, "INSERT INTO addon_pins VALUES(?,?,?)", next, id, digest); e != nil {
			return e
		}
	}
	_, e = c.ExecContext(ctx, "UPDATE pointers SET version_id=? WHERE name='saved'", next)
	return e
}
func strconvVersion(v Version) (int64, error) {
	if _, e := ParseVersion(string(v)); e != nil {
		return 0, e
	}
	return strconv.ParseInt(string(v), 10, 64)
}
