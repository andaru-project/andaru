package config

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of configuration changes.
const (
	acmeOnePemCertificate              msg.Key = "config.acme.onePemCertificate"
	acmeOrderAccountChanged            msg.Key = "config.acme.orderAccountChanged"
	acmeOrderDomainsChanged            msg.Key = "config.acme.orderDomainsChanged"
	acmeOrderKeyAlgorithmChanged       msg.Key = "config.acme.orderKeyAlgorithmChanged"
	acmeOrderRenewsAnother             msg.Key = "config.acme.orderRenewsAnother"
	addonsAlreadyConfigured            msg.Key = "config.addons.alreadyConfigured"
	addonsCreateNeedsCatalogId         msg.Key = "config.addons.createNeedsCatalogId"
	addonsCreatedInstalled             msg.Key = "config.addons.createdInstalled"
	changesAccountKeyFailed            msg.Key = "config.changes.accountKeyFailed"
	changesAcmeSecretUnresolved        msg.Key = "config.changes.acmeSecretUnresolved"
	changesAddonSecretUnresolved       msg.Key = "config.changes.addonSecretUnresolved"
	changesAddonStillUsing             msg.Key = "config.changes.addonStillUsing"
	changesAssignIdNeedsCreate         msg.Key = "config.changes.assignIdNeedsCreate"
	changesBeforeOnlyForRuleCreate     msg.Key = "config.changes.beforeOnlyForRuleCreate"
	changesChannelSecretUnresolved     msg.Key = "config.changes.channelSecretUnresolved"
	changesCreateIdAssigned            msg.Key = "config.changes.createIdAssigned"
	changesPfBlockerNGSecretUnresolved msg.Key = "config.changes.pfblockerngSecretUnresolved"
	changesDdnsSecretUnresolved        msg.Key = "config.changes.ddnsSecretUnresolved"
	changesMetricsSecretUnresolved     msg.Key = "config.changes.metricsSecretUnresolved"
	changesOidcSecretUnresolved        msg.Key = "config.changes.oidcSecretUnresolved"
	changesDeleteHasBody               msg.Key = "config.changes.deleteHasBody"
	changesDeleteObjectBody            msg.Key = "config.changes.deleteObjectBody"
	changesDeleteSingletonBody         msg.Key = "config.changes.deleteSingletonBody"
	changesExpectedVersionRequired     msg.Key = "config.changes.expectedVersionRequired"
	changesHeadChanged                 msg.Key = "config.changes.headChanged"
	changesIDAllocationFailed          msg.Key = "config.changes.idAllocationFailed"
	changesInputTooLarge               msg.Key = "config.changes.inputTooLarge"
	changesIpsecSecretUnresolved       msg.Key = "config.changes.ipsecSecretUnresolved"
	changesJSONInvalid                 msg.Key = "config.changes.jsonInvalid"
	changesLocalLabelInvalid           msg.Key = "config.changes.localLabelInvalid"
	changesManifestOnlyForAddonReplace msg.Key = "config.changes.manifestOnlyForAddonReplace"
	changesNetplaneSecretUnresolved    msg.Key = "config.changes.netplaneSecretUnresolved"
	changesNothingToDelete             msg.Key = "config.changes.nothingToDelete"
	changesObjectExists                msg.Key = "config.changes.objectExists"
	changesObjectExpected              msg.Key = "config.changes.objectExpected"
	changesObjectIdFixed               msg.Key = "config.changes.objectIdFixed"
	changesObjectIdInvalid             msg.Key = "config.changes.objectIdInvalid"
	changesObjectIdRequired            msg.Key = "config.changes.objectIdRequired"
	changesObjectNotFound              msg.Key = "config.changes.objectNotFound"
	changesObjectStillReferenced       msg.Key = "config.changes.objectStillReferenced"
	changesAddonTrustsCertificate      msg.Key = "config.changes.addonTrustsCertificate"
	changesOpenVpnPasswordUnresolved   msg.Key = "config.changes.openVpnPasswordUnresolved"
	changesOperationCount              msg.Key = "config.changes.operationCount"
	changesOperationInvalid            msg.Key = "config.changes.operationInvalid"
	changesOperationUnknown            msg.Key = "config.changes.operationUnknown"
	changesOrderEntryForeign           msg.Key = "config.changes.orderEntryForeign"
	changesOrderExpected               msg.Key = "config.changes.orderExpected"
	changesOrderIncomplete             msg.Key = "config.changes.orderIncomplete"
	changesPrivateKeyRequired          msg.Key = "config.changes.privateKeyRequired"
	changesPrivateKeyUnresolved        msg.Key = "config.changes.privateKeyUnresolved"
	changesSavedVersionInvalid         msg.Key = "config.changes.savedVersionInvalid"
	changesSchemaUnavailable           msg.Key = "config.changes.schemaUnavailable"
	changesSecretMissing               msg.Key = "config.changes.secretMissing"
	changesSecretNameTaken             msg.Key = "config.changes.secretNameTaken"
	changesSecretOtherKind             msg.Key = "config.changes.secretOtherKind"
	changesSecretSetDuplicate          msg.Key = "config.changes.secretSetDuplicate"
	changesSettingNotSecret            msg.Key = "config.changes.settingNotSecret"
	changesSettingsOnlyForUninstall    msg.Key = "config.changes.settingsOnlyForUninstall"
	changesTargetDuplicate             msg.Key = "config.changes.targetDuplicate"
	changesTypedObjectInvalid          msg.Key = "config.changes.typedObjectInvalid"
	changesUninstallSettingsChoice     msg.Key = "config.changes.uninstallSettingsChoice"
	changesWebhookSecretNotURL         msg.Key = "config.changes.webhookSecretNotURL"
	changesWireGuardKeyUnresolved      msg.Key = "config.changes.wireGuardKeyUnresolved"
	secretsExpectedVersionRequired     msg.Key = "config.secrets.expectedVersionRequired"
	secretsVersionInvalid              msg.Key = "config.secrets.versionInvalid"
)

type Operation struct {
	Op              Op              `json:"op"`
	Collection      Collection      `json:"collection"`
	ID              string          `json:"id,omitempty"`
	LocalID         string          `json:"localId,omitempty"`
	ExpectedVersion *Version        `json:"expectedVersion,omitempty"`
	Value           json.RawMessage `json:"value,omitempty"`
	// Before places a created rule ahead of this rule of the same list; without it the rule is appended.
	Before string `json:"before,omitempty"`
}
type Changes struct {
	// ExpectedSavedVersion guards the whole batch: it is refused if the saved head moved.
	ExpectedSavedVersion *Version    `json:"expectedSavedVersion,omitempty"`
	Operations           []Operation `json:"operations"`
	single               bool
	wire                 any
	// assigned maps create-operation indices to pre-allocated IDs (used by engine routes that audit before saving).
	assigned map[int]string
	// addonUpdate is the digest of the catalog entry the batch's add-on replace moves to, or that its add-on create
	// installs (ConfirmAddon).
	addonUpdate string
	// addonGrants are the grants of that entry that the administrator confirmed (ConfirmAddon).
	addonGrants []string
	// checkLists judges pfBlockerNG's section once it is valid by itself, when the batch changes it or its secrets.
	checkLists func(*declaration, secretDocument) []FieldError
	// keepAddon turns the batch's add-on delete into an uninstall that keeps the settings (UninstallAddon).
	keepAddon bool
}
type Current struct {
	Kind       string          `json:"kind"`
	Collection Collection      `json:"collection,omitempty"`
	ID         string          `json:"id,omitempty"`
	Name       string          `json:"name,omitempty"`
	Version    Version         `json:"version,omitempty"`
	Deleted    bool            `json:"deleted,omitempty"`
	Value      json.RawMessage `json:"value,omitempty"`
}
type Fault struct {
	Code    string
	Details []FieldError
	Current *Current
	cause   error // why, when the caller cancelled (cancelledFault)
}

func (f *Fault) Error() string { return f.Code }
func (f *Fault) Unwrap() error { return f.cause }
func fault(code, path string, m *msg.Error) *Fault {
	return &Fault{Code: code, Details: []FieldError{fieldError(path, m)}}
}

// fieldError is m as the message of the field at path.
func fieldError(path string, m *msg.Error) FieldError {
	return FieldError{Path: path, Message: m.Error(), Key: string(m.Key), Params: m.Params}
}

func boundaryFault(e error) *Fault {
	if errors.Is(e, errTooLarge) {
		return fault("REQUEST_TOO_LARGE", "", msg.New(changesInputTooLarge))
	}
	var v validationError
	if errors.As(e, &v) {
		return &Fault{Code: "VALIDATION_FAILED", Details: []FieldError(v)}
	}
	return fault("INVALID_REQUEST", "", msg.New(changesJSONInvalid))
}
func DecodeChanges(data []byte) (Changes, error) {
	instance, e := decodeStrict(data)
	if e != nil {
		return Changes{}, boundaryFault(e)
	}
	var c Changes
	if e = json.Unmarshal(data, &c); e != nil {
		return c, fault("INVALID_REQUEST", "", msg.New(changesOperationInvalid))
	}
	c.wire = instance
	return c, nil
}
func ObjectChange(op Op, collection Collection, id string, expected *Version, body []byte) (Changes, error) {
	c := Changes{single: true, Operations: []Operation{{Op: op, Collection: collection, ID: id, ExpectedVersion: expected}}}
	if op == OpCreate {
		c.Operations[0].LocalID = "object"
	}
	if op == OpDelete {
		if len(strings.TrimSpace(string(body))) != 0 {
			return c, fault("INVALID_REQUEST", "", msg.New(changesDeleteHasBody))
		}
		return c, nil
	}
	v, e := decodeStrict(body)
	if e != nil {
		return c, boundaryFault(e)
	}
	c.Operations[0].Value = append(json.RawMessage(nil), body...)
	c.wire = v
	return c, nil
}

// ObjectCreateWithID is a create of one object under id, which the caller allocated with NewID; a client's create
// never names its ID.
func ObjectCreateWithID(collection Collection, id string, body []byte) (Changes, error) {
	c, e := ObjectChange(OpCreate, collection, "", nil, body)
	if e != nil {
		return c, e
	}
	if err := c.AssignID(0, id); err != nil {
		return c, err
	}
	return c, nil
}

// AssignID binds a pre-allocated ID to the create operation at opIndex so audited creates use the exact ID recorded in audit.
func (c *Changes) AssignID(opIndex int, id string) error {
	if opIndex < 0 || opIndex >= len(c.Operations) || c.Operations[opIndex].Op != OpCreate {
		return fault("INVALID_REQUEST", "", msg.New(changesAssignIdNeedsCreate))
	}
	collection := c.Operations[opIndex].Collection
	if prefix, _, _ := strings.Cut(id, "_"); prefix != idPrefixes[collection] || len(id) != len(prefix)+37 {
		return fault("INVALID_REQUEST", "", msg.New(changesObjectIdInvalid))
	}
	if c.assigned == nil {
		c.assigned = map[int]string{}
	}
	c.assigned[opIndex] = id
	return nil
}

// Before places the single created rule of c ahead of the rule id.
func (c Changes) Before(id string) (Changes, error) {
	if len(c.Operations) != 1 || c.Operations[0].Op != OpCreate || id == "" {
		return c, fault("INVALID_REQUEST", "", msg.New(changesBeforeOnlyForRuleCreate))
	}
	c.Operations[0].Before = id
	return c, nil
}

// ConfirmAddon says what the administrator saw and confirmed for the add-on that a one-operation batch installs or
// replaces: the catalog entry named digest, and those of its grants (addon.GrantNames). A replace moves the add-on to
// that entry: its pin (pinDDL) changes, and its settings are validated against the entry. The store refuses a digest
// that is not the catalog's entry for the add-on, and an entry with a grant that is new to the add-on and not among
// grants.
func (c Changes) ConfirmAddon(digest string, grants []string) (Changes, error) {
	one := len(c.Operations) == 1 && c.Operations[0].Collection == CollectionAddons && (c.Operations[0].Op == OpCreate || c.Operations[0].Op == OpReplace)
	if !one || !addon.ValidDigest(digest) || slices.ContainsFunc(grants, func(g string) bool { return !slices.Contains(addon.GrantNames, g) }) {
		return c, fault("INVALID_REQUEST", "", msg.New(changesManifestOnlyForAddonReplace))
	}
	c.addonUpdate, c.addonGrants = digest, grants
	return c, nil
}

// UninstallAddon is the choice of a one-delete batch that uninstalls an add-on: settings "delete" removes the entry and
// its addon:<id> secret scope; "keep" keeps both, the entry not installed and disabled. There is no default.
func (c Changes) UninstallAddon(settings string) (Changes, error) {
	if len(c.Operations) != 1 || c.Operations[0].Op != OpDelete || c.Operations[0].Collection != CollectionAddons {
		return c, fault("INVALID_REQUEST", "", msg.New(changesSettingsOnlyForUninstall))
	}
	if settings != "keep" && settings != "delete" {
		return c, fault("INVALID_REQUEST", "", msg.New(changesUninstallSettingsChoice))
	}
	c.keepAddon = settings == "keep"
	return c, nil
}
func (c Changes) path(i int, relative string, value bool) string {
	if c.single {
		return relative
	}
	p := fmt.Sprintf("/operations/%d", i)
	if value {
		p += "/value"
	}
	return p + relative
}

type objectKey struct {
	Collection Collection
	ID         string
}
type objectVersion struct {
	Version Version
	Deleted bool
}
type objectChange struct {
	Collection Collection `json:"collection"`
	ID         string     `json:"id"`
	Created    bool       `json:"created,omitempty"`
	Deleted    bool       `json:"deleted,omitempty"`
}
type savedState struct {
	Version                Version
	Config                 declaration
	Secrets                secretDocument
	Versions               map[objectKey]objectVersion
	configBody, secretBody []byte
	// stored is the schema the version was saved in, and origin which of its rules were split from which: see
	// decodeSaved.
	stored int
	origin map[string]string
	// storedBody is the version's document as the store holds it, which for an earlier schema is not configBody.
	storedBody []byte
	// questions are the decisions the version's upgrade met, read with their provisional choices.
	questions []Question
	// pins names the pinned catalog entry of each add-on that has one (pinDDL), by add-on ID.
	pins map[string]string
}
type preparedChange struct {
	State                  savedState
	Changed                []objectChange
	Results                []objectKey
	Created                map[string]string
	Noop                   bool
	ConfigBody, SecretBody []byte
	// Pins are the new version's pins, which publish sets.
	Pins map[string]string
}

func initialState() savedState {
	return savedState{Version: "0", stored: schemaVersion, Config: emptyDeclaration(), Secrets: emptySecrets(), Versions: map[objectKey]objectVersion{}}
}

// Ordered collections keep their order; their list is versioned under {collection, collection}.
// Singletons are versioned the same way and written with replace or delete.
var (
	orderedCollections = []Collection{
		CollectionRules,
		CollectionPortForwards,
		CollectionOneToOneNAT,
		CollectionPfBlockerNGIPLists,
		CollectionPfBlockerNGDNSLists,
		CollectionPfBlockerNGPolicies,
		CollectionPfBlockerNGHooks,
	}
	singletons = []Collection{
		CollectionManagement,
		CollectionOutboundNAT,
		CollectionDNS,
		CollectionUPnP,
		CollectionMetrics,
		CollectionLogs,
		CollectionSystem,
		CollectionOIDC,
		CollectionClock,
		CollectionPfBlockerNGIPSettings,
		CollectionPfBlockerNGDNSSettings,
	}
	collections = append([]Collection{
		CollectionLinks,
		CollectionSegments,
		CollectionZones,
		CollectionRoles,
		CollectionAddressAliases,
		CollectionPortAliases,
		CollectionDHCP,
		CollectionDHCP6,
		CollectionVirtualAddresses,
		CollectionChannels,
		CollectionAddons,
		CollectionCAs,
		CollectionCertificates,
		CollectionTLSCryptKeys,
		CollectionACMEAccounts,
		CollectionACMEOrders,
		CollectionRoutes,
		CollectionSchedules,
		CollectionWireGuard,
		CollectionIPsec,
		CollectionOpenVPN,
		CollectionDDNS,
		CollectionPfBlockerNGIPFeeds,
		CollectionPfBlockerNGDNSFeeds,
		CollectionPfBlockerNGUsers,
		CollectionPfBlockerNGUserGroups,
		CollectionPfBlockerNGScripts,
		CollectionPfBlockerNGCredentials,
		CollectionNetplaneDevices,
	}, append(slices.Clone(orderedCollections), singletons...)...)
)

func validCollection(s Collection) bool { return slices.Contains(collections, s) }

// Collections are every collection, the singletons included.
func Collections() []Collection { return slices.Clone(collections) }

// Ordered reports whether c is a list that keeps its order, which has a version of its own under c's name.
func (c Collection) Ordered() bool { return slices.Contains(orderedCollections, c) }

// Singleton reports whether c exists at most once, under its own name.
func (c Collection) Singleton() bool { return slices.Contains(singletons, c) }

// listKey is the version key of an ordered list or a singleton.
func listKey(collection Collection) objectKey { return objectKey{collection, string(collection)} }

// versionOf returns an object's version, "0" while it does not exist.
func versionOf(s *savedState, key objectKey) objectVersion {
	if v, ok := s.Versions[key]; ok {
		return v
	}
	return objectVersion{Version: "0"}
}

// idPrefixes are the prefixes of the IDs the engine assigns, by collection.
var idPrefixes = map[Collection]string{
	CollectionLinks:                  "lnk",
	CollectionSegments:               "seg",
	CollectionZones:                  "zon",
	CollectionRoles:                  "rol",
	CollectionAddressAliases:         "adr",
	CollectionPortAliases:            "svc",
	CollectionRules:                  "rul",
	CollectionDHCP:                   "dhp",
	CollectionDHCP6:                  "dh6",
	CollectionVirtualAddresses:       "vip",
	CollectionChannels:               "ntf",
	CollectionPortForwards:           "pfw",
	CollectionOneToOneNAT:            "oto",
	CollectionCAs:                    "ca",
	CollectionCertificates:           "crt",
	CollectionTLSCryptKeys:           "tck",
	CollectionACMEAccounts:           "aca",
	CollectionACMEOrders:             "aco",
	CollectionRoutes:                 "rte",
	CollectionSchedules:              "sch",
	CollectionWireGuard:              "wg",
	CollectionWireGuardPeers:         "wgp",
	CollectionIPsec:                  "ips",
	CollectionOpenVPN:                "ovp",
	CollectionDDNS:                   "ddn",
	CollectionPfBlockerNGIPLists:     "ipl",
	CollectionPfBlockerNGDNSLists:    "dnl",
	CollectionPfBlockerNGUsers:       "pus",
	CollectionPfBlockerNGUserGroups:  "pug",
	CollectionPfBlockerNGPolicies:    "pol",
	CollectionPfBlockerNGScripts:     "lsc",
	CollectionPfBlockerNGHooks:       "hok",
	CollectionPfBlockerNGCredentials: "fcr",
}

// NewID allocates an ID for a new object of collection, as a create does.
func NewID(collection Collection) (string, error) { return newID(collection) }

func newID(collection Collection) (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	prefix := idPrefixes[collection]
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	if prefix == "" { // a feed of pfBlockerNG, which has the ID that Core knows it by
		return uuid, nil
	}
	return prefix + "_" + uuid, nil
}
func rank(code string) int {
	switch code {
	case "INVALID_REQUEST":
		return 0
	case "PRECONDITION_REQUIRED":
		return 1
	case "NOT_FOUND":
		return 2
	case "PRECONDITION_FAILED":
		return 3
	case "VALIDATION_FAILED":
		return 4
	}
	return 5
}
func objects(d *declaration) map[objectKey]any {
	m := make(map[objectKey]any, len(d.Links)+len(d.Segments)+len(d.Zones))
	for i := range d.Links {
		m[objectKey{CollectionLinks, d.Links[i].ID}] = &d.Links[i]
	}
	for i := range d.Segments {
		m[objectKey{CollectionSegments, d.Segments[i].ID}] = &d.Segments[i]
	}
	for i := range d.Zones {
		m[objectKey{CollectionZones, d.Zones[i].ID}] = &d.Zones[i]
	}
	for i := range d.Roles {
		m[objectKey{CollectionRoles, d.Roles[i].ID}] = &d.Roles[i]
	}
	for i := range d.Aliases.Addresses {
		m[objectKey{CollectionAddressAliases, d.Aliases.Addresses[i].ID}] = &d.Aliases.Addresses[i]
	}
	for i := range d.Aliases.Ports {
		m[objectKey{CollectionPortAliases, d.Aliases.Ports[i].ID}] = &d.Aliases.Ports[i]
	}
	for i := range d.Rules {
		m[objectKey{CollectionRules, d.Rules[i].ID}] = &d.Rules[i]
	}
	for i := range d.NAT.PortForwards {
		m[objectKey{CollectionPortForwards, d.NAT.PortForwards[i].ID}] = &d.NAT.PortForwards[i]
	}
	for i := range d.NAT.OneToOne {
		m[objectKey{CollectionOneToOneNAT, d.NAT.OneToOne[i].ID}] = &d.NAT.OneToOne[i]
	}
	if d.Management != nil {
		m[listKey(CollectionManagement)] = d.Management
	}
	if d.NAT.Outbound.Mode != "" {
		m[listKey(CollectionOutboundNAT)] = &d.NAT.Outbound
	}
	for i := range d.DHCP {
		m[objectKey{CollectionDHCP, d.DHCP[i].ID}] = &d.DHCP[i]
	}
	for i := range d.DHCP6 {
		m[objectKey{CollectionDHCP6, d.DHCP6[i].ID}] = &d.DHCP6[i]
	}
	for i := range d.VirtualAddresses {
		m[objectKey{CollectionVirtualAddresses, d.VirtualAddresses[i].ID}] = &d.VirtualAddresses[i]
	}
	for i := range d.Notifications.Channels {
		m[objectKey{CollectionChannels, d.Notifications.Channels[i].ID}] = &d.Notifications.Channels[i]
	}
	for i := range d.Addons {
		m[objectKey{CollectionAddons, d.Addons[i].ID}] = &d.Addons[i]
	}
	if d.DNS != nil {
		m[listKey(CollectionDNS)] = d.DNS
	}
	if d.UPnP != nil {
		m[listKey(CollectionUPnP)] = d.UPnP
	}
	if d.Metrics != nil {
		m[listKey(CollectionMetrics)] = d.Metrics
	}
	if d.Logs != nil {
		m[listKey(CollectionLogs)] = d.Logs
	}
	if d.System != nil {
		m[listKey(CollectionSystem)] = d.System
	}
	if d.OIDC != nil {
		m[listKey(CollectionOIDC)] = d.OIDC
	}
	if d.Clock != nil {
		m[listKey(CollectionClock)] = d.Clock
	}
	for i := range d.PKI.CAs {
		m[objectKey{CollectionCAs, d.PKI.CAs[i].ID}] = &d.PKI.CAs[i]
	}
	for i := range d.PKI.Certificates {
		m[objectKey{CollectionCertificates, d.PKI.Certificates[i].ID}] = &d.PKI.Certificates[i]
	}
	for i := range d.PKI.TLSCryptKeys {
		m[objectKey{CollectionTLSCryptKeys, d.PKI.TLSCryptKeys[i].ID}] = &d.PKI.TLSCryptKeys[i]
	}
	for i := range d.ACME.Accounts {
		m[objectKey{CollectionACMEAccounts, d.ACME.Accounts[i].ID}] = &d.ACME.Accounts[i]
	}
	for i := range d.ACME.Orders {
		m[objectKey{CollectionACMEOrders, d.ACME.Orders[i].ID}] = &d.ACME.Orders[i]
	}
	for i := range d.Routes {
		m[objectKey{CollectionRoutes, d.Routes[i].ID}] = &d.Routes[i]
	}
	for i := range d.Schedules {
		m[objectKey{CollectionSchedules, d.Schedules[i].ID}] = &d.Schedules[i]
	}
	for i := range d.VPN.WireGuard {
		m[objectKey{CollectionWireGuard, d.VPN.WireGuard[i].ID}] = &d.VPN.WireGuard[i]
	}
	for i := range d.VPN.IPsec {
		m[objectKey{CollectionIPsec, d.VPN.IPsec[i].ID}] = &d.VPN.IPsec[i]
	}
	for i := range d.VPN.OpenVPN {
		m[objectKey{CollectionOpenVPN, d.VPN.OpenVPN[i].ID}] = &d.VPN.OpenVPN[i]
	}
	for i := range d.DDNS {
		m[objectKey{CollectionDDNS, d.DDNS[i].ID}] = &d.DDNS[i]
	}
	for i := range d.PfBlockerNG.IPFeeds {
		m[objectKey{CollectionPfBlockerNGIPFeeds, d.PfBlockerNG.IPFeeds[i].ID}] = &d.PfBlockerNG.IPFeeds[i]
	}
	for i := range d.PfBlockerNG.IPLists {
		m[objectKey{CollectionPfBlockerNGIPLists, d.PfBlockerNG.IPLists[i].ID}] = &d.PfBlockerNG.IPLists[i]
	}
	for i := range d.PfBlockerNG.DNSFeeds {
		m[objectKey{CollectionPfBlockerNGDNSFeeds, d.PfBlockerNG.DNSFeeds[i].ID}] = &d.PfBlockerNG.DNSFeeds[i]
	}
	for i := range d.PfBlockerNG.DNSLists {
		m[objectKey{CollectionPfBlockerNGDNSLists, d.PfBlockerNG.DNSLists[i].ID}] = &d.PfBlockerNG.DNSLists[i]
	}
	for i := range d.PfBlockerNG.Users {
		m[objectKey{CollectionPfBlockerNGUsers, d.PfBlockerNG.Users[i].ID}] = &d.PfBlockerNG.Users[i]
	}
	for i := range d.PfBlockerNG.UserGroups {
		m[objectKey{CollectionPfBlockerNGUserGroups, d.PfBlockerNG.UserGroups[i].ID}] = &d.PfBlockerNG.UserGroups[i]
	}
	for i := range d.PfBlockerNG.Policies {
		m[objectKey{CollectionPfBlockerNGPolicies, d.PfBlockerNG.Policies[i].ID}] = &d.PfBlockerNG.Policies[i]
	}
	for i := range d.PfBlockerNG.Scripts {
		m[objectKey{CollectionPfBlockerNGScripts, d.PfBlockerNG.Scripts[i].ID}] = &d.PfBlockerNG.Scripts[i]
	}
	for i := range d.PfBlockerNG.Hooks {
		m[objectKey{CollectionPfBlockerNGHooks, d.PfBlockerNG.Hooks[i].ID}] = &d.PfBlockerNG.Hooks[i]
	}
	for i := range d.PfBlockerNG.Credentials {
		m[objectKey{CollectionPfBlockerNGCredentials, d.PfBlockerNG.Credentials[i].ID}] = &d.PfBlockerNG.Credentials[i]
	}
	if d.PfBlockerNG.IPSettings != nil {
		m[listKey(CollectionPfBlockerNGIPSettings)] = d.PfBlockerNG.IPSettings
	}
	if d.PfBlockerNG.DNSSettings != nil {
		m[listKey(CollectionPfBlockerNGDNSSettings)] = d.PfBlockerNG.DNSSettings
	}
	for i := range d.Netplane.Devices {
		m[objectKey{CollectionNetplaneDevices, d.Netplane.Devices[i].ID}] = &d.Netplane.Devices[i]
	}
	return m
}

func prepareChanges(current *savedState, input Changes, next Version, now time.Time) (preparedChange, error) {
	return prepareChangesWithCatalog(current, input, next, now, nil, nil)
}

func prepareChangesWithCatalog(current *savedState, input Changes, next Version, now time.Time, catalog *addon.Catalog, managementHosts []string) (preparedChange, error) {
	var empty preparedChange
	if len(input.Operations) == 0 || len(input.Operations) > 100 {
		return empty, fault("VALIDATION_FAILED", "/operations", msg.New(changesOperationCount))
	}
	if v := input.ExpectedSavedVersion; v != nil {
		if _, e := ParseVersion(string(*v)); e != nil {
			return empty, fault("VALIDATION_FAILED", "/expectedSavedVersion", msg.New(changesSavedVersionInvalid))
		}
		if *v != current.Version {
			return empty, fault("PRECONDITION_FAILED", "/expectedSavedVersion", msg.New(changesHeadChanged))
		}
	}
	if current.configBody == nil {
		b, e := canonical(current.Config)
		if e != nil {
			return empty, e
		}
		current.configBody = b
	}
	if current.secretBody == nil {
		b, e := canonical(current.Secrets)
		if e != nil {
			return empty, e
		}
		current.secretBody = b
	}
	before := objects(&current.Config)
	// An uninstall that keeps the settings replaces the entry with itself, not installed and disabled.
	// One already gone stays a delete, for the usual version checks to report.
	if a, ok := before[objectKey{CollectionAddons, input.Operations[0].ID}].(*addonConfig); ok && input.keepAddon {
		kept := *a
		kept.Installed, kept.Enabled = new(false), false
		kept.ConfirmedGrants = nil // the record ends with the install (recordGrants)
		raw, e := json.Marshal(kept)
		if e != nil {
			return empty, e
		}
		input.Operations = []Operation{input.Operations[0]} // a copy: the caller's batch stays a delete
		input.Operations[0].Op, input.Operations[0].Value = OpReplace, raw
	}
	values := make([]map[string]any, len(input.Operations))
	origins := map[objectKey]int{}
	labels := map[string]string{}
	created := map[string]string{}
	keys := make([]objectKey, len(input.Operations))
	duplicates := map[objectKey]bool{}
	var best *Fault
	bestIndex := len(input.Operations)
	pick := func(f *Fault, i int) {
		if f != nil && (best == nil || rank(f.Code) < rank(best.Code) || (rank(f.Code) == rank(best.Code) && i < bestIndex)) {
			best = f
			bestIndex = i
		}
	}
	schema, e := schemas()
	if e != nil {
		return empty, fault("STORE_UNAVAILABLE", "", msg.New(changesSchemaUnavailable))
	}
	orders := map[int][]string{}
	for i, op := range input.Operations {
		ordered, single := slices.Contains(orderedCollections, op.Collection), slices.Contains(singletons, op.Collection)
		known := op.Op == OpCreate || op.Op == OpReplace || op.Op == OpDelete || op.Op == OpOrder
		misplaced := op.Op == OpOrder && !ordered || single && op.Op == OpCreate || op.Before != "" && (op.Op != OpCreate || !ordered)
		if !validCollection(op.Collection) || !known || misplaced {
			pick(fault("VALIDATION_FAILED", input.path(i, "", false), msg.New(changesOperationUnknown)), i)
			continue
		}
		key := objectKey{op.Collection, op.ID}
		if single || op.Op == OpOrder {
			// A singleton or a list order has no ID of its own; its version is the collection's.
			key = listKey(op.Collection)
			if op.ExpectedVersion == nil {
				pick(fault("PRECONDITION_REQUIRED", input.path(i, "/expectedVersion", false), msg.New(changesExpectedVersionRequired)), i)
			} else if v := versionOf(current, key); op.Op == OpDelete && (v.Version == "0" || v.Deleted) {
				pick(fault("NOT_FOUND", input.path(i, "", false), msg.New(changesNothingToDelete)), i)
			} else if have := map[bool]Version{true: "0", false: v.Version}[v.Deleted]; have != *op.ExpectedVersion {
				f := &Fault{Code: "PRECONDITION_FAILED", Details: []FieldError{}}
				f.Current = &Current{Kind: "object", Collection: key.Collection, ID: key.ID, Version: v.Version, Deleted: v.Deleted}
				pick(f, i)
			}
			if duplicates[key] {
				pick(fault("VALIDATION_FAILED", input.path(i, "", false), msg.New(changesTargetDuplicate)), i)
			}
			duplicates[key] = true
			keys[i] = key
			if op.Op == OpOrder {
				var ids []string
				if e := json.Unmarshal(op.Value, &ids); e != nil {
					pick(fault("VALIDATION_FAILED", input.path(i, "", true), msg.New(changesOrderExpected)), i)
				}
				orders[i] = ids
				continue
			}
			if op.Op == OpDelete {
				if len(op.Value) > 0 {
					pick(fault("VALIDATION_FAILED", input.path(i, "", false), msg.New(changesDeleteSingletonBody)), i)
				}
				continue
			}
		}
		keys[i] = key
		if op.ExpectedVersion != nil {
			if _, e := ParseVersion(string(*op.ExpectedVersion)); e != nil {
				pick(fault("INVALID_REQUEST", input.path(i, "/expectedVersion", false), msg.New(changesVersionInvalid)), i)
			}
		}
		if op.Op != OpCreate && !single {
			if op.ID == "" {
				pick(fault("VALIDATION_FAILED", input.path(i, "/id", false), msg.New(changesObjectIdRequired)), i)
			} else if op.ExpectedVersion == nil {
				pick(fault("PRECONDITION_REQUIRED", input.path(i, "/expectedVersion", false), msg.New(changesExpectedVersionRequired)), i)
			} else if v, ok := current.Versions[key]; !ok {
				pick(fault("NOT_FOUND", input.path(i, "/id", false), msg.New(changesObjectNotFound)), i)
			} else if v.Deleted || v.Version != *op.ExpectedVersion {
				f := &Fault{Code: "PRECONDITION_FAILED", Details: []FieldError{}}
				f.Current = &Current{Kind: "object", Collection: key.Collection, ID: key.ID, Version: v.Version, Deleted: v.Deleted}
				if !v.Deleted {
					if view, e := viewObject(before[key], v.Version, current.Secrets); e == nil {
						f.Current.Value = view.Value
					}
				}
				pick(f, i)
			}
			if duplicates[key] {
				pick(fault("VALIDATION_FAILED", input.path(i, "/id", false), msg.New(changesTargetDuplicate)), i)
			}
			duplicates[key] = true
		}
		if op.Op == OpDelete {
			if len(op.Value) > 0 || op.LocalID != "" {
				pick(fault("VALIDATION_FAILED", input.path(i, "", false), msg.New(changesDeleteObjectBody)), i)
			}
			continue
		}
		instance, e := decodeStrict(op.Value)
		if e != nil {
			pick(boundaryFault(e), i)
			continue
		}
		value, ok := instance.(map[string]any)
		if !ok {
			pick(fault("VALIDATION_FAILED", input.path(i, "", true), msg.New(changesObjectExpected)), i)
			continue
		}
		trimWritten(op.Collection, value)
		values[i] = value
		scopeID := op.ID
		if op.Collection == CollectionAddons && op.Op == OpCreate {
			if id, ok := value["id"].(string); ok {
				scopeID = id
			}
		}
		scope := secretScopeForOp(op.Collection, scopeID)
		for _, f := range secretFields(op.Collection, value) {
			if pw, ok := f.parent[f.name].(map[string]any); ok {
				if op.Collection == CollectionAddons {
					// Kept settings are checked against a manifest only when installed again.
					if known, isSec := addonPropIsSecretRef(catalog, scopeID, strings.TrimPrefix(f.path, "/settings")); known && !isSec && value["installed"] != false {
						pick(fault("VALIDATION_FAILED", input.path(i, f.path, true), msg.New(changesSettingNotSecret)), i)
						continue
					}
					if fe := validateAddonSecretWrite(pw, input.path(i, f.path, true)); fe != nil {
						pick(fe, i)
						continue
					}
				}
				if _, set := pw["set"]; set {
					pick(secretPrecondition(current.Secrets, scope, pw, input.path(i, f.path+"/expectedVersion", true)), i)
				}
			}
		}
	}
	if best != nil && rank(best.Code) < rank("VALIDATION_FAILED") {
		return empty, best
	}
	if !input.single && input.wire != nil {
		trimBatch(input.wire, values)
		if e := schema.changes.Validate(input.wire); e != nil {
			f := boundaryFault(schemaErrors(e))
			pick(f, len(input.Operations))
		}
	}
	for i, op := range input.Operations {
		value := values[i]
		if value == nil || op.Op == OpOrder {
			continue
		}
		target := schema.objects[op.Collection]
		if target == nil {
			continue
		}
		if _, exists := value["id"]; exists && op.Op == OpCreate && op.Collection != CollectionAddons && !pfbFeeds(op.Collection) && op.Collection != CollectionNetplaneDevices {
			// Before the schema, which would refuse every field beside an invalid id: unevaluatedProperties.
			pick(fault("VALIDATION_FAILED", input.path(i, "/id", true), msg.New(changesCreateIdAssigned)), i)
			continue
		}
		if e := target.Validate(value); e != nil {
			f := boundaryFault(schemaErrors(e))
			for j := range f.Details {
				f.Details[j].Path = input.path(i, f.Details[j].Path, true)
			}
			pick(f, i)
			continue
		}
		if slices.Contains(singletons, op.Collection) {
			continue
		}
		if op.Op == OpCreate {
			if op.Collection == CollectionAddons {
				id, ok := value["id"].(string)
				if !ok || !addon.ValidID(id) {
					pick(fault("VALIDATION_FAILED", input.path(i, "/id", true), msg.New(addonsCreateNeedsCatalogId)), i)
					continue
				}
				if value["installed"] == false {
					pick(fault("VALIDATION_FAILED", input.path(i, "/installed", true), msg.New(addonsCreatedInstalled)), i)
					continue
				}
				key := objectKey{op.Collection, id}
				if _, exists := before[key]; exists || duplicates[key] {
					pick(fault("VALIDATION_FAILED", input.path(i, "/id", true), msg.New(addonsAlreadyConfigured)), i)
					continue
				}
				duplicates[key] = true
				keys[i] = key
				if op.LocalID != "" {
					if !localLabel(op.LocalID) || labels[op.LocalID] != "" {
						pick(fault("VALIDATION_FAILED", input.path(i, "/localId", false), msg.New(changesLocalLabelInvalid)), i)
					} else {
						labels[op.LocalID] = id
						created[op.LocalID] = id
					}
				}
				continue
			}
			id, e := newID(op.Collection)
			if e != nil {
				return empty, fault("STORE_UNAVAILABLE", "", msg.New(changesIDAllocationFailed))
			}
			assigned := input.assigned[i]
			// A feed of the catalog keeps its ID; any other create names none. A Netplane device's is its caller's.
			if pfbFeeds(op.Collection) || op.Collection == CollectionNetplaneDevices {
				assigned, _ = value["id"].(string)
			}
			if assigned != "" {
				key := objectKey{op.Collection, assigned}
				if v := versionOf(current, key); before[key] != nil && op.Collection == CollectionNetplaneDevices {
					// Its version is part of the change: someone else added it meanwhile.
					pick(&Fault{Code: "PRECONDITION_FAILED", Details: []FieldError{}, Current: &Current{Kind: "object", Collection: key.Collection, ID: key.ID, Version: v.Version}}, i)
					continue
				}
				if _, exists := before[key]; exists || duplicates[key] {
					pick(fault("VALIDATION_FAILED", input.path(i, "/id", true), msg.New(changesObjectExists)), i)
					continue
				}
				duplicates[key] = true
				id = assigned
			}
			keys[i] = objectKey{op.Collection, id}
			value["id"] = id
			if op.LocalID != "" {
				if !localLabel(op.LocalID) || labels[op.LocalID] != "" {
					pick(fault("VALIDATION_FAILED", input.path(i, "/localId", false), msg.New(changesLocalLabelInvalid)), i)
				} else {
					labels[op.LocalID] = id
					created[op.LocalID] = id
				}
			}
		} else if supplied, ok := value["id"]; ok && supplied != op.ID {
			pick(fault("VALIDATION_FAILED", input.path(i, "/id", true), msg.New(changesObjectIdFixed)), i)
		} else {
			value["id"] = op.ID
		}
	}
	if best != nil {
		return empty, best
	}
	writes := map[objectKey][]byte{}
	deleted := map[objectKey]bool{}
	var createKeys []objectKey
	changedSecrets := map[string]bool{}
	setters := map[string]heldSecret{}
	// A deleted PKI object's key is removed with it, unless something else still holds its name.
	var droppedKeys []string
	for i, op := range input.Operations {
		key := keys[i]
		origins[key] = i
		if op.Op == OpDelete {
			deleted[key] = true
			if op.Collection == CollectionAddons {
				delete(current.Secrets.Scopes, addonSecretScope(key.ID))
			}
			if ref := keyRefOf(before[key]); ref != nil {
				droppedKeys = append(droppedKeys, ref.Secret)
			}
			for _, s := range acmeSecrets(before[key]) {
				if s.ref != nil {
					droppedKeys = append(droppedKeys, s.ref.Secret)
				}
			}
			continue
		}
		if op.Op == OpOrder {
			continue
		}
		if op.Op == OpReplace {
			for _, s := range acmeSecrets(before[key]) {
				if s.ref != nil {
					droppedKeys = append(droppedKeys, s.ref.Secret)
				}
			}
		}
		value := values[i]
		resolveReferences(value, op.Collection, labels)
		scope := secretScopeForOp(op.Collection, key.ID)
		if op.Op == OpCreate && op.Collection == CollectionACMEAccounts && value["accountKeyRef"] == nil {
			// An account created without a key is given one: it never leaves secrets.db but for andaru-outbound.
			pemKey, e := newACMEAccountKey()
			if e != nil {
				return empty, fault("STORE_UNAVAILABLE", "", msg.New(changesAccountKeyFailed))
			}
			value["accountKeyRef"] = map[string]any{"secret": ACMESecretName(key.ID, "key"), "set": pemKey}
		}
		if op.Collection == CollectionWireGuard {
			if path, e := prepareWireGuard(value, before[key], op.Op == OpCreate); path != "" {
				return empty, fault("VALIDATION_FAILED", input.path(i, path, true), e.(*msg.Error)) // a path comes with a *msg.Error
			} else if e != nil {
				return empty, fault("STORE_UNAVAILABLE", "", msg.New(changesIDAllocationFailed))
			}
		}
		if op.Collection == CollectionIPsec {
			if path, e := prepareIPsec(value, before[key]); path != "" {
				return empty, fault("VALIDATION_FAILED", input.path(i, path, true), e.(*msg.Error)) // a path comes with a *msg.Error
			}
		}
		if op.Collection == CollectionOpenVPN {
			if path, e := prepareOpenVPN(value, before[key]); path != "" {
				return empty, fault("VALIDATION_FAILED", input.path(i, path, true), e.(*msg.Error)) // a path comes with a *msg.Error
			}
		}
		if op.Collection == CollectionDDNS {
			if path, e := prepareDDNS(value, before[key]); path != "" {
				return empty, fault("VALIDATION_FAILED", input.path(i, path, true), e.(*msg.Error)) // a path comes with a *msg.Error
			}
		}
		if op.Collection == CollectionNetplaneDevices {
			var held map[string]*secretReference
			if old, ok := before[key].(*netplaneDevice); ok {
				held = old.Secrets
			}
			if path, e := keepSecrets(value, held); path != "" {
				return empty, fault("VALIDATION_FAILED", input.path(i, path, true), e.(*msg.Error)) // a path comes with a *msg.Error
			}
		}
		if op.Collection == CollectionPfBlockerNGCredentials {
			before, _ := before[key].(*pfbCredentials)
			if path, e := keepSecrets(value, before.stored()); path != "" {
				return empty, fault("VALIDATION_FAILED", input.path(i, path, true), e.(*msg.Error)) // a path comes with a *msg.Error
			}
		}
		if op.Collection == CollectionPfBlockerNGIPSettings {
			old, _ := before[key].(*pfbIPSettings)
			if pfbCaptchaReusesSecret(value, old) {
				return empty, fault("VALIDATION_FAILED", input.path(i, crowdSecCaptchaSecretPath, true), msg.New(pfblockerngCaptchaProviderSecret))
			}
		}
		if op.Collection == CollectionMetrics || op.Collection == CollectionOIDC || op.Collection == CollectionPfBlockerNGIPSettings || op.Collection == CollectionPfBlockerNGDNSSettings {
			if path, e := prepareKept(secretFields(op.Collection, value), before[key]); path != "" {
				return empty, fault("VALIDATION_FAILED", input.path(i, path, true), e.(*msg.Error)) // a path comes with a *msg.Error
			}
		}
		for _, f := range secretFields(op.Collection, value) {
			if pw, ok := f.parent[f.name].(map[string]any); ok {
				name, _ := pw["secret"].(string)
				set, setting := pw["set"].(string)
				setterKey := scope + "\x00" + name
				if setting {
					if _, dup := setters[setterKey]; dup {
						return empty, fault("VALIDATION_FAILED", input.path(i, f.path, true), msg.New(changesSecretSetDuplicate))
					}
					setters[setterKey] = heldSecret{key: key, scope: scope, path: f.path}
					if current.Secrets.Scopes[scope] == nil {
						current.Secrets.Scopes[scope] = map[string]secretEntry{}
					}
					old, exists := current.Secrets.Scopes[scope][name]
					if exists && old.Kind != secretKind(op.Collection) {
						return empty, fault("VALIDATION_FAILED", input.path(i, f.path, true), msg.New(changesSecretOtherKind))
					}
					if !exists || old.Value != set {
						current.Secrets.Scopes[scope][name] = secretEntry{Kind: secretKind(op.Collection), Value: set, UpdatedAt: now.UTC().Format(time.RFC3339Nano), Version: next}
						changedSecrets[setterKey] = true
					}
				}
				reference := map[string]any{"secret": name}
				if pw["unresolved"] == true && !setting { // a set resolves it
					// Only a restore leaves a secret unresolved, which a client may echo back
					// unchanged; a new unresolved one would skip secret checks.
					if refused := unresolvedSecret(op.Collection, input.path(i, f.path, true)); refused != nil && !heldUnresolved(before[key], f.path, name) {
						return empty, refused
					}
					reference["unresolved"] = true
				}
				f.parent[f.name] = reference
			} else if op.Collection == CollectionLinks && value["kind"] == string(render.LinkPPPoE) && op.Op == OpReplace {
				if old, ok := before[key].(*link); ok && old.Password != nil {
					value["password"] = old.Password
				}
			} else if ref := acmeRefAt(before[key], f.path); ref != nil && op.Op == OpReplace && op.Collection != CollectionMetrics && op.Collection != CollectionPfBlockerNGIPSettings && op.Collection != CollectionPfBlockerNGDNSSettings {
				// Keep omitted ACME secrets on replace, except eabHmacRef when EAB is cleared. The metrics listener's
				// method decides its secrets: one left out goes with the method that held it, pfBlockerNG's proxy with its password, and its source of TOP1M with its token.
				if f.path != "/eabHmacRef" || value["eabKeyId"] != nil && value["eabKeyId"] != "" {
					f.parent[f.name] = ref
				}
			} else if ref := keyRefOf(before[key]); ref != nil && op.Op == OpReplace {
				value["keyRef"] = ref // a replace that leaves the key out keeps it: a CA never loses its key by a rename
			} else if op.Op == OpCreate && (op.Collection == CollectionCertificates || op.Collection == CollectionTLSCryptKeys) {
				return empty, fault("VALIDATION_FAILED", input.path(i, "/keyRef", true), msg.New(changesPrivateKeyRequired))
			}
		}
		if old, ok := before[key].(*pkiCA); ok && old.CRL != nil && op.Op == OpReplace {
			// A replace that leaves the CRL out keeps it, and one that carries a CRL keeps its revocations: a rename
			// never un-revokes. A CA with another key revokes none of what its old key issued.
			if keep := keepsCRL(old, value); value["crl"] == nil && keep {
				value["crl"] = old.CRL
			} else if value["crl"] != nil && keep && !crlSucceeds(old.CRL, value["crl"]) {
				return empty, fault("VALIDATION_FAILED", input.path(i, "/crl", true), msg.New(pkiCrlRollback))
			}
		}
		raw, e := json.Marshal(value)
		if e != nil {
			return empty, e
		}
		writes[key] = raw
		if op.Op == OpCreate {
			createKeys = append(createKeys, key)
		}
	}
	d := current.Config
	if d.Links, e = rewrite(d.Links, CollectionLinks, writes, deleted, createKeys, func(x link) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Segments, e = rewrite(d.Segments, CollectionSegments, writes, deleted, createKeys, func(x segment) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Zones, e = rewrite(d.Zones, CollectionZones, writes, deleted, createKeys, func(x zone) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Roles, e = rewrite(d.Roles, CollectionRoles, writes, deleted, createKeys, func(x authz.Role) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Aliases.Addresses, e = rewrite(d.Aliases.Addresses, CollectionAddressAliases, writes, deleted, createKeys, func(x address) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.DHCP, e = rewrite(d.DHCP, CollectionDHCP, writes, deleted, createKeys, func(x dhcpEntry) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.VirtualAddresses, e = rewrite(d.VirtualAddresses, CollectionVirtualAddresses, writes, deleted, createKeys, func(x virtualAddress) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Notifications.Channels, e = rewrite(d.Notifications.Channels, CollectionChannels, writes, deleted, createKeys, func(x channel) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Addons, e = rewrite(d.Addons, CollectionAddons, writes, deleted, createKeys, func(x addonConfig) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.PKI.CAs, e = rewrite(d.PKI.CAs, CollectionCAs, writes, deleted, createKeys, func(x pkiCA) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.PKI.Certificates, e = rewrite(d.PKI.Certificates, CollectionCertificates, writes, deleted, createKeys, func(x pkiCertificate) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.PKI.TLSCryptKeys, e = rewrite(d.PKI.TLSCryptKeys, CollectionTLSCryptKeys, writes, deleted, createKeys, func(x tlsCryptKey) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.ACME.Accounts, e = rewrite(d.ACME.Accounts, CollectionACMEAccounts, writes, deleted, createKeys, func(x acmeAccount) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.ACME.Orders, e = rewrite(d.ACME.Orders, CollectionACMEOrders, writes, deleted, createKeys, func(x acmeOrder) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Routes, e = rewrite(d.Routes, CollectionRoutes, writes, deleted, createKeys, func(x route) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Schedules, e = rewrite(d.Schedules, CollectionSchedules, writes, deleted, createKeys, func(x schedule) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.VPN.WireGuard, e = rewrite(d.VPN.WireGuard, CollectionWireGuard, writes, deleted, createKeys, func(x wireguardInterface) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.VPN.IPsec, e = rewrite(d.VPN.IPsec, CollectionIPsec, writes, deleted, createKeys, func(x ipsecConnection) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.VPN.OpenVPN, e = rewrite(d.VPN.OpenVPN, CollectionOpenVPN, writes, deleted, createKeys, func(x openvpnInstance) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.DDNS, e = rewrite(d.DDNS, CollectionDDNS, writes, deleted, createKeys, func(x ddnsEntry) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.PfBlockerNG.IPFeeds, e = rewrite(d.PfBlockerNG.IPFeeds, CollectionPfBlockerNGIPFeeds, writes, deleted, createKeys, func(x pfbFeed) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.PfBlockerNG.DNSFeeds, e = rewrite(d.PfBlockerNG.DNSFeeds, CollectionPfBlockerNGDNSFeeds, writes, deleted, createKeys, func(x pfbFeed) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.PfBlockerNG.Users, e = rewrite(d.PfBlockerNG.Users, CollectionPfBlockerNGUsers, writes, deleted, createKeys, func(x pfbUser) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.PfBlockerNG.UserGroups, e = rewrite(d.PfBlockerNG.UserGroups, CollectionPfBlockerNGUserGroups, writes, deleted, createKeys, func(x pfbUserGroup) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.PfBlockerNG.Scripts, e = rewrite(d.PfBlockerNG.Scripts, CollectionPfBlockerNGScripts, writes, deleted, createKeys, func(x pfbScript) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.PfBlockerNG.Credentials, e = rewrite(d.PfBlockerNG.Credentials, CollectionPfBlockerNGCredentials, writes, deleted, createKeys, func(x pfbCredentials) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Netplane.Devices, e = rewrite(d.Netplane.Devices, CollectionNetplaneDevices, writes, deleted, createKeys, func(x netplaneDevice) string { return x.ID }); e != nil {
		return empty, e
	}
	// Before the secrets are pruned and the result is validated: the write it allows saves the saved entry.
	if errs := checkUnavailableAddons(catalog, &current.Config, &d, writes, setters); len(errs) > 0 {
		return empty, rebaseValidation(validationError(errs), &d, origins, input)
	}
	// Prune optional add-on secrets dropped from settings so they do not linger in secrets.db or block re-adding.
	for i := range d.Addons {
		a := d.Addons[i]
		if _, wasWritten := writes[objectKey{CollectionAddons, a.ID}]; !wasWritten {
			continue
		}
		scope := addonSecretScope(a.ID)
		entries := current.Secrets.Scopes[scope]
		if len(entries) == 0 {
			continue
		}
		referenced := map[string]bool{}
		for _, o := range addonSettingSecrets(a.Settings) {
			referenced[o.ref.Secret] = true
		}
		for name := range entries {
			if !referenced[name] {
				delete(entries, name)
			}
		}
		if len(entries) == 0 {
			delete(current.Secrets.Scopes, scope)
		}
	}
	if d.DHCP6, e = rewrite(d.DHCP6, CollectionDHCP6, writes, deleted, createKeys, func(x dhcp6Entry) string { return x.ID }); e != nil {
		return empty, e
	}
	if d.Aliases.Ports, e = rewrite(d.Aliases.Ports, CollectionPortAliases, writes, deleted, createKeys, func(x portAlias) string { return x.ID }); e != nil {
		return empty, e
	}
	for _, col := range orderedCollections {
		var f *Fault
		switch col {
		case CollectionRules:
			f = rewriteOrdered(&d.Rules, col, func(x rule) string { return x.ID }, input, keys, orders, writes, deleted, createKeys)
		case CollectionPortForwards:
			f = rewriteOrdered(&d.NAT.PortForwards, col, func(x portForward) string { return x.ID }, input, keys, orders, writes, deleted, createKeys)
		case CollectionOneToOneNAT:
			f = rewriteOrdered(&d.NAT.OneToOne, col, func(x oneToOne) string { return x.ID }, input, keys, orders, writes, deleted, createKeys)
		case CollectionPfBlockerNGIPLists:
			f = rewriteOrdered(&d.PfBlockerNG.IPLists, col, func(x pfbIPList) string { return x.ID }, input, keys, orders, writes, deleted, createKeys)
		case CollectionPfBlockerNGDNSLists:
			f = rewriteOrdered(&d.PfBlockerNG.DNSLists, col, func(x pfbDNSList) string { return x.ID }, input, keys, orders, writes, deleted, createKeys)
		case CollectionPfBlockerNGPolicies:
			f = rewriteOrdered(&d.PfBlockerNG.Policies, col, func(x pfbPolicy) string { return x.ID }, input, keys, orders, writes, deleted, createKeys)
		case CollectionPfBlockerNGHooks:
			f = rewriteOrdered(&d.PfBlockerNG.Hooks, col, func(x pfbHook) string { return x.ID }, input, keys, orders, writes, deleted, createKeys)
		}
		if f != nil {
			return empty, f
		}
	}
	if deleted[listKey(CollectionManagement)] {
		d.Management = nil
	} else if raw, ok := writes[listKey(CollectionManagement)]; ok {
		var m management
		if e := json.Unmarshal(raw, &m); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.Management = &m
	}
	if deleted[listKey(CollectionOutboundNAT)] {
		d.NAT.Outbound = outbound{}
	} else if raw, ok := writes[listKey(CollectionOutboundNAT)]; ok {
		if e := json.Unmarshal(raw, &d.NAT.Outbound); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
	}
	if deleted[listKey(CollectionDNS)] {
		d.DNS = nil
	} else if raw, ok := writes[listKey(CollectionDNS)]; ok {
		var s dnsService
		if e := json.Unmarshal(raw, &s); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.DNS = &s
	}
	if deleted[listKey(CollectionUPnP)] {
		d.UPnP = nil
	} else if raw, ok := writes[listKey(CollectionUPnP)]; ok {
		var s upnpService
		if e := json.Unmarshal(raw, &s); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.UPnP = &s
	}
	if deleted[listKey(CollectionMetrics)] {
		d.Metrics = nil
	} else if raw, ok := writes[listKey(CollectionMetrics)]; ok {
		var s metricsService
		if e := json.Unmarshal(raw, &s); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.Metrics = &s
	}
	if deleted[listKey(CollectionLogs)] {
		d.Logs = nil
	} else if raw, ok := writes[listKey(CollectionLogs)]; ok {
		var s logSettings
		if e := json.Unmarshal(raw, &s); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.Logs = &s
	}
	if deleted[listKey(CollectionSystem)] {
		d.System = nil
	} else if raw, ok := writes[listKey(CollectionSystem)]; ok {
		var s systemSettings
		if e := json.Unmarshal(raw, &s); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.System = &s
	}
	if deleted[listKey(CollectionOIDC)] {
		d.OIDC = nil
	} else if raw, ok := writes[listKey(CollectionOIDC)]; ok {
		var s oidcSettings
		if e := json.Unmarshal(raw, &s); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.OIDC = &s
	}
	if deleted[listKey(CollectionClock)] {
		d.Clock = nil
	} else if raw, ok := writes[listKey(CollectionClock)]; ok {
		var s clockSettings
		if e := json.Unmarshal(raw, &s); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.Clock = &s
	}
	if deleted[listKey(CollectionPfBlockerNGIPSettings)] {
		d.PfBlockerNG.IPSettings = nil
	} else if raw, ok := writes[listKey(CollectionPfBlockerNGIPSettings)]; ok {
		var s pfbIPSettings
		if e := json.Unmarshal(raw, &s); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.PfBlockerNG.IPSettings = &s
	}
	if deleted[listKey(CollectionPfBlockerNGDNSSettings)] {
		d.PfBlockerNG.DNSSettings = nil
	} else if raw, ok := writes[listKey(CollectionPfBlockerNGDNSSettings)]; ok {
		var s pfbDNSSettings
		if e := json.Unmarshal(raw, &s); e != nil {
			return empty, fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		d.PfBlockerNG.DNSSettings = &s
	}
	// A written segment stores its advertisement in the current form; loading keeps old versions byte for byte,
	// and an untouched segment keeps its bytes so an unchanged batch stays a no-op.
	for i := range d.Segments {
		if _, written := writes[objectKey{CollectionSegments, d.Segments[i].ID}]; !written {
			continue
		}
		if ra := d.Segments[i].Addressing.IPv6.RA; ra != nil && ra.Mode == "" {
			d.Segments[i].Addressing.IPv6.RA = &advertisement{Mode: ra.mode()}
		}
	}
	// Before validation, which would refuse an IPv6 forward left without its target in less helpful words.
	if f := vipStillTargeted(&current.Config, &d, input); f != nil {
		return empty, f
	}
	d.SchemaVersion = schemaVersion
	raw, e := json.Marshal(d)
	if e != nil {
		return empty, e
	}
	validated, e := decodeDeclaration(raw)
	if e != nil {
		var ve validationError
		if errors.As(e, &ve) {
			return empty, rebaseValidation(ve, &d, origins, input)
		}
		return empty, boundaryFault(e)
	}
	d = validated
	if errs := validateAddonTrustRefs(catalog, &d, writes); len(errs) > 0 {
		return empty, rebaseValidation(validationError(errs), &d, origins, input)
	}
	if catalog != nil {
		if catErrs := validateAddonsAgainstCatalog(catalog, &d, writes, managementHosts); len(catErrs) > 0 {
			return empty, rebaseValidation(validationError(catErrs), &d, origins, input)
		}
		normalizeDeclaration(&d)
	}
	held := heldSecrets(&d)
	for _, name := range droppedKeys {
		if !slices.ContainsFunc(held, func(h heldSecret) bool { return h.scope == "core" && h.ref.Secret == name }) {
			delete(current.Secrets.Scopes["core"], name)
		}
	}
	for _, h := range held {
		if !h.ref.Unresolved {
			if _, ok := current.Secrets.Scopes[h.scope][h.ref.Secret]; !ok {
				return empty, rebaseValidation(validationError{fieldError(h.path, msg.New(changesSecretMissing))}, &d, origins, input)
			}
		}
	}
	// A reference this batch writes must name a secret of its collection's kind (secretKind), unresolved or not. The
	// refusal tells a client that a secret of another kind exists, as a version precondition already does; never its value.
	for _, h := range held {
		entry, exists := current.Secrets.Scopes[h.scope][h.ref.Secret]
		if !exists && h.ref.Unresolved || entry.Kind == secretKind(h.key.Collection) {
			continue
		}
		if _, written := writes[h.key]; written {
			return empty, rebaseValidation(validationError{fieldError(h.path, msg.New(changesSecretOtherKind))}, &d, origins, input)
		}
		// A secret this batch creates may not take a name an unwritten object of the other kind holds unresolved.
		setterKey := h.scope + "\x00" + h.ref.Secret
		if setter, set := setters[setterKey]; set && changedSecrets[setterKey] {
			return empty, fault("VALIDATION_FAILED", input.path(origins[setter.key], setter.path, true), msg.New(changesSecretNameTaken))
		}
	}
	// A webhook URL is checked where its value is known: for the channels this batch writes, or whose URL it sets.
	for i, c := range d.Notifications.Channels {
		if c.Webhook == nil || c.Webhook.URL.Unresolved {
			continue
		}
		if _, written := writes[objectKey{CollectionChannels, c.ID}]; !written && !changedSecrets["core\x00"+c.Webhook.URL.Secret] {
			continue
		}
		if !webhookURL(current.Secrets.Scopes["core"][c.Webhook.URL.Secret].Value) {
			path := fmt.Sprintf("/notifications/channels/%d/webhook/url", i)
			return empty, rebaseValidation(validationError{fieldError(path, msg.New(changesWebhookSecretNotURL))}, &d, origins, input)
		}
	}
	if keyErrs := slices.Concat(checkPKIKeys(&d, current.Secrets, writes, changedSecrets), remapWireGuardPeerPaths(slices.Concat(checkWireGuardSecretRoles(&d, writes), checkWireGuardKeys(&d, current.Secrets, writes, changedSecrets, true)), &d, writes), checkIPsecSecrets(&d, current.Secrets, writes), checkOpenVPNSecrets(&d, current.Secrets, writes), checkDDNSSecrets(&d, current.Secrets, writes, changedSecrets), checkPfBlockerNGSecrets(&d, current.Secrets)); len(keyErrs) > 0 {
		return empty, rebaseValidation(validationError(keyErrs), &d, origins, input)
	}
	if e = validateSecrets(current.Secrets, next); e != nil {
		var failure validationError
		if errors.Is(e, errTooLarge) {
			return empty, boundaryFault(e)
		}
		if !errors.As(e, &failure) {
			return empty, e
		}
		return empty, rebaseSecrets(failure, current.Secrets, next, setters, origins, input)
	}
	if input.checkLists != nil && pfBlockerNGChanged(&current.Config.PfBlockerNG, &d.PfBlockerNG, changedSecrets) {
		if errs := input.checkLists(&d, current.Secrets); len(errs) > 0 {
			return empty, rebaseValidation(validationError(errs), &d, origins, input)
		}
	}
	cb, e := canonical(d)
	if e != nil {
		return empty, boundaryFault(e)
	}
	sb, e := canonical(current.Secrets)
	if e != nil {
		return empty, boundaryFault(e)
	}
	// An update changes the add-on's pin, so it is a new version even with the same settings.
	same := string(cb) == string(current.configBody) && string(sb) == string(current.secretBody) && input.addonUpdate == ""
	state := *current
	state.Config = d
	state.configBody = cb
	state.secretBody = sb
	p := preparedChange{State: state, Created: created, Noop: same, ConfigBody: cb, SecretBody: sb, Changed: []objectChange{}, Results: []objectKey{}}
	after := objects(&d)
	resultSet := map[objectKey]bool{}
	changes := map[objectKey]objectChange{}
	for i, op := range input.Operations {
		key := keys[i]
		resultSet[key] = true
		if op.Op == OpDelete {
			changes[key] = objectChange{Collection: key.Collection, ID: key.ID, Deleted: true}
			if slices.Contains(orderedCollections, op.Collection) {
				changes[listKey(op.Collection)] = objectChange{Collection: op.Collection, ID: string(op.Collection)}
			}
			continue
		}
		if op.Op == OpOrder {
			changes[key] = objectChange{Collection: op.Collection, ID: string(op.Collection)}
			continue
		}
		old, exists := before[key]
		different := !exists
		if exists {
			a, _ := canonical(old)
			b, _ := canonical(after[key])
			different = string(a) != string(b)
		}
		if different || input.addonUpdate != "" {
			changes[key] = objectChange{Collection: key.Collection, ID: key.ID, Created: op.Op == OpCreate}
		}
		// Any create, delete or reorder in an ordered list moves the list's own version.
		if slices.Contains(orderedCollections, op.Collection) && op.Op != OpReplace {
			changes[listKey(op.Collection)] = objectChange{Collection: op.Collection, ID: string(op.Collection)}
		}
	}
	for _, h := range held {
		if changedSecrets[h.scope+"\x00"+h.ref.Secret] {
			resultSet[h.key] = true
			if _, exists := changes[h.key]; !exists {
				changes[h.key] = objectChange{Collection: h.key.Collection, ID: h.key.ID}
			}
		}
	}
	if !same {
		p.State.Version = next
		carryLegacy(&p.State, after, changes)
		for key, ch := range changes {
			p.State.Versions[key] = objectVersion{Version: next, Deleted: ch.Deleted}
			p.Changed = append(p.Changed, ch)
		}
	}
	for key := range resultSet {
		p.Results = append(p.Results, key)
	}
	slices.SortFunc(p.Results, compareKeys)
	slices.SortFunc(p.Changed, func(a, b objectChange) int {
		return compareKeys(objectKey{a.Collection, a.ID}, objectKey{b.Collection, b.ID})
	})
	return p, nil
}
func compareKeys(a, b objectKey) int {
	return cmp.Or(cmp.Compare(a.Collection, b.Collection), cmp.Compare(a.ID, b.ID))
}
func localLabel(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && (c >= '0' && c <= '9' || c == '_')) {
			return false
		}
	}
	return true
}
func rewrite[T any](old []T, col Collection, writes map[objectKey][]byte, deleted map[objectKey]bool, created []objectKey, id func(T) string) ([]T, error) {
	out := make([]T, 0, len(old)+len(created))
	appendRaw := func(raw []byte) error {
		var v T
		if e := json.Unmarshal(raw, &v); e != nil {
			return fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
		}
		out = append(out, v)
		return nil
	}
	for _, v := range old {
		key := objectKey{col, id(v)}
		if deleted[key] {
			continue
		}
		if raw, ok := writes[key]; ok {
			if e := appendRaw(raw); e != nil {
				return nil, e
			}
		} else {
			out = append(out, v)
		}
	}
	for _, key := range created {
		if key.Collection == col {
			if e := appendRaw(writes[key]); e != nil {
				return nil, e
			}
		}
	}
	return out, nil
}
func resolveReferences(v map[string]any, col Collection, labels map[string]string) {
	resolve := func(m map[string]any, k string) {
		if s, ok := m[k].(string); ok && strings.HasPrefix(s, "@") {
			if id, ok := labels[s[1:]]; ok {
				m[k] = id
			}
		}
	}
	if col == CollectionLinks {
		resolve(v, "parent")
		if members, ok := v["members"].([]any); ok {
			for i, s := range members {
				if text, ok := s.(string); ok && strings.HasPrefix(text, "@") {
					if id, ok := labels[text[1:]]; ok {
						members[i] = id
					}
				}
			}
		}
	}
	resolveAll := func(m map[string]any, k string) {
		if list, ok := m[k].([]any); ok {
			for i, s := range list {
				if text, ok := s.(string); ok && strings.HasPrefix(text, "@") {
					if id, ok := labels[text[1:]]; ok {
						list[i] = id
					}
				}
			}
		}
	}
	switch col {
	case CollectionAddressAliases, CollectionPortAliases:
		resolveAll(v, "members")
	case CollectionRules:
		for _, side := range []string{"from", "to"} {
			if m, ok := v[side].(map[string]any); ok {
				resolveAll(m, "zones")
				resolveAll(m, "addresses")
			}
		}
		resolveAll(v, "ports")
		resolve(v, "schedule")
	case CollectionManagement, CollectionDHCP, CollectionDHCP6:
		resolve(v, "segment")
		resolveAll(v, "allowedSources")
		resolveAll(v, "recoverySegments")
		resolveAll(v, "zones")
		if m, ok := v["ssh"].(map[string]any); ok {
			resolveAll(m, "segments")
		}
	case CollectionVirtualAddresses:
		resolve(v, "segment")
		resolve(v, "hostSegment")
	case CollectionDNS:
		resolveAll(v, "segments")
		resolveAll(v, "virtualAddresses")
	case CollectionUPnP:
		resolve(v, "externalSegment")
		resolveAll(v, "listenSegments")
	case CollectionMetrics:
		resolveAll(v, "segments")
		resolveAll(v, "virtualAddresses")
	case CollectionOIDC:
		if list, ok := v["roles"].([]any); ok {
			for _, pair := range list {
				if m, ok := pair.(map[string]any); ok {
					resolve(m, "role")
				}
			}
		}
	case CollectionDDNS:
		for _, f := range []string{"ipv4", "ipv6"} {
			if family, ok := v[f].(map[string]any); ok {
				resolve(family, "segment")
			}
		}
	case CollectionPfBlockerNGIPLists, CollectionPfBlockerNGDNSLists:
		for _, side := range []string{"inbound", "outbound"} {
			if m, ok := v[side].(map[string]any); ok {
				resolveAll(m, "zones")
				resolveAll(m, "addresses")
				resolveAll(m, "ports")
			}
		}
		if entries, ok := v["entries"].([]any); ok {
			for _, e := range entries {
				if m, ok := e.(map[string]any); ok {
					resolve(m, "ref")
				}
			}
		}
	case CollectionPfBlockerNGUserGroups:
		resolveAll(v, "users")
		resolveAll(v, "aliases")
	case CollectionPfBlockerNGPolicies:
		resolveAll(v, "userGroups")
		resolveAll(v, "dnsLists")
		resolve(v, "schedule")
	case CollectionPfBlockerNGIPFeeds, CollectionPfBlockerNGDNSFeeds:
		resolve(v, "credential")
		resolve(v, "script")
	case CollectionPortForwards:
		resolveAll(v, "ingressZones")
		resolveAll(v, "from")
		if to, ok := v["to"].(map[string]any); ok {
			resolve(to, "address")
		}
	case CollectionOneToOneNAT:
		resolve(v, "zone")
		resolveAll(v, "destination")
	case CollectionRoutes:
		if target, ok := v["target"].(map[string]any); ok {
			resolve(target, "id")
		}
	case CollectionWireGuard:
		resolve(v, "zone")
		resolveAll(v, "allowListenSegments")
	case CollectionOpenVPN:
		resolve(v, "zone")
		resolveAll(v, "allowListenSegments")
		resolve(v, "caId")
		resolve(v, "certId")
		resolve(v, "tlsCryptKeyId")
	case CollectionIPsec:
		resolve(v, "zone")
		resolve(v, "localSegment")
		if auth, ok := v["auth"].(map[string]any); ok {
			resolve(auth, "localCertId")
			resolve(auth, "caId")
		}
	}
	if col == CollectionSegments {
		resolve(v, "link")
		resolve(v, "zone")
		if a, ok := v["addressing"].(map[string]any); ok {
			if a6, ok := a["ipv6"].(map[string]any); ok {
				resolve(a6, "from")
			}
		}
	}
}

// owner maps a validation path to the object or singleton it names and the path below it.
func owner(d *declaration, path string) (objectKey, string) {
	p := strings.Split(strings.TrimPrefix(path, "/"), "/")
	rest := func(from int) string {
		if from >= len(p) {
			return ""
		}
		return "/" + strings.Join(p[from:], "/")
	}
	if col := Collection(p[0]); slices.Contains(singletons, col) {
		return listKey(col), rest(1)
	}
	if len(p) > 1 {
		if col := Collection(p[0] + "." + p[1]); slices.Contains(singletons, col) {
			return listKey(col), rest(2)
		}
	}
	switch p[0] {
	case "nat", "aliases", "notifications", "pki", "acme", "vpn", "pfblockerng", "netplane":
		if len(p) < 2 {
			return objectKey{}, ""
		}
		p = append([]string{p[0] + "." + p[1]}, p[2:]...)
	}
	if len(p) < 2 {
		return objectKey{}, ""
	}
	n, e := strconv.Atoi(p[1])
	if e != nil || n < 0 {
		return objectKey{}, ""
	}
	id := ""
	col := Collection(p[0])
	switch {
	case col == CollectionLinks && n < len(d.Links):
		id = d.Links[n].ID
	case col == CollectionSegments && n < len(d.Segments):
		id = d.Segments[n].ID
	case col == CollectionZones && n < len(d.Zones):
		id = d.Zones[n].ID
	case col == CollectionRoles && n < len(d.Roles):
		id = d.Roles[n].ID
	case col == CollectionAddressAliases && n < len(d.Aliases.Addresses):
		id = d.Aliases.Addresses[n].ID
	case col == CollectionPortAliases && n < len(d.Aliases.Ports):
		id = d.Aliases.Ports[n].ID
	case col == CollectionRules && n < len(d.Rules):
		id = d.Rules[n].ID
	case col == CollectionDHCP && n < len(d.DHCP):
		id = d.DHCP[n].ID
	case col == CollectionVirtualAddresses && n < len(d.VirtualAddresses):
		id = d.VirtualAddresses[n].ID
	case col == CollectionChannels && n < len(d.Notifications.Channels):
		id = d.Notifications.Channels[n].ID
	case col == CollectionAddons && n < len(d.Addons):
		id = d.Addons[n].ID
	case col == CollectionDHCP6 && n < len(d.DHCP6):
		id = d.DHCP6[n].ID
	case col == CollectionPortForwards && n < len(d.NAT.PortForwards):
		id = d.NAT.PortForwards[n].ID
	case col == CollectionOneToOneNAT && n < len(d.NAT.OneToOne):
		id = d.NAT.OneToOne[n].ID
	case col == CollectionCAs && n < len(d.PKI.CAs):
		id = d.PKI.CAs[n].ID
	case col == CollectionCertificates && n < len(d.PKI.Certificates):
		id = d.PKI.Certificates[n].ID
	case col == CollectionTLSCryptKeys && n < len(d.PKI.TLSCryptKeys):
		id = d.PKI.TLSCryptKeys[n].ID
	case col == CollectionACMEAccounts && n < len(d.ACME.Accounts):
		id = d.ACME.Accounts[n].ID
	case col == CollectionACMEOrders && n < len(d.ACME.Orders):
		id = d.ACME.Orders[n].ID
	case col == CollectionRoutes && n < len(d.Routes):
		id = d.Routes[n].ID
	case col == CollectionSchedules && n < len(d.Schedules):
		id = d.Schedules[n].ID
	case col == CollectionWireGuard && n < len(d.VPN.WireGuard):
		id = d.VPN.WireGuard[n].ID
	case col == CollectionIPsec && n < len(d.VPN.IPsec):
		id = d.VPN.IPsec[n].ID
	case col == CollectionOpenVPN && n < len(d.VPN.OpenVPN):
		id = d.VPN.OpenVPN[n].ID
	case col == CollectionDDNS && n < len(d.DDNS):
		id = d.DDNS[n].ID
	case col == CollectionPfBlockerNGIPFeeds && n < len(d.PfBlockerNG.IPFeeds):
		id = d.PfBlockerNG.IPFeeds[n].ID
	case col == CollectionPfBlockerNGIPLists && n < len(d.PfBlockerNG.IPLists):
		id = d.PfBlockerNG.IPLists[n].ID
	case col == CollectionPfBlockerNGDNSFeeds && n < len(d.PfBlockerNG.DNSFeeds):
		id = d.PfBlockerNG.DNSFeeds[n].ID
	case col == CollectionPfBlockerNGDNSLists && n < len(d.PfBlockerNG.DNSLists):
		id = d.PfBlockerNG.DNSLists[n].ID
	case col == CollectionPfBlockerNGUsers && n < len(d.PfBlockerNG.Users):
		id = d.PfBlockerNG.Users[n].ID
	case col == CollectionPfBlockerNGUserGroups && n < len(d.PfBlockerNG.UserGroups):
		id = d.PfBlockerNG.UserGroups[n].ID
	case col == CollectionPfBlockerNGPolicies && n < len(d.PfBlockerNG.Policies):
		id = d.PfBlockerNG.Policies[n].ID
	case col == CollectionPfBlockerNGScripts && n < len(d.PfBlockerNG.Scripts):
		id = d.PfBlockerNG.Scripts[n].ID
	case col == CollectionPfBlockerNGHooks && n < len(d.PfBlockerNG.Hooks):
		id = d.PfBlockerNG.Hooks[n].ID
	case col == CollectionPfBlockerNGCredentials && n < len(d.PfBlockerNG.Credentials):
		id = d.PfBlockerNG.Credentials[n].ID
	case col == CollectionNetplaneDevices && n < len(d.Netplane.Devices):
		id = d.Netplane.Devices[n].ID
	}
	if id == "" {
		return objectKey{}, ""
	}
	return objectKey{col, id}, rest(2)
}
func rebaseValidation(details validationError, d *declaration, origins map[objectKey]int, input Changes) *Fault {
	f := &Fault{Code: "VALIDATION_FAILED", Details: []FieldError{}}
	bestOp := len(input.Operations)
	index := objects(d)
	nameOf := func(v any) string {
		switch x := v.(type) {
		case *link:
			return x.Name
		case *segment:
			return x.Name
		case *zone:
			return x.Name
		case *pkiCA:
			return x.Name
		case *pkiCertificate:
			return x.Name
		case *tlsCryptKey:
			return x.Name
		case *acmeAccount:
			return x.Name
		case *acmeOrder:
			return x.Name
		case *route:
			return x.Name
		case *schedule:
			return x.Name
		case *wireguardInterface:
			return x.Name
		case *ipsecConnection:
			return x.Name
		case *openvpnInstance:
			return x.Name
		case *ddnsEntry:
			return x.Name
		case *pfbFeed:
			return x.Family + " " + x.Name
		case *pfbIPList:
			return x.Family + " " + x.Name
		case *pfbDNSList:
			return x.Name
		case *pfbUser:
			return foldName(x.Name)
		case *pfbUserGroup:
			return foldName(x.Name)
		case *pfbPolicy:
			return foldName(x.Name)
		case *pfbScript:
			return x.Name
		case *pfbHook:
			return x.Name
		case *pfbCredentials:
			return x.Name
		}
		return ""
	}
	for _, detail := range details {
		path := detail.Path
		i := -1
		var refused []FieldError
		key, tail := owner(d, detail.Path)
		op, ok := origins[key]
		if ok {
			path = input.path(op, tail, true)
		} else if op, ok = origins[listKey(key.Collection)]; ok && key.Collection != "" {
			// A rule no operation wrote may still have been moved by an order operation.
			path = input.path(op, "", true)
		}
		if ok {
			i = op
		}
		if i < 0 && tail == "/name" {
			name := nameOf(index[key])
			for candidate, op := range origins {
				if candidate.Collection == key.Collection && name != "" && nameOf(index[candidate]) == name && (i < 0 || op < i) {
					i = op
					path = input.path(op, "/name", true)
				}
			}
		} else if i < 0 && detail.Key == string(pfblockerngIdentifierTaken) {
			if existing, ok := index[key].(*pfbUser); ok {
				for candidate, op := range origins {
					u, ok := index[candidate].(*pfbUser)
					if !ok || i >= 0 && op >= i {
						continue
					}
					if j := slices.IndexFunc(u.Identifiers, func(raw string) bool {
						id, _ := clientIdentifier(raw) // the submitted one may have another form
						return tail == "/identifiers/"+strconv.Itoa(slices.Index(existing.Identifiers, id))
					}); j >= 0 {
						i = op
						path = input.path(op, fmt.Sprintf("/identifiers/%d", j), true)
						m := msg.New(pfblockerngIdentifierTaken).With(map[string]any{"user": existing.Name})
						detail.Message, detail.Key, detail.Params = m.Error(), string(m.Key), m.Params
					}
				}
			}
		} else if i < 0 && key.Collection == CollectionRoutes && tail == "/destination" {
			if existing, ok := index[key].(*route); ok {
				tuple := routeTupleKey(existing)
				for candidate, op := range origins {
					if candidate.Collection == CollectionRoutes && tuple != "" {
						if r, ok := index[candidate].(*route); ok && routeTupleKey(r) == tuple && (i < 0 || op < i) {
							i = op
							path = input.path(op, "/destination", true)
						}
					}
				}
			}
		} else if i < 0 && key.Collection == CollectionWireGuard && (tail == "/ifname" || tail == "/listenPort") {
			if existing, ok := index[key].(*wireguardInterface); ok {
				for candidate, op := range origins {
					if candidate.Collection != CollectionWireGuard {
						continue
					}
					w, ok := index[candidate].(*wireguardInterface)
					if !ok {
						continue
					}
					match := (tail == "/ifname" && w.Ifname == existing.Ifname) ||
						(tail == "/listenPort" && w.Enabled && existing.Enabled && w.ListenPort == existing.ListenPort)
					if match && (i < 0 || op < i) {
						i = op
						path = input.path(op, tail, true)
					}
				}
			}
		} else if i < 0 && key.Collection == CollectionOpenVPN && (tail == "/ifname" || tail == "/port") {
			if existing, ok := index[key].(*openvpnInstance); ok {
				for candidate, op := range origins {
					// A written WireGuard interface may take the UDP port of an instance no operation touched.
					if w, ok := index[candidate].(*wireguardInterface); ok && tail == "/port" && w.Enabled && existing.Protocol == "udp" && w.ListenPort == existing.Port {
						if i < 0 || op < i {
							i = op
							path = input.path(op, "/listenPort", true)
						}
						continue
					}
					o, ok := index[candidate].(*openvpnInstance)
					if !ok || candidate.Collection != CollectionOpenVPN {
						continue
					}
					match := (tail == "/ifname" && o.Ifname == existing.Ifname) ||
						(tail == "/port" && o.Enabled && o.Role == "server" && o.Protocol == existing.Protocol && o.Port == existing.Port)
					if match && (i < 0 || op < i) {
						i = op
						path = input.path(op, tail, true)
					}
				}
			}
		} else if i < 0 && key.Collection == CollectionIPsec {
			if existing, ok := index[key].(*ipsecConnection); ok {
				for candidate, op := range origins {
					c, ok := index[candidate].(*ipsecConnection)
					if !ok || candidate.Collection != CollectionIPsec {
						continue
					}
					switch {
					case (tail == "/ifname" && c.Ifname == existing.Ifname) || (tail == "/xfrmIfId" && c.XFRMIfID == existing.XFRMIfID):
						if i < 0 || op < i {
							i = op
							path = input.path(op, tail, true)
						}
					case (tail == "/auth/localId" || tail == "/auth/remoteId") && c.Auth.PSKRef != nil && existing.Auth.PSKRef != nil &&
						c.Auth.PSKRef.Secret != existing.Auth.PSKRef.Secret &&
						pskPairKey(c.Auth.LocalID, c.Auth.RemoteID) == pskPairKey(existing.Auth.LocalID, existing.Auth.RemoteID):
						if i < 0 || op < i {
							i = op
							path = input.path(op, tail, true)
						}
					case tail == "/auth/remoteType" && c.Enabled && c.Auth.RemoteType == "eap-mschapv2" &&
						existing.Enabled && existing.Auth.RemoteType == "eap-mschapv2":
						// The submitted connection is the second enabled EAP one.
						if i < 0 || op < i {
							i = op
							path = input.path(op, "/enabled", true)
						}
					case strings.HasPrefix(tail, "/auth/eapUsers/") && strings.HasSuffix(tail, "/username"):
						idxStr := strings.TrimSuffix(strings.TrimPrefix(tail, "/auth/eapUsers/"), "/username")
						if idx, err := strconv.Atoi(idxStr); err == nil && idx >= 0 && idx < len(existing.Auth.EAPUsers) {
							dupUser := existing.Auth.EAPUsers[idx].Username
							if j := slices.IndexFunc(c.Auth.EAPUsers, func(u ipsecEAPUser) bool { return u.Username == dupUser }); j >= 0 && (i < 0 || op < i) {
								i = op
								path = input.path(op, fmt.Sprintf("/auth/eapUsers/%d/username", j), true)
							}
						}
					}
				}
			}
		}
		if i < 0 {
			for j, op := range input.Operations {
				if op.Op == OpDelete || op.Op == OpReplace {
					i = j
					path = input.path(j, "/id", false)
					break
				}
			}
			// An add-on's setting names the deleted certificate or CA, or trusts the replaced certificate: by the add-on's
			// catalog ID, which the UI names.
			if setting, ok := strings.CutPrefix(tail, "/settings/"); ok && key.Collection == CollectionAddons && (detail.Key == string(objectCertificateUnknown) || detail.Key == string(addonTrustCertificateNotRoot)) {
				setting, _, _ = strings.Cut(setting, "/")
				setting = strings.NewReplacer("~1", "/", "~0", "~").Replace(setting)
				m := msg.New(changesAddonStillUsing).With(map[string]any{"addon": key.ID, "setting": setting})
				if detail.Key == string(addonTrustCertificateNotRoot) {
					m = msg.New(changesAddonTrustsCertificate).With(map[string]any{"addon": key.ID, "setting": setting})
				}
				detail.Message, detail.Key, detail.Params = m.Error(), string(m.Key), m.Params
			} else if key.ID != "" {
				m := msg.New(changesObjectStillReferenced).With(map[string]any{"id": key.ID})
				keep := false
				switch x := index[key].(type) {
				case *pfbIPList:
					if detail.Key == string(pfblockerngFeedUnknown) {
						m = msg.New(pfblockerngUsedByList).With(map[string]any{"list": x.Name})
					}
				case *pfbDNSList:
					if detail.Key == string(pfblockerngFeedUnknown) {
						m = msg.New(pfblockerngUsedByList).With(map[string]any{"list": x.Name})
					}
				case *pfbUserGroup:
					m = msg.New(pfblockerngUsedByUserGroup).With(map[string]any{"group": x.Name})
				case *pfbPolicy:
					keep = detail.Key == string(pfblockerngPolicyGroupEmpty) || detail.Key == string(pfblockerngPolicyListOff) // they name the policy
					m = msg.New(pfblockerngUsedByPolicy).With(map[string]any{"policy": x.Name})
				case *pfbFeed:
					if detail.Key == string(pfblockerngCredentialUnknown) || detail.Key == string(pfblockerngScriptUnknown) {
						m = msg.New(pfblockerngUsedByFeed).With(map[string]any{"feed": x.Name})
					} else { // the feed's name goes before the reason, which stays
						refused = append(refused, fieldError("", msg.New(pfblockerngFeedRefused).With(map[string]any{"feed": x.Name})))
						keep = true
						if i < 0 { // nothing but creates
							path = input.path(0, "", false)
						}
					}
				}
				if !keep {
					detail.Message, detail.Key, detail.Params = m.Error(), string(m.Key), m.Params
				}
			}
		}
		if i < 0 {
			i = 0
		}
		if i < bestOp {
			f.Details = nil
			bestOp = i
		}
		for _, detail := range append(refused, detail) {
			detail.Path = path
			// The rows of a list say one thing once: their details often land on the same path.
			said := slices.ContainsFunc(f.Details, func(x FieldError) bool { return x.Path == path && x.Message == detail.Message })
			if i == bestOp && len(f.Details) < 100 && !said {
				f.Details = append(f.Details, detail)
			}
		}
	}
	return f
}

// heldUnresolved says whether old, a channel, add-on or PKI object before the batch, holds name unresolved at path.
func heldUnresolved(old any, path, name string) bool {
	if ref := keyRefOf(old); ref != nil && path == "/keyRef" {
		return ref.Secret == name && ref.Unresolved
	}
	if c, ok := old.(*ipsecConnection); ok {
		return slices.ContainsFunc(c.secrets(), func(s channelSecret) bool { return s.ref.Secret == name && s.ref.Unresolved })
	}
	if o, ok := old.(*openvpnInstance); ok {
		return slices.ContainsFunc(o.secrets(), func(s channelSecret) bool { return s.ref.Secret == name && s.ref.Unresolved })
	}
	if m, ok := old.(*metricsService); ok {
		return slices.ContainsFunc(m.secrets(), func(s channelSecret) bool { return s.ref.Secret == name && s.ref.Unresolved })
	}
	if w, ok := old.(*wireguardInterface); ok {
		// By name: a peer's path moves with the peers around it.
		return slices.ContainsFunc(w.secrets(), func(s channelSecret) bool { return s.ref.Secret == name && s.ref.Unresolved })
	}
	if ref := acmeRefAt(old, path); ref != nil {
		return ref.Secret == name && ref.Unresolved
	}
	switch obj := old.(type) {
	case *channel:
		for _, s := range obj.secrets() {
			if s.path == path {
				return s.ref != nil && s.ref.Secret == name && s.ref.Unresolved
			}
		}
	case *addonConfig:
		// By name: a row's path moves with the rows around it.
		return slices.ContainsFunc(addonSettingSecrets(obj.Settings), func(o addonSettingObject) bool {
			return o.ref.Secret == name && o.ref.Unresolved
		})
	}
	return false
}

// unresolvedSecret refuses a new unresolved secret reference of collection's objects at path; nil when the
// collection holds no secrets.
func unresolvedSecret(collection Collection, path string) *Fault {
	switch {
	case collection == CollectionChannels:
		return fault("VALIDATION_FAILED", path, msg.New(changesChannelSecretUnresolved))
	case collection == CollectionAddons:
		return fault("VALIDATION_FAILED", path, msg.New(changesAddonSecretUnresolved))
	case collection == CollectionWireGuard:
		return fault("VALIDATION_FAILED", path, msg.New(changesWireGuardKeyUnresolved))
	case collection == CollectionIPsec:
		return fault("VALIDATION_FAILED", path, msg.New(changesIpsecSecretUnresolved))
	case collection == CollectionOpenVPN:
		return fault("VALIDATION_FAILED", path, msg.New(changesOpenVpnPasswordUnresolved))
	case collection == CollectionDDNS:
		return fault("VALIDATION_FAILED", path, msg.New(changesDdnsSecretUnresolved))
	case collection == CollectionMetrics:
		return fault("VALIDATION_FAILED", path, msg.New(changesMetricsSecretUnresolved))
	case collection == CollectionOIDC:
		return fault("VALIDATION_FAILED", path, msg.New(changesOidcSecretUnresolved))
	case collection == CollectionPfBlockerNGCredentials, collection == CollectionPfBlockerNGIPSettings, collection == CollectionPfBlockerNGDNSSettings:
		return fault("VALIDATION_FAILED", path, msg.New(changesPfBlockerNGSecretUnresolved))
	case collection == CollectionNetplaneDevices:
		return fault("VALIDATION_FAILED", path, msg.New(changesNetplaneSecretUnresolved))
	case slices.Contains(pkiCollections, collection):
		return fault("VALIDATION_FAILED", path, msg.New(changesPrivateKeyUnresolved))
	case slices.Contains(acmeCollections, collection):
		return fault("VALIDATION_FAILED", path, msg.New(changesAcmeSecretUnresolved))
	}
	return nil
}

// rebaseSecrets blames the earliest batch operation whose own secret entry fails validation.
func rebaseSecrets(failure validationError, doc secretDocument, head Version, setters map[string]heldSecret, origins map[objectKey]int, input Changes) *Fault {
	best, path := -1, ""
	for _, key := range slices.Sorted(maps.Keys(setters)) {
		setter := setters[key]
		scope, name, _ := strings.Cut(key, "\x00")
		scopes := map[string]map[string]secretEntry{"core": {}}
		if scope == "core" {
			scopes["core"][name] = doc.Scopes["core"][name]
		} else {
			scopes[scope] = map[string]secretEntry{name: doc.Scopes[scope][name]}
		}
		one := secretDocument{SchemaVersion: doc.SchemaVersion, Scopes: scopes}
		if validateSecrets(one, head) != nil && (best < 0 || origins[setter.key] < best) {
			best, path = origins[setter.key], setter.path
		}
	}
	if best < 0 { // no one entry fails, as when the document as a whole is too large: blame the first setter
		best, path = 0, ""
		for _, name := range slices.Sorted(maps.Keys(setters)) {
			setter := setters[name]
			if i := origins[setter.key]; path == "" || i < best {
				best, path = i, setter.path
			}
		}
	}
	detail := failure[0]
	detail.Path = input.path(best, path, true)
	return &Fault{Code: "VALIDATION_FAILED", Details: []FieldError{detail}}
}

// rewriteOrdered applies a batch's writes to one ordered list, then its placements (before) and reorders.
func rewriteOrdered[T any](list *[]T, col Collection, idOf func(T) string, input Changes, keys []objectKey, orders map[int][]string,
	writes map[objectKey][]byte, deleted map[objectKey]bool, created []objectKey) *Fault {
	var e error
	if *list, e = rewrite(*list, col, writes, deleted, created, idOf); e != nil {
		var f *Fault
		if errors.As(e, &f) {
			return f
		}
		return fault("VALIDATION_FAILED", "", msg.New(changesTypedObjectInvalid))
	}
	for i, op := range input.Operations {
		if op.Collection != col {
			continue
		}
		switch {
		case op.Op == OpCreate && op.Before != "":
			at := slices.IndexFunc(*list, func(r T) bool { return idOf(r) == op.Before })
			from := slices.IndexFunc(*list, func(r T) bool { return idOf(r) == keys[i].ID })
			if at < 0 {
				return fault("VALIDATION_FAILED", input.path(i, "/before", false), msg.New(changesOrderEntryForeign))
			}
			r := (*list)[from]
			*list = slices.Insert(slices.Delete(*list, from, from+1), at, r)
		case op.Op == OpOrder:
			ids := orders[i]
			if len(ids) != len(*list) {
				return fault("VALIDATION_FAILED", input.path(i, "", true), msg.New(changesOrderIncomplete))
			}
			placed := make([]T, 0, len(ids))
			for _, id := range ids {
				j := slices.IndexFunc(*list, func(r T) bool { return idOf(r) == id })
				if j < 0 || slices.ContainsFunc(placed, func(r T) bool { return idOf(r) == id }) {
					return fault("VALIDATION_FAILED", input.path(i, "", true), msg.New(changesOrderIncomplete))
				}
				placed = append(placed, (*list)[j])
			}
			*list = placed
		}
	}
	return nil
}
