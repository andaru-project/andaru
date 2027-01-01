package audit

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
)

const (
	LayoutVersion      = 11
	generalBudget      = 80_000
	protectedBudget    = 20_000
	maxEvents          = generalBudget + protectedBudget
	retentionPeriod    = 365 * 24 * time.Hour
	coalesceWindow     = time.Minute
	coalesceSpan       = 24 * time.Hour
	maxEventPage       = 100
	maxMetadataEntries = 8
)

const applicationID = 0x414e4441

var (
	ErrInvalid                = errors.New("invalid audit record")
	ErrStorage                = errors.New("audit storage unavailable")
	ErrGeneralSaturated       = errors.New("general audit capacity exhausted")
	ErrProtectedSaturated     = errors.New("protected audit capacity exhausted")
	ErrOperationInFlight      = errors.New("operation is still in flight")
	ErrOperationConflict      = errors.New("operation ID conflicts with recorded request")
	ErrOperationMismatch      = errors.New("authoritative operation does not match audit intent")
	ErrOperationSource        = errors.New("authoritative operation source unavailable")
	ErrIntegrity              = errors.New("audit integrity check failed")
	ErrReconciliationRequired = errors.New("audit reconciliation is required before mutation")
	ErrReconciliationComplete = errors.New("audit reconciliation is only allowed before mutation")
)

type Category string

type Action string

type Result string

const (
	CategoryGeneral   Category = "general"
	CategoryProtected Category = "protected"
)

const (
	ActionLoginSuccess           Action = "login.success"
	ActionLoginFailure           Action = "login.failure"
	ActionLoginBackoff           Action = "login.backoff"
	ActionSessionLogout          Action = "session.logout"
	ActionSessionRevoked         Action = "session.revoked"
	ActionPermissionDenied       Action = "permission.denied"
	ActionAccountCreated         Action = "account.created"
	ActionAccountUpdated         Action = "account.updated"
	ActionAccountDisabled        Action = "account.disabled"
	ActionAccountDeleted         Action = "account.deleted"
	ActionPasswordChanged        Action = "password.changed"
	ActionTokenCreated           Action = "token.created"
	ActionTokenRevoked           Action = "token.revoked"
	ActionSecretExported         Action = "secret.exported"
	ActionConfigurationSaved     Action = "configuration.saved"
	ActionConfigurationApplied   Action = "configuration.applied"
	ActionConfigurationConfirmed Action = "configuration.confirmed"
	ActionConfigurationRollback  Action = "configuration.rollback"
	ActionBackupRestored         Action = "backup.restored"
	ActionSetupCompleted         Action = "setup.completed"
	ActionAuditQueried           Action = "audit.queried"
	ActionAuditHealth            Action = "audit.health"
	ActionAuditRetentionPruned   Action = "audit.retention_pruned"
	ActionAddonStaged            Action = "addon.staged"
	ActionAddonUnstaged          Action = "addon.unstaged"
	ActionAddonStarted           Action = "addon.started"
	ActionAddonStopped           Action = "addon.stopped"
	ActionAddonRestarted         Action = "addon.restarted"
	ActionCertificateCreated     Action = "certificate.created"
	ActionCertificateImported    Action = "certificate.imported"
	ActionCertificateDeleted     Action = "certificate.deleted"
	ActionCertificateRenewed     Action = "certificate.renewed"
	ActionCertificateRevoked     Action = "certificate.revoked"
	ActionACMEOrderTriggered     Action = "acme.order.triggered"
	ActionWireGuardPSKExported   Action = "vpn.wireguard.psk_exported"
	ActionIPsecInitiated         Action = "vpn.ipsec.initiated"
	ActionIPsecTerminated        Action = "vpn.ipsec.terminated"
	ActionOpenVPNDisconnected    Action = "vpn.openvpn.client_disconnected"
	ActionOpenVPNProfileExported Action = "vpn.openvpn.profile_exported"
	ActionUPnPMappingsCleared    Action = "upnp.mappings_cleared"
	ActionDDNSUpdate             Action = "ddns.update"
	ActionPfBlockerNGUpdate      Action = "pfblockerng.update"
	ActionPfBlockerNGCatalog     Action = "pfblockerng.catalog_accepted"
	ActionPfBlockerNGUnlocked    Action = "pfblockerng.unlocked"
	ActionPfBlockerNGLocked      Action = "pfblockerng.locked"
	ActionSyncSettingsChanged    Action = "sync.settings_changed"
	ActionSyncIdentityGenerated  Action = "sync.identity_generated"
	ActionSyncEnabled            Action = "sync.enabled"
	ActionSyncDisabled           Action = "sync.disabled"
	// ActionFactoryResetStarted names who started a factory reset. The new installation's audit store records it again
	// from the install seed, as the old store is deleted.
	ActionFactoryResetStarted Action = "factory_reset.started"
	// ActionUpdateReverted is an update that did not pass its trial and was undone, at the time it was; the target is its version.
	ActionUpdateReverted Action = "update.reverted"
)

const (
	ResultPending      Result = "pending"
	ResultSuccess      Result = "success"
	ResultFailure      Result = "failure"
	ResultDenied       Result = "denied"
	ResultCommitted    Result = "committed"
	ResultNotCommitted Result = "not_committed"
	ResultUnavailable  Result = "unavailable"
	ResultRecovered    Result = "recovered"
	ResultRolledBack   Result = "rolled_back"
)

const (
	MetadataReasonCode         = "reasonCode"
	MetadataChanged            = "changed"
	MetadataScopeCount         = "scopeCount"
	MetadataSecretUnavailable  = "secretUnavailable"
	MetadataCategory           = "category"
	MetadataExpiredGeneral     = "expiredGeneral"
	MetadataExpiredProtected   = "expiredProtected"
	MetadataCountPrunedGeneral = "countPrunedGeneral"
	MetadataWatermark          = "watermark"
	// The OpenID Connect provider of a sign-in, and who the person is there.
	MetadataIssuer  = "issuer"
	MetadataSubject = "subject"
)

const (
	ReasonInvalidCredentials = "invalid_credentials"
	ReasonAccountDisabled    = "account_disabled"
	ReasonRateLimited        = "rate_limited"
	ReasonPermissionDenied   = "permission_denied"
	ReasonStorageFailure     = "storage_failure"
	ReasonIntegrityFailure   = "integrity_failure"
	ReasonGeneralSaturated   = "general_saturated"
	ReasonProtectedSaturated = "protected_saturated"
	ReasonNotCommitted       = "not_committed"
	// The factory-reset reasons mark the factory_reset.started event of the new installation's audit store, and say
	// whether a portable backup was written before the reset.
	ReasonFactoryResetBackupWritten = "factory_reset_backup_written"
	ReasonFactoryResetBackupSkipped = "factory_reset_backup_skipped"
	// The reasons a sign-in through the OpenID Connect provider is refused. ReasonProviderRefused is an error the
	// provider answered with; ReasonStandbyAccount an account only the active node may create or change, ReasonTrialAccount one that no sign-in may while an update is on trial.
	ReasonProviderUnreachable = "provider_unreachable"
	ReasonProviderRefused     = "provider_refused"
	ReasonTokenInvalid        = "token_invalid"
	ReasonTokenExpired        = "token_expired"
	ReasonNoMappedRole        = "no_mapped_role"
	ReasonStandbyAccount      = "standby_account"
	ReasonTrialAccount        = "trial_account"
	// ReasonProviderLogout marks a session the provider ended.
	ReasonProviderLogout = "provider_logout"
)

// SyncTarget is what ActionSyncSettingsChanged names when it chose whether the settings repository includes Netplane's
// devices.
type SyncTarget string

const (
	SyncNetplaneIncluded SyncTarget = "netplane included"
	SyncNetplaneExcluded SyncTarget = "netplane excluded"
)

type Event struct {
	ID          uint64
	At          time.Time
	Actor       authz.Actor
	Source      string
	Action      Action
	Target      string
	Result      Result
	OperationID string
	Category    Category
	Count       uint64
	Metadata    map[string]string
	// LatestAt is when a coalesced event last occurred; At is its first occurrence. Set by the store only.
	LatestAt time.Time
}

type Intent struct {
	OperationID string
	Actor       authz.Actor
	Source      string
	Action      Action
	Target      string
	RequestHash string
	Category    Category
}

type Outcome struct {
	OperationID string
	Result      Result
	Target      string
	Metadata    map[string]string
}

type RecordedOperation struct {
	OperationID string
	Started     bool
	Pending     bool
	Replay      bool
	Outcome     *Outcome
}

type OperationRecord struct {
	OperationID string
	RequestHash string
	Actor       authz.Actor
	Source      string
	Action      Action
	Target      string
	Category    Category
	Outcome     Outcome
}

// OperationSource returns only committed authoritative results; found=false means no mutation committed.
type OperationSource interface {
	LookupOperation(ctx context.Context, operationID string) (OperationRecord, bool, error)
}

type PruneSummary struct {
	ExpiredGeneral     uint64
	ExpiredProtected   uint64
	CountPrunedGeneral uint64
	Watermark          uint64
	At                 time.Time
}

type RetentionStatus struct {
	Watermark            uint64
	TotalGeneralPruned   uint64
	TotalProtectedPruned uint64
	LastPruned           PruneSummary
}

type Health struct {
	GeneralSaturated   bool
	ProtectedSaturated bool
	StorageFailure     bool
	IntegrityFailure   bool
}

type IDGap struct {
	After  uint64
	Before uint64
}

type IntegrityReport struct {
	Valid             bool
	SQLiteOK          bool
	PrunedThrough     uint64
	EventCount        uint64
	Gaps              []IDGap
	InvalidEvents     uint64
	PendingOperations uint64
}

type actionRule struct {
	category  Category
	coalesces bool
}

var actionRules = map[Action]actionRule{
	ActionLoginSuccess:           {category: CategoryGeneral},
	ActionLoginFailure:           {category: CategoryGeneral, coalesces: true},
	ActionLoginBackoff:           {category: CategoryGeneral, coalesces: true},
	ActionSessionLogout:          {category: CategoryGeneral},
	ActionSessionRevoked:         {category: CategoryGeneral},
	ActionPermissionDenied:       {category: CategoryGeneral},
	ActionAccountCreated:         {category: CategoryProtected},
	ActionAccountUpdated:         {category: CategoryProtected},
	ActionAccountDisabled:        {category: CategoryProtected},
	ActionAccountDeleted:         {category: CategoryProtected},
	ActionPasswordChanged:        {category: CategoryProtected},
	ActionTokenCreated:           {category: CategoryGeneral},
	ActionTokenRevoked:           {category: CategoryProtected},
	ActionSecretExported:         {category: CategoryProtected},
	ActionConfigurationSaved:     {category: CategoryGeneral},
	ActionConfigurationApplied:   {category: CategoryGeneral},
	ActionConfigurationConfirmed: {category: CategoryGeneral},
	ActionConfigurationRollback:  {category: CategoryProtected},
	ActionBackupRestored:         {category: CategoryProtected},
	ActionSetupCompleted:         {category: CategoryProtected},
	ActionAuditQueried:           {category: CategoryGeneral, coalesces: true},
	ActionAuditHealth:            {category: CategoryProtected},
	ActionAuditRetentionPruned:   {category: CategoryProtected},
	ActionAddonStaged:            {category: CategoryGeneral},
	ActionAddonUnstaged:          {category: CategoryGeneral},
	ActionAddonStarted:           {category: CategoryGeneral},
	ActionAddonStopped:           {category: CategoryGeneral},
	ActionAddonRestarted:         {category: CategoryGeneral},
	ActionCertificateCreated:     {category: CategoryGeneral},
	ActionCertificateImported:    {category: CategoryGeneral},
	ActionCertificateDeleted:     {category: CategoryProtected},
	ActionCertificateRenewed:     {category: CategoryGeneral},
	ActionCertificateRevoked:     {category: CategoryProtected},
	ActionACMEOrderTriggered:     {category: CategoryGeneral},
	ActionWireGuardPSKExported:   {category: CategoryProtected},
	ActionIPsecInitiated:         {category: CategoryGeneral},
	ActionIPsecTerminated:        {category: CategoryGeneral},
	ActionOpenVPNDisconnected:    {category: CategoryGeneral},
	ActionOpenVPNProfileExported: {category: CategoryProtected},
	ActionUPnPMappingsCleared:    {category: CategoryGeneral},
	ActionDDNSUpdate:             {category: CategoryGeneral},
	ActionPfBlockerNGUpdate:      {category: CategoryGeneral},
	ActionPfBlockerNGCatalog:     {category: CategoryGeneral},
	ActionPfBlockerNGUnlocked:    {category: CategoryGeneral},
	ActionPfBlockerNGLocked:      {category: CategoryGeneral},
	ActionSyncSettingsChanged:    {category: CategoryProtected},
	ActionSyncIdentityGenerated:  {category: CategoryProtected},
	ActionSyncEnabled:            {category: CategoryProtected},
	ActionSyncDisabled:           {category: CategoryProtected},
	ActionFactoryResetStarted:    {category: CategoryProtected},
	ActionUpdateReverted:         {category: CategoryProtected},
}

// CategoryOf is the category an action is recorded in.
func CategoryOf(action Action) Category { return actionRules[action].category }

// ValidTarget reports whether target is one action may name.
func ValidTarget(action Action, target string) bool { return validTarget(action, target) }

// ValidOrigin reports whether an event may name actor and source as who did it and from where.
func ValidOrigin(actor authz.Actor, source string) bool {
	return validActor(actor) && validSource(source)
}

func validateIntent(intent Intent) error {
	if !validOperationID(intent.OperationID) || !validRequestHash(intent.RequestHash) {
		return ErrInvalid
	}
	return validateIntentFields(intent.Actor, intent.Source, intent.Action, intent.Target, intent.Category)
}

func validateIntentFields(actor authz.Actor, source string, action Action, target string, category Category) error {
	if isCreationAction(action) && target == "" {
		rule, ok := actionRules[action]
		if !ok || category != rule.category || !validActor(actor) || !validSource(source) {
			return ErrInvalid
		}
		return nil
	}
	return validateFields(actor, source, action, target, category)
}

func isCreationAction(action Action) bool {
	return action == ActionAccountCreated || action == ActionTokenCreated
}

func validateFields(actor authz.Actor, source string, action Action, target string, category Category) error {
	rule, ok := actionRules[action]
	if !ok || category != rule.category || !validActor(actor) || !validSource(source) || !validTarget(action, target) {
		return ErrInvalid
	}
	if !validLoginFailure(action, actor) {
		return ErrInvalid
	}
	return nil
}

// validLoginFailure reports whether actor may have failed to give a password: the system's at sign-in, where nobody is
// known yet, or a signed-in account's when asked for its own again. A token has none.
func validLoginFailure(action Action, actor authz.Actor) bool {
	return action != ActionLoginFailure || actor.Kind != authz.ActorToken
}

func validTarget(action Action, target string) bool {
	if target == "" {
		switch action {
		case ActionLoginFailure, ActionLoginBackoff, ActionPermissionDenied, ActionSecretExported,
			ActionSetupCompleted, ActionAuditQueried, ActionAuditHealth, ActionAuditRetentionPruned, ActionUPnPMappingsCleared,
			ActionSyncSettingsChanged, ActionSyncIdentityGenerated, ActionSyncEnabled, ActionSyncDisabled, ActionFactoryResetStarted, ActionUpdateReverted:
			return true
		default:
			return false
		}
	}
	switch action {
	case ActionLoginSuccess, ActionAccountCreated, ActionAccountUpdated, ActionAccountDisabled, ActionAccountDeleted, ActionPasswordChanged:
		return accountIDPattern.MatchString(target)
	case ActionSessionLogout, ActionSessionRevoked:
		return validSelector(target, 32)
	case ActionTokenCreated, ActionTokenRevoked:
		return validSelector(target, 16)
	case ActionConfigurationSaved, ActionConfigurationApplied, ActionConfigurationConfirmed, ActionConfigurationRollback:
		return len(target) <= 9 && canonicalPositiveUint(target)
	case ActionBackupRestored: // an archive's backup ID, or the settings repository's commit
		commit, sync := strings.CutPrefix(target, "sync:")
		if sync {
			return len(commit) == 40 && strings.ToLower(commit) == commit && isHex(commit) // the local repository is SHA-1
		}
		return len(target) == 32 && strings.ToLower(target) == target && isHex(target)
	case ActionAddonStaged, ActionAddonUnstaged, ActionAddonStarted, ActionAddonStopped, ActionAddonRestarted:
		return addon.ValidSlug(target)
	case ActionCertificateCreated, ActionCertificateImported, ActionCertificateDeleted, ActionCertificateRenewed:
		return objectTarget(target, "ca_", "crt_", "tck_")
	case ActionCertificateRevoked:
		return objectTarget(target, "crt_")
	case ActionACMEOrderTriggered:
		return objectTarget(target, "aco_")
	case ActionWireGuardPSKExported:
		return objectTarget(target, "wgp_") // the peer whose key is handed out
	case ActionIPsecInitiated, ActionIPsecTerminated:
		return objectTarget(target, "ips_")
	case ActionOpenVPNDisconnected, ActionOpenVPNProfileExported:
		return objectTarget(target, "ovp_")
	case ActionDDNSUpdate:
		return objectTarget(target, "ddn_")
	case ActionPfBlockerNGUpdate:
		return target == "pfblockerng"
	case ActionPfBlockerNGCatalog: // its version
		return target != "" && safeText(target, 64)
	case ActionPfBlockerNGUnlocked: // the address and how long
		address, duration, _ := strings.Cut(target, " ")
		return plainAddress(address) && unlockDuration.MatchString(duration)
	case ActionPfBlockerNGLocked:
		return plainAddress(target)
	case ActionUpdateReverted:
		return safeText(target, 128)
	case ActionSecretExported:
		return target == "sync-identity"
	case ActionSyncSettingsChanged: // a role change names the new role; an allowed signer added (+) or removed (-), its principal and key fingerprint; a confirmed head, "history" and the commit; a kept one, "keep" and the head; a new history, "reset"; Netplane's devices in the repository, "netplane included" or "netplane excluded"
		return target == "active" || target == "standby" || target == "reset" || target == string(SyncNetplaneIncluded) || target == string(SyncNetplaneExcluded) || syncSignerTarget.MatchString(target) || syncHistoryTarget.MatchString(target)
	default:
		return false
	}
}

// objectTarget reports whether target is a saved object ID with one of prefixes: the prefix and a version-4 UUID.
func objectTarget(target string, prefixes ...string) bool {
	for _, p := range prefixes {
		if id, ok := strings.CutPrefix(target, p); ok {
			return accountIDPattern.MatchString(id)
		}
	}
	return false
}

// plainAddress reports whether target is one IP address, in its canonical text and without a zone.
func plainAddress(target string) bool {
	a, err := netip.ParseAddr(target)
	return err == nil && a.Zone() == "" && a.String() == target
}

func validActor(actor authz.Actor) bool {
	switch actor.Kind {
	case authz.ActorSystem:
		return actor.ID == "root"
	case authz.ActorAccount:
		return accountIDPattern.MatchString(actor.ID)
	case authz.ActorToken:
		return validSelector(actor.ID, 16)
	default:
		return false
	}
}

func validSelector(value string, size int) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(size) {
		return false
	}
	selector, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(selector) == size && base64.RawURLEncoding.EncodeToString(selector) == value
}

func isHex(value string) bool {
	_, err := hex.DecodeString(value)
	return err == nil
}

func canonicalPositiveUint(value string) bool {
	if value == "" || value[0] == '0' {
		return false
	}
	return canonicalUint(value)
}

var (
	accountIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	unlockDuration   = regexp.MustCompile(`^[1-9][0-9]?[mh]$`)
	// syncHistoryTarget is a diverged head an administrator confirmed: its full hash, SHA-1 or SHA-256.
	syncHistoryTarget = regexp.MustCompile(`^(history|keep) [0-9a-f]{40}([0-9a-f]{24})?$`)
	// syncSignerTarget is gitsync's principal pattern after the sign, then an SSH key's SHA256 fingerprint.
	syncSignerTarget = regexp.MustCompile(`^[+-](node:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|admin:[A-Za-z0-9._@+-]{1,64}) SHA256:[A-Za-z0-9+/]{43}$`)
)

func validateEventFields(event Event) bool {
	rule, ok := actionRules[event.Action]
	if !ok || event.Category != rule.category || !validActor(event.Actor) || !validSource(event.Source) {
		return false
	}
	if !validLoginFailure(event.Action, event.Actor) {
		return false
	}
	if isCreationAction(event.Action) && event.Result != ResultSuccess {
		return event.Target == ""
	}
	return validTarget(event.Action, event.Target)
}

func validateEvent(event Event, now time.Time) (Event, error) {
	if event.ID != 0 || event.Count != 0 || !event.LatestAt.IsZero() || event.Result == ResultPending ||
		event.Action == ActionLoginFailure && event.OperationID != "" ||
		!validateEventFields(event) ||
		!validResult(event.Result) || !validOperationIDOptional(event.OperationID) || validateMetadata(event.Metadata) != nil {
		return Event{}, ErrInvalid
	}
	if event.At.IsZero() {
		event.At = now
	} else {
		event.At = event.At.UTC()
		if event.At.Before(now.Add(-retentionPeriod)) || event.At.After(now.Add(5*time.Minute)) {
			return Event{}, ErrInvalid
		}
	}
	event.At = time.UnixMilli(event.At.UnixMilli()).UTC()
	return event, nil
}

func validateOutcome(outcome Outcome, action Action) error {
	if !validOperationID(outcome.OperationID) || !validResult(outcome.Result) || outcome.Result == ResultPending || validateMetadata(outcome.Metadata) != nil {
		return ErrInvalid
	}
	if _, ok := actionRules[action]; !ok {
		return ErrInvalid
	}
	if isCreationAction(action) {
		switch outcome.Result {
		case ResultSuccess:
			if !validTarget(action, outcome.Target) {
				return ErrInvalid
			}
		case ResultFailure, ResultDenied, ResultCommitted, ResultNotCommitted, ResultUnavailable, ResultRecovered, ResultRolledBack:
			if outcome.Target != "" {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
	} else if outcome.Target != "" {
		return ErrInvalid
	}
	return nil
}

// providerMetadata are the keys whose values another system chose, and how long each may be.
var providerMetadata = map[string]int{MetadataIssuer: 512, MetadataSubject: 255}

func validateMetadata(metadata map[string]string) error {
	if len(metadata) > maxMetadataEntries {
		return ErrInvalid
	}
	for key, value := range metadata {
		if limit, ok := providerMetadata[key]; ok {
			if !printable(value, limit) {
				return ErrInvalid
			}
			continue
		}
		if !safeText(value, 64) {
			return ErrInvalid
		}
		switch key {
		case MetadataReasonCode:
			if !validReason(value) {
				return ErrInvalid
			}
		case MetadataChanged, MetadataSecretUnavailable:
			if value != "true" && value != "false" {
				return ErrInvalid
			}
		case MetadataScopeCount, MetadataExpiredGeneral, MetadataExpiredProtected, MetadataCountPrunedGeneral, MetadataWatermark:
			if !canonicalUint(value) {
				return ErrInvalid
			}
		case MetadataCategory:
			if value != string(CategoryGeneral) && value != string(CategoryProtected) {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
	}
	return nil
}

func validSource(source string) bool {
	if len(source) > 128 {
		return false
	}
	if source == "unix" || source == "local" {
		return true
	}
	if strings.HasPrefix(source, "unix:uid:") {
		return canonicalUint(strings.TrimPrefix(source, "unix:uid:"))
	}
	_, err := netip.ParseAddr(source)
	return err == nil
}

func validRequestHash(hash string) bool {
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

func validOperationID(id string) bool {
	return id != "" && validOperationIDOptional(id)
}

func validOperationIDOptional(id string) bool {
	return id == "" || safeText(id, 128)
}

func safeText(value string, max int) bool {
	if len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:@%/-", r)) {
			return false
		}
	}
	return true
}

// printable reports whether value is 1 to max printable ASCII characters.
func printable(value string, max int) bool {
	return value != "" && len(value) <= max && !strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r > '~' })
}

func validResult(result Result) bool {
	switch result {
	case ResultPending, ResultSuccess, ResultFailure, ResultDenied, ResultCommitted, ResultNotCommitted, ResultUnavailable, ResultRecovered, ResultRolledBack:
		return true
	default:
		return false
	}
}

func validReason(value string) bool {
	switch value {
	case ReasonInvalidCredentials, ReasonAccountDisabled, ReasonRateLimited, ReasonPermissionDenied, ReasonStorageFailure, ReasonIntegrityFailure, ReasonGeneralSaturated, ReasonProtectedSaturated, ReasonNotCommitted,
		ReasonFactoryResetBackupWritten, ReasonFactoryResetBackupSkipped,
		ReasonProviderUnreachable, ReasonProviderRefused, ReasonTokenInvalid, ReasonTokenExpired, ReasonNoMappedRole, ReasonStandbyAccount, ReasonTrialAccount, ReasonProviderLogout:
		return true
	default:
		return false
	}
}

func canonicalUint(value string) bool {
	if value == "0" {
		return true
	}
	if value == "" || value[0] == '0' {
		return false
	}
	for _, b := range value {
		if b < '0' || b > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(value, 10, 64)
	return err == nil
}

func uintString(value uint64) string { return strconv.FormatUint(value, 10) }

func categoryBudget(category Category) int64 {
	if category == CategoryGeneral {
		return generalBudget
	}
	if category == CategoryProtected {
		return protectedBudget
	}
	return 0
}

func saturationError(category Category) error {
	if category == CategoryProtected {
		return ErrProtectedSaturated
	}
	return ErrGeneralSaturated
}

func wrapStorage(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %v", ErrStorage, err)
}
