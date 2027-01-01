package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of restores.
const (
	restoreChangedSincePreview  msg.Key = "config.restore.changedSincePreview"
	restoreNeedsDecisions       msg.Key = "config.restore.needsDecisions"
	restoreSecretsUnbound       msg.Key = "config.restore.secretsUnbound"
	upgradeSavedVersionRequired msg.Key = "config.upgrade.savedVersionRequired"
)

type RestoreDocuments struct {
	Configuration, ConfigurationSecrets json.RawMessage
	// Netplane replaces the devices Netplane polls and their credentials (internal/netplane/devices); without it the
	// store keeps those it has.
	Netplane json.RawMessage `json:",omitempty"`
	// NetplaneOnly is set in the documents a prepared restore records (TargetDocuments), which hold the whole
	// configuration, when the restore was of Netplane alone.
	NetplaneOnly bool `json:",omitempty"`
}

// Empty says there is nothing to restore.
func (d RestoreDocuments) Empty() bool {
	return d.Configuration == nil && d.ConfigurationSecrets == nil && d.Netplane == nil
}

type RestoreCounts struct{ Created, Updated, Deleted int }

type RestorePreview struct {
	ExpectedSavedVersion                Version
	ConfigurationChanges, SecretChanges RestoreCounts
	// NetplaneChanges are the devices Netplane polls that a restore of them changes, counted nowhere else; nil when the
	// restore leaves them alone.
	NetplaneChanges                    *RestoreCounts
	UnresolvedSecrets, BlockingSecrets []string
	// Changes are the objects the restore changes, by collection and ID: the first RestoreChangesShown of ChangeCount,
	// and the later ones with an Endpoint.
	Changes       []RestoreChange
	ChangeCount   int
	Configuration json.RawMessage `json:"-"`
}

// RestoreChangesShown bounds the objects a restore's preview lists, but for those with an Endpoint; ChangeCount says
// how many there are.
const RestoreChangesShown = 200

// RestoreChangeKind is what a restore does to an object.
type RestoreChangeKind string

const (
	RestoreCreated RestoreChangeKind = "created"
	RestoreUpdated RestoreChangeKind = "updated"
	RestoreDeleted RestoreChangeKind = "deleted"
)

// RestoreChange is one object a restore changes, for the administrator to review: which fields changed, and which
// secrets it holds changed, by name. It never holds a value but Endpoint.
type RestoreChange struct {
	Collection Collection        `json:"collection"`
	ID         string            `json:"id"`
	Name       string            `json:"name,omitempty"`
	Change     RestoreChangeKind `json:"change"`
	Fields     []string          `json:"fields"`
	Secrets    []string          `json:"secrets"`
	// Endpoint is the address a Netplane device gets, when it is new or changes: once enabled, its credentials are sent
	// there.
	Endpoint string `json:"endpoint,omitempty"`
	// OnSave says the change takes effect once saved (cert-sync, DDNS, ACME on an active node, notifications, alias
	// feeds, the history's retention, the sign-in provider), not at the next apply.
	OnSave bool `json:"onSave"`
}

// onSave says a change of the object at key, value after the change or before a deletion, takes effect once saved:
// what a save nudges (engine/socket_linux.go's OnSave) or the next ACME check reads, an order's account with it.
func onSave(key objectKey, value any) bool {
	switch key.Collection {
	case CollectionDDNS, CollectionACMEAccounts, CollectionACMEOrders, CollectionChannels, CollectionCertificates, CollectionSystem, CollectionOIDC, CollectionNetplaneDevices:
		return true
	case CollectionAddressAliases:
		a, ok := value.(*address)
		return ok && a.dynamic()
	}
	return false
}

type RestoreResult struct {
	SavedVersion      Version
	UnresolvedSecrets []string
}

// PreparedRestore keeps the existing configuration prepare/publication transaction open
// while the engine journals a coordinated config+identity restore.
type PreparedRestore struct {
	p       *pendingSave
	preview RestorePreview
	target  RestoreDocuments
	closed  bool
}

func (p *PreparedRestore) Preview() RestorePreview { return p.preview }
func (p *PreparedRestore) TargetVersion() Version  { return p.p.prepared.State.Version }

func (p *PreparedRestore) TargetDocuments() RestoreDocuments {
	return RestoreDocuments{Configuration: slices.Clone(p.target.Configuration), ConfigurationSecrets: slices.Clone(p.target.ConfigurationSecrets),
		Netplane: slices.Clone(p.target.Netplane), NetplaneOnly: p.target.NetplaneOnly}
}

func (p *PreparedRestore) Publish(ctx context.Context) (RestoreResult, error) {
	if p == nil || p.closed {
		return RestoreResult{}, unavailable()
	}
	saved, err := p.p.publish(ctx)
	if err != nil {
		return RestoreResult{}, err
	}
	return RestoreResult{SavedVersion: saved.SavedVersion, UnresolvedSecrets: slices.Clone(p.preview.UnresolvedSecrets)}, nil
}

func (p *PreparedRestore) Close() error {
	if p == nil || p.closed {
		return nil
	}
	p.closed = true
	return p.p.Close()
}

func restoreRequests(decoded decodedBackup) []objectKey {
	if decoded.configuration == nil {
		return nil
	}
	return slices.Collect(maps.Keys(objects(decoded.configuration)))
}

// heldRestore refuses a restore that would save provisional choices as the user's (settings safe mode): a backup
// whose configuration needs decisions, or, while the head needs them, a restore without a configuration, which saves
// the head's own again.
func heldRestore(current *savedState, decoded decodedBackup) error {
	if decoded.needsDecisions {
		return fault("VALIDATION_FAILED", "/configuration", msg.New(restoreNeedsDecisions))
	}
	if decoded.configuration == nil && len(current.questions) > 0 {
		return ErrUpgradePending
	}
	return nil
}

func (s *Store) PreviewRestore(ctx context.Context, input RestoreDocuments) (result RestorePreview, err error) {
	decoded, err := decodeBackupDocuments(input)
	if err != nil {
		return result, err
	}
	err = s.read(ctx, "", restoreRequests(decoded), func(current savedState, _ VersionInfo) error {
		if e := heldRestore(&current, decoded); e != nil {
			return e
		}
		n, e := strconvVersion(current.Version)
		if e != nil || n == int64(^uint64(0)>>1) {
			return unavailable()
		}
		_, result, e = prepareRestoration(&current, decoded, Version(fmt.Sprint(n+1)), time.Now().UTC(), s.catalogWith(current.pins, s.Catalog(), "", decoded.addons(&current)), s.managementHosts)
		return e
	})
	if err != nil {
		return RestorePreview{}, err
	}
	return result, nil
}

func (s *Store) prepareRestore(ctx context.Context, actor authz.Actor, expected Version, decoded decodedBackup) (*pendingSave, RestorePreview, error) {
	var empty RestorePreview
	if expected == "" {
		return nil, empty, fault("PRECONDITION_REQUIRED", "/expectedSavedVersion", msg.New(upgradeSavedVersionRequired))
	}
	if _, err := ParseVersion(string(expected)); err != nil {
		return nil, empty, fault("INVALID_REQUEST", "/expectedSavedVersion", msg.New(changesSavedVersionInvalid))
	}
	if decoded.needsDecisions {
		return nil, empty, heldRestore(&savedState{}, decoded) // said before a stale version is
	}
	p, current, next, err := s.startSave(ctx, actor, restoreRequests(decoded))
	if err != nil {
		return nil, empty, err
	}
	success := false
	defer func() {
		if !success {
			p.Close()
		}
	}()
	if current.Version != expected {
		return nil, empty, fault("PRECONDITION_FAILED", "/expectedSavedVersion", msg.New(restoreChangedSincePreview))
	}
	if err = heldRestore(&current, decoded); err != nil {
		return nil, empty, err
	}
	p.addons = decoded.addons(&current)
	prepared, preview, err := prepareRestoration(&current, decoded, next, time.Now().UTC(), p.catalog(), s.managementHosts)
	if err != nil {
		return nil, empty, err
	}
	if len(preview.BlockingSecrets) != 0 {
		return nil, empty, fault("VALIDATION_FAILED", "/configurationSecrets", msg.New(restoreSecretsUnbound))
	}
	if ctx.Err() != nil {
		return nil, empty, cancelledFault(ctx)
	}
	p.prepared = prepared
	p.deadline = time.Now().Add(2 * time.Second)
	success = true
	return p, preview, nil
}

func (s *Store) PrepareRestore(ctx context.Context, actor authz.Actor, expected Version, input RestoreDocuments) (*PreparedRestore, error) {
	decoded, err := decodeBackupDocuments(input)
	if err != nil {
		return nil, err
	}
	pending, preview, err := s.prepareRestore(ctx, actor, expected, decoded)
	if err != nil {
		return nil, err
	}
	return &PreparedRestore{
		p:       pending,
		preview: preview,
		target: RestoreDocuments{Configuration: slices.Clone(pending.prepared.ConfigBody), ConfigurationSecrets: slices.Clone(pending.prepared.SecretBody),
			Netplane: slices.Clone(input.Netplane), NetplaneOnly: input.Configuration == nil && input.ConfigurationSecrets == nil},
	}, nil
}

func (s *Store) Restore(ctx context.Context, actor authz.Actor, expected Version, input RestoreDocuments) (result RestoreResult, err error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	prepared, err := s.PrepareRestore(ctx, actor, expected, input)
	if err != nil {
		return result, err
	}
	defer func() {
		if e := prepared.Close(); e != nil {
			result = RestoreResult{}
			err = e
		}
	}()
	return prepared.Publish(ctx)
}

func (s *Store) RestoreMatches(ctx context.Context, version Version, target RestoreDocuments) (bool, error) {
	var savedVersion Version
	var configBody, secretBody []byte
	err := s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		savedVersion = state.Version
		// The stored bytes: a journal written by the engine before names a document of the form before.
		configBody = state.storedBody
		secretBody = state.secretBody
		return nil
	})
	if err != nil {
		return false, err
	}
	same := bytes.Equal(bytes.TrimRight(configBody, "\n"), bytes.TrimRight(target.Configuration, "\n"))
	if !same && savedVersion == version {
		// This engine finished a restore the engine before had journalled: the store holds the document as it reads now.
		if d, _, _, e := decodeSaved(target.Configuration); e == nil {
			now, e := canonical(d)
			same = e == nil && bytes.Equal(now, configBody)
		}
	}
	return savedVersion == version && same && sameSecrets(secretBody, target.ConfigurationSecrets), nil
}

// sameSecrets compares two secret documents of the store's own form by what each secret is: its kind, value and
// version. A restore prepared again from its journal saves the same secrets at another time.
func sameSecrets(a, b []byte) bool {
	if bytes.Equal(bytes.TrimRight(a, "\n"), bytes.TrimRight(b, "\n")) {
		return true
	}
	var x, y secretDocument
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return maps.EqualFunc(x.Scopes, y.Scopes, func(xs, ys map[string]secretEntry) bool {
		return maps.EqualFunc(xs, ys, func(s, t secretEntry) bool {
			return s.Kind == t.Kind && s.Value == t.Value && s.Version == t.Version
		})
	})
}

// addons are the add-ons of the configuration that a restore saves, which say which of them wait for their grants
// (catalogWith): the restored ones, or the current ones when the backup holds no configuration.
func (d decodedBackup) addons(current *savedState) []addonConfig {
	if d.configuration != nil {
		return d.configuration.Addons
	}
	return current.Config.Addons
}

func prepareRestoration(current *savedState, decoded decodedBackup, next Version, now time.Time, cat *addon.Catalog, managementHosts []string) (preparedChange, RestorePreview, error) {
	var empty preparedChange
	preview := RestorePreview{ExpectedSavedVersion: current.Version, UnresolvedSecrets: []string{}, BlockingSecrets: []string{}}
	candidate := current.Config
	if decoded.configuration != nil {
		candidate = *decoded.configuration
		candidate.Addons = slices.Clone(candidate.Addons)
		candidate.Netplane = current.Config.Netplane // a configuration document names no devices: they stay, or see below
		if !decoded.ownSecrets {
			// Backup restore: validate every cataloged enabled add-on (plus WebUI separation) while
			// allowing retired/disabled add-ons from cross-version backups to restore cleanly.
			// Schema upgrade (ownSecrets=true) skips catalog/WebUI checks so it never deadlocks under
			// ErrUpgradePending; buildWebUI suppresses conflicting links and render.Network gates apply.
			if errs := validateRestoredAddonsAgainstCatalog(cat, &candidate, managementHosts); len(errs) > 0 {
				return empty, preview, boundaryFault(validationError(errs))
			}
		}
	}
	secrets := current.Secrets
	secretsPruned := false
	if decoded.secrets == nil && decoded.configuration != nil {
		// Prune add-on secret scopes whose add-ons are absent from the restored configuration so orphaned
		// scopes do not linger invisibly or conflict with future reinstalls.
		presentAddons := make(map[string]bool, len(candidate.Addons))
		for _, a := range candidate.Addons {
			presentAddons[addonSecretScope(a.ID)] = true
		}
		pruned := emptySecrets()
		for scope, entries := range current.Secrets.Scopes {
			if scope != "core" && !presentAddons[scope] {
				preview.SecretChanges.Deleted += len(entries)
				secretsPruned = true
				continue
			}
			pruned.Scopes[scope] = maps.Clone(entries)
		}
		if secretsPruned {
			secrets = pruned
		}
	}
	if decoded.secrets != nil {
		secrets = emptySecrets()
		for scope, entries := range decoded.secrets.Scopes {
			if scope != "core" && len(entries) == 0 {
				continue
			}
			if secrets.Scopes[scope] == nil {
				secrets.Scopes[scope] = map[string]secretEntry{}
			}
			oldScope := current.Secrets.Scopes[scope]
			for name, entry := range entries {
				secrets.Scopes[scope][name] = secretEntry{Kind: entry.Kind, Value: entry.Value, Version: next, UpdatedAt: now.Format(time.RFC3339Nano)}
				old, exists := oldScope[name]
				if !exists {
					preview.SecretChanges.Created++
				} else if old.Kind != entry.Kind || old.Value != entry.Value {
					preview.SecretChanges.Updated++
				}
			}
		}
		for scope, oldEntries := range current.Secrets.Scopes {
			newEntries := decoded.secrets.Scopes[scope]
			for name, old := range oldEntries {
				if old.Kind == netplaneSecretKind { // its device stays, so it does
					secrets.Scopes[scope][name] = old
					continue
				}
				if _, ok := newEntries[name]; !ok {
					preview.SecretChanges.Deleted++
				}
			}
		}
	}
	if decoded.netplaneHeld {
		candidate.Netplane = restoreNetplane(current, decoded.Netplane, &secrets, next, now)
		preview.NetplaneChanges = &RestoreCounts{}
	}
	unresolved, blocked := map[string]bool{}, map[string]bool{}
	for _, h := range heldSecrets(&candidate) {
		reference := h.ref
		scoped := secrets.Scopes[h.scope]
		entry, exists := scoped[reference.Secret]
		kept := h.key.Collection == CollectionNetplaneDevices
		if decoded.configuration != nil && !decoded.ownSecrets && !kept && (decoded.secrets == nil || !exists) {
			h.setUnresolved()
		}
		label := reference.Secret
		if h.scope != "core" {
			label = h.scope + "/" + reference.Secret
		}
		switch {
		case exists && entry.Kind != secretKind(h.key.Collection):
			blocked[label] = true // a restore keeps the binding a save keeps: a channel never holds a password
		case reference.Unresolved:
			unresolved[label] = true
		case !exists:
			blocked[label] = true
		}
	}
	for name := range unresolved {
		preview.UnresolvedSecrets = append(preview.UnresolvedSecrets, name)
	}
	for name := range blocked {
		preview.BlockingSecrets = append(preview.BlockingSecrets, name)
	}
	slices.Sort(preview.UnresolvedSecrets)
	slices.Sort(preview.BlockingSecrets)
	if err := validateSecrets(secrets, next); err != nil {
		return empty, preview, boundaryFault(err)
	}
	if decoded.secrets != nil && !decoded.ownSecrets {
		if errs := slices.Concat(checkAllPKIKeys(&candidate, secrets), checkAllWireGuardKeys(&candidate, secrets), checkIPsecSecrets(&candidate, secrets, nil), checkOpenVPNSecrets(&candidate, secrets, nil), checkDDNSSecrets(&candidate, secrets, nil, nil), checkPfBlockerNGSecrets(&candidate, secrets)); len(errs) > 0 {
			return empty, preview, &Fault{Code: "VALIDATION_FAILED", Details: errs}
		}
	}
	configBody := current.configBody
	if decoded.configuration != nil || decoded.netplaneHeld {
		var err error
		configBody, err = canonical(candidate)
		if err == nil && decoded.netplaneHeld {
			_, err = decodeDeclaration(configBody) // the devices met no schema yet
		}
		if err != nil {
			return empty, preview, boundaryFault(err)
		}
	}
	secretBody := current.secretBody
	if decoded.secrets != nil || decoded.netplaneHeld || secretsPruned {
		var err error
		secretBody, err = canonical(secrets)
		if err != nil {
			return empty, preview, boundaryFault(err)
		}
	}
	preview.Configuration = configBody
	state := *current
	state.Version, state.Config, state.Secrets = next, candidate, secrets
	state.configBody, state.secretBody = configBody, secretBody
	prepared := preparedChange{State: state, ConfigBody: configBody, SecretBody: secretBody, Changed: []objectChange{}}
	before, after := objects(&current.Config), objects(&candidate)
	changes := map[objectKey]objectChange{}
	if decoded.configuration != nil || decoded.netplaneHeld {
		counts := func(key objectKey) *RestoreCounts {
			if key.Collection == CollectionNetplaneDevices && preview.NetplaneChanges != nil {
				return preview.NetplaneChanges
			}
			return &preview.ConfigurationChanges
		}
		for key := range before {
			if _, exists := after[key]; !exists {
				changes[key] = objectChange{Collection: key.Collection, ID: key.ID, Deleted: true}
				counts(key).Deleted++
			}
		}
		for key, value := range after {
			old, exists := before[key]
			if !exists {
				_, known := current.Versions[key]
				changes[key] = objectChange{Collection: key.Collection, ID: key.ID, Created: !known && key != listKey(key.Collection)}
				counts(key).Created++
			} else {
				oldBody, err := canonical(old)
				if err != nil {
					return empty, preview, err
				}
				newBody, err := canonical(value)
				if err != nil {
					return empty, preview, err
				}
				if !bytes.Equal(oldBody, newBody) {
					changes[key] = objectChange{Collection: key.Collection, ID: key.ID}
					counts(key).Updated++
				}
			}
		}
		for _, collection := range orderedCollections {
			if !slices.Equal(orderedIDs(&current.Config, collection), orderedIDs(&candidate, collection)) {
				key := listKey(collection)
				changes[key] = objectChange{Collection: collection, ID: string(collection)}
			}
		}
	}
	if decoded.secrets != nil {
		for _, h := range heldSecrets(&candidate) {
			if !h.ref.Unresolved && h.key.Collection != CollectionNetplaneDevices {
				if _, changed := changes[h.key]; !changed {
					changes[h.key] = objectChange{Collection: h.key.Collection, ID: h.key.ID}
				}
			}
		}
	}
	if decoded.configuration != nil || decoded.secrets != nil || decoded.netplaneHeld {
		review, err := restoreReview(current, &candidate, secrets, before, after, decoded.secrets != nil)
		if err != nil {
			return empty, preview, err
		}
		preview.ChangeCount = len(review)
		preview.Changes = shownChanges(review)
	}
	carryLegacy(&prepared.State, after, changes)
	for key, change := range changes {
		prepared.State.Versions[key] = objectVersion{Version: next, Deleted: change.Deleted}
		prepared.Changed = append(prepared.Changed, change)
	}
	slices.SortFunc(prepared.Changed, func(a, b objectChange) int {
		return compareKeys(objectKey{a.Collection, a.ID}, objectKey{b.Collection, b.ID})
	})
	return prepared, preview, nil
}

// shownChanges are the changes of review a preview lists.
func shownChanges(review []RestoreChange) []RestoreChange {
	n := min(len(review), RestoreChangesShown)
	shown := review[:n:n]
	for _, c := range review[n:] {
		if c.Endpoint != "" {
			shown = append(shown, c)
		}
	}
	return shown
}

// restoreReview lists the objects a restore changes, with their changed fields and the names of the changed secrets
// they hold, sorted by collection and ID. withSecrets says the restore replaces the secrets.
func restoreReview(current *savedState, candidate *declaration, secrets secretDocument, before, after map[objectKey]any, withSecrets bool) ([]RestoreChange, error) {
	review := map[objectKey]*RestoreChange{}
	add := func(key objectKey, value any, change RestoreChangeKind) *RestoreChange {
		r := review[key]
		if r == nil {
			name, _ := fieldsOf(value)["name"].(string)
			r = &RestoreChange{Collection: key.Collection, ID: key.ID, Name: name, Change: change, Fields: []string{}, Secrets: []string{}, OnSave: onSave(key, value)}
			review[key] = r
		}
		return r
	}
	for key, value := range before {
		if _, kept := after[key]; !kept {
			add(key, value, RestoreDeleted)
		}
	}
	for key, value := range after {
		old, exists := before[key]
		if !exists {
			r := add(key, value, RestoreCreated)
			if n, ok := value.(*netplaneDevice); ok {
				r.Endpoint = n.Endpoint
			}
			continue
		}
		was, now := fieldsOf(old), fieldsOf(value)
		names := map[string]any{}
		maps.Copy(names, was)
		maps.Copy(names, now)
		var fields []string
		for _, f := range slices.Sorted(maps.Keys(names)) {
			a, errA := canonical(withoutUnresolved(was[f]))
			b, errB := canonical(withoutUnresolved(now[f]))
			if errA != nil || errB != nil {
				return nil, boundaryFault(errors.Join(errA, errB))
			}
			if !bytes.Equal(a, b) {
				fields = append(fields, f)
			}
		}
		if len(fields) > 0 {
			r := add(key, value, RestoreUpdated)
			r.Fields = fields
			if n, ok := value.(*netplaneDevice); ok && slices.Contains(fields, "endpoint") {
				r.Endpoint = n.Endpoint
			}
		}
	}
	// Reordering changes which rule or mapping matches first, though no object's fields change.
	for _, collection := range orderedCollections {
		if !slices.Equal(orderedIDs(&current.Config, collection), orderedIDs(candidate, collection)) {
			add(listKey(collection), nil, RestoreUpdated).Fields = []string{"order"}
		}
	}
	if withSecrets {
		changed := map[[2]string]bool{}
		for scope, entries := range secrets.Scopes {
			for name, entry := range entries {
				old, ok := current.Secrets.Scopes[scope][name]
				if !ok || old.Kind != entry.Kind || old.Value != entry.Value {
					changed[[2]string{scope, name}] = true
				}
			}
		}
		for scope, entries := range current.Secrets.Scopes {
			for name := range entries {
				if _, ok := secrets.Scopes[scope][name]; !ok {
					changed[[2]string{scope, name}] = true
				}
			}
		}
		for _, h := range heldSecrets(candidate) {
			// The name of a device's credential says nothing: a changed one shows in the device's secrets field.
			if !changed[[2]string{h.scope, h.ref.Secret}] || h.key.Collection == CollectionNetplaneDevices {
				continue
			}
			label := h.ref.Secret
			if h.scope != "core" {
				label = h.scope + "/" + label
			}
			r := add(h.key, after[h.key], RestoreUpdated)
			if !slices.Contains(r.Secrets, label) {
				r.Secrets = append(r.Secrets, label)
				slices.Sort(r.Secrets)
			}
		}
	}
	out := make([]RestoreChange, 0, len(review))
	for _, r := range review {
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b RestoreChange) int {
		return compareKeys(objectKey{a.Collection, a.ID}, objectKey{b.Collection, b.ID})
	})
	return out, nil
}

// withoutUnresolved is value with every secret reference's unresolved flag dropped: a restore without its secret
// leaves a reference unresolved, which UnresolvedSecrets lists; the field holding it is unchanged.
func withoutUnresolved(value any) any {
	switch v := value.(type) {
	case map[string]any:
		if _, unresolved := v["unresolved"].(bool); unresolved && v["secret"] != nil {
			delete(v, "unresolved")
		}
		for k, e := range v {
			v[k] = withoutUnresolved(e)
		}
	case []any:
		for i, e := range v {
			v[i] = withoutUnresolved(e)
		}
	}
	return value
}

// fieldsOf is an object's fields as JSON writes them; nil when it does not marshal to an object.
func fieldsOf(value any) map[string]any {
	raw, err := json.Marshal(value)
	var fields map[string]any
	if err == nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber() // a float64 does not hold each integer
		_ = decoder.Decode(&fields)
	}
	// Which of a driver's settings changes matters: one turns off the check of a device's certificate.
	if _, ok := value.(*netplaneDevice); ok {
		settings, _ := fields["settings"].(map[string]any)
		delete(fields, "settings")
		for name, v := range settings {
			fields["settings."+name] = v
		}
	}
	return fields
}
