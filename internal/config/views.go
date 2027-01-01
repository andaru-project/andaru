package config

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
)

// Message keys of object views.
const (
	viewsSecretReferenceUnavailable msg.Key = "config.views.secretReferenceUnavailable"
)

type ObjectView struct {
	Value   json.RawMessage `json:"value"`
	Version Version         `json:"version"`
}
type CollectionView struct {
	State        string       `json:"state"`
	SavedVersion Version      `json:"savedVersion"`
	Items        []ObjectView `json:"items"`
	// Version is a rule list's own version, which guards its order; empty for other collections.
	Version Version `json:"version,omitempty"`
}
type SnapshotView struct {
	State         string          `json:"state"`
	SavedVersion  Version         `json:"savedVersion"`
	Value         json.RawMessage `json:"value"`
	UnusedSecrets []string        `json:"unusedSecrets"`
}
type ChangedView struct {
	Collection Collection      `json:"collection"`
	ID         string          `json:"id"`
	Deleted    bool            `json:"deleted,omitempty"`
	Value      json.RawMessage `json:"value,omitempty"`
	Version    Version         `json:"version,omitempty"`
}
type SaveResult struct {
	State        string            `json:"state"`
	SavedVersion Version           `json:"savedVersion"`
	Items        []ChangedView     `json:"items"`
	Created      map[string]string `json:"created"`
}
type VersionInfo struct {
	ID                 Version  `json:"id"`
	ParentID           *Version `json:"parentId,omitempty"`
	CreatedAt          string   `json:"createdAt"`
	Actor              string   `json:"actor"`
	ChangedObjectCount int      `json:"changedObjectCount"`
	// WrittenBy is the Andaru version that saved this version; absent when the Andaru that saved it did not record it.
	WrittenBy string `json:"writtenBy,omitempty"`
}
type HistoryView struct {
	State      string        `json:"state"`
	Items      []VersionInfo `json:"items"`
	NextBefore *Version      `json:"nextBefore,omitempty"`
}
type VersionView struct {
	State string `json:"state"`
	VersionInfo
	Value   json.RawMessage `json:"value"`
	Changes []objectChange  `json:"changes"`
	// Questions are the decisions this version needs to read in the current schema; it reads with the provisional
	// choices until they are answered.
	Questions []Question `json:"questions,omitempty"`
}
type secretView struct {
	Secret     string  `json:"secret"`
	IsSet      bool    `json:"isSet"`
	UpdatedAt  string  `json:"updatedAt,omitempty"`
	Version    Version `json:"version"`
	Unresolved bool    `json:"unresolved,omitempty"`
}
type linkView struct {
	link
	Password *secretView `json:"password,omitempty"`
}
type channelView struct {
	channel
	Webhook  *webhookView  `json:"webhook,omitempty"`
	Ntfy     *ntfyView     `json:"ntfy,omitempty"`
	Pushover *pushoverView `json:"pushover,omitempty"`
	Telegram *telegramView `json:"telegram,omitempty"`
	Email    *emailView    `json:"email,omitempty"`
}
type pkiCAView struct {
	pkiCA
	KeyRef *secretView `json:"keyRef,omitempty"`
}
type pkiCertificateView struct {
	pkiCertificate
	KeyRef *secretView `json:"keyRef"`
}
type tlsCryptKeyView struct {
	tlsCryptKey
	KeyRef *secretView `json:"keyRef"`
	Kind   string      `json:"kind,omitempty"` // what the stored key is, never the key; none while unresolved
}
type webhookView struct {
	URL           *secretView `json:"url"`
	Authorization *secretView `json:"authorization,omitempty"`
}
type ntfyView struct {
	Server string      `json:"server"`
	Topic  string      `json:"topic"`
	Token  *secretView `json:"token,omitempty"`
}
type pushoverView struct {
	Token *secretView `json:"token"`
	User  *secretView `json:"user"`
}
type telegramView struct {
	Token  *secretView `json:"token"`
	ChatID string      `json:"chatId"`
}
type emailView struct {
	email
	Password *secretView `json:"password,omitempty"`
}

// viewSecret is a reference's view: whether it is set, and its version, never its value.
func viewSecret(ref *secretReference, secrets secretDocument) (*secretView, error) {
	return viewSecretInScope(ref, "core", secrets)
}

func viewSecretInScope(ref *secretReference, scope string, secrets secretDocument) (*secretView, error) {
	if ref == nil {
		return nil, nil
	}
	meta, ok := secrets.Scopes[scope][ref.Secret]
	if !ok && !ref.Unresolved {
		return nil, fault("STORE_UNAVAILABLE", "", msg.New(viewsSecretReferenceUnavailable))
	}
	if !ok {
		meta.Version = "0"
	}
	return &secretView{Secret: ref.Secret, IsSet: !ref.Unresolved, UpdatedAt: meta.UpdatedAt, Version: meta.Version, Unresolved: ref.Unresolved}, nil
}
func viewObject(v any, version Version, secrets secretDocument) (ObjectView, error) {
	var e error
	switch x := v.(type) {
	case *link:
		view := linkView{link: *x}
		if view.Password, e = viewSecret(x.Password, secrets); e != nil {
			return ObjectView{}, e
		}
		v = view
	case *channel:
		view := channelView{channel: *x}
		if x.Webhook != nil {
			view.Webhook = &webhookView{}
			if view.Webhook.URL, e = viewSecret(&x.Webhook.URL, secrets); e != nil {
				return ObjectView{}, e
			}
			if view.Webhook.Authorization, e = viewSecret(x.Webhook.Authorization, secrets); e != nil {
				return ObjectView{}, e
			}
		}
		if x.Ntfy != nil {
			view.Ntfy = &ntfyView{Server: x.Ntfy.Server, Topic: x.Ntfy.Topic}
			if view.Ntfy.Token, e = viewSecret(x.Ntfy.Token, secrets); e != nil {
				return ObjectView{}, e
			}
		}
		if x.Pushover != nil {
			view.Pushover = &pushoverView{}
			if view.Pushover.Token, e = viewSecret(&x.Pushover.Token, secrets); e != nil {
				return ObjectView{}, e
			}
			if view.Pushover.User, e = viewSecret(&x.Pushover.User, secrets); e != nil {
				return ObjectView{}, e
			}
		}
		if x.Telegram != nil {
			view.Telegram = &telegramView{ChatID: x.Telegram.ChatID}
			if view.Telegram.Token, e = viewSecret(&x.Telegram.Token, secrets); e != nil {
				return ObjectView{}, e
			}
		}
		if x.Email != nil {
			view.Email = &emailView{email: *x.Email}
			if view.Email.Password, e = viewSecret(x.Email.Password, secrets); e != nil {
				return ObjectView{}, e
			}
		}
		v = view
	case *pkiCA:
		view := pkiCAView{pkiCA: *x}
		if view.KeyRef, e = viewSecret(x.KeyRef, secrets); e != nil {
			return ObjectView{}, e
		}
		v = view
	case *pkiCertificate:
		view := pkiCertificateView{pkiCertificate: *x}
		if view.KeyRef, e = viewSecret(&x.KeyRef, secrets); e != nil {
			return ObjectView{}, e
		}
		v = view
	case *tlsCryptKey:
		view := tlsCryptKeyView{tlsCryptKey: *x}
		if view.KeyRef, e = viewSecret(&x.KeyRef, secrets); e != nil {
			return ObjectView{}, e
		}
		if !x.KeyRef.Unresolved {
			view.Kind = pki.TLSCryptKeyKind(coreValue(secrets, x.KeyRef.Secret)).String()
		}
		v = view
	case *acmeAccount, *acmeOrder, *wireguardInterface, *ipsecConnection, *openvpnInstance, *ddnsEntry, *metricsService, *oidcSettings, *pfbCredentials, *pfbIPSettings, *pfbDNSSettings, *netplaneDevice:
		if v, e = acmeView(x, secrets); e != nil {
			return ObjectView{}, e
		}
	case *addonConfig:
		view := *x
		if len(x.Settings) > 0 {
			cp := addon.CloneValue(x.Settings).(map[string]any)
			scope := addonSecretScope(x.ID)
			for _, o := range addonSettingSecrets(cp) {
				sv, err := viewSecretInScope(o.ref, scope, secrets)
				if err != nil {
					return ObjectView{}, err
				}
				o.parent[o.name] = sv
			}
			view.Settings = cp
		}
		v = view
	}
	if v == nil {
		return ObjectView{}, fault("NOT_FOUND", "", msg.New(changesObjectNotFound))
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return ObjectView{}, e
	}
	return ObjectView{Value: raw, Version: version}, nil
}
func viewSlice[T any](items []T, col Collection, id func(*T) string, s savedState) ([]json.RawMessage, error) {
	out := make([]json.RawMessage, 0, len(items))
	for i := range items {
		item := &items[i]
		v, e := viewObject(item, s.Versions[objectKey{col, id(item)}].Version, s.Secrets)
		if e != nil {
			return nil, e
		}
		out = append(out, v.Value)
	}
	return out, nil
}

func publicSnapshot(s savedState) (SnapshotView, error) {
	links, err := viewSlice(s.Config.Links, CollectionLinks, func(l *link) string { return l.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	channels, err := viewSlice(s.Config.Notifications.Channels, CollectionChannels, func(c *channel) string { return c.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	addons, err := viewSlice(s.Config.Addons, CollectionAddons, func(a *addonConfig) string { return a.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	cas, err := viewSlice(s.Config.PKI.CAs, CollectionCAs, func(c *pkiCA) string { return c.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	certificates, err := viewSlice(s.Config.PKI.Certificates, CollectionCertificates, func(c *pkiCertificate) string { return c.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	tlsCryptKeys, err := viewSlice(s.Config.PKI.TLSCryptKeys, CollectionTLSCryptKeys, func(k *tlsCryptKey) string { return k.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	acmeAccounts, err := viewSlice(s.Config.ACME.Accounts, CollectionACMEAccounts, func(a *acmeAccount) string { return a.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	acmeOrders, err := viewSlice(s.Config.ACME.Orders, CollectionACMEOrders, func(o *acmeOrder) string { return o.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	wireguard, err := viewSlice(s.Config.VPN.WireGuard, CollectionWireGuard, func(w *wireguardInterface) string { return w.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	ipsec, err := viewSlice(s.Config.VPN.IPsec, CollectionIPsec, func(c *ipsecConnection) string { return c.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	openvpn, err := viewSlice(s.Config.VPN.OpenVPN, CollectionOpenVPN, func(o *openvpnInstance) string { return o.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	ddnsEntries, err := viewSlice(s.Config.DDNS, CollectionDDNS, func(e *ddnsEntry) string { return e.ID }, s)
	if err != nil {
		return SnapshotView{}, err
	}
	used := map[string]bool{}
	for _, h := range heldSecrets(&s.Config) {
		if h.scope == "core" && !h.ref.Unresolved {
			used[h.ref.Secret] = true
		}
	}
	// The whole declaration, every section included, with each link, channel, and add-on as its secret-free view.
	var d map[string]json.RawMessage
	whole, e := json.Marshal(s.Config)
	if e == nil {
		e = json.Unmarshal(whole, &d)
	}
	if e != nil {
		return SnapshotView{}, e
	}
	if d["links"], e = json.Marshal(links); e != nil {
		return SnapshotView{}, e
	}
	if len(channels) > 0 {
		if d["notifications"], e = json.Marshal(map[string]any{"channels": channels}); e != nil {
			return SnapshotView{}, e
		}
	}
	if len(addons) > 0 {
		if d["addons"], e = json.Marshal(addons); e != nil {
			return SnapshotView{}, e
		}
	}
	if len(cas)+len(certificates)+len(tlsCryptKeys) > 0 {
		section := map[string]any{}
		for name, items := range map[string][]json.RawMessage{"cas": cas, "certificates": certificates, "tlsCryptKeys": tlsCryptKeys} {
			if len(items) > 0 {
				section[name] = items
			}
		}
		if d["pki"], e = json.Marshal(section); e != nil {
			return SnapshotView{}, e
		}
	}
	if len(acmeAccounts)+len(acmeOrders) > 0 {
		section := map[string]any{}
		for name, items := range map[string][]json.RawMessage{"accounts": acmeAccounts, "orders": acmeOrders} {
			if len(items) > 0 {
				section[name] = items
			}
		}
		if d["acme"], e = json.Marshal(section); e != nil {
			return SnapshotView{}, e
		}
	}
	if vpn := map[string]any{}; len(wireguard)+len(ipsec)+len(openvpn) > 0 {
		if len(wireguard) > 0 {
			vpn["wireguard"] = wireguard
		}
		if len(ipsec) > 0 {
			vpn["ipsec"] = ipsec
		}
		if len(openvpn) > 0 {
			vpn["openvpn"] = openvpn
		}
		if d["vpn"], e = json.Marshal(vpn); e != nil {
			return SnapshotView{}, e
		}
	}
	if len(ddnsEntries) > 0 {
		if d["ddns"], e = json.Marshal(ddnsEntries); e != nil {
			return SnapshotView{}, e
		}
	}
	if p := &s.Config.PfBlockerNG; len(p.Credentials) > 0 || p.IPSettings != nil || p.DNSSettings != nil {
		section := map[string]any{}
		if len(p.IPFeeds) > 0 {
			section["ipFeeds"] = p.IPFeeds
		}
		if len(p.IPLists) > 0 {
			section["ipLists"] = p.IPLists
		}
		if len(p.DNSFeeds) > 0 {
			section["dnsFeeds"] = p.DNSFeeds
		}
		if len(p.DNSLists) > 0 {
			section["dnsLists"] = p.DNSLists
		}
		if len(p.Users) > 0 {
			section["users"] = p.Users
		}
		if len(p.UserGroups) > 0 {
			section["userGroups"] = p.UserGroups
		}
		if len(p.Policies) > 0 {
			section["policies"] = p.Policies
		}
		if len(p.Scripts) > 0 {
			section["scripts"] = p.Scripts
		}
		if len(p.Hooks) > 0 {
			section["hooks"] = p.Hooks
		}
		if len(p.Credentials) > 0 {
			if section["credentials"], e = viewSlice(p.Credentials, CollectionPfBlockerNGCredentials, func(c *pfbCredentials) string { return c.ID }, s); e != nil {
				return SnapshotView{}, e
			}
		}
		if p.IPSettings != nil {
			v, e := viewObject(p.IPSettings, s.Versions[listKey(CollectionPfBlockerNGIPSettings)].Version, s.Secrets)
			if e != nil {
				return SnapshotView{}, e
			}
			section["ipSettings"] = v.Value
		}
		if p.DNSSettings != nil {
			v, e := viewObject(p.DNSSettings, s.Versions[listKey(CollectionPfBlockerNGDNSSettings)].Version, s.Secrets)
			if e != nil {
				return SnapshotView{}, e
			}
			section["dnsSettings"] = v.Value
		}
		if d["pfblockerng"], e = json.Marshal(section); e != nil {
			return SnapshotView{}, e
		}
	}
	if devices := s.Config.Netplane.Devices; len(devices) > 0 {
		views, e := viewSlice(devices, CollectionNetplaneDevices, func(n *netplaneDevice) string { return n.ID }, s)
		if e != nil {
			return SnapshotView{}, e
		}
		if d["netplane"], e = json.Marshal(map[string]any{"devices": views}); e != nil {
			return SnapshotView{}, e
		}
	}
	if s.Config.Metrics != nil {
		v, e := viewObject(s.Config.Metrics, s.Versions[listKey(CollectionMetrics)].Version, s.Secrets)
		if e != nil {
			return SnapshotView{}, e
		}
		d["metrics"] = v.Value
	}
	if s.Config.OIDC != nil {
		v, e := viewObject(s.Config.OIDC, s.Versions[listKey(CollectionOIDC)].Version, s.Secrets)
		if e != nil {
			return SnapshotView{}, e
		}
		d["oidc"] = v.Value
	}
	roles := append(authz.BuiltIns(), s.Config.Roles...)
	if d["roles"], e = json.Marshal(roles); e != nil {
		return SnapshotView{}, e
	}
	raw, e := json.Marshal(d)
	if e != nil {
		return SnapshotView{}, e
	}
	unused := []string{}
	for name := range s.Secrets.Scopes["core"] {
		if !used[name] {
			unused = append(unused, name)
		}
	}
	slices.Sort(unused)
	return SnapshotView{State: "saved", SavedVersion: s.Version, Value: raw, UnusedSecrets: unused}, nil
}
func resultView(p preparedChange) (SaveResult, error) {
	result := SaveResult{State: "saved", SavedVersion: p.State.Version, Items: []ChangedView{}, Created: p.Created}
	if len(p.Results) == 0 {
		return result, nil
	}
	index := objects(&p.State.Config)
	for _, key := range p.Results {
		meta := versionOf(&p.State, key)
		item := ChangedView{Collection: key.Collection, ID: key.ID, Deleted: meta.Deleted}
		if key == listKey(key.Collection) && slices.Contains(orderedCollections, key.Collection) {
			// A list's order has a version but no value of its own.
			item.Version = meta.Version
		} else if !meta.Deleted {
			v, e := viewObject(index[key], meta.Version, p.State.Secrets)
			if e != nil {
				return result, e
			}
			item.Value = v.Value
			item.Version = v.Version
		}
		result.Items = append(result.Items, item)
	}
	return result, nil
}

// acmeView is an ACME object or WireGuard interface with each secret reference shown as its view.
func acmeView(v any, secrets secretDocument) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for _, s := range acmeSecrets(v) {
		if s.ref == nil {
			continue
		}
		view, err := viewSecret(s.ref, secrets)
		if err != nil {
			return nil, err
		}
		tokens := strings.Split(strings.TrimPrefix(s.path, "/"), "/")
		var node any = m
		for _, t := range tokens[:len(tokens)-1] {
			switch x := node.(type) {
			case map[string]any:
				node = x[t]
			case []any: // a WireGuard peer, by index
				if n, err := strconv.Atoi(t); err == nil && n < len(x) {
					node = x[n]
				} else {
					node = nil
				}
			}
		}
		if parent, ok := node.(map[string]any); ok {
			parent[tokens[len(tokens)-1]] = view
		}
	}
	return m, nil
}
