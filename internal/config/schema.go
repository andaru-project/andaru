package config

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// Message keys of the schema check.
const (
	schemaIntegerFieldsInvalid msg.Key = "config.schema.integerFieldsInvalid"
	schemaValueInvalid         msg.Key = "config.schema.valueInvalid"
	schemaFieldsRequired       msg.Key = "config.schema.fieldsRequired"
)

//go:embed schema.json
var SchemaBundle []byte

//go:embed secret-schema.json
var secretSchema []byte

type schemaSet struct {
	declaration, legacy, changes, secret, backupSecret *jsonschema.Schema
	objects                                            map[Collection]*jsonschema.Schema
}

var schemas = sync.OnceValues(func() (*schemaSet, error) {
	c, e := newSchemaCompiler(map[string][]byte{schemaURI: SchemaBundle, legacySchemaURI: legacySchema, "https://andaru.invalid/private/config-secrets-v1": secretSchema, "https://andaru.invalid/private/backup-config-secrets-v1": backupSecretSchema})
	if e != nil {
		return nil, e
	}
	var s schemaSet
	if s.declaration, e = c.Compile(schemaURI + "#/$defs/declaration"); e != nil {
		return nil, e
	}
	if s.legacy, e = c.Compile(legacySchemaURI + "#/$defs/declaration"); e != nil {
		return nil, e
	}
	if s.changes, e = c.Compile(schemaURI + "#/$defs/changes"); e != nil {
		return nil, e
	}
	if s.secret, e = c.Compile("https://andaru.invalid/private/config-secrets-v1"); e != nil {
		return nil, e
	}
	if s.backupSecret, e = c.Compile("https://andaru.invalid/private/backup-config-secrets-v1"); e != nil {
		return nil, e
	}
	s.objects = make(map[Collection]*jsonschema.Schema)
	for collection, definition := range map[Collection]string{
		CollectionLinks:                  "linkWrite",
		CollectionSegments:               "segmentWrite",
		CollectionZones:                  "zoneWrite",
		CollectionRoles:                  "roleWrite",
		CollectionAddressAliases:         "addressWrite",
		CollectionPortAliases:            "portAliasWrite",
		CollectionRules:                  "ruleWrite",
		CollectionManagement:             "managementFields",
		CollectionOutboundNAT:            "outboundFields",
		CollectionDHCP:                   "dhcpWrite",
		CollectionDHCP6:                  "dhcp6Write",
		CollectionVirtualAddresses:       "virtualAddressWrite",
		CollectionChannels:               "channelWrite",
		CollectionAddons:                 "addonWrite",
		CollectionDNS:                    "dnsService",
		CollectionPortForwards:           "portForwardWrite",
		CollectionOneToOneNAT:            "oneToOneWrite",
		CollectionCAs:                    "pkiCAWrite",
		CollectionCertificates:           "pkiCertificateWrite",
		CollectionTLSCryptKeys:           "tlsCryptKeyWrite",
		CollectionACMEAccounts:           "acmeAccountWrite",
		CollectionACMEOrders:             "acmeOrderWrite",
		CollectionRoutes:                 "routeWrite",
		CollectionSchedules:              "scheduleWrite",
		CollectionWireGuard:              "wireguardWrite",
		CollectionIPsec:                  "ipsecWrite",
		CollectionUPnP:                   "upnpService",
		CollectionMetrics:                "metricsWrite",
		CollectionLogs:                   "logSettings",
		CollectionSystem:                 "systemSettings",
		CollectionOIDC:                   "oidcWrite",
		CollectionClock:                  "clockSettings",
		CollectionOpenVPN:                "openvpnWrite",
		CollectionDDNS:                   "ddnsWrite",
		CollectionPfBlockerNGIPFeeds:     "pfbFeedWrite",
		CollectionPfBlockerNGIPLists:     "pfbListWrite",
		CollectionPfBlockerNGDNSFeeds:    "pfbDNSFeedWrite",
		CollectionPfBlockerNGDNSLists:    "pfbDNSListWrite",
		CollectionPfBlockerNGUsers:       "pfbUserWrite",
		CollectionPfBlockerNGUserGroups:  "pfbUserGroupWrite",
		CollectionPfBlockerNGPolicies:    "pfbPolicyWrite",
		CollectionPfBlockerNGScripts:     "pfbScriptWrite",
		CollectionPfBlockerNGHooks:       "pfbHookWrite",
		CollectionPfBlockerNGCredentials: "pfbCredentialsWrite",
		CollectionPfBlockerNGIPSettings:  "pfbIPSettingsWrite",
		CollectionPfBlockerNGDNSSettings: "pfbDNSSettingsWrite",
		CollectionNetplaneDevices:        "netplaneDeviceWrite",
	} {
		object, err := c.Compile(schemaURI + "#/$defs/" + definition)
		if err != nil {
			return nil, err
		}
		s.objects[collection] = object
	}
	return &s, nil
})

// newSchemaCompiler is the only schema compiler setup; the empty URL loader refuses every external reference.
func newSchemaCompiler(resources map[string][]byte) (*jsonschema.Compiler, error) {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	c.UseLoader(jsonschema.SchemeURLLoader{})
	for uri, raw := range resources {
		v, e := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if e != nil {
			return nil, e
		}
		if e = c.AddResource(uri, v); e != nil {
			return nil, e
		}
	}
	return c, nil
}
func schemaErrors(err error) error {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return errors.New("embedded schema unavailable")
	}
	var leaves []*jsonschema.ValidationError
	// Leaves under a oneOf or anyOf: each names what its own alternative lacks, which the others may forbid.
	alternative := map[*jsonschema.ValidationError]bool{}
	var walk func(*jsonschema.ValidationError, bool)
	walk = func(v *jsonschema.ValidationError, under bool) {
		switch v.ErrorKind.(type) {
		case *kind.OneOf, *kind.AnyOf:
			under = true
		}
		if len(v.Causes) == 0 {
			leaves = append(leaves, v)
			alternative[v] = under
		}
		for _, c := range v.Causes {
			walk(c, under)
		}
	}
	walk(ve, false)
	// A field unevaluatedProperties refuses (a false schema) is often refused only because the branch that declares
	// it failed: reported beside that failure, it names fields that are fine. Alone, it is an unknown field.
	known := slices.ContainsFunc(leaves, func(v *jsonschema.ValidationError) bool {
		_, unknown := v.ErrorKind.(*kind.FalseSchema)
		return !unknown
	})
	var details validationError
	add := func(tokens []string, m *msg.Error) {
		p := safePointer(tokens)
		if len(details) < 100 && !slices.ContainsFunc(details, func(d FieldError) bool { return d.Path == p }) {
			details = append(details, fieldError(p, m))
		}
	}
	for _, v := range leaves {
		switch k := v.ErrorKind.(type) {
		case *kind.FalseSchema:
			if !known {
				add(v.InstanceLocation, msg.New(schemaValueInvalid))
			}
		case *kind.Required:
			if alternative[v] {
				add(v.InstanceLocation, msg.New(schemaValueInvalid))
				continue
			}
			// At the object's path, where callers look for it; the names say what to add. Branches of one object each
			// report their own: they join in one message.
			p := safePointer(v.InstanceLocation)
			if i := slices.IndexFunc(details, func(d FieldError) bool { return d.Path == p && d.Key == string(schemaFieldsRequired) }); i >= 0 {
				details[i] = fieldError(p, msg.New(schemaFieldsRequired).With(map[string]any{"fields": details[i].Params["fields"].(string) + ", " + strings.Join(k.Missing, ", ")}))
				continue
			}
			add(v.InstanceLocation, msg.New(schemaFieldsRequired).With(map[string]any{"fields": strings.Join(k.Missing, ", ")}))
		default:
			add(v.InstanceLocation, msg.New(schemaValueInvalid))
		}
	}
	return details
}
func safePointer(tokens []string) string {
	const fields = " encrypted dot doh doq dohPort dnr dnrDohPort resolverVip virtualAddressId vipOnly pfblockerng ipFeeds ipLists dnsFeeds dnsLists credentials ipSettings dnsSettings response wildcard wildcardExclusions tldAllow tlds top1m top1mSource top1mCount top1mTlds cloudflareToken idn idnMalicious idnSuspicious cnameValidation safeSearch youtube blockDoh dohServers parsing shortRegex sharedSuffixes allowSharedSuffixes feedsAtPublicSuffixes feedsAtSharedSuffixes categories contents inbound update every at weekday hour minute downloadFrom mirrors script scripts hooks timeout content entries ref enabled catalogFeed text state skipCertificateCheck allowOldTls format credential userField passwordField place combined scheduledUpdates updateAt maxFailures checkText blockPrivateHosts allowedHosts proxy countrySource asnSource ipinfoToken ip2locationToken reservedFilter cidrLimitV4 cidrLimitV6 cidrLimit reputation max maxLimit dMax dMaxLimit pMax pMaxLimit excludedCountries maxmind account licenseKey killStates aliases rules not schemaVersion links segments zones roles capabilities builtIn objects policy nat management dhcp dns ranges leaseTime dnsServers domainName domainSearch ntpServers nextServer bootFileName options code type data alwaysSend staticLeases mac hostname upstreams tlsName relay localDomain registerLeases outbound segment allowedSources input forward action to services log protocol ports types address prefix first last before order id name description kind mtu enabled permanentMac parent vlanId members mode stp stpPriority forwardDelay helloTime maxAge multicastSnooping lacpRate miiMonitorMs transmitHashPolicy lldp emitLldp offloads receiveChecksum transmitChecksum tcpSegmentation tcp6Segmentation genericSegmentation genericReceive genericReceiveHardware largeReceive vlanReceiveAcceleration vlanTransmitAcceleration vlanReceiveFilter ntupleFilter username password secret set expectedVersion isSet updatedAt version addressing ipv4 ipv6 addresses gateway requestPrefixLength from subnetId ra managed otherInfo priority routerLifetime validLifetime preferredLifetime pref64 portForwards oneToOne dhcp6 duid prefixDelegation delegatedLength excludedPrefix prefixId length virtualAddresses family ingressZones fromNegated toNegated destinationNegated ports noRedirect target targetPort filterRule reflection self external internal destination noBinat prefixOnly withoutRA sendRelease duid dns servers searchDomains op collection localId operations state savedVersion value items unusedSecrets notifications channels language filter minSeverity sources webhook url authorization ntfy server topic token pushover user telegram chatId email host port security names refreshSeconds addons settings confirmedGrants interfaces zone busGrants publish subscribe lastPort listen pki cas certificates tlsCryptKeys caId subject sans serial fingerprintSha256 notBefore notAfter certPem chainPem keyRef keyAlgorithm certificate acme accounts orders directoryUrl eabKeyId eabHmacRef accountKeyRef accountId certificateId domains renewBeforeDays challenge http01 listenSegments dns01 propagationTimeoutSeconds cloudflare hetzner digitalocean porkbun acmeDns apiTokenRef apiKeyRef secretKeyRef serverUrl passwordRef subdomain fullDomain authorizationRef allowPrivateIp routes metric vpn wireguard ifname listenPort allowListenPort allowListenSegments privateKeyRef publicKey peers presharedKeyRef allowedIps endpoint persistentKeepalive routeAllowedIps ipsec xfrmIfId tunnelAddresses localSegment localAddress remoteAddress ikeVersion proposals espProposals auth localType remoteType localId remoteId pskRef localCertId eapUsers localSubnets remoteSubnets virtualPool dpdDelaySeconds startAction natTraversal upnp externalSegment listenSegments natpmp secureMode externalAddress externalStun downloadKbps uploadKbps acl openvpn role protocol dco certId tlsCryptKeyId dataCiphers tunnelNetwork4 tunnelNetwork6 pushRoutes pushDns redirectGateway clientOverrides commonName staticIp4 remoteHost serverName uplinkNat pullRoutes ddns provider hostname publish source service interfaceId ula forceAfter method headers body requests success contains regex allowPrivateAddress allowInsecureHttp keyName algorithm ttl proxied apiToken apiKey secretKey tsigKey secrets metrics nodeExporter logs retentionDays firewall maxSizeMB defaultPolicy forwarding transport recoverySegments system history keepSavedVersions ssh passwords oidc issuer clientId clientSecret scopes groupsClaim group caCertificate netplane devices driver pollInterval schedules weekdays start end clock timeZone schedule cutConnections crowdsec key appsec captcha siteKey failureAction haproxy users userGroups policies identifiers networks bypass noAaaa policyOnly "
	var b strings.Builder
	for _, t := range tokens {
		if _, e := strconv.ParseUint(t, 10, 32); e != nil && t != "unresolved" && !strings.Contains(fields, " "+t+" ") {
			break
		}
		if b.Len()+len(t) > 512 {
			break
		}
		b.WriteByte('/')
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(t, "~", "~0"), "/", "~1"))
	}
	return b.String()
}
func decodeDeclaration(raw []byte) (declaration, error) {
	var d declaration
	instance, e := decodeStrictLimit(raw, documentLimit)
	if e != nil {
		return d, e
	}
	s, e := schemas()
	if e != nil {
		return d, e
	}
	if e = s.declaration.Validate(instance); e != nil {
		return d, schemaErrors(e)
	}
	if e = json.Unmarshal(raw, &d); e != nil {
		return d, validationError{fieldError("", msg.New(schemaIntegerFieldsInvalid))}
	}
	if details := slices.Concat(validateRoles(&d), validateTopology(&d), validatePolicy(&d, 100), validateNAT(&d), validateServices(&d), validateAddons(&d), validatePKI(&d), validateACME(&d), validateRoutes(&d), validateSchedules(&d), validateWireGuard(&d), validateIPsec(&d), validateUPnP(&d), validateMetrics(&d), validateSSH(&d), validateLogs(&d), validateOpenVPN(&d), validateDDNS(&d), validateOIDC(&d), validateNetplane(&d)); len(details) > 0 {
		return declaration{}, validationError(details)
	}
	normalizeDeclaration(&d)
	return d, nil
}
