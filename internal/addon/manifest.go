// Package addon defines Andaru's declarative add-on manifest contract, strict validation,
// signed remote catalog and pinned manifest loading, and manifest-driven settings validation.
package addon

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the add-on manifest.
const (
	manifestApplicationNameRequired             msg.Key = "addon.manifest.applicationNameRequired"
	manifestApplicationVersionRequired          msg.Key = "addon.manifest.applicationVersionRequired"
	manifestBindingArgumentDuplicate            msg.Key = "addon.manifest.bindingArgumentDuplicate"
	manifestBindingArgumentEncodingRequired     msg.Key = "addon.manifest.bindingArgumentEncodingRequired"
	manifestBindingArgumentFields               msg.Key = "addon.manifest.bindingArgumentFields"
	manifestBindingArgumentNameInvalid          msg.Key = "addon.manifest.bindingArgumentNameInvalid"
	manifestBindingCertificateCollides          msg.Key = "addon.manifest.bindingCertificateCollides"
	manifestBindingCertificateDuplicate         msg.Key = "addon.manifest.bindingCertificateDuplicate"
	manifestBindingCertificateEnvFormat         msg.Key = "addon.manifest.bindingCertificateEnvFormat"
	manifestBindingCertificateFields            msg.Key = "addon.manifest.bindingCertificateFields"
	manifestBindingCertificateFormatInvalid     msg.Key = "addon.manifest.bindingCertificateFormatInvalid"
	manifestBindingCertificateNameInvalid       msg.Key = "addon.manifest.bindingCertificateNameInvalid"
	manifestBindingCertificateType              msg.Key = "addon.manifest.bindingCertificateType"
	manifestBindingEncodingSingleValue          msg.Key = "addon.manifest.bindingEncodingSingleValue"
	manifestBindingEnvironmentEncodingRequired  msg.Key = "addon.manifest.bindingEnvironmentEncodingRequired"
	manifestBindingEnvironmentFields            msg.Key = "addon.manifest.bindingEnvironmentFields"
	manifestBindingFileDuplicate                msg.Key = "addon.manifest.bindingFileDuplicate"
	manifestBindingFileFields                   msg.Key = "addon.manifest.bindingFileFields"
	manifestBindingFileFormatInvalid            msg.Key = "addon.manifest.bindingFileFormatInvalid"
	manifestBindingFileNameInvalid              msg.Key = "addon.manifest.bindingFileNameInvalid"
	manifestBindingFileNameReserved             msg.Key = "addon.manifest.bindingFileNameReserved"
	manifestBindingFileType                     msg.Key = "addon.manifest.bindingFileType"
	manifestBindingFlagNotBoolean               msg.Key = "addon.manifest.bindingFlagNotBoolean"
	manifestBindingJSONFileFields               msg.Key = "addon.manifest.bindingJSONFileFields"
	manifestBindingJSONFileFormat               msg.Key = "addon.manifest.bindingJSONFileFormat"
	manifestBindingObjectListNotFile            msg.Key = "addon.manifest.bindingObjectListNotFile"
	manifestBindingPrefixInvalid                msg.Key = "addon.manifest.bindingPrefixInvalid"
	manifestBindingPrefixWithoutEnv             msg.Key = "addon.manifest.bindingPrefixWithoutEnv"
	manifestBindingSecretArgument               msg.Key = "addon.manifest.bindingSecretArgument"
	manifestBindingSecretEnvironment            msg.Key = "addon.manifest.bindingSecretEnvironment"
	manifestBindingSecretFileCollides           msg.Key = "addon.manifest.bindingSecretFileCollides"
	manifestBindingSecretFileDuplicate          msg.Key = "addon.manifest.bindingSecretFileDuplicate"
	manifestBindingSecretFileNameInvalid        msg.Key = "addon.manifest.bindingSecretFileNameInvalid"
	manifestBindingSeparatorControl             msg.Key = "addon.manifest.bindingSeparatorControl"
	manifestBindingSeparatorEmpty               msg.Key = "addon.manifest.bindingSeparatorEmpty"
	manifestBindingSeparatorInOption            msg.Key = "addon.manifest.bindingSeparatorInOption"
	manifestBindingSeparatorNewline             msg.Key = "addon.manifest.bindingSeparatorNewline"
	manifestBindingSeparatorNotJoin             msg.Key = "addon.manifest.bindingSeparatorNotJoin"
	manifestBindingTypeInvalid                  msg.Key = "addon.manifest.bindingTypeInvalid"
	manifestBusTitleRequired                    msg.Key = "addon.manifest.busTitleRequired"
	manifestBusTopicDuplicate                   msg.Key = "addon.manifest.busTopicDuplicate"
	manifestBusTopicForbidden                   msg.Key = "addon.manifest.busTopicForbidden"
	manifestBusTopicInvalid                     msg.Key = "addon.manifest.busTopicInvalid"
	manifestBusTopicWildcardFirst               msg.Key = "addon.manifest.busTopicWildcardFirst"
	manifestConditionEmpty                      msg.Key = "addon.manifest.conditionEmpty"
	manifestConditionPropertyConditional        msg.Key = "addon.manifest.conditionPropertyConditional"
	manifestConditionPropertyInvalid            msg.Key = "addon.manifest.conditionPropertyInvalid"
	manifestConditionValueDuplicate             msg.Key = "addon.manifest.conditionValueDuplicate"
	manifestConditionValueUnknown               msg.Key = "addon.manifest.conditionValueUnknown"
	manifestConditionValuesEmpty                msg.Key = "addon.manifest.conditionValuesEmpty"
	manifestDescriptionRequired                 msg.Key = "addon.manifest.descriptionRequired"
	manifestEndpointExposureInvalid             msg.Key = "addon.manifest.endpointExposureInvalid"
	manifestEndpointNameDuplicate               msg.Key = "addon.manifest.endpointNameDuplicate"
	manifestEndpointNameInvalid                 msg.Key = "addon.manifest.endpointNameInvalid"
	manifestEndpointPortPrivileged              msg.Key = "addon.manifest.endpointPortPrivileged"
	manifestEndpointProtocolUnsupported         msg.Key = "addon.manifest.endpointProtocolUnsupported"
	manifestEndpointUndeclared                  msg.Key = "addon.manifest.endpointUndeclared"
	manifestEnvNameDuplicate                    msg.Key = "addon.manifest.envNameDuplicate"
	manifestEnvNameInvalid                      msg.Key = "addon.manifest.envNameInvalid"
	manifestEnvNameReserved                     msg.Key = "addon.manifest.envNameReserved"
	manifestHealthCheckKind                     msg.Key = "addon.manifest.healthCheckKind"
	manifestHealthCmdArgumentInvalid            msg.Key = "addon.manifest.healthCmdArgumentInvalid"
	manifestHealthCmdNeedsSystemAccess          msg.Key = "addon.manifest.healthCmdNeedsSystemAccess"
	manifestHealthEndpointNotHTTP               msg.Key = "addon.manifest.healthEndpointNotHTTP"
	manifestHealthEndpointNotInternal           msg.Key = "addon.manifest.healthEndpointNotInternal"
	manifestHealthExpectedStatusInvalid         msg.Key = "addon.manifest.healthExpectedStatusInvalid"
	manifestHealthExpectedStatusNotHTTP         msg.Key = "addon.manifest.healthExpectedStatusNotHTTP"
	manifestHealthIntervalNegative              msg.Key = "addon.manifest.healthIntervalNegative"
	manifestHealthPathInvalid                   msg.Key = "addon.manifest.healthPathInvalid"
	manifestHealthStartPeriodOutOfRange         msg.Key = "addon.manifest.healthStartPeriodOutOfRange"
	manifestHealthTimeoutAboveInterval          msg.Key = "addon.manifest.healthTimeoutAboveInterval"
	manifestHealthTimeoutOutOfRange             msg.Key = "addon.manifest.healthTimeoutOutOfRange"
	manifestIdInvalid                           msg.Key = "addon.manifest.idInvalid"
	manifestInterfaceNameDuplicate              msg.Key = "addon.manifest.interfaceNameDuplicate"
	manifestInterfaceNameInvalid                msg.Key = "addon.manifest.interfaceNameInvalid"
	manifestInterfaceTitleRequired              msg.Key = "addon.manifest.interfaceTitleRequired"
	manifestJSONInvalid                         msg.Key = "addon.manifest.jsonInvalid"
	manifestLogFormatInvalid                    msg.Key = "addon.manifest.logFormatInvalid"
	manifestLogNameDuplicate                    msg.Key = "addon.manifest.logNameDuplicate"
	manifestLogNameInvalid                      msg.Key = "addon.manifest.logNameInvalid"
	manifestLogPathInvalid                      msg.Key = "addon.manifest.logPathInvalid"
	manifestLogRuntimeSourceHasPath             msg.Key = "addon.manifest.logRuntimeSourceHasPath"
	manifestLogSourceTypeInvalid                msg.Key = "addon.manifest.logSourceTypeInvalid"
	manifestLogTitleRequired                    msg.Key = "addon.manifest.logTitleRequired"
	manifestManifestVersionNotInteger           msg.Key = "addon.manifest.manifestVersionNotInteger"
	manifestManifestVersionRequired             msg.Key = "addon.manifest.manifestVersionRequired"
	manifestMetricEndpointNotHTTP               msg.Key = "addon.manifest.metricEndpointNotHTTP"
	manifestMetricEndpointNotInternal           msg.Key = "addon.manifest.metricEndpointNotInternal"
	manifestMetricFormatInvalid                 msg.Key = "addon.manifest.metricFormatInvalid"
	manifestMetricNameDuplicate                 msg.Key = "addon.manifest.metricNameDuplicate"
	manifestMetricNameInvalid                   msg.Key = "addon.manifest.metricNameInvalid"
	manifestMetricPathInvalid                   msg.Key = "addon.manifest.metricPathInvalid"
	manifestMetricTitleRequired                 msg.Key = "addon.manifest.metricTitleRequired"
	manifestNameRequired                        msg.Key = "addon.manifest.nameRequired"
	manifestNotObject                           msg.Key = "addon.manifest.notObject"
	manifestPageNameDuplicate                   msg.Key = "addon.manifest.pageNameDuplicate"
	manifestPageNameInvalid                     msg.Key = "addon.manifest.pageNameInvalid"
	manifestPagePropertiesEmpty                 msg.Key = "addon.manifest.pagePropertiesEmpty"
	manifestPagePropertyDuplicate               msg.Key = "addon.manifest.pagePropertyDuplicate"
	manifestPagePropertyUndeclared              msg.Key = "addon.manifest.pagePropertyUndeclared"
	manifestPageTitleRequired                   msg.Key = "addon.manifest.pageTitleRequired"
	manifestPermissionNameDuplicate             msg.Key = "addon.manifest.permissionNameDuplicate"
	manifestPermissionNameInvalid               msg.Key = "addon.manifest.permissionNameInvalid"
	manifestPermissionTitleRequired             msg.Key = "addon.manifest.permissionTitleRequired"
	manifestPermissionUndeclared                msg.Key = "addon.manifest.permissionUndeclared"
	manifestPortLastPortInvalid                 msg.Key = "addon.manifest.portLastPortInvalid"
	manifestPortNameDuplicate                   msg.Key = "addon.manifest.portNameDuplicate"
	manifestPortNameInRange                     msg.Key = "addon.manifest.portNameInRange"
	manifestPortNameInvalid                     msg.Key = "addon.manifest.portNameInvalid"
	manifestPortOutOfRange                      msg.Key = "addon.manifest.portOutOfRange"
	manifestPortProtocolInvalid                 msg.Key = "addon.manifest.portProtocolInvalid"
	manifestPortSettingInvalid                  msg.Key = "addon.manifest.portSettingInvalid"
	manifestPortSettingNotInteger               msg.Key = "addon.manifest.portSettingNotInteger"
	manifestPortSettingPrivileged               msg.Key = "addon.manifest.portSettingPrivileged"
	manifestPortSettingUnbounded                msg.Key = "addon.manifest.portSettingUnbounded"
	manifestPortSettingUndeclared               msg.Key = "addon.manifest.portSettingUndeclared"
	manifestPortsEmpty                          msg.Key = "addon.manifest.portsEmpty"
	manifestPortsNeedRootless                   msg.Key = "addon.manifest.portsNeedRootless"
	manifestPropertyBooleanBounds               msg.Key = "addon.manifest.propertyBooleanBounds"
	manifestPropertyCertificateBindingRequired  msg.Key = "addon.manifest.propertyCertificateBindingRequired"
	manifestPropertyCertificateDefault          msg.Key = "addon.manifest.propertyCertificateDefault"
	manifestPropertyEnumOptionsEmpty            msg.Key = "addon.manifest.propertyEnumOptionsEmpty"
	manifestPropertyEnumTitleRequired           msg.Key = "addon.manifest.propertyEnumTitleRequired"
	manifestPropertyEnumValueDuplicate          msg.Key = "addon.manifest.propertyEnumValueDuplicate"
	manifestPropertyEnumValueInvalid            msg.Key = "addon.manifest.propertyEnumValueInvalid"
	manifestPropertyFormatUnsupported           msg.Key = "addon.manifest.propertyFormatUnsupported"
	manifestPropertyItemBinding                 msg.Key = "addon.manifest.propertyItemBinding"
	manifestPropertyItemFormatUnsupported       msg.Key = "addon.manifest.propertyItemFormatUnsupported"
	manifestPropertyItemsNotObjectList          msg.Key = "addon.manifest.propertyItemsNotObjectList"
	manifestPropertyListNotReference            msg.Key = "addon.manifest.propertyListNotReference"
	manifestPropertyMaxItemsBelowOne            msg.Key = "addon.manifest.propertyMaxItemsBelowOne"
	manifestPropertyMaxLengthNegative           msg.Key = "addon.manifest.propertyMaxLengthNegative"
	manifestPropertyMinItemsAboveMax            msg.Key = "addon.manifest.propertyMinItemsAboveMax"
	manifestPropertyMinItemsNegative            msg.Key = "addon.manifest.propertyMinItemsNegative"
	manifestPropertyMinLengthAboveMax           msg.Key = "addon.manifest.propertyMinLengthAboveMax"
	manifestPropertyMinLengthNegative           msg.Key = "addon.manifest.propertyMinLengthNegative"
	manifestPropertyMinimumAboveMaximum         msg.Key = "addon.manifest.propertyMinimumAboveMaximum"
	manifestPropertyNameDuplicate               msg.Key = "addon.manifest.propertyNameDuplicate"
	manifestPropertyNameInvalid                 msg.Key = "addon.manifest.propertyNameInvalid"
	manifestPropertyObjectListColumnsInvalid    msg.Key = "addon.manifest.propertyObjectListColumnsInvalid"
	manifestPropertyObjectListDefault           msg.Key = "addon.manifest.propertyObjectListDefault"
	manifestPropertyObjectListDepth             msg.Key = "addon.manifest.propertyObjectListDepth"
	manifestPropertyObjectListItemsEmpty        msg.Key = "addon.manifest.propertyObjectListItemsEmpty"
	manifestPropertyObjectListKeyInvalid        msg.Key = "addon.manifest.propertyObjectListKeyInvalid"
	manifestPropertyPatternInvalid              msg.Key = "addon.manifest.propertyPatternInvalid"
	manifestPropertyReferenceDefault            msg.Key = "addon.manifest.propertyReferenceDefault"
	manifestPropertySecretDefault               msg.Key = "addon.manifest.propertySecretDefault"
	manifestPropertySecretInObjectList          msg.Key = "addon.manifest.propertySecretInObjectList"
	manifestPropertyTextBinding                 msg.Key = "addon.manifest.propertyTextBinding"
	manifestPropertyTextFormat                  msg.Key = "addon.manifest.propertyTextFormat"
	manifestPropertyTitleRequired               msg.Key = "addon.manifest.propertyTitleRequired"
	manifestPropertyTypeNumber                  msg.Key = "addon.manifest.propertyTypeNumber"
	manifestPropertyTypeReserved                msg.Key = "addon.manifest.propertyTypeReserved"
	manifestPropertyTypeUnsupported             msg.Key = "addon.manifest.propertyTypeUnsupported"
	manifestPropertyWhereNotReference           msg.Key = "addon.manifest.propertyWhereNotReference"
	manifestPropertyZoneDefault                 msg.Key = "addon.manifest.propertyZoneDefault"
	manifestReferenceListInvalid                msg.Key = "addon.manifest.referenceListInvalid"
	manifestReferenceWhereInvalid               msg.Key = "addon.manifest.referenceWhereInvalid"
	manifestRequirementDuplicate                msg.Key = "addon.manifest.requirementDuplicate"
	manifestRequirementIncomplete               msg.Key = "addon.manifest.requirementIncomplete"
	manifestRequiresEmpty                       msg.Key = "addon.manifest.requiresEmpty"
	manifestRequiresRequired                    msg.Key = "addon.manifest.requiresRequired"
	manifestRuntimeArgumentInvalid              msg.Key = "addon.manifest.runtimeArgumentInvalid"
	manifestRuntimeCapabilitiesNeedSystemAccess msg.Key = "addon.manifest.runtimeCapabilitiesNeedSystemAccess"
	manifestRuntimeCapabilityDuplicate          msg.Key = "addon.manifest.runtimeCapabilityDuplicate"
	manifestRuntimeCapabilityNotAllowed         msg.Key = "addon.manifest.runtimeCapabilityNotAllowed"
	manifestRuntimeCommandInvalid               msg.Key = "addon.manifest.runtimeCommandInvalid"
	manifestRuntimeDeviceDuplicate              msg.Key = "addon.manifest.runtimeDeviceDuplicate"
	manifestRuntimeDeviceNotAllowed             msg.Key = "addon.manifest.runtimeDeviceNotAllowed"
	manifestRuntimeDevicesNeedSystemAccess      msg.Key = "addon.manifest.runtimeDevicesNeedSystemAccess"
	manifestRuntimeDevicesUnprivileged          msg.Key = "addon.manifest.runtimeDevicesUnprivileged"
	manifestRuntimeEnvValueInvalid              msg.Key = "addon.manifest.runtimeEnvValueInvalid"
	manifestRuntimeHostAccessDuplicate          msg.Key = "addon.manifest.runtimeHostAccessDuplicate"
	manifestRuntimeImageInvalid                 msg.Key = "addon.manifest.runtimeImageInvalid"
	manifestRuntimeImageTagInvalid              msg.Key = "addon.manifest.runtimeImageTagInvalid"
	manifestRuntimeNetworkUnsupported           msg.Key = "addon.manifest.runtimeNetworkUnsupported"
	manifestRuntimeProfileInvalid               msg.Key = "addon.manifest.runtimeProfileInvalid"
	manifestRuntimeProfileNeedsSystemAccess     msg.Key = "addon.manifest.runtimeProfileNeedsSystemAccess"
	manifestRuntimeReloadNeedsRootless          msg.Key = "addon.manifest.runtimeReloadNeedsRootless"
	manifestRuntimeSettingsActivationInvalid    msg.Key = "addon.manifest.runtimeSettingsActivationInvalid"
	manifestRuntimeStopTimeoutOutOfRange        msg.Key = "addon.manifest.runtimeStopTimeoutOutOfRange"
	manifestScriptEventNotSubscribed            msg.Key = "addon.manifest.scriptEventNotSubscribed"
	manifestScriptEventsNeedRootless            msg.Key = "addon.manifest.scriptEventsNeedRootless"
	manifestScriptIsTest                        msg.Key = "addon.manifest.scriptIsTest"
	manifestScriptPathInvalid                   msg.Key = "addon.manifest.scriptPathInvalid"
	manifestScriptReloadNotReloading            msg.Key = "addon.manifest.scriptReloadNotReloading"
	manifestScriptReloadRequired                msg.Key = "addon.manifest.scriptReloadRequired"
	manifestScriptsEmpty                        msg.Key = "addon.manifest.scriptsEmpty"
	manifestShapeInvalid                        msg.Key = "addon.manifest.shapeInvalid"
	manifestSizeOutOfBounds                     msg.Key = "addon.manifest.sizeOutOfBounds"
	manifestSlugInvalid                         msg.Key = "addon.manifest.slugInvalid"
	manifestSocketNameDuplicate                 msg.Key = "addon.manifest.socketNameDuplicate"
	manifestSocketNameInvalid                   msg.Key = "addon.manifest.socketNameInvalid"
	manifestSocketsNeedRootless                 msg.Key = "addon.manifest.socketsNeedRootless"
	manifestStorageMountPathDuplicate           msg.Key = "addon.manifest.storageMountPathDuplicate"
	manifestStorageMountPathInvalid             msg.Key = "addon.manifest.storageMountPathInvalid"
	manifestStorageMountPathReserved            msg.Key = "addon.manifest.storageMountPathReserved"
	manifestStorageNameCollides                 msg.Key = "addon.manifest.storageNameCollides"
	manifestStorageNameDuplicate                msg.Key = "addon.manifest.storageNameDuplicate"
	manifestStorageNameInvalid                  msg.Key = "addon.manifest.storageNameInvalid"
	manifestStoragePurposeUnsupported           msg.Key = "addon.manifest.storagePurposeUnsupported"
	manifestStorageUndeclared                   msg.Key = "addon.manifest.storageUndeclared"
	manifestSystemAccessReasonCount             msg.Key = "addon.manifest.systemAccessReasonCount"
	manifestSystemAccessReasonDuplicate         msg.Key = "addon.manifest.systemAccessReasonDuplicate"
	manifestSystemAccessReasonInvalid           msg.Key = "addon.manifest.systemAccessReasonInvalid"
	manifestUnknownField                        msg.Key = "addon.manifest.unknownField"
	manifestVersionRequired                     msg.Key = "addon.manifest.versionRequired"
	manifestWebuiEndpointNotHTTP                msg.Key = "addon.manifest.webuiEndpointNotHTTP"
	manifestWebuiHostnameSettingInvalid         msg.Key = "addon.manifest.webuiHostnameSettingInvalid"
	manifestWebuiHostnameSettingNotHostname     msg.Key = "addon.manifest.webuiHostnameSettingNotHostname"
	manifestWebuiHostnameSettingRequired        msg.Key = "addon.manifest.webuiHostnameSettingRequired"
	manifestWebuiPathInvalid                    msg.Key = "addon.manifest.webuiPathInvalid"
	manifestWebuiTitleRequired                  msg.Key = "addon.manifest.webuiTitleRequired"
	settingsCidrInvalid                         msg.Key = "addon.settings.cidrInvalid"
	settingsDateInvalid                         msg.Key = "addon.settings.dateInvalid"
	settingsDateTimeInvalid                     msg.Key = "addon.settings.dateTimeInvalid"
	settingsHostnameInvalid                     msg.Key = "addon.settings.hostnameInvalid"
	settingsIpv4Invalid                         msg.Key = "addon.settings.ipv4Invalid"
	settingsIpv6Invalid                         msg.Key = "addon.settings.ipv6Invalid"
	settingsUriInvalid                          msg.Key = "addon.settings.uriInvalid"
	settingsUriUserinfo                         msg.Key = "addon.settings.uriUserinfo"
)

const (
	// SupportedManifestVersion is the only manifest format version accepted in Slice 6.
	SupportedManifestVersion = 1
	// ExtensionAPIName is the compatibility identifier checked in manifest requires.
	ExtensionAPIName = "andaru.extension-api"
	// MaxManifestBytes bounds a single manifest.json file.
	MaxManifestBytes = 256 << 10
)

var (
	idPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}(\.[a-z][a-z0-9-]{0,31})+$`)
	// At most 19 characters: a rootless add-on's user, andaru-addon-<slug>, must fit useradd's 32.
	slugPattern       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,18}$`)
	propNamePattern   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)
	envNamePattern    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	argNamePattern    = regexp.MustCompile(`^--?[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	ifNamePattern     = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,14}$`)
	secretNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	repoSegPattern    = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)
	sha256HexPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	imageTagPattern   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	hostnamePattern   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
	i18nKeyPattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	permNamePattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// ValidID reports whether id matches the add-on reverse-DNS identifier contract.
func ValidID(id string) bool { return idPattern.MatchString(id) }

// ValidSlug reports whether slug matches the add-on slug contract and is not reserved for shared runtime
// infrastructure (bus-socket) or an API path (/api/v1/addons/catalog).
func ValidSlug(slug string) bool {
	return slug != "bus-socket" && slug != "catalog" && slugPattern.MatchString(slug)
}

// ValidDigestImage reports whether ref is a registry-qualified immutable @sha256: image reference.
func ValidDigestImage(ref string) bool { return validDigestImage(ref) }

// ValidInterfaceName reports whether name is a valid, non-reserved add-on interface name.
func ValidInterfaceName(name string) bool { return validAddonInterfaceName(name) }

// ValidHostname reports whether val is a valid RFC 1123 hostname or canonical IPv4 literal,
// rejecting WHATWG alternate IPv4 notations (hex, octal, decimal integer, or shorthand dotted forms).
func ValidHostname(val string) bool {
	if len(val) == 0 || len(val) > 253 || !hostnamePattern.MatchString(val) {
		return false
	}
	trimmed := strings.TrimSuffix(val, ".")
	lastLabel := trimmed
	if idx := strings.LastIndexByte(trimmed, '.'); idx >= 0 {
		lastLabel = trimmed[idx+1:]
	}
	if endsInNumericIPv4Label(lastLabel) {
		a, err := netip.ParseAddr(val)
		return err == nil && a.Is4() && a.String() == val
	}
	return true
}

func endsInNumericIPv4Label(label string) bool {
	if label == "" {
		return false
	}
	allDigits := true
	for i := range len(label) {
		if label[i] < '0' || label[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	if len(label) >= 2 && label[0] == '0' && (label[1] == 'x' || label[1] == 'X') {
		for i := 2; i < len(label); i++ {
			c := label[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	return false
}

// ErrUnsupportedManifestVersion reports a manifest whose manifestVersion or requires cannot run on this Andaru.
var ErrUnsupportedManifestVersion = errors.New("unsupported add-on manifest version or API requirement")

// FieldError locates one validation failure with a JSON Pointer path.
type FieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
	// Key and Params name the message in the web UI's catalog, as config.FieldError's do.
	Key    string         `json:"key,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}

// fieldError is m at path.
func fieldError(path string, m *msg.Error) FieldError {
	return FieldError{Path: path, Message: m.Log, Key: string(m.Key), Params: m.Params}
}

// ValidationError collects one or more structured field validation errors.
type ValidationError []FieldError

func (e ValidationError) Error() string {
	if len(e) == 0 {
		return "validation failed"
	}
	return fmt.Sprintf("validation failed at %s: %s", e[0].Path, e[0].Message)
}

// Text holds either literal English copy or an explicit localization reference {"i18n": "key"}.
type Text struct {
	Literal string
	I18n    string
}

func (t Text) Empty() bool { return t.Literal == "" && t.I18n == "" }

func (t Text) MarshalJSON() ([]byte, error) {
	if t.I18n != "" {
		return json.Marshal(struct {
			I18n string `json:"i18n"`
		}{I18n: t.I18n})
	}
	return json.Marshal(t.Literal)
}

func (t *Text) UnmarshalJSON(raw []byte) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return errors.New("empty text")
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		if strings.TrimSpace(s) == "" {
			return errors.New("text must not be empty")
		}
		*t = Text{Literal: s}
		return nil
	}
	if raw[0] == '{' {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		if len(m) != 1 {
			return errors.New(`i18n text object must contain only the "i18n" key`)
		}
		v, ok := m["i18n"].(string)
		if !ok || !i18nKeyPattern.MatchString(v) {
			return errors.New(`invalid "i18n" key`)
		}
		*t = Text{I18n: v}
		return nil
	}
	return errors.New(`expected string or {"i18n": "key"}`)
}

// Manifest is one parsed and validated v1 add-on catalog manifest.
type Manifest struct {
	ManifestVersion int    `json:"manifestVersion"`
	ID              string `json:"id"`
	Slug            string `json:"slug"`
	Name            string `json:"name"`
	Description     *Text  `json:"description,omitempty"`
	Version         string `json:"version"`
	changelogPath   string
	icon            []byte
	dir             string // the catalog entry's directory, which pins copy
	digest          string // entryDigest of dir: what pins and generations name the manifest by
	scriptFiles     map[string]string
	literalTexts    []string          // texts written in English rather than as i18n keys
	messages        map[string]string // the English of the scripts' messages, by key
	// I18n is every i18n/<locale>.json, by locale: the UI resolves the texts, keys here, in its own language.
	I18n        map[string]map[string]string `json:"i18n,omitempty"`
	Application Application                  `json:"application"`
	Requires    []Requirement                `json:"requires"`
	Permissions []Permission                 `json:"permissions"`
	Pages       []Page                       `json:"pages,omitempty"`
	Properties  []Property                   `json:"properties,omitempty"`
	Runtime     Runtime                      `json:"runtime"`
	// SystemAccess keeps an add-on on a rootful container with the capabilities and devices its profile allows. An
	// add-on without it runs rootless, as a host user of its own.
	SystemAccess *SystemAccess   `json:"systemAccess,omitempty"`
	Interfaces   []InterfaceSpec `json:"interfaces,omitempty"`
	Storage      []StorageSpec   `json:"storage,omitempty"`
	Endpoints    []EndpointSpec  `json:"endpoints,omitempty"`
	// Ports are bound by root's socket units and handed to a rootless add-on already open.
	Ports *PortsSpec `json:"ports,omitempty"`
	Bus   *BusSpec   `json:"bus,omitempty"`
	// Scripts name the add-on's Starlark entry points, and Sockets the Unix sockets its handlers may write to.
	Scripts *Scripts     `json:"scripts,omitempty"`
	Sockets []string     `json:"sockets,omitempty"`
	Logs    []LogSpec    `json:"logs,omitempty"`
	Metrics []MetricSpec `json:"metrics,omitempty"`
	Health  *HealthSpec  `json:"health,omitempty"`
	WebUI   *WebUISpec   `json:"webui,omitempty"`
}

type Application struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Requirement struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Permission struct {
	Name  string `json:"name"`
	Title Text   `json:"title"`
}

// Scripts are the files, under the entry's scripts/ directory, that define render, on_event for each topic, and
// reload.
type Scripts struct {
	Render string            `json:"render,omitempty"`
	Events map[string]string `json:"events,omitempty"`
	Reload string            `json:"reload,omitempty"`
}

// SystemAccess is why an add-on needs more than a rootless container: one reason per thing it does with that access,
// which the add-on's details page lists. Each is literal English or an i18n reference, as any manifest text.
type SystemAccess struct {
	Reasons []Text `json:"reasons"`
}

// checkReason is what a systemAccess reason, literal or translated, must be: 1 to 200 characters with no control
// characters. It is checked as written, since it is kept as written.
func checkReason(s string) string {
	if hasControlChar(s) || utf8.RuneCountInString(s) > 200 || strings.TrimSpace(s) == "" {
		return "a systemAccess reason must be 1 to 200 characters with no control characters"
	}
	return ""
}

// unprivilegedPort is the lowest port a rootless add-on, with no capabilities, can bind itself.
const unprivilegedPort = 1024

// HostAccess is a port on the box's own addresses, or loopback, that a rootless add-on may connect to.
type HostAccess struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

type Runtime struct {
	Image              string            `json:"image"`
	ImageTag           string            `json:"imageTag"`
	Network            string            `json:"network"`
	Profile            string            `json:"profile,omitempty"`
	Capabilities       []string          `json:"capabilities,omitempty"`
	Devices            []string          `json:"devices,omitempty"`
	Command            []string          `json:"command,omitempty"`
	Args               []string          `json:"args,omitempty"`
	Env                map[string]string `json:"env,omitempty"`
	SettingsActivation string            `json:"settingsActivation,omitempty"`
	StopTimeoutSeconds *int              `json:"stopTimeoutSeconds,omitempty"`
	HostAccess         []HostAccess      `json:"hostAccess,omitempty"`
}

type InterfaceSpec struct {
	Name         string `json:"name"`
	Title        Text   `json:"title"`
	ZoneRequired bool   `json:"zoneRequired,omitempty"`
}

type StorageSpec struct {
	Name      string `json:"name"`
	Purpose   string `json:"purpose"`
	MountPath string `json:"mountPath"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
	Backup    bool   `json:"backup,omitempty"`
}

// PortsSpec is what an add-on serves on the box's network: the ports it always serves, and whether the
// administrator may add more. The administrator picks where each listens.
type PortsSpec struct {
	Fixed       []PortSpec `json:"fixed,omitempty"`
	UserDefined bool       `json:"userDefined,omitempty"`
}

// PortSpec is one port, or the range from Port to LastPort.
type PortSpec struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	LastPort int    `json:"lastPort,omitempty"`
}

// MaxPortRange is how many ports one range may hold.
const MaxPortRange = 256

var portNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ValidPortName reports whether name may name a port: it becomes ANDARU_PORT_<NAME>.
func ValidPortName(name string) bool { return portNamePattern.MatchString(name) }

// validatePort checks one port's name, protocol and range; path is its JSON Pointer.
func validatePort(p PortSpec, path string, bad func(p string, m *msg.Error)) {
	if !portNamePattern.MatchString(p.Name) {
		bad(path+"/name", msg.New(manifestPortNameInvalid, "port name must match [a-z][a-z0-9_]{0,31}"))
	}
	if p.Protocol != "tcp" && p.Protocol != "udp" {
		bad(path+"/protocol", msg.New(manifestPortProtocolInvalid, `protocol must be "tcp" or "udp"`))
	}
	if p.Port < 1 || p.Port > 65535 {
		bad(path+"/port", msg.New(manifestPortOutOfRange, "port must be between 1 and 65535"))
	} else if p.LastPort != 0 && (p.LastPort <= p.Port || p.LastPort > 65535 || p.LastPort-p.Port+1 > MaxPortRange) {
		bad(path+"/lastPort", msg.New(manifestPortLastPortInvalid, fmt.Sprintf("lastPort must be above port, at most 65535, and the range at most %d ports", MaxPortRange)).With(map[string]any{"max": MaxPortRange}))
	}
}

type EndpointSpec struct {
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
	PortSetting string `json:"portSetting,omitempty"`
	Exposure    string `json:"exposure"`
}

// EndpointPort returns the effective listening port for endpoint name under settings,
// honoring PortSetting (or its declared property default) when present and falling back to the endpoint's Port.
func (m *Manifest) EndpointPort(name string, settings map[string]any) (int, bool) {
	if m == nil {
		return 0, false
	}
	for _, ep := range m.Endpoints {
		if ep.Name != name {
			continue
		}
		if ep.PortSetting != "" {
			propName := strings.TrimPrefix(ep.PortSetting, "/")
			if settings != nil {
				if n, ok := ToExactInt64(settings[propName]); ok && n >= 1 && n <= 65535 {
					return int(n), true
				}
			}
			for _, prop := range m.Properties {
				if prop.Name == propName {
					if n, ok := ToExactInt64(prop.Default); ok && n >= 1 && n <= 65535 {
						return int(n), true
					}
					break
				}
			}
		}
		return ep.Port, true
	}
	return 0, false
}

type BusSpec struct {
	Publish   []BusTopicSpec `json:"publish,omitempty"`
	Subscribe []BusTopicSpec `json:"subscribe,omitempty"`
}

type BusTopicSpec struct {
	Topic       string `json:"topic"`
	Title       Text   `json:"title"`
	Description *Text  `json:"description,omitempty"`
}

type LogSpec struct {
	Name       string    `json:"name"`
	Title      Text      `json:"title"`
	Permission string    `json:"permission"`
	Source     LogSource `json:"source"`
	Format     string    `json:"format,omitempty"`
}

type LogSource struct {
	Type    string `json:"type"`
	Storage string `json:"storage,omitempty"`
	Path    string `json:"path,omitempty"`
}

type MetricSpec struct {
	Name       string `json:"name"`
	Title      Text   `json:"title"`
	Permission string `json:"permission"`
	Endpoint   string `json:"endpoint"`
	Path       string `json:"path"`
	Format     string `json:"format"`
}

type HealthSpec struct {
	Endpoint           string   `json:"endpoint,omitempty"`
	Path               string   `json:"path,omitempty"`
	ExpectedStatus     *int     `json:"expectedStatus,omitempty"`
	HealthCmd          []string `json:"healthCmd,omitempty"`
	IntervalSeconds    int      `json:"intervalSeconds,omitempty"`
	TimeoutSeconds     int      `json:"timeoutSeconds,omitempty"`
	StartPeriodSeconds int      `json:"startPeriodSeconds,omitempty"`
}

type WebUISpec struct {
	Title           Text   `json:"title"`
	Permission      string `json:"permission"`
	Endpoint        string `json:"endpoint"`
	HostnameSetting string `json:"hostnameSetting,omitempty"`
	Path            string `json:"path"`
}

// Page groups top-level properties into one tab of the add-on's settings.
type Page struct {
	Name        string   `json:"name"`
	Title       Text     `json:"title"`
	Description *Text    `json:"description,omitempty"`
	Properties  []string `json:"properties"`
}

// Condition holds when the sibling Property (an enum or boolean) has one of the values In ("true"/"false" for a
// boolean).
type Condition struct {
	Property string   `json:"property"`
	In       []string `json:"in"`
}

// Conditions is visibleWhen: one condition or a list of them, all of which must hold. It is served as written.
type Conditions struct {
	All    []Condition
	single bool
}

func (c Conditions) MarshalJSON() ([]byte, error) {
	if c.single {
		return json.Marshal(c.All[0])
	}
	return json.Marshal(c.All)
}

func (c *Conditions) UnmarshalJSON(raw []byte) error {
	if raw = bytes.TrimSpace(raw); len(raw) > 0 && raw[0] == '{' {
		c.single = true
		c.All = make([]Condition, 1)
		return json.Unmarshal(raw, &c.All[0])
	}
	c.single = false
	return json.Unmarshal(raw, &c.All)
}

// Deprecated marks a property or an enum option the add-on still accepts but means to retire.
type Deprecated struct {
	Note        *Text `json:"note,omitempty"`
	Replacement *Text `json:"replacement,omitempty"`
}

type Property struct {
	Name        string       `json:"name"`
	Type        string       `json:"type"`
	Format      string       `json:"format,omitempty"`
	ItemFormat  string       `json:"itemFormat,omitempty"`
	Pattern     string       `json:"pattern,omitempty"`
	MinLength   *int         `json:"minLength,omitempty"`
	MaxLength   *int         `json:"maxLength,omitempty"`
	Minimum     *float64     `json:"minimum,omitempty"`
	Maximum     *float64     `json:"maximum,omitempty"`
	MinItems    *int         `json:"minItems,omitempty"`
	MaxItems    *int         `json:"maxItems,omitempty"`
	Options     []EnumOption `json:"options,omitempty"`
	Required    bool         `json:"required,omitempty"`
	Default     any          `json:"default,omitempty"`
	Title       Text         `json:"title"`
	Description *Text        `json:"description,omitempty"`
	Binding     *Binding     `json:"binding,omitempty"`
	// Items, Key and Columns describe an object-list's rows, its key item and the items its table shows.
	Items   []Property `json:"items,omitempty"`
	Key     string     `json:"key,omitempty"`
	Columns []string   `json:"columns,omitempty"`
	// List is the top-level object-list a reference names a row of, as a JSON Pointer; Where limits the rows.
	List        string      `json:"list,omitempty"`
	Where       *Condition  `json:"where,omitempty"`
	VisibleWhen *Conditions `json:"visibleWhen,omitempty"`
	Deprecated  *Deprecated `json:"deprecated,omitempty"`
	Advanced    bool        `json:"advanced,omitempty"`
}

type EnumOption struct {
	Value       string      `json:"value"`
	Title       Text        `json:"title"`
	Description *Text       `json:"description,omitempty"`
	Group       *Text       `json:"group,omitempty"`
	Deprecated  *Deprecated `json:"deprecated,omitempty"`
}

type Binding struct {
	Type     string    `json:"type"`
	Name     string    `json:"name,omitempty"`
	Style    string    `json:"style,omitempty"`
	Format   string    `json:"format,omitempty"`
	Env      string    `json:"env,omitempty"`
	Prefix   string    `json:"prefix,omitempty"`
	Encoding *Encoding `json:"encoding,omitempty"`
	// CertEnv, KeyEnv and BundleEnv name extra variables a certificate binding sets to its files' container paths.
	CertEnv   string `json:"certEnv,omitempty"`
	KeyEnv    string `json:"keyEnv,omitempty"`
	BundleEnv string `json:"bundleEnv,omitempty"`
}

type Encoding struct {
	Mode      string `json:"mode"`
	Separator string `json:"separator,omitempty"`
}

// ParseManifest strictly parses and validates a manifest.json payload.
func ParseManifest(raw []byte) (*Manifest, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return nil, ValidationError{fieldError("", msg.New(manifestSizeOutOfBounds, "manifest size out of bounds"))}
	}
	if err := checkStrictJSON(raw); err != nil {
		return nil, ValidationError{fieldError("", msg.Wrap(manifestJSONInvalid, err))}
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return nil, ValidationError{fieldError("", msg.New(manifestNotObject, "manifest must be a JSON object"))}
	}
	// Validate manifestVersion and requires BEFORE detailed unknown-field checks so a manifest
	// targeting a newer Andaru produces a compatibility error instead of reporting new fields as typos.
	if err := checkCompatibility(top); err != nil {
		return nil, err
	}
	if errs := checkUnknownFields(raw); len(errs) > 0 {
		return nil, ValidationError(errs)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, ValidationError{fieldError("", msg.Wrap(manifestShapeInvalid, err))}
	}
	// Apply documented defaults.
	if m.Runtime.Profile == "" {
		m.Runtime.Profile = "unprivileged"
	}
	if m.Runtime.SettingsActivation == "" {
		m.Runtime.SettingsActivation = "recreate"
	}
	if m.Runtime.StopTimeoutSeconds == nil {
		defaultStop := 5
		m.Runtime.StopTimeoutSeconds = &defaultStop
	}
	if errs := validateManifest(&m); len(errs) > 0 {
		return nil, ValidationError(errs)
	}
	return &m, nil
}

// checkStrictJSON rejects duplicate keys, trailing data, invalid UTF-8, excessive nesting, and null values.
func checkStrictJSON(raw []byte) error {
	dec := jsontext.NewDecoder(bytes.NewReader(raw), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	complete := false
	for {
		tok, err := dec.ReadToken()
		if err == io.EOF {
			if !complete {
				return errors.New("empty JSON document")
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid JSON: %w", err)
		}
		if complete {
			return errors.New("unexpected trailing JSON content")
		}
		if dec.StackDepth() > 32 {
			return errors.New("JSON nesting limit exceeded")
		}
		if tok.Kind() == 'n' {
			return errors.New("null values are not allowed")
		}
		if dec.StackDepth() == 0 {
			complete = true
		}
	}
}

func checkCompatibility(top map[string]json.RawMessage) error {
	rawVer, ok := top["manifestVersion"]
	if !ok {
		return ValidationError{fieldError("/manifestVersion", msg.New(manifestManifestVersionRequired, "manifestVersion is required"))}
	}
	var ver int
	if err := json.Unmarshal(rawVer, &ver); err != nil || string(bytes.TrimSpace(rawVer)) != fmt.Sprintf("%d", ver) {
		return ValidationError{fieldError("/manifestVersion", msg.New(manifestManifestVersionNotInteger, "manifestVersion must be an integer"))}
	}
	if ver != SupportedManifestVersion {
		return fmt.Errorf("%w: manifestVersion %d (supported: %d)", ErrUnsupportedManifestVersion, ver, SupportedManifestVersion)
	}
	rawReq, ok := top["requires"]
	if !ok {
		return ValidationError{fieldError("/requires", msg.New(manifestRequiresRequired, "requires is required"))}
	}
	var reqs []Requirement
	if err := json.Unmarshal(rawReq, &reqs); err != nil || len(reqs) == 0 {
		return ValidationError{fieldError("/requires", msg.New(manifestRequiresEmpty, "requires must be a non-empty array"))}
	}
	seenReq := map[string]bool{}
	for i, req := range reqs {
		p := fmt.Sprintf("/requires/%d", i)
		if req.Name == "" || req.Version == "" {
			return ValidationError{fieldError(p, msg.New(manifestRequirementIncomplete, "name and version are required"))}
		}
		if seenReq[req.Name] {
			return ValidationError{fieldError(p+"/name", msg.New(manifestRequirementDuplicate, "duplicate requirement"))}
		}
		seenReq[req.Name] = true
		if req.Name != ExtensionAPIName {
			return fmt.Errorf("%w: unknown requirement %q", ErrUnsupportedManifestVersion, req.Name)
		}
		if !compatibleAPI1(req.Version) {
			return fmt.Errorf("%w: %s %q is not satisfied by 1.0.0", ErrUnsupportedManifestVersion, req.Name, req.Version)
		}
	}
	return nil
}

// compatibleAPI1 checks simple semver range clauses (e.g. ">=1.0.0 <2.0.0" or "1.0.0") against API version 1.0.0.
func compatibleAPI1(expr string) bool {
	fields := strings.Fields(expr)
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		op := "="
		rest := f
		for _, pfx := range []string{">=", "<=", ">", "<", "="} {
			if strings.HasPrefix(f, pfx) {
				op = pfx
				rest = strings.TrimPrefix(f, pfx)
				break
			}
		}
		v, ok := parseSemver3(rest)
		if !ok {
			return false
		}
		cmp := slices.Compare([]int{1, 0, 0}, v[:])
		switch op {
		case "=":
			if cmp != 0 {
				return false
			}
		case ">=":
			if cmp < 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case "<":
			if cmp >= 0 {
				return false
			}
		}
	}
	return true
}

func parseSemver3(s string) ([3]int, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return [3]int{}, false
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return [3]int{}, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// checkUnknownFields walks the raw JSON object tree and reports every unknown key with its JSON Pointer path.
func checkUnknownFields(raw []byte) []FieldError {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return []FieldError{fieldError("", msg.Wrap(manifestJSONInvalid, err))}
	}
	var errs []FieldError
	checkObj := func(obj any, p string, allowed ...string) map[string]any {
		m, ok := obj.(map[string]any)
		if !ok {
			return nil
		}
		for k := range m {
			if !slices.Contains(allowed, k) {
				errs = append(errs, fieldError(p+"/"+escapePointer(k), msg.New(manifestUnknownField, fmt.Sprintf("unknown field %q", k)).With(map[string]any{"field": k})))
			}
		}
		return m
	}
	checkArr := func(v any, p string, fn func(item any, itemPath string)) {
		arr, ok := v.([]any)
		if !ok {
			return
		}
		for i, item := range arr {
			fn(item, fmt.Sprintf("%s/%d", p, i))
		}
	}

	m := checkObj(root, "",
		"manifestVersion", "id", "slug", "name", "description", "version", "application",
		"requires", "permissions", "pages", "properties", "runtime", "systemAccess", "interfaces", "storage",
		"endpoints", "ports", "bus", "scripts", "sockets", "logs", "metrics", "health", "webui",
	)
	checkObj(m["scripts"], "/scripts", "render", "events", "reload")
	checkObj(m["application"], "/application", "name", "version")
	checkArr(m["requires"], "/requires", func(item any, p string) {
		checkObj(item, p, "name", "version")
	})
	checkArr(m["permissions"], "/permissions", func(item any, p string) {
		checkObj(item, p, "name", "title")
	})
	rt := checkObj(m["runtime"], "/runtime",
		"image", "imageTag", "network", "profile", "capabilities", "devices", "command", "args", "env",
		"settingsActivation", "stopTimeoutSeconds", "hostAccess",
	)
	checkArr(rt["hostAccess"], "/runtime/hostAccess", func(item any, p string) {
		checkObj(item, p, "protocol", "port")
	})
	checkObj(m["systemAccess"], "/systemAccess", "reasons")
	checkArr(m["interfaces"], "/interfaces", func(item any, p string) {
		checkObj(item, p, "name", "title", "zoneRequired")
	})
	checkArr(m["storage"], "/storage", func(item any, p string) {
		checkObj(item, p, "name", "purpose", "mountPath", "readOnly", "backup")
	})
	checkArr(m["endpoints"], "/endpoints", func(item any, p string) {
		checkObj(item, p, "name", "protocol", "port", "portSetting", "exposure")
	})
	if ports := checkObj(m["ports"], "/ports", "fixed", "userDefined"); ports != nil {
		checkArr(ports["fixed"], "/ports/fixed", func(item any, p string) {
			checkObj(item, p, "name", "protocol", "port", "lastPort")
		})
	}
	if busObj := checkObj(m["bus"], "/bus", "publish", "subscribe"); busObj != nil {
		checkArr(busObj["publish"], "/bus/publish", func(item any, p string) {
			checkObj(item, p, "topic", "title", "description")
		})
		checkArr(busObj["subscribe"], "/bus/subscribe", func(item any, p string) {
			checkObj(item, p, "topic", "title", "description")
		})
	}
	checkArr(m["logs"], "/logs", func(item any, p string) {
		if l := checkObj(item, p, "name", "title", "permission", "source", "format"); l != nil {
			checkObj(l["source"], p+"/source", "type", "storage", "path")
		}
	})
	checkArr(m["metrics"], "/metrics", func(item any, p string) {
		checkObj(item, p, "name", "title", "permission", "endpoint", "path", "format")
	})
	checkObj(m["health"], "/health", "endpoint", "path", "expectedStatus", "healthCmd", "intervalSeconds", "timeoutSeconds", "startPeriodSeconds")
	checkObj(m["webui"], "/webui", "title", "permission", "endpoint", "hostnameSetting", "path")
	checkArr(m["pages"], "/pages", func(item any, p string) {
		checkObj(item, p, "name", "title", "description", "properties")
	})
	var checkProp func(item any, p string)
	checkProp = func(item any, p string) {
		prop := checkObj(item, p,
			"name", "type", "format", "itemFormat", "pattern", "minLength", "maxLength",
			"minimum", "maximum", "minItems", "maxItems", "options", "required", "default",
			"title", "description", "binding", "items", "key", "columns", "list", "where", "visibleWhen",
			"deprecated", "advanced",
		)
		if prop == nil {
			return
		}
		checkArr(prop["options"], p+"/options", func(opt any, op string) {
			if o := checkObj(opt, op, "value", "title", "description", "group", "deprecated"); o != nil {
				checkObj(o["deprecated"], op+"/deprecated", "note", "replacement")
			}
		})
		if b := checkObj(prop["binding"], p+"/binding", "type", "name", "style", "format", "env", "prefix", "encoding", "certEnv", "keyEnv", "bundleEnv"); b != nil {
			checkObj(b["encoding"], p+"/binding/encoding", "mode", "separator")
		}
		checkObj(prop["where"], p+"/where", "property", "in")
		checkObj(prop["visibleWhen"], p+"/visibleWhen", "property", "in")
		checkArr(prop["visibleWhen"], p+"/visibleWhen", func(c any, cp string) { checkObj(c, cp, "property", "in") })
		checkObj(prop["deprecated"], p+"/deprecated", "note", "replacement")
		checkArr(prop["items"], p+"/items", checkProp)
	}
	checkArr(m["properties"], "/properties", checkProp)
	slices.SortFunc(errs, func(a, b FieldError) int { return strings.Compare(a.Path, b.Path) })
	return errs
}

func escapePointer(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func validateManifest(m *Manifest) []FieldError {
	var errs []FieldError
	add := func(fes ...FieldError) { errs = append(errs, fes...) }
	bad := func(p string, m *msg.Error) { add(fieldError(p, m)) }

	if !idPattern.MatchString(m.ID) {
		bad("/id", msg.New(manifestIdInvalid, "invalid reverse-DNS add-on id"))
	}
	if !ValidSlug(m.Slug) {
		bad("/slug", msg.New(manifestSlugInvalid, "invalid or reserved add-on slug"))
	}
	if strings.TrimSpace(m.Name) == "" {
		bad("/name", msg.New(manifestNameRequired, "name is required"))
	}
	if m.Description == nil {
		bad("/description", msg.New(manifestDescriptionRequired, "description is required"))
	} else if d := checkDescription(m.Description.Literal); d != nil {
		bad("/description", d)
	}
	if strings.TrimSpace(m.Version) == "" {
		bad("/version", msg.New(manifestVersionRequired, "version is required"))
	}
	if strings.TrimSpace(m.Application.Name) == "" {
		bad("/application/name", msg.New(manifestApplicationNameRequired, "application name is required"))
	}
	if strings.TrimSpace(m.Application.Version) == "" {
		bad("/application/version", msg.New(manifestApplicationVersionRequired, "application version is required"))
	}

	perms := map[string]bool{}
	for i, perm := range m.Permissions {
		p := fmt.Sprintf("/permissions/%d", i)
		if !permNamePattern.MatchString(perm.Name) {
			bad(p+"/name", msg.New(manifestPermissionNameInvalid, "invalid permission name"))
		} else if perms[perm.Name] {
			bad(p+"/name", msg.New(manifestPermissionNameDuplicate, "duplicate permission name"))
		} else {
			perms[perm.Name] = true
		}
		if perm.Title.Empty() {
			bad(p+"/title", msg.New(manifestPermissionTitleRequired, "permission title is required"))
		}
	}

	// Runtime validation and static env reservation.
	usedEnv := map[string]string{}
	validateRuntime(m, usedEnv, bad)

	// Interfaces.
	ifaces := map[string]bool{}
	for i, ifc := range m.Interfaces {
		p := fmt.Sprintf("/interfaces/%d", i)
		if !validAddonInterfaceName(ifc.Name) {
			bad(p+"/name", msg.New(manifestInterfaceNameInvalid, "invalid or reserved interface name"))
		} else if ifaces[ifc.Name] {
			bad(p+"/name", msg.New(manifestInterfaceNameDuplicate, "duplicate interface name"))
		} else {
			ifaces[ifc.Name] = true
		}
		if ifc.Title.Empty() {
			bad(p+"/title", msg.New(manifestInterfaceTitleRequired, "interface title is required"))
		}
	}

	// Storage.
	storages := map[string]bool{}
	storageUpperEnv := map[string]string{}
	mounts := map[string]bool{}
	for i, st := range m.Storage {
		p := fmt.Sprintf("/storage/%d", i)
		if !propNamePattern.MatchString(st.Name) {
			bad(p+"/name", msg.New(manifestStorageNameInvalid, "storage name must be a valid identifier"))
		} else if storages[st.Name] {
			bad(p+"/name", msg.New(manifestStorageNameDuplicate, "duplicate storage name"))
		} else if envKey := "ANDARU_STORAGE_" + strings.ToUpper(st.Name); storageUpperEnv[envKey] != "" {
			bad(p+"/name", msg.New(manifestStorageNameCollides, fmt.Sprintf("storage name collides with %s on generated variable %s", storageUpperEnv[envKey], envKey)).With(map[string]any{"other": storageUpperEnv[envKey], "variable": envKey}))
		} else {
			storages[st.Name] = true
			storageUpperEnv["ANDARU_STORAGE_"+strings.ToUpper(st.Name)] = p
		}
		if !slices.Contains([]string{"state", "data", "cache", "logs"}, st.Purpose) {
			bad(p+"/purpose", msg.New(manifestStoragePurposeUnsupported, "unsupported storage purpose"))
		}
		if !validContainerPath(st.MountPath) {
			bad(p+"/mountPath", msg.New(manifestStorageMountPathInvalid, "mountPath must be a clean absolute container path"))
		} else if st.MountPath == "/run/andaru" || strings.HasPrefix(st.MountPath, "/run/andaru/") {
			bad(p+"/mountPath", msg.New(manifestStorageMountPathReserved, "/run/andaru is reserved for platform secrets and bus mounts"))
		} else if mounts[st.MountPath] {
			bad(p+"/mountPath", msg.New(manifestStorageMountPathDuplicate, "duplicate storage mountPath"))
		} else {
			mounts[st.MountPath] = true
		}
	}

	// Endpoints.
	endpoints := map[string]EndpointSpec{}
	for i, ep := range m.Endpoints {
		p := fmt.Sprintf("/endpoints/%d", i)
		if !propNamePattern.MatchString(ep.Name) {
			bad(p+"/name", msg.New(manifestEndpointNameInvalid, "invalid endpoint name"))
		} else if _, dup := endpoints[ep.Name]; dup {
			bad(p+"/name", msg.New(manifestEndpointNameDuplicate, "duplicate endpoint name"))
		} else {
			endpoints[ep.Name] = ep
		}
		if !slices.Contains([]string{"http", "https", "tcp", "udp"}, ep.Protocol) {
			bad(p+"/protocol", msg.New(manifestEndpointProtocolUnsupported, "unsupported endpoint protocol"))
		}
		if ep.Port < 1 || ep.Port > 65535 {
			bad(p+"/port", msg.New(manifestPortOutOfRange, "port must be between 1 and 65535"))
		} else if ep.Port < unprivilegedPort && m.SystemAccess == nil {
			bad(p+"/port", msg.New(manifestEndpointPortPrivileged, "only an add-on with systemAccess may listen below port 1024; declare a lower port under ports"))
		}
		if ep.Exposure != "internal" && ep.Exposure != "managed" {
			bad(p+"/exposure", msg.New(manifestEndpointExposureInvalid, `exposure must be "internal" or "managed"`))
		}
	}

	// Ports, which root binds for a rootless add-on.
	if m.Ports != nil {
		if m.SystemAccess != nil {
			bad("/ports", msg.New(manifestPortsNeedRootless, "only a rootless add-on takes ports; an add-on with systemAccess binds its own"))
		}
		if len(m.Ports.Fixed) == 0 && !m.Ports.UserDefined {
			bad("/ports", msg.New(manifestPortsEmpty, "a ports section needs fixed ports or userDefined"))
		}
		names := map[string]bool{}
		for i, port := range m.Ports.Fixed {
			p := fmt.Sprintf("/ports/fixed/%d", i)
			validatePort(port, p, bad)
			if names[port.Name] {
				bad(p+"/name", msg.New(manifestPortNameDuplicate, "duplicate port name"))
			}
			names[port.Name] = true
			// ANDARU_PORT_<NAME>_<port> of a range must not be another port's ANDARU_PORT_<NAME>.
			for _, other := range m.Ports.Fixed {
				if rest, ok := strings.CutPrefix(port.Name, other.Name+"_"); ok && other.LastPort != 0 {
					if n, err := strconv.Atoi(rest); err == nil && strconv.Itoa(n) == rest && n >= other.Port && n <= other.LastPort {
						bad(p+"/name", msg.New(manifestPortNameInRange, "port name is a per-port variable of range "+other.Name).With(map[string]any{"range": other.Name}))
					}
				}
			}
		}
	}

	// Bus requests.
	if m.Bus != nil {
		validateBus(m.Slug, m.Bus, bad)
	}
	validateScripts(m, bad)

	// Logs.
	logNames := map[string]bool{}
	for i, l := range m.Logs {
		p := fmt.Sprintf("/logs/%d", i)
		if !propNamePattern.MatchString(l.Name) {
			bad(p+"/name", msg.New(manifestLogNameInvalid, "invalid log name"))
		} else if logNames[l.Name] {
			bad(p+"/name", msg.New(manifestLogNameDuplicate, "duplicate log name"))
		} else {
			logNames[l.Name] = true
		}
		if l.Title.Empty() {
			bad(p+"/title", msg.New(manifestLogTitleRequired, "log title is required"))
		}
		if !perms[l.Permission] {
			bad(p+"/permission", msg.New(manifestPermissionUndeclared, "undeclared permission"))
		}
		switch l.Source.Type {
		case "runtime":
			if l.Source.Storage != "" || l.Source.Path != "" {
				bad(p+"/source", msg.New(manifestLogRuntimeSourceHasPath, "runtime log source must not specify storage or path"))
			}
		case "file":
			if !storages[l.Source.Storage] {
				bad(p+"/source/storage", msg.New(manifestStorageUndeclared, "undeclared storage"))
			}
			if !validRelativePath(l.Source.Path) {
				bad(p+"/source/path", msg.New(manifestLogPathInvalid, "log file path must be a safe relative path"))
			}
		default:
			bad(p+"/source/type", msg.New(manifestLogSourceTypeInvalid, `log source type must be "runtime" or "file"`))
		}
		if l.Format != "" && l.Format != "text" && l.Format != "json-lines" {
			bad(p+"/format", msg.New(manifestLogFormatInvalid, `log format must be "text" or "json-lines"`))
		}
	}

	// Metrics.
	metricNames := map[string]bool{}
	for i, mt := range m.Metrics {
		p := fmt.Sprintf("/metrics/%d", i)
		if !propNamePattern.MatchString(mt.Name) {
			bad(p+"/name", msg.New(manifestMetricNameInvalid, "invalid metric name"))
		} else if metricNames[mt.Name] {
			bad(p+"/name", msg.New(manifestMetricNameDuplicate, "duplicate metric name"))
		} else {
			metricNames[mt.Name] = true
		}
		if mt.Title.Empty() {
			bad(p+"/title", msg.New(manifestMetricTitleRequired, "metric title is required"))
		}
		if !perms[mt.Permission] {
			bad(p+"/permission", msg.New(manifestPermissionUndeclared, "undeclared permission"))
		}
		ep, ok := endpoints[mt.Endpoint]
		if !ok {
			bad(p+"/endpoint", msg.New(manifestEndpointUndeclared, "undeclared endpoint"))
		} else if ep.Exposure != "internal" {
			bad(p+"/endpoint", msg.New(manifestMetricEndpointNotInternal, "metrics endpoint must have internal exposure"))
		} else if ep.Protocol != "http" && ep.Protocol != "https" {
			bad(p+"/endpoint", msg.New(manifestMetricEndpointNotHTTP, "metrics endpoint must use http or https protocol"))
		}
		if !validURLPath(mt.Path) {
			bad(p+"/path", msg.New(manifestMetricPathInvalid, "metrics path must start with / and contain no whitespace or control characters"))
		}
		if mt.Format != "prometheus" {
			bad(p+"/format", msg.New(manifestMetricFormatInvalid, `metrics format must be "prometheus"`))
		}
	}

	// Health.
	if m.Health != nil {
		hasHTTP := m.Health.Endpoint != "" || m.Health.Path != ""
		hasCmd := len(m.Health.HealthCmd) > 0
		if hasHTTP == hasCmd {
			bad("/health", msg.New(manifestHealthCheckKind, "health must declare either an internal HTTP endpoint or healthCmd, not both"))
		}
		if m.Health.IntervalSeconds < 0 {
			bad("/health/intervalSeconds", msg.New(manifestHealthIntervalNegative, "intervalSeconds must be >= 0"))
		}
		if m.Health.TimeoutSeconds < 0 || m.Health.TimeoutSeconds > 10 {
			bad("/health/timeoutSeconds", msg.New(manifestHealthTimeoutOutOfRange, "timeoutSeconds must be between 0 and 10"))
		}
		if m.Health.StartPeriodSeconds < 0 || m.Health.StartPeriodSeconds > 25 {
			bad("/health/startPeriodSeconds", msg.New(manifestHealthStartPeriodOutOfRange, "startPeriodSeconds must be between 0 and 25"))
		}
		if m.Health.IntervalSeconds > 0 && m.Health.TimeoutSeconds > m.Health.IntervalSeconds {
			bad("/health/timeoutSeconds", msg.New(manifestHealthTimeoutAboveInterval, "timeoutSeconds must be <= intervalSeconds"))
		}
		if hasHTTP {
			ep, ok := endpoints[m.Health.Endpoint]
			if !ok {
				bad("/health/endpoint", msg.New(manifestEndpointUndeclared, "undeclared endpoint"))
			} else if ep.Exposure != "internal" {
				bad("/health/endpoint", msg.New(manifestHealthEndpointNotInternal, "health endpoint must have internal exposure"))
			} else if ep.Protocol != "http" && ep.Protocol != "https" {
				bad("/health/endpoint", msg.New(manifestHealthEndpointNotHTTP, "health endpoint must use http or https protocol"))
			}
			if !validURLPath(m.Health.Path) {
				bad("/health/path", msg.New(manifestHealthPathInvalid, "health path must start with / and contain no whitespace or control characters"))
			}
			if m.Health.ExpectedStatus != nil && (*m.Health.ExpectedStatus < 100 || *m.Health.ExpectedStatus > 599) {
				bad("/health/expectedStatus", msg.New(manifestHealthExpectedStatusInvalid, "expectedStatus must be a valid HTTP status code"))
			}
		} else if hasCmd {
			if m.Health.ExpectedStatus != nil {
				bad("/health/expectedStatus", msg.New(manifestHealthExpectedStatusNotHTTP, "expectedStatus is only valid for HTTP health checks"))
			}
			for i, arg := range m.Health.HealthCmd {
				if arg == "" || hasControlChar(arg) {
					bad(fmt.Sprintf("/health/healthCmd/%d", i), msg.New(manifestHealthCmdArgumentInvalid, "healthCmd arguments must be non-empty and contain no control characters"))
				}
			}
		}
	}

	// Properties and bindings.
	propMap := map[string]Property{}
	usedArg := map[string]string{}
	usedSecretFile := map[string]string{}
	for i := range m.Properties {
		prop := &m.Properties[i]
		p := fmt.Sprintf("/properties/%d", i)
		if !propNamePattern.MatchString(prop.Name) {
			bad(p+"/name", msg.New(manifestPropertyNameInvalid, "invalid property name"))
		} else if _, dup := propMap[prop.Name]; dup {
			bad(p+"/name", msg.New(manifestPropertyNameDuplicate, "duplicate property name"))
		} else {
			propMap[prop.Name] = *prop
		}
		validateProperty(prop, p, 0, usedEnv, usedArg, usedSecretFile, add)
	}
	validateConditions(m.Properties, "/properties", bad)
	validateReferences(m.Properties, "/properties", propMap, bad)

	// Pages.
	pages, paged := map[string]bool{}, map[string]bool{}
	for i, pg := range m.Pages {
		p := fmt.Sprintf("/pages/%d", i)
		if !propNamePattern.MatchString(pg.Name) {
			bad(p+"/name", msg.New(manifestPageNameInvalid, "invalid page name"))
		} else if pages[pg.Name] {
			bad(p+"/name", msg.New(manifestPageNameDuplicate, "duplicate page name"))
		}
		pages[pg.Name] = true
		if pg.Title.Empty() {
			bad(p+"/title", msg.New(manifestPageTitleRequired, "page title is required"))
		}
		if len(pg.Properties) == 0 {
			bad(p+"/properties", msg.New(manifestPagePropertiesEmpty, "a page lists at least one property"))
		}
		for j, name := range pg.Properties {
			pp := fmt.Sprintf("%s/properties/%d", p, j)
			if _, ok := propMap[name]; !ok {
				bad(pp, msg.New(manifestPagePropertyUndeclared, "page names an undeclared top-level property"))
			} else if paged[name] {
				bad(pp, msg.New(manifestPagePropertyDuplicate, "property is already on another page"))
			}
			paged[name] = true
		}
	}

	// Endpoint portSetting references (validated once properties are indexed).
	for i, ep := range m.Endpoints {
		if ep.PortSetting == "" {
			continue
		}
		p := fmt.Sprintf("/endpoints/%d/portSetting", i)
		propName, ok := strings.CutPrefix(ep.PortSetting, "/")
		if !ok || !propNamePattern.MatchString(propName) {
			bad(p, msg.New(manifestPortSettingInvalid, "portSetting must be a top-level JSON Pointer like /port"))
			continue
		}
		prop, exists := propMap[propName]
		if !exists {
			bad(p, msg.New(manifestPortSettingUndeclared, "portSetting references an undeclared property"))
		} else if prop.Type != "integer" {
			bad(p, msg.New(manifestPortSettingNotInteger, "portSetting must reference an integer property"))
		} else if prop.Minimum == nil || *prop.Minimum < 1 || prop.Maximum == nil || *prop.Maximum > 65535 {
			bad(p, msg.New(manifestPortSettingUnbounded, "portSetting property must bound minimum >= 1 and maximum <= 65535"))
		} else if *prop.Minimum < unprivilegedPort && m.SystemAccess == nil {
			bad(p, msg.New(manifestPortSettingPrivileged, "only an add-on with systemAccess may listen below port 1024; bound the property's minimum at 1024"))
		}
	}

	// WebUI link.
	if m.WebUI != nil {
		if m.WebUI.Title.Empty() {
			bad("/webui/title", msg.New(manifestWebuiTitleRequired, "webui title is required"))
		}
		if !perms[m.WebUI.Permission] {
			bad("/webui/permission", msg.New(manifestPermissionUndeclared, "undeclared permission"))
		}
		if ep, ok := endpoints[m.WebUI.Endpoint]; !ok {
			bad("/webui/endpoint", msg.New(manifestEndpointUndeclared, "undeclared endpoint"))
		} else if ep.Protocol != "http" && ep.Protocol != "https" {
			bad("/webui/endpoint", msg.New(manifestWebuiEndpointNotHTTP, "webui endpoint must use http or https protocol"))
		}
		if !validURLPath(m.WebUI.Path) {
			bad("/webui/path", msg.New(manifestWebuiPathInvalid, "webui path must start with / and contain no whitespace or control characters"))
		}
		if m.WebUI.HostnameSetting == "" {
			bad("/webui/hostnameSetting", msg.New(manifestWebuiHostnameSettingRequired, "hostnameSetting is required so the add-on WebUI uses a separate origin from Andaru"))
		} else if !strings.HasPrefix(m.WebUI.HostnameSetting, "/") {
			bad("/webui/hostnameSetting", msg.New(manifestWebuiHostnameSettingInvalid, "hostnameSetting must be a property pointer like /hostname"))
		} else if ref, ok := propMap[strings.TrimPrefix(m.WebUI.HostnameSetting, "/")]; !ok || ref.Type != "string" || ref.Format != "hostname" {
			bad("/webui/hostnameSetting", msg.New(manifestWebuiHostnameSettingNotHostname, "hostnameSetting must reference a string property with format hostname"))
		}
	}

	return errs
}

func validateRuntime(m *Manifest, usedEnv map[string]string, bad func(p string, m *msg.Error)) {
	rt := m.Runtime
	if !validDigestImage(rt.Image) {
		bad("/runtime/image", msg.New(manifestRuntimeImageInvalid, "runtime image must be a registry-qualified reference pinned by immutable @sha256 digest"))
	}
	// The tag is display-only (pulls always use the digest): it names the upstream release the digest was
	// taken from, and andaru-addon-lint -registry checks that it resolved to that digest when the entry was
	// reviewed. An image without a release tag repeats its digest.
	_, digest, _ := strings.Cut(rt.Image, "@")
	if !imageTagPattern.MatchString(rt.ImageTag) && rt.ImageTag != digest {
		bad("/runtime/imageTag", msg.New(manifestRuntimeImageTagInvalid, "runtime imageTag must be the upstream image tag the digest was taken from, or the pinned digest itself"))
	}
	if rt.Network != "host" {
		bad("/runtime/network", msg.New(manifestRuntimeNetworkUnsupported, `only "host" networking is supported in Slice 6`))
	}
	if rt.Profile != "unprivileged" && rt.Profile != "network-interface" {
		bad("/runtime/profile", msg.New(manifestRuntimeProfileInvalid, `profile must be "unprivileged" or "network-interface"`))
	}
	if m.SystemAccess == nil {
		// A rootless add-on runs with no capabilities and no devices: its ports come bound from the host.
		if rt.Profile != "unprivileged" {
			bad("/systemAccess", msg.New(manifestRuntimeProfileNeedsSystemAccess, "the network-interface profile requires systemAccess"))
		}
		if len(rt.Capabilities) > 0 {
			bad("/runtime/capabilities", msg.New(manifestRuntimeCapabilitiesNeedSystemAccess, "only an add-on with systemAccess may request capabilities"))
		}
		if len(rt.Devices) > 0 {
			bad("/runtime/devices", msg.New(manifestRuntimeDevicesNeedSystemAccess, "only an add-on with systemAccess may request devices"))
		}
		// Podman runs a health command through a user manager, which a rootless add-on does not have.
		if m.Health != nil && len(m.Health.HealthCmd) > 0 {
			bad("/health/healthCmd", msg.New(manifestHealthCmdNeedsSystemAccess, "only an add-on with systemAccess may declare healthCmd; use an internal HTTP endpoint"))
		}
	} else {
		if n := len(m.SystemAccess.Reasons); n == 0 || n > 8 {
			bad("/systemAccess/reasons", msg.New(manifestSystemAccessReasonCount, "systemAccess needs 1 to 8 reasons"))
		}
		// A translated reason is checked in each locale when the catalog loads (checkTexts).
		seenReason := map[Text]bool{}
		for i, r := range m.SystemAccess.Reasons {
			p := fmt.Sprintf("/systemAccess/reasons/%d", i)
			if reason := checkReason(r.Literal); r.I18n == "" && reason != "" {
				bad(p, msg.New(manifestSystemAccessReasonInvalid, reason))
			} else if r.Literal = strings.TrimSpace(r.Literal); seenReason[r] {
				bad(p, msg.New(manifestSystemAccessReasonDuplicate, "duplicate systemAccess reason"))
			}
			seenReason[r] = true
		}
		// The unprivileged profile may bind ports below 1024 and nothing more.
		allowedCaps := []string{"NET_ADMIN", "NET_RAW"}
		if rt.Profile == "unprivileged" {
			allowedCaps = []string{"NET_BIND_SERVICE"}
		}
		seenCap := map[string]bool{}
		for i, c := range rt.Capabilities {
			p := fmt.Sprintf("/runtime/capabilities/%d", i)
			if !slices.Contains(allowedCaps, c) {
				bad(p, msg.New(manifestRuntimeCapabilityNotAllowed, fmt.Sprintf("capability %q is not allowed for the %s profile (%s)", c, rt.Profile, strings.Join(allowedCaps, ", "))).With(map[string]any{"capability": c, "profile": rt.Profile, "allowed": strings.Join(allowedCaps, ", ")}))
			} else if seenCap[c] {
				bad(p, msg.New(manifestRuntimeCapabilityDuplicate, "duplicate capability"))
			}
			seenCap[c] = true
		}
		if rt.Profile == "unprivileged" {
			if len(rt.Devices) > 0 {
				bad("/runtime/devices", msg.New(manifestRuntimeDevicesUnprivileged, "unprivileged profile may not request devices"))
			}
		} else {
			seenDev := map[string]bool{}
			for i, d := range rt.Devices {
				p := fmt.Sprintf("/runtime/devices/%d", i)
				if d != "/dev/net/tun" {
					bad(p, msg.New(manifestRuntimeDeviceNotAllowed, fmt.Sprintf("device %q is not in the Slice 6 allowlist (/dev/net/tun)", d)).With(map[string]any{"device": d}))
				} else if seenDev[d] {
					bad(p, msg.New(manifestRuntimeDeviceDuplicate, "duplicate device"))
				}
				seenDev[d] = true
			}
		}
	}
	seenHost := map[HostAccess]bool{}
	for i, h := range rt.HostAccess {
		p := fmt.Sprintf("/runtime/hostAccess/%d", i)
		if h.Protocol != "tcp" && h.Protocol != "udp" {
			bad(p+"/protocol", msg.New(manifestPortProtocolInvalid, `protocol must be "tcp" or "udp"`))
		}
		if h.Port < 1 || h.Port > 65535 {
			bad(p+"/port", msg.New(manifestPortOutOfRange, "port must be between 1 and 65535"))
		}
		if seenHost[h] {
			bad(p, msg.New(manifestRuntimeHostAccessDuplicate, "duplicate hostAccess entry"))
		}
		seenHost[h] = true
	}
	switch {
	case rt.SettingsActivation != "recreate" && rt.SettingsActivation != "reload":
		bad("/runtime/settingsActivation", msg.New(manifestRuntimeSettingsActivationInvalid, `settingsActivation must be "recreate" or "reload"`))
	case rt.SettingsActivation == "reload" && m.SystemAccess != nil:
		// A Quadlet has no reload: an add-on with system access is recreated.
		bad("/runtime/settingsActivation", msg.New(manifestRuntimeReloadNeedsRootless, "only a rootless add-on reloads its settings"))
	}
	if rt.StopTimeoutSeconds == nil || *rt.StopTimeoutSeconds < 1 || *rt.StopTimeoutSeconds > 10 {
		bad("/runtime/stopTimeoutSeconds", msg.New(manifestRuntimeStopTimeoutOutOfRange, "stopTimeoutSeconds must be between 1 and 10"))
	}
	for i, c := range rt.Command {
		if c == "" || hasControlChar(c) {
			bad(fmt.Sprintf("/runtime/command/%d", i), msg.New(manifestRuntimeCommandInvalid, "command element must be non-empty and contain no control characters"))
		}
	}
	for i, a := range rt.Args {
		if hasControlChar(a) {
			bad(fmt.Sprintf("/runtime/args/%d", i), msg.New(manifestRuntimeArgumentInvalid, "argument must not contain control characters"))
		}
	}
	envKeys := make([]string, 0, len(rt.Env))
	for k := range rt.Env {
		envKeys = append(envKeys, k)
	}
	slices.Sort(envKeys)
	for _, k := range envKeys {
		p := "/runtime/env/" + escapePointer(k)
		reserveEnv(k, p, usedEnv, bad)
		v := rt.Env[k]
		if strings.ContainsRune(v, 0) || strings.ContainsAny(v, "\r\n") {
			bad(p, msg.New(manifestRuntimeEnvValueInvalid, "environment value must not contain NUL bytes or newlines"))
		}
	}
}

func validDigestImage(ref string) bool {
	name, digest, ok := strings.Cut(ref, "@sha256:")
	if !ok || !sha256HexPattern.MatchString(digest) {
		return false
	}
	registry, repo, ok := strings.Cut(name, "/")
	if !ok || registry == "" || repo == "" {
		return false
	}
	host := registry
	if h, port, hasPort := strings.Cut(registry, ":"); hasPort {
		host = h
		if port == "" || port[0] < '1' || port[0] > '9' {
			return false
		}
		for _, c := range port {
			if c < '0' || c > '9' {
				return false
			}
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	}
	if host != "localhost" && (!strings.Contains(host, ".") || len(host) > 253 || !hostnamePattern.MatchString(host)) {
		return false
	}
	for _, seg := range strings.Split(repo, "/") {
		if !repoSegPattern.MatchString(seg) {
			return false
		}
	}
	return true
}

func validURLPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, `\#`) {
		return false
	}
	for _, r := range p {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func reserveEnv(name, path string, usedEnv map[string]string, bad func(p string, m *msg.Error)) {
	if !envNamePattern.MatchString(name) {
		bad(path, msg.New(manifestEnvNameInvalid, "invalid environment variable name"))
	} else if strings.HasPrefix(name, "ANDARU_") {
		bad(path, msg.New(manifestEnvNameReserved, "ANDARU_ prefix is reserved for platform-injected variables"))
	} else if prev, dup := usedEnv[name]; dup {
		bad(path, msg.New(manifestEnvNameDuplicate, fmt.Sprintf("environment variable %q already bound at %s", name, prev)).With(map[string]any{"name": name, "other": prev}))
	} else {
		usedEnv[name] = path
	}
}

func validAddonInterfaceName(name string) bool {
	if !ifNamePattern.MatchString(name) {
		return false
	}
	for _, forbidden := range []string{"en", "eth", "andaru", "podman", "wg", "ipsec", "ovpn"} {
		if strings.HasPrefix(name, forbidden) {
			return false
		}
	}
	return name != "lo"
}

func validContainerPath(p string) bool {
	return strings.HasPrefix(p, "/") && p != "/" && !strings.ContainsRune(p, 0) && path.Clean(p) == p
}

func validRelativePath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return false
	}
	clean := path.Clean(p)
	return clean != "." && clean != ".." && !strings.HasPrefix(clean, "../") && clean == p
}

var (
	forbiddenBusPublish = []string{
		"notification/#", "delivery/#", "alias-fetch/#", "alias-result/#",
		"config/#", "apply/#", "notifications/#",
		"certificate/#", "acme-order/#", "acme-result/#", "ddns-update/#", "ddns-result/#",
	}
	// Add-ons may subscribe to certificate/renewed: it carries no secret.
	forbiddenBusSubscribe = []string{
		"notification/#", "delivery/#", "alias-fetch/#",
		"acme-order/#", "acme-result/#", "ddns-update/#", "ddns-result/#",
	}
)

func validateBus(slug string, b *BusSpec, bad func(p string, m *msg.Error)) {
	allowedNotify := "notification/addon." + slug
	checkList := func(list []BusTopicSpec, basePath, dir string, forbidden []string) {
		seen := map[string]bool{}
		for i, item := range list {
			p := fmt.Sprintf("%s/%d", basePath, i)
			if item.Title.Empty() {
				bad(p+"/title", msg.New(manifestBusTitleRequired, "bus topic title is required"))
			}
			if !validBusFilter(item.Topic) {
				bad(p+"/topic", msg.New(manifestBusTopicInvalid, "invalid bus topic filter"))
				continue
			}
			if seen[item.Topic] {
				bad(p+"/topic", msg.New(manifestBusTopicDuplicate, "duplicate bus topic filter"))
				continue
			}
			seen[item.Topic] = true
			levels := strings.Split(item.Topic, "/")
			if levels[0] == "#" || levels[0] == "+" {
				bad(p+"/topic", msg.New(manifestBusTopicWildcardFirst, "first topic level may not be a wildcard"))
				continue
			}
			if dir == "publish" && item.Topic == allowedNotify {
				continue
			}
			for _, fb := range forbidden {
				if filtersOverlap(item.Topic, fb) {
					bad(p+"/topic", msg.New(manifestBusTopicForbidden, fmt.Sprintf("%s topic %q overlaps forbidden namespace %q", dir, item.Topic, fb)).With(map[string]any{"direction": dir, "topic": item.Topic, "namespace": fb}))
					break
				}
			}
		}
	}
	checkList(b.Publish, "/bus/publish", "publish", forbiddenBusPublish)
	checkList(b.Subscribe, "/bus/subscribe", "subscribe", forbiddenBusSubscribe)
}

func validBusFilter(filter string) bool {
	if filter == "" || strings.ContainsRune(filter, 0) {
		return false
	}
	levels := strings.Split(filter, "/")
	for i, level := range levels {
		switch {
		case level == "":
			return false
		case level == "#":
			if i != len(levels)-1 {
				return false
			}
		case level != "+" && strings.ContainsAny(level, "+#"):
			return false
		}
	}
	return true
}

// filtersOverlap reports whether any concrete topic could match both a and b.
func filtersOverlap(a, b string) bool {
	fa, fb := strings.Split(a, "/"), strings.Split(b, "/")
	for i := 0; ; i++ {
		if i < len(fa) && fa[i] == "#" {
			return true
		}
		if i < len(fb) && fb[i] == "#" {
			return true
		}
		if i == len(fa) && i == len(fb) {
			return true
		}
		if i == len(fa) || i == len(fb) {
			return false
		}
		if fa[i] != "+" && fb[i] != "+" && fa[i] != fb[i] {
			return false
		}
	}
}

// validateProperty checks prop at p; depth is the number of object-lists it sits in, and adds its errors.
func validateProperty(prop *Property, p string, depth int, usedEnv, usedArg, usedSecretFile map[string]string, add func(...FieldError)) {
	bad := func(p string, m *msg.Error) { add(fieldError(p, m)) }
	if prop.Title.Empty() {
		bad(p+"/title", msg.New(manifestPropertyTitleRequired, "property title is required"))
	}
	if prop.Type != "object-list" && (prop.Items != nil || prop.Key != "" || prop.Columns != nil) {
		bad(p, msg.New(manifestPropertyItemsNotObjectList, "items, key and columns are only valid for object-list properties"))
	}
	if prop.Type != "reference" && prop.List != "" {
		bad(p+"/list", msg.New(manifestPropertyListNotReference, "list is only valid for reference properties"))
	}
	if prop.Type != "reference" && prop.Where != nil {
		bad(p+"/where", msg.New(manifestPropertyWhereNotReference, "where is only valid for reference properties"))
	}
	if depth > 0 && prop.Binding != nil {
		bad(p+"/binding", msg.New(manifestPropertyItemBinding, "object-list items take no binding: the list is bound whole"))
	}
	switch prop.Type {
	case "text":
		if prop.Format != "" || prop.Pattern != "" || prop.ItemFormat != "" {
			bad(p, msg.New(manifestPropertyTextFormat, "format and pattern are not valid for text properties"))
		}
		// An env file or argument cannot carry newlines: a text reaches the container only as JSON.
		if depth == 0 && prop.Binding != nil && (prop.Binding.Type != "file" || prop.Binding.Format != "json") {
			bad(p+"/binding", msg.New(manifestPropertyTextBinding, `text properties take only a "file" binding with format "json"`))
		}
		validateLengths(prop, p, bad)
	case "string":
		if prop.Format != "" && !slices.Contains([]string{"hostname", "uri", "ipv4", "ipv6", "cidr", "date", "date-time"}, prop.Format) {
			bad(p+"/format", msg.New(manifestPropertyFormatUnsupported, "unsupported string format"))
		}
		if prop.Pattern != "" {
			if _, err := regexp.Compile(prop.Pattern); err != nil {
				bad(p+"/pattern", msg.New(manifestPropertyPatternInvalid, "invalid regular expression"))
			}
		}
		validateLengths(prop, p, bad)
	case "object-list":
		if depth > 1 {
			bad(p+"/type", msg.New(manifestPropertyObjectListDepth, "object-lists nest at most two levels"))
			break
		}
		if prop.Default != nil {
			bad(p+"/default", msg.New(manifestPropertyObjectListDefault, "object-list properties may not declare a default value; their items may"))
		}
		validateCardinality(prop, p, bad)
		if len(prop.Items) == 0 {
			bad(p+"/items", msg.New(manifestPropertyObjectListItemsEmpty, "object-list requires at least one item"))
		}
		names := map[string]bool{}
		for i := range prop.Items {
			item := &prop.Items[i]
			ip := fmt.Sprintf("%s/items/%d", p, i)
			if !propNamePattern.MatchString(item.Name) {
				bad(ip+"/name", msg.New(manifestPropertyNameInvalid, "invalid property name"))
			} else if names[item.Name] {
				bad(ip+"/name", msg.New(manifestPropertyNameDuplicate, "duplicate property name"))
			}
			names[item.Name] = true
			validateProperty(item, ip, depth+1, usedEnv, usedArg, usedSecretFile, add)
		}
		validateConditions(prop.Items, p+"/items", bad)
		if k := slices.IndexFunc(prop.Items, func(it Property) bool { return it.Name == prop.Key }); k < 0 || prop.Items[k].Type != "string" || !prop.Items[k].Required || prop.Items[k].VisibleWhen != nil || prop.Items[k].Default != nil {
			bad(p+"/key", msg.New(manifestPropertyObjectListKeyInvalid, "key must name a required, unconditional string item without a default"))
		}
		seenCol := map[string]bool{}
		for i, c := range prop.Columns {
			if !names[c] || seenCol[c] {
				bad(fmt.Sprintf("%s/columns/%d", p, i), msg.New(manifestPropertyObjectListColumnsInvalid, "columns must name distinct items"))
			}
			seenCol[c] = true
		}
	case "reference":
		if prop.Default != nil {
			bad(p+"/default", msg.New(manifestPropertyReferenceDefault, "reference properties may not declare a default value"))
		}
	case "string-list":
		if prop.ItemFormat != "" && !slices.Contains([]string{"hostname", "ipv4", "ipv6", "cidr"}, prop.ItemFormat) {
			bad(p+"/itemFormat", msg.New(manifestPropertyItemFormatUnsupported, "unsupported string-list itemFormat"))
		}
		validateCardinality(prop, p, bad)
	case "boolean":
		if prop.Minimum != nil || prop.Maximum != nil {
			bad(p, msg.New(manifestPropertyBooleanBounds, "minimum/maximum are not valid for boolean properties"))
		}
	case "integer":
		if prop.Minimum != nil && prop.Maximum != nil && *prop.Minimum > *prop.Maximum {
			bad(p+"/minimum", msg.New(manifestPropertyMinimumAboveMaximum, "minimum must be <= maximum"))
		}
	case "number":
		bad(p+"/type", msg.New(manifestPropertyTypeNumber, `property type "number" is reserved while Andaru's canonical JSON profile is integer-only; use "integer" or a patterned "string"`))
	case "enum":
		if len(prop.Options) == 0 {
			bad(p+"/options", msg.New(manifestPropertyEnumOptionsEmpty, "enum requires at least one option"))
		}
		seenOpt := map[string]bool{}
		for i, opt := range prop.Options {
			op := fmt.Sprintf("%s/options/%d", p, i)
			if opt.Value == "" || hasControlChar(opt.Value) {
				bad(op+"/value", msg.New(manifestPropertyEnumValueInvalid, "enum option value must be non-empty and contain no control characters"))
			} else if seenOpt[opt.Value] {
				bad(op+"/value", msg.New(manifestPropertyEnumValueDuplicate, "duplicate enum option value"))
			}
			seenOpt[opt.Value] = true
			if opt.Title.Empty() {
				bad(op+"/title", msg.New(manifestPropertyEnumTitleRequired, "enum option title is required"))
			}
		}
		validateCardinality(prop, p, bad)
	case "secret-reference":
		if depth > 0 {
			bad(p+"/type", msg.New(manifestPropertySecretInObjectList, "secret-reference is not supported inside an object-list"))
		}
		if prop.Default != nil {
			bad(p+"/default", msg.New(manifestPropertySecretDefault, "secret-reference properties may not declare a default value"))
		}
	case "zone-reference":
		if prop.Default != nil {
			bad(p+"/default", msg.New(manifestPropertyZoneDefault, "zone-reference properties may not declare a default value"))
		}
	case "certificate-reference":
		if prop.Default != nil {
			bad(p+"/default", msg.New(manifestPropertyCertificateDefault, "certificate-reference properties may not declare a default value"))
		}
		if depth == 0 && (prop.Binding == nil || prop.Binding.Type != "certificate") {
			bad(p+"/binding", msg.New(manifestPropertyCertificateBindingRequired, `certificate-reference requires a "certificate" binding`))
		}
	case "alias-reference":
		bad(p+"/type", msg.New(manifestPropertyTypeReserved, fmt.Sprintf("property type %q is reserved and not yet supported", prop.Type)).With(map[string]any{"type": prop.Type}))
	default:
		bad(p+"/type", msg.New(manifestPropertyTypeUnsupported, fmt.Sprintf("unsupported property type %q", prop.Type)).With(map[string]any{"type": prop.Type}))
	}

	if prop.Default != nil {
		add(validateValue(prop, prop.Default, p+"/default", nil, nil)...)
	}
	if prop.Binding != nil && depth == 0 {
		validateBinding(prop, p+"/binding", usedEnv, usedArg, usedSecretFile, bad)
	}
}

func validateLengths(prop *Property, p string, bad func(p string, m *msg.Error)) {
	if prop.MinLength != nil && *prop.MinLength < 0 {
		bad(p+"/minLength", msg.New(manifestPropertyMinLengthNegative, "minLength must be >= 0"))
	}
	if prop.MaxLength != nil && *prop.MaxLength < 0 {
		bad(p+"/maxLength", msg.New(manifestPropertyMaxLengthNegative, "maxLength must be >= 0"))
	}
	if prop.MinLength != nil && prop.MaxLength != nil && *prop.MinLength > *prop.MaxLength {
		bad(p+"/minLength", msg.New(manifestPropertyMinLengthAboveMax, "minLength must be <= maxLength"))
	}
}

// validateConditions checks each visibleWhen among props, siblings at base: every condition names a sibling enum or
// boolean that is not itself conditional, with values it can take.
func validateConditions(props []Property, base string, bad func(p string, m *msg.Error)) {
	for i := range props {
		vw := props[i].VisibleWhen
		if vw == nil {
			continue
		}
		p := fmt.Sprintf("%s/%d/visibleWhen", base, i)
		if len(vw.All) == 0 {
			bad(p, msg.New(manifestConditionEmpty, "visibleWhen needs at least one condition"))
		}
		for j, c := range vw.All {
			cp := p
			if !vw.single {
				cp = fmt.Sprintf("%s/%d", p, j)
			}
			k := slices.IndexFunc(props, func(s Property) bool { return s.Name == c.Property })
			if k < 0 || props[k].Type != "enum" && props[k].Type != "boolean" {
				bad(cp+"/property", msg.New(manifestConditionPropertyInvalid, "condition must name a sibling enum or boolean property"))
			} else if props[k].VisibleWhen != nil {
				bad(cp+"/property", msg.New(manifestConditionPropertyConditional, "condition may not name a property that is itself conditional"))
			} else {
				validateConditionValues(&props[k], c.In, cp, bad)
			}
		}
	}
}

func validateConditionValues(target *Property, in []string, p string, bad func(p string, m *msg.Error)) {
	if len(in) == 0 {
		bad(p+"/in", msg.New(manifestConditionValuesEmpty, "in needs at least one value"))
	}
	seen := map[string]bool{}
	for i, v := range in {
		ok := target.Type == "boolean" && (v == "true" || v == "false") ||
			target.Type == "enum" && slices.ContainsFunc(target.Options, func(o EnumOption) bool { return o.Value == v })
		if !ok {
			bad(fmt.Sprintf("%s/in/%d", p, i), msg.New(manifestConditionValueUnknown, fmt.Sprintf("%q is not a value of %s", v, target.Name)).With(map[string]any{"value": v, "property": target.Name}))
		} else if seen[v] {
			bad(fmt.Sprintf("%s/in/%d", p, i), msg.New(manifestConditionValueDuplicate, "duplicate value"))
		}
		seen[v] = true
	}
}

// validateReferences checks that every reference among props, at any depth, names a top-level object-list, and that
// its where names an enum item of that list's rows.
func validateReferences(props []Property, base string, top map[string]Property, bad func(p string, m *msg.Error)) {
	for i := range props {
		prop := &props[i]
		p := fmt.Sprintf("%s/%d", base, i)
		if prop.Type == "object-list" {
			validateReferences(prop.Items, p+"/items", top, bad)
		}
		if prop.Type != "reference" {
			continue
		}
		name, ok := strings.CutPrefix(prop.List, "/")
		list, exists := top[name]
		if !ok || !exists || list.Type != "object-list" {
			bad(p+"/list", msg.New(manifestReferenceListInvalid, "list must name a top-level object-list, as a JSON Pointer like /backends"))
			continue
		}
		if prop.Where == nil {
			continue
		}
		if k := slices.IndexFunc(list.Items, func(it Property) bool { return it.Name == prop.Where.Property }); k < 0 || list.Items[k].Type != "enum" {
			bad(p+"/where/property", msg.New(manifestReferenceWhereInvalid, "where must name an enum item of the referenced list"))
		} else {
			validateConditionValues(&list.Items[k], prop.Where.In, p+"/where", bad)
		}
	}
}

func validateCardinality(prop *Property, p string, bad func(p string, m *msg.Error)) {
	if prop.MinItems != nil && *prop.MinItems < 0 {
		bad(p+"/minItems", msg.New(manifestPropertyMinItemsNegative, "minItems must be >= 0"))
	}
	if prop.MaxItems != nil && *prop.MaxItems < 1 {
		bad(p+"/maxItems", msg.New(manifestPropertyMaxItemsBelowOne, "maxItems must be >= 1"))
	}
	if prop.MinItems != nil && prop.MaxItems != nil && *prop.MinItems > *prop.MaxItems {
		bad(p+"/minItems", msg.New(manifestPropertyMinItemsAboveMax, "minItems must be <= maxItems"))
	}
}

func validateBinding(prop *Property, p string, usedEnv, usedArg, usedSecretFile map[string]string, bad func(p string, m *msg.Error)) {
	b := prop.Binding
	if prop.Type == "object-list" && b.Type != "file" {
		bad(p+"/type", msg.New(manifestBindingObjectListNotFile, `object-list properties take only a "file" binding with format "json"`))
		return
	}
	if prop.Type == "text" && (b.Type != "file" || b.Format != "json") {
		return // validateProperty refused it
	}
	isMulti := prop.Type == "string-list" || (prop.Type == "enum" && (prop.MaxItems == nil || *prop.MaxItems > 1))
	switch b.Type {
	case "environment":
		if prop.Type == "secret-reference" {
			bad(p+"/type", msg.New(manifestBindingSecretEnvironment, `secret-reference must use "file" binding, not plaintext "environment"`))
			return
		}
		target := b.Name
		if target == "" {
			target = prop.Name
		}
		reserveEnv(target, p+"/name", usedEnv, bad)
		if b.Style != "" || b.Format != "" || b.Env != "" || b.Prefix != "" {
			bad(p, msg.New(manifestBindingEnvironmentFields, "environment binding does not support style, format, env, or prefix"))
		}
		if isMulti {
			if b.Encoding == nil || b.Encoding.Mode != "join" || b.Encoding.Separator == "" {
				bad(p+"/encoding", msg.New(manifestBindingEnvironmentEncodingRequired, `multi-value environment binding requires encoding { "mode": "join", "separator": "..." }`))
			} else if strings.ContainsRune(b.Encoding.Separator, 0) || strings.ContainsAny(b.Encoding.Separator, "\r\n") {
				bad(p+"/encoding/separator", msg.New(manifestBindingSeparatorNewline, "join separator must not contain NUL bytes or newlines"))
			} else {
				checkEnumJoinSeparator(prop, p, b.Encoding.Separator, bad)
			}
		} else if b.Encoding != nil {
			bad(p+"/encoding", msg.New(manifestBindingEncodingSingleValue, "encoding is only valid for multi-value properties"))
		}
	case "argument":
		if prop.Type == "secret-reference" {
			bad(p+"/type", msg.New(manifestBindingSecretArgument, `secret-reference must use "file" binding, not CLI "argument"`))
			return
		}
		if !argNamePattern.MatchString(b.Name) {
			bad(p+"/name", msg.New(manifestBindingArgumentNameInvalid, "invalid CLI argument name"))
		} else if prev, dup := usedArg[b.Name]; dup {
			bad(p+"/name", msg.New(manifestBindingArgumentDuplicate, fmt.Sprintf("CLI argument %q already bound at %s", b.Name, prev)).With(map[string]any{"name": b.Name, "other": prev}))
		} else {
			usedArg[b.Name] = p
		}
		if b.Format != "" || b.Env != "" || b.Prefix != "" {
			bad(p, msg.New(manifestBindingArgumentFields, "argument binding does not support format, env, or prefix"))
		}
		if b.Style != "" {
			if b.Style != "flag" || prop.Type != "boolean" {
				bad(p+"/style", msg.New(manifestBindingFlagNotBoolean, `style "flag" is only valid on boolean argument bindings`))
			}
		}
		if isMulti {
			if b.Encoding == nil || (b.Encoding.Mode != "join" && b.Encoding.Mode != "repeat") {
				bad(p+"/encoding", msg.New(manifestBindingArgumentEncodingRequired, `multi-value argument binding requires encoding mode "join" or "repeat"`))
			} else if b.Encoding.Mode == "join" {
				if b.Encoding.Separator == "" {
					bad(p+"/encoding/separator", msg.New(manifestBindingSeparatorEmpty, "join encoding requires a non-empty separator"))
				} else if hasControlChar(b.Encoding.Separator) {
					bad(p+"/encoding/separator", msg.New(manifestBindingSeparatorControl, "join separator must not contain control characters"))
				} else {
					checkEnumJoinSeparator(prop, p, b.Encoding.Separator, bad)
				}
			} else if b.Encoding.Separator != "" {
				bad(p+"/encoding/separator", msg.New(manifestBindingSeparatorNotJoin, `separator is only valid for "join" encoding`))
			}
		} else if b.Encoding != nil {
			bad(p+"/encoding", msg.New(manifestBindingEncodingSingleValue, "encoding is only valid for multi-value properties"))
		}
	case "file":
		if prop.Type == "object-list" || prop.Type == "text" {
			if b.Style != "" || b.Encoding != nil || b.Env != "" || b.Prefix != "" || b.CertEnv != "" || b.KeyEnv != "" || b.BundleEnv != "" {
				bad(p, msg.New(manifestBindingJSONFileFields, "a JSON file binding takes only name and format"))
			}
			if b.Format != "json" {
				bad(p+"/format", msg.New(manifestBindingJSONFileFormat, `an object-list or text file binding needs format "json"`))
			}
			if !propNamePattern.MatchString(b.Name) {
				bad(p+"/name", msg.New(manifestBindingFileNameInvalid, "file binding name must match [a-zA-Z][a-zA-Z0-9_]{0,63}"))
			} else if b.Name == "ports" {
				bad(p+"/name", msg.New(manifestBindingFileNameReserved, "the file name ports is reserved for the add-on's ports"))
			} else if prev, dup := usedSecretFile[b.Name]; dup {
				bad(p+"/name", msg.New(manifestBindingFileDuplicate, fmt.Sprintf("file %q already bound at %s", b.Name, prev)).With(map[string]any{"name": b.Name, "other": prev}))
			} else {
				usedSecretFile[b.Name] = p
			}
			return
		}
		if prop.Type != "secret-reference" {
			bad(p+"/type", msg.New(manifestBindingFileType, `file binding is only supported for secret-reference, object-list and text properties`))
			return
		}
		if b.Style != "" || b.Encoding != nil {
			bad(p, msg.New(manifestBindingFileFields, "file binding does not support style or encoding"))
		}
		if !propNamePattern.MatchString(b.Name) {
			bad(p+"/name", msg.New(manifestBindingSecretFileNameInvalid, "secret file binding name must match [a-zA-Z][a-zA-Z0-9_]{0,63}"))
		} else if prev, dup := usedSecretFile[b.Name]; dup {
			bad(p+"/name", msg.New(manifestBindingSecretFileDuplicate, fmt.Sprintf("secret file %q already bound at %s", b.Name, prev)).With(map[string]any{"name": b.Name, "other": prev}))
		} else if envKey := "ANDARU_SECRET_" + strings.ToUpper(b.Name) + "_FILE"; usedEnv[envKey] != "" {
			bad(p+"/name", msg.New(manifestBindingSecretFileCollides, fmt.Sprintf("secret file %q collides with %s on generated variable %s", b.Name, usedEnv[envKey], envKey)).With(map[string]any{"name": b.Name, "other": usedEnv[envKey], "variable": envKey}))
		} else {
			usedSecretFile[b.Name] = p
			usedEnv["ANDARU_SECRET_"+strings.ToUpper(b.Name)+"_FILE"] = p
		}
		if b.Format != "" && b.Format != "raw" && b.Format != "htpasswd" {
			bad(p+"/format", msg.New(manifestBindingFileFormatInvalid, `file binding format must be "raw" or "htpasswd"`))
		}
		if b.Env != "" {
			reserveEnv(b.Env, p+"/env", usedEnv, bad)
			if strings.ContainsRune(b.Prefix, 0) || strings.ContainsAny(b.Prefix, "\r\n") {
				bad(p+"/prefix", msg.New(manifestBindingPrefixInvalid, "prefix must not contain NUL bytes or newlines"))
			}
		} else if b.Prefix != "" {
			bad(p+"/prefix", msg.New(manifestBindingPrefixWithoutEnv, "prefix requires env to be set"))
		}
	case "certificate":
		if prop.Type != "certificate-reference" {
			bad(p+"/type", msg.New(manifestBindingCertificateType, `certificate binding is only supported for certificate-reference properties`))
			return
		}
		if b.Style != "" || b.Encoding != nil || b.Env != "" || b.Prefix != "" {
			bad(p, msg.New(manifestBindingCertificateFields, "certificate binding does not support style, encoding, env, or prefix"))
		}
		upper := strings.ToUpper(b.Name)
		generated := map[string]string{"split": "CERT KEY", "bundle": "BUNDLE"}[b.Format]
		if generated == "" {
			bad(p+"/format", msg.New(manifestBindingCertificateFormatInvalid, `certificate binding format must be "bundle" or "split"`))
		}
		if !propNamePattern.MatchString(b.Name) {
			bad(p+"/name", msg.New(manifestBindingCertificateNameInvalid, "certificate binding name must match [a-zA-Z][a-zA-Z0-9_]{0,63}"))
		} else if prev, dup := usedSecretFile["cert:"+upper]; dup {
			bad(p+"/name", msg.New(manifestBindingCertificateDuplicate, fmt.Sprintf("certificate %q already bound at %s", b.Name, prev)).With(map[string]any{"name": b.Name, "other": prev}))
		} else {
			usedSecretFile["cert:"+upper] = p
			for _, suffix := range strings.Fields(generated) {
				envKey := "ANDARU_CERT_" + upper + "_" + suffix
				if prev := usedEnv[envKey]; prev != "" {
					bad(p+"/name", msg.New(manifestBindingCertificateCollides, fmt.Sprintf("certificate %q collides with %s on generated variable %s", b.Name, prev, envKey)).With(map[string]any{"name": b.Name, "other": prev, "variable": envKey}))
				}
				usedEnv[envKey] = p
			}
		}
		for _, extra := range []struct{ name, value, format string }{{"certEnv", b.CertEnv, "split"}, {"keyEnv", b.KeyEnv, "split"}, {"bundleEnv", b.BundleEnv, "bundle"}} {
			if extra.value == "" {
				continue
			}
			if b.Format != extra.format {
				bad(p+"/"+extra.name, msg.New(manifestBindingCertificateEnvFormat, fmt.Sprintf("%s is only valid for %q certificate bindings", extra.name, extra.format)).With(map[string]any{"field": extra.name, "format": extra.format}))
				continue
			}
			reserveEnv(extra.value, p+"/"+extra.name, usedEnv, bad)
		}
	default:
		bad(p+"/type", msg.New(manifestBindingTypeInvalid, `binding type must be "environment", "argument", "file", or "certificate"`))
	}
}

func checkEnumJoinSeparator(prop *Property, p, sep string, bad func(p string, m *msg.Error)) {
	if prop.Type != "enum" {
		return
	}
	for _, opt := range prop.Options {
		if strings.Contains(opt.Value, sep) {
			bad(p+"/encoding/separator", msg.New(manifestBindingSeparatorInOption, fmt.Sprintf("enum option %q contains join separator %q", opt.Value, sep)).With(map[string]any{"option": opt.Value, "separator": sep}))
			return
		}
	}
}

func validateFormat(format, val string) *msg.Error {
	switch format {
	case "":
		return nil
	case "hostname":
		if !ValidHostname(val) {
			return msg.New(settingsHostnameInvalid, "invalid hostname")
		}
	case "uri":
		u, err := url.Parse(val)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return msg.New(settingsUriInvalid, "invalid URI")
		}
		if u.User != nil {
			return msg.New(settingsUriUserinfo, "URI userinfo is not allowed; use a secret-reference property")
		}
	case "ipv4":
		a, err := netip.ParseAddr(val)
		if err != nil || !a.Is4() {
			return msg.New(settingsIpv4Invalid, "invalid IPv4 address")
		}
	case "ipv6":
		a, err := netip.ParseAddr(val)
		if err != nil || !a.Is6() || a.Zone() != "" || a.Is4In6() {
			return msg.New(settingsIpv6Invalid, "invalid IPv6 address")
		}
	case "cidr":
		if _, err := netip.ParsePrefix(val); err != nil {
			return msg.New(settingsCidrInvalid, "invalid CIDR prefix")
		}
	case "date":
		if _, err := time.Parse("2006-01-02", val); err != nil {
			return msg.New(settingsDateInvalid, "invalid ISO 8601 date (YYYY-MM-DD)")
		}
	case "date-time":
		if _, err := time.Parse(time.RFC3339, val); err != nil {
			return msg.New(settingsDateTimeInvalid, "invalid ISO 8601 date-time (RFC 3339)")
		}
	}
	return nil
}

var socketNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// validateScripts checks the entry points' paths and jobs, and the sockets the handlers may name. The files themselves
// are checked when the catalog entry loads.
func validateScripts(m *Manifest, bad func(p string, m *msg.Error)) {
	seen := map[string]bool{}
	for i, name := range m.Sockets {
		p := fmt.Sprintf("/sockets/%d", i)
		switch {
		case !socketNamePattern.MatchString(name):
			bad(p, msg.New(manifestSocketNameInvalid, "invalid socket name"))
		case seen[name]:
			bad(p, msg.New(manifestSocketNameDuplicate, "duplicate socket name"))
		}
		seen[name] = true
	}
	if len(m.Sockets) > 0 && m.SystemAccess != nil {
		bad("/sockets", msg.New(manifestSocketsNeedRootless, "only a rootless add-on has sockets"))
	}
	reloads := m.Runtime.SettingsActivation == "reload"
	sc := cmp.Or(m.Scripts, &Scripts{})
	entry := func(p, path string) {
		name, ok := strings.CutPrefix(path, "scripts/")
		switch {
		case !ok || !ScriptFileName.MatchString(name):
			bad(p, msg.New(manifestScriptPathInvalid, "a script is scripts/<name>.star"))
		case strings.HasSuffix(name, "_test.star"):
			bad(p, msg.New(manifestScriptIsTest, "a test file is no entry point"))
		}
	}
	if m.Scripts != nil && sc.Render == "" && len(sc.Events) == 0 && sc.Reload == "" {
		bad("/scripts", msg.New(manifestScriptsEmpty, "a scripts section names at least one script"))
	}
	if sc.Render != "" {
		entry("/scripts/render", sc.Render)
	}
	switch {
	case sc.Reload != "" && !reloads:
		bad("/scripts/reload", msg.New(manifestScriptReloadNotReloading, `only an add-on whose settingsActivation is "reload" has a reload handler`))
	case sc.Reload != "":
		entry("/scripts/reload", sc.Reload)
	case reloads:
		bad("/scripts/reload", msg.New(manifestScriptReloadRequired, `an add-on whose settingsActivation is "reload" needs a reload handler`))
	}
	if len(sc.Events) > 0 && m.SystemAccess != nil {
		bad("/scripts/events", msg.New(manifestScriptEventsNeedRootless, "only a rootless add-on handles events"))
	}
	for _, topic := range slices.Sorted(maps.Keys(sc.Events)) {
		p := "/scripts/events/" + escapePointer(topic)
		if m.Bus == nil || !slices.ContainsFunc(m.Bus.Subscribe, func(t BusTopicSpec) bool { return t.Topic == topic }) {
			bad(p, msg.New(manifestScriptEventNotSubscribed, "the topic is not in bus.subscribe"))
		}
		entry(p, sc.Events[topic])
	}
}

// ScriptFiles names every file the add-on's scripts may read: the entry points and what they load, under scripts/,
// and data/. Each is the path in its catalog entry.
func (m *Manifest) ScriptFiles() map[string]string { return m.scriptFiles }

// LiteralTexts are the manifest's user-facing texts written as English rather than as i18n keys. A published
// catalog has none: andaru-addon-lint refuses them, so every text can be translated.
func (m *Manifest) LiteralTexts() []string { return m.literalTexts }
