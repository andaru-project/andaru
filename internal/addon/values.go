package addon

// The values of manifest fields that take one of a fixed set. Not all such fields are here yet: manifest.go checks the others.

// Profile is what an add-on's container may do.
type Profile string

const (
	ProfileUnprivileged     Profile = "unprivileged"
	ProfileNetworkInterface Profile = "network-interface"
)

// Activation is how an add-on takes changed settings.
type Activation string

const (
	ActivationRecreate Activation = "recreate"
	ActivationReload   Activation = "reload"
)

// Exposure is where an endpoint is reached from.
type Exposure string

const (
	ExposureInternal Exposure = "internal" // loopback only
	ExposureManaged  Exposure = "managed"
)

// LogSourceType is where an add-on's log comes from: its container's output, or a file in its storage.
type LogSourceType string

const (
	LogSourceRuntime LogSourceType = "runtime"
	LogSourceFile    LogSourceType = "file"
)

// PropertyType is the type of a setting's value.
type PropertyType string

const (
	TypeString               PropertyType = "string"
	TypeText                 PropertyType = "text"
	TypeStringList           PropertyType = "string-list"
	TypeBoolean              PropertyType = "boolean"
	TypeInteger              PropertyType = "integer"
	TypeNumber               PropertyType = "number" // refused
	TypeEnum                 PropertyType = "enum"
	TypeObjectList           PropertyType = "object-list"
	TypeReference            PropertyType = "reference"
	TypeZoneReference        PropertyType = "zone-reference"
	TypeSecretReference      PropertyType = "secret-reference"
	TypeCertificateReference PropertyType = "certificate-reference"
	TypeAliasReference       PropertyType = "alias-reference" // reserved: refused
)

// PropertyFormat narrows what a string setting, or an item of a list of them, holds. FormatTrust is a certificate
// reference's: the certificate is there to be trusted, so its key is never placed.
type PropertyFormat string

const (
	FormatHostname PropertyFormat = "hostname"
	FormatURI      PropertyFormat = "uri"
	FormatIPv4     PropertyFormat = "ipv4"
	FormatIPv6     PropertyFormat = "ipv6"
	FormatCIDR     PropertyFormat = "cidr"
	FormatDate     PropertyFormat = "date"
	FormatDateTime PropertyFormat = "date-time"
	FormatTrust    PropertyFormat = "trust"
)

// BindingType is how a setting reaches the container.
type BindingType string

const (
	BindEnvironment BindingType = "environment"
	BindArgument    BindingType = "argument"
	BindFile        BindingType = "file"
	BindCertificate BindingType = "certificate"
)

// BindingStyle is how an argument binding passes its value: with it, or StyleFlag.
type BindingStyle string

// StyleFlag passes the argument alone, when the setting is on.
const StyleFlag BindingStyle = "flag"

// BindingFormat is the form a file or certificate binding writes.
type BindingFormat string

const (
	BindFormatJSON     BindingFormat = "json"
	BindFormatRaw      BindingFormat = "raw"
	BindFormatHtpasswd BindingFormat = "htpasswd"
	BindFormatSplit    BindingFormat = "split"  // the certificate and its key, a file each
	BindFormatBundle   BindingFormat = "bundle" // both in one file
)

// EncodingMode is how a list becomes environment variables or arguments.
type EncodingMode string

const (
	EncodeJoin   EncodingMode = "join"   // one value, its items joined by the separator
	EncodeRepeat EncodingMode = "repeat" // the argument once per item
)
