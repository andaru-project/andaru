package config

import "strings"

// textAsTyped are the texts of written objects that keep the white space around them, by their paths (# is each item of a list),
// each with the reason. All others are trimmed: TestWrittenTextsTrimmed goes through the schema, so a new field is trimmed unless it
// is named here.
var textAsTyped = map[Collection]map[string]string{
	CollectionIPsec:  {"/auth/eapUsers/#/passwordRef/set": "strongSwan checks what the user types on a device, which Andaru cannot trim"},
	CollectionAddons: {"/settings": "an add-on may check what its users type, and its settings may be files"},
	CollectionCAs: {
		"/subject":    certAsTyped,
		"/certPem":    pemAsTyped,
		"/crl/pem":    pemAsTyped,
		"/keyRef/set": pemAsTyped,
	},
	CollectionCertificates: {
		"/subject":    certAsTyped,
		"/sans/#":     certAsTyped,
		"/certPem":    pemAsTyped,
		"/chainPem":   pemAsTyped,
		"/keyRef/set": pemAsTyped,
	},
	CollectionTLSCryptKeys: {"/keyRef/set": pemAsTyped},
	CollectionACMEAccounts: {"/accountKeyRef/set": pemAsTyped},
	CollectionOIDC: {
		"/caCertificate": pemAsTyped,
		"/roles/#/group": "it has to equal the group's name at the provider, and another name must not get the role",
	},
	CollectionDHCP:  {"/options/#/data": optionAsTyped},
	CollectionDHCP6: {"/options/#/data": optionAsTyped},
	CollectionDDNS: {
		"/settings/body":             "it is sent as it is",
		"/settings/success/contains": "a space can be part of what the answer has to hold",
		"/settings/success/regex":    "a space can be part of what the answer has to match",
	},
	CollectionPfBlockerNGIPFeeds:  {"/text": fileAsTyped},
	CollectionPfBlockerNGDNSFeeds: {"/text": fileAsTyped},
	CollectionPfBlockerNGScripts:  {"/content": fileAsTyped},
	CollectionPfBlockerNGHooks:    {"/content": fileAsTyped},
}

const (
	pemAsTyped    = "every reader skips white space around PEM, and files that join several need the last line break"
	certAsTyped   = "nobody types it: it is read from the certificate, and has to equal what stands there"
	optionAsTyped = "it is sent as it is, and a space can be part of it"
	fileAsTyped   = "it is a text of lines, in which indentation and the last line break belong"
)

// trimWritten removes the white space around the texts of a written object, before any check: it easily comes along with what is
// pasted. What was saved earlier stays as it is until it is written again, as a saved configuration has to read back byte for byte.
func trimWritten(collection Collection, value map[string]any) {
	trimTexts(textAsTyped[collection], value)
}

// TrimTexts removes the white space around every text in a value, for a check made before the value is written.
func TrimTexts(value map[string]any) { trimTexts(nil, value) }

// trimTexts takes the exceptions by their paths from value on. A path is not built, as its length times the number of values below it
// is no small work where a name is long.
func trimTexts(asTyped map[string]string, value any) any {
	if asTyped[""] != "" {
		return value
	}
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case []any:
		items := asTypedBelow(asTyped, "#")
		for i := range v {
			v[i] = trimTexts(items, v[i])
		}
	case map[string]any:
		for name := range v {
			v[name] = trimTexts(asTypedBelow(asTyped, name), v[name])
		}
	}
	return value
}

// asTypedBelow are the exceptions in the field name, by their paths from it on.
func asTypedBelow(asTyped map[string]string, name string) map[string]string {
	var below map[string]string
	for path, reason := range asTyped {
		first, rest, more := strings.Cut(path[1:], "/")
		if first != name {
			continue
		}
		if below == nil {
			below = map[string]string{}
		}
		if more {
			rest = "/" + rest
		}
		below[rest] = reason
	}
	return below
}

// trimBatch puts the trimmed values in the batch as it was sent, for the check of its shape.
func trimBatch(wire any, values []map[string]any) {
	batch, _ := wire.(map[string]any)
	operations, _ := batch["operations"].([]any)
	for i, operation := range operations {
		if o, ok := operation.(map[string]any); ok && i < len(values) && values[i] != nil {
			o["value"] = values[i]
		}
	}
}
