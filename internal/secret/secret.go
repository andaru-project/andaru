// Package secret holds the types a secret travels in, so that it stays typed until the one call that needs its value
// as a plain string. A Secret is a reference, which prints as its name; a SecretValue is the value, which prints as
// ***. The internal/secretcheck analyzer holds revealing a secret, converting its value and building one from a plain
// string to its allowlist.
package secret

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// ValidName reports whether s is a secret's name: 1 to 64 ASCII letters, digits and underscores, not starting with a
// digit.
func ValidName(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// Secret is a reference to a stored secret: its name and whether it is set, never its value. It prints as
// [secrets.<name>].
type Secret struct {
	name  string
	isSet bool
}

// Ref is the reference to the secret name.
func Ref(name string, isSet bool) Secret { return Secret{name, isSet} }

// Name is the secret's name.
func (s Secret) Name() string { return s.name }

// IsSet reports whether the secret has a value.
func (s Secret) IsSet() bool { return s.isSet }

func (s Secret) String() string               { return "[secrets." + s.name + "]" }
func (s Secret) GoString() string             { return s.String() }
func (s Secret) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, s.String()) }
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.String()), nil }
func (s Secret) LogValue() slog.Value         { return slog.StringValue(s.String()) }
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(reference{s.name, s.isSet}) }

// UnmarshalJSON reads a reference as configuration and the API write it, {"secret":"<name>"} with any other field
// (isSet among them) beside it but a value; null leaves s as it is. Its isSet is what the input says, not the store.
func (s *Secret) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		return nil
	}
	var r struct {
		reference
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	if !ValidName(r.Secret) || r.Value != nil && string(r.Value) != "null" {
		return errors.New("secret: a reference is a valid secret name, without its value")
	}
	*s = Secret{r.Secret, r.IsSet}
	return nil
}

// reference is a Secret's JSON: the shape the API shows a secret field in.
type reference struct {
	Secret string `json:"secret"`
	IsSet  bool   `json:"isSet"`
}

// Store gives a stored secret's value by its name.
type Store interface {
	Lookup(name string) (value string, ok bool)
}

// Map is a Store of plain values by name, such as andaru-outbound's secrets file.
type Map map[string]string

func (m Map) Lookup(name string) (string, bool) {
	v, ok := m[name]
	return v, ok
}

// Reveal loads the secret's value from store; false when store has none.
func (s Secret) Reveal(store Store) (SecretValue, bool) {
	v, ok := store.Lookup(s.name)
	return SecretValue(v), ok
}

// SecretValue is a secret's value. Helpers take it rather than a string, and only the final call into a library
// converts it, string(v), which gives the value. It prints, logs and serializes as ***, whatever the value's length,
// for every fmt verb but %p, whose bad-verb text fmt prints past Format.
// fmt reaches a string in an unexported field by reflection, past these methods, so the value is kept there only
// as the checker allows.
type SecretValue string

const valueMarker = "***"

func (SecretValue) String() string                { return valueMarker }
func (SecretValue) GoString() string              { return valueMarker }
func (SecretValue) Format(f fmt.State, _ rune)    { _, _ = io.WriteString(f, valueMarker) }
func (SecretValue) MarshalText() ([]byte, error)  { return []byte(valueMarker), nil }
func (SecretValue) MarshalJSON() ([]byte, error)  { return json.Marshal(valueMarker) }
func (SecretValue) LogValue() slog.Value          { return slog.StringValue(valueMarker) }
func (*SecretValue) UnmarshalText(_ []byte) error { return errDecode }

var errDecode = errors.New("secret: a secret's value is never decoded")
