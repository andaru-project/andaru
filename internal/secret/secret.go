// Package secret holds the types a secret travels in, so that it stays typed until the one call that needs its value
// as a plain string. None of them prints, logs or serializes its value: each shows a marker in its place. The
// internal/secretcheck analyzer holds the places a value becomes a plain string, or is built from one, to its
// allowlist.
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
// (isSet among them) beside it but a value; null leaves s as it is.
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
func (s Secret) Reveal(store Store) (RevealedSecret, bool) {
	v, ok := store.Lookup(s.name)
	if !ok {
		return RevealedSecret{}, false
	}
	value := RevealedSecretValue(v)
	return RevealedSecret{s.String(), &value}, true
}

// RevealedSecret is a loaded secret: its value and the marker it prints as, [secrets.<name>] for a stored secret and
// [secret:<label>] for a credential with no stored name.
type RevealedSecret struct {
	marker string
	// value is behind a pointer: fmt prints a value it reaches by reflection (in an unexported field, or for a bad
	// verb such as %p) without calling its methods, but a nested pointer only as its address.
	value *RevealedSecretValue
}

// Labelled is a credential with no stored name, such as a token made for one request, which prints as
// [secret:<label>].
func Labelled(label, value string) RevealedSecret {
	v := RevealedSecretValue(value)
	return RevealedSecret{"[secret:" + label + "]", &v}
}

// Value is the secret's value, still typed.
func (r RevealedSecret) Value() RevealedSecretValue {
	if r.value == nil {
		return ""
	}
	return *r.value
}

func (r RevealedSecret) String() string {
	if r.marker == "" {
		return "[secret]" // a zero RevealedSecret, which names nothing
	}
	return r.marker
}
func (r RevealedSecret) GoString() string              { return r.String() }
func (r RevealedSecret) Format(f fmt.State, _ rune)    { _, _ = io.WriteString(f, r.String()) }
func (r RevealedSecret) MarshalText() ([]byte, error)  { return []byte(r.String()), nil }
func (r RevealedSecret) MarshalJSON() ([]byte, error)  { return json.Marshal(r.String()) }
func (r RevealedSecret) LogValue() slog.Value          { return slog.StringValue(r.String()) }
func (r *RevealedSecret) UnmarshalText(_ []byte) error { return errDecode }
func (r *RevealedSecret) UnmarshalJSON(_ []byte) error { return errDecode }

// RevealedSecretValue is a secret's value. Helpers take it rather than a string, and only the final call into a
// library converts it, string(v), which gives the value. It prints, logs and serializes as ***, whatever the
// value's length. It lives in locals and arguments only: fmt prints a string
// it reaches by reflection, such as in an unexported field, without calling its methods, so a struct keeps a
// RevealedSecret instead.
type RevealedSecretValue string

const valueMarker = "***"

var errDecode = errors.New("secret: a revealed secret is never decoded")

func (RevealedSecretValue) String() string                { return valueMarker }
func (RevealedSecretValue) GoString() string              { return valueMarker }
func (RevealedSecretValue) Format(f fmt.State, _ rune)    { _, _ = io.WriteString(f, valueMarker) }
func (RevealedSecretValue) MarshalText() ([]byte, error)  { return []byte(valueMarker), nil }
func (RevealedSecretValue) MarshalJSON() ([]byte, error)  { return json.Marshal(valueMarker) }
func (RevealedSecretValue) LogValue() slog.Value          { return slog.StringValue(valueMarker) }
func (*RevealedSecretValue) UnmarshalText(_ []byte) error { return errDecode }
