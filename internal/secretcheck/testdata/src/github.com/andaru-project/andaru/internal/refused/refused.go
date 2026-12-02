// Package refused holds every operation outside the allowlist, but in Allowed, the one function the test allows to
// convert.
package refused

import "github.com/andaru-project/andaru/internal/secret"

type myString string

type T struct{}

func leak(store secret.Store, raw string) any {
	v, _ := secret.Ref("K", true).Reveal(store) // want `Secret.Reveal in internal/refused.leak, which internal/secretcheck does not allow`
	reveal := secret.Ref("K", true).Reveal      // want `Secret.Reveal in internal/refused.leak`
	_ = secret.Secret.Reveal                    // want `Secret.Reveal in internal/refused.leak`
	_ = reveal
	_ = string(v)                          // want `conversion of a SecretValue in internal/refused.leak`
	_ = []byte(v + "x")                    // want `conversion of a SecretValue in internal/refused.leak`
	_ = []rune(v)                          // want `conversion of a SecretValue in internal/refused.leak`
	_ = myString(v)                        // want `conversion of a SecretValue in internal/refused.leak`
	_ = secret.SecretValue(raw)            // want `building a SecretValue from a plain string in internal/refused.leak`
	_ = func() string { return string(v) } // want `conversion of a SecretValue in internal/refused.leak`
	_ = secret.SecretValue(v)              // a no-op, still typed
	_ = v + "suffix"                       // still typed
	return any(v)                          // want `conversion of a SecretValue in internal/refused.leak`
}

func (*T) method(v secret.SecretValue) {
	_ = string(v) // want `conversion of a SecretValue in internal/refused.T.method`
}

var global = secret.SecretValue("y") // want `building a SecretValue from a plain string in internal/refused,`

// Allowed may convert a value, and nothing else.
func Allowed(v secret.SecretValue, raw string) string {
	_ = secret.SecretValue(raw) // want `building a SecretValue from a plain string in internal/refused.Allowed`
	return string(v)
}

type revealer interface {
	Reveal(secret.Store) (secret.SecretValue, bool)
}

func plain[S ~string](s S) string { return string(s) }

// bypasses reads the value's bytes without a conversion.
func bypasses(v secret.SecretValue, store secret.Store, b []byte) {
	var r revealer = secret.Ref("K", true)
	_, _ = r.Reveal(store)                // want `Secret.Reveal in internal/refused.bypasses`
	copy(b, v)                            // want `conversion of a SecretValue in internal/refused.bypasses`
	_ = append(b, v...)                   // want `conversion of a SecretValue in internal/refused.bypasses`
	_ = append([]secret.SecretValue{}, v) // still typed
	_ = v[0]                              // want `conversion of a SecretValue in internal/refused.bypasses`
	for range v {                         // want `conversion of a SecretValue in internal/refused.bypasses`
	}
	_ = plain(v)    // want `conversion of a SecretValue in internal/refused.bypasses`
	_ = v[1:] + "x" // still typed
	_ = len(v)
	_ = recover()
}

func _() {
	_ = secret.SecretValue("x") // want `building a SecretValue from a plain string in internal/refused._`
}

type holder struct { // want `a SecretValue in an unexported field or a map key in internal/refused,`
	values map[string]secret.SecretValue
}

type Job struct{ Secrets map[string]secret.SecretValue } // an exported field's values print through their methods

type vals []secret.SecretValue

type named struct { // want `a SecretValue in an unexported field or a map key in internal/refused,`
	v vals
}

type arrayKeys struct { // want `a SecretValue in an unexported field or a map key in internal/refused,`
	m map[[1]secret.SecretValue]bool
}

type loop []loop

type looped struct{ l loop }

var byValue map[secret.SecretValue]int // want `a SecretValue in an unexported field or a map key in internal/refused,`

var values map[string]secret.SecretValue // a map's values print through their methods

func params(v secret.SecretValue) (w secret.SecretValue) { return v } // parameters are not kept
