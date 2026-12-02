// Package refused holds every operation outside the allowlist, but in Allowed, the one function the test allows.
package refused

import "github.com/andaru-project/andaru/internal/secret"

type myString string

type T struct{}

func leak(store secret.Store, raw string) any {
	r, _ := secret.Ref("K", true).Reveal(store) // want `Secret.Reveal in internal/refused.leak, which internal/secretcheck does not allow`
	v := r.Value()                              // want `RevealedSecret.Value in internal/refused.leak`
	value := r.Value                            // want `RevealedSecret.Value in internal/refused.leak`
	_ = secret.RevealedSecret.Value             // want `RevealedSecret.Value in internal/refused.leak`
	_ = value
	_ = string(v)                          // want `conversion of a RevealedSecretValue in internal/refused.leak`
	_ = []byte(v + "x")                    // want `conversion of a RevealedSecretValue in internal/refused.leak`
	_ = []rune(v)                          // want `conversion of a RevealedSecretValue in internal/refused.leak`
	_ = myString(v)                        // want `conversion of a RevealedSecretValue in internal/refused.leak`
	_ = secret.RevealedSecretValue(raw)    // want `building a revealed secret from a plain value in internal/refused.leak`
	_ = secret.Labelled("bearer", raw)     // want `building a revealed secret from a plain value in internal/refused.leak`
	_ = func() string { return string(v) } // want `conversion of a RevealedSecretValue in internal/refused.leak`
	_ = secret.RevealedSecretValue(v)      // a no-op, still typed
	_ = v + "suffix"                       // still typed
	return any(v)                          // want `conversion of a RevealedSecretValue in internal/refused.leak`
}

func (*T) method(r secret.RevealedSecret) {
	_ = r.Value() // want `RevealedSecret.Value in internal/refused.T.method`
}

var global = secret.Labelled("x", "y") // want `building a revealed secret from a plain value in internal/refused,`

// Allowed may take a value and convert it, and nothing else.
func Allowed(r secret.RevealedSecret, raw string) string {
	_ = secret.RevealedSecretValue(raw) // want `building a revealed secret from a plain value in internal/refused.Allowed`
	return string(r.Value())
}

type valuer interface {
	Value() secret.RevealedSecretValue
}

func plain[S ~string](s S) string { return string(s) }

// bypasses reads the value's bytes without a conversion.
func bypasses(r secret.RevealedSecret, b []byte) {
	v := r.Value()                                // want `RevealedSecret.Value in internal/refused.bypasses`
	var x valuer = r                              //
	_ = x.Value()                                 // want `RevealedSecret.Value in internal/refused.bypasses`
	copy(b, v)                                    // want `conversion of a RevealedSecretValue in internal/refused.bypasses`
	_ = append(b, v...)                           // want `conversion of a RevealedSecretValue in internal/refused.bypasses`
	_ = append([]secret.RevealedSecretValue{}, v) // still typed
	_ = v[0]                                      // want `conversion of a RevealedSecretValue in internal/refused.bypasses`
	for range v {                                 // want `conversion of a RevealedSecretValue in internal/refused.bypasses`
	}
	_ = plain(v)    // want `conversion of a RevealedSecretValue in internal/refused.bypasses`
	_ = v[1:] + "x" // still typed
	_ = len(v)
}

func _() {
	_ = secret.Labelled("x", "y") // want `building a revealed secret from a plain value in internal/refused._`
}

type holder struct { // want `a RevealedSecretValue in a struct field or map key in internal/refused,`
	values map[string]secret.RevealedSecretValue
}

type embeds struct { // want `a RevealedSecretValue in a struct field or map key in internal/refused,`
	secret.RevealedSecretValue
}

type kept struct {
	secrets map[string]secret.RevealedSecret
} // a RevealedSecret hides its value

var byValue map[secret.RevealedSecretValue]int // want `a RevealedSecretValue in a struct field or map key in internal/refused,`

var values map[string]secret.RevealedSecretValue // a map's values print through their methods

func params(v secret.RevealedSecretValue) (w secret.RevealedSecretValue) { return v } // parameters are not kept

type vals []secret.RevealedSecretValue

type named struct { // want `a RevealedSecretValue in a struct field or map key in internal/refused,`
	v vals
}

type loop []loop

type looped struct{ l loop }

func recovers() { _ = recover() }

type arrayKeys struct { // want `a RevealedSecretValue in a struct field or map key in internal/refused,`
	m map[[1]secret.RevealedSecretValue]bool
}
