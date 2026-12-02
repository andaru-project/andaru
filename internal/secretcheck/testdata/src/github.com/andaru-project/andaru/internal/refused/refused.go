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
