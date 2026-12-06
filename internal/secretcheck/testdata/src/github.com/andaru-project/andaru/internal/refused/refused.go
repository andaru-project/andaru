// Package refused holds every operation outside the allowlist, but in Allowed, the one function the test allows to
// convert.
package refused

import (
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/andaru-project/andaru/internal/secret"
)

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
	println("x", v)                                 // want `conversion of a SecretValue in internal/refused.bypasses`
	_ = slices.Contains([]secret.SecretValue{v}, v) // moves values, never reads them
	_ = keep(v)
	var g getter
	_ = g.Get()
	_ = *(*string)(&v) // want `conversion of a SecretValue in internal/refused.bypasses`
	s := "x"
	_ = *(*secret.SecretValue)(&s) // want `building a SecretValue from a plain string in internal/refused.bypasses`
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

func keep[T any](t T) T { return t }

type getter interface{ Get() secret.SecretValue } // a helper's, not a reveal

type attempt struct { // want `a SecretValue in an unexported field or a map key in internal/refused,`
	job Job
	n   int
}

type Attempt struct{ Job Job } // exported all the way, so its values print through their methods

type credentials map[string]secret.SecretValue

type embeds struct { // want `a SecretValue in an unexported field or a map key in internal/refused,`
	credentials
}

type embedsPointer struct { // want `a SecretValue in an unexported field or a map key in internal/refused,`
	*credentials
}

type Credentials map[string]secret.SecretValue

type EmbedsExported struct{ Credentials } // an exported embedded field's values print through their methods

type channel struct { // want `a SecretValue in an unexported field or a map key in internal/refused,`
	ch chan secret.SecretValue
}

type pointer struct { // want `a SecretValue in an unexported field or a map key in internal/refused,`
	p *secret.SecretValue
}

// reflects reads and sets the value through reflect, and builds one by fmt scanning.
func reflects(v secret.SecretValue, h holder, raw string, n int, a any) {
	_ = reflect.ValueOf(v).String()                        // want `reflection on a SecretValue in internal/refused.reflects`
	reflect.ValueOf(&v).Elem().SetString(raw)              // want `reflection on a SecretValue in internal/refused.reflects`
	_ = reflect.Indirect(reflect.ValueOf(&h)).Interface()  // want `reflection on a SecretValue in internal/refused.reflects`
	_ = reflect.New(reflect.TypeFor[secret.SecretValue]()) // want `reflection on a SecretValue in internal/refused.reflects`
	_ = reflect.TypeOf([]secret.SecretValue{})             // want `reflection on a SecretValue in internal/refused.reflects`
	_ = reflect.ValueOf(raw).String()                      // a plain string
	_ = reflect.ValueOf(a)                                 // what an any holds is not seen
	_, _ = fmt.Sscan(raw, &v)                              // want `building a SecretValue from a plain string in internal/refused.reflects`
	_, _ = fmt.Sscanf(raw, "%d %s", &n, &v)                // want `building a SecretValue from a plain string in internal/refused.reflects`
	_, _ = fmt.Fscanln(os.Stdin, &v)                       // want `building a SecretValue from a plain string in internal/refused.reflects`
	_, _ = fmt.Scan(&[]secret.SecretValue{})               // want `building a SecretValue from a plain string in internal/refused.reflects`
	_, _ = fmt.Sscan(raw, &n, &raw)                        // no value
	_ = fmt.Sprint(v)                                      // prints through its methods
	_, _ = fmt.Sscan(scanPair(&v))                         // want `building a SecretValue from a plain string in internal/refused.reflects`
}

func scanPair(v *secret.SecretValue) (string, *secret.SecretValue) { return "", v }
