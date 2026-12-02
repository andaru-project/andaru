// Package secret is a stub of the real one: the types and functions the analyzer looks for.
package secret

type Secret struct{ name string }

type Store interface{ Lookup(string) (string, bool) }

func Ref(name string, isSet bool) Secret { return Secret{name} }

func (s Secret) Reveal(store Store) (RevealedSecret, bool) {
	v, ok := store.Lookup(s.name)
	return RevealedSecret{RevealedSecretValue(v)}, ok
}

type RevealedSecret struct{ value RevealedSecretValue }

func Labelled(label, value string) RevealedSecret { return RevealedSecret{RevealedSecretValue(value)} }

func (r RevealedSecret) Value() RevealedSecretValue { return r.value }

type RevealedSecretValue string
