// Package allowed is on the test's allowlist for every operation.
package allowed

import "github.com/andaru-project/andaru/internal/secret"

func send(store secret.Store) []byte {
	r, _ := secret.Ref("K", true).Reveal(store)
	v := r.Value()
	token := "Bearer " + v
	_ = secret.Labelled("bearer", "x")
	_ = secret.RevealedSecretValue(string(token))
	return []byte(v)
}
