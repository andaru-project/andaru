package identity

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"regexp"
	"strings"
)

// The console account admin's password is the web interface admin's (#535). Its hash is SHA-512 crypt(3) ($6$),
// which Fedora's libxcrypt verifies and Go can compute without cgo; yescrypt, Fedora's default, has no Go
// implementation. consoleRounds is the work factor written into each hash.
const consoleRounds = 500_000

const cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// consoleHashForm is exactly what ConsoleHash writes: its rounds, a 16-character salt, and a checksum whose last
// character holds two bits. A restored hash of any other form is refused: its rounds would be the console login's cost.
var consoleHashForm = regexp.MustCompile(`^\$6\$rounds=500000\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{85}[./01]$`)

// ConsoleHash is password's SHA-512 crypt(3) hash for /etc/shadow, with a random salt. It applies no policy: callers
// hash a password the identity store or HashAdminPassword already accepted.
func ConsoleHash(password []byte) []byte {
	salt := make([]byte, 16)
	rand.Read(salt) // never fails: it crashes the program instead
	for i, b := range salt {
		salt[i] = cryptAlphabet[b&0x3f]
	}
	return sha512Crypt(password, salt, consoleRounds)
}

// ValidConsoleHash reports a hash of ConsoleHash's form, the only form the console password helper writes.
func ValidConsoleHash(hash []byte) bool {
	return consoleHashForm.Match(hash)
}

// MatchConsoleHash reports whether hash, of ConsoleHash's form, is password's. Not for untrusted hashes: their rounds
// are the cost.
func MatchConsoleHash(hash, password []byte) bool {
	if !ValidConsoleHash(hash) {
		return false
	}
	parts := strings.Split(string(hash), "$")
	rounds := 0
	fmt.Sscanf(parts[2], "rounds=%d", &rounds)
	return bytes.Equal(sha512Crypt(password, []byte(parts[3]), rounds), hash)
}

// sha512Crypt is Ulrich Drepper's SHA-crypt with SHA-512 (https://www.akkadia.org/drepper/SHA-crypt.txt), rounds
// written out; salt is at most 16 bytes of the crypt alphabet.
func sha512Crypt(key, salt []byte, rounds int) []byte {
	b := sha512.New()
	b.Write(key)
	b.Write(salt)
	b.Write(key)
	sumB := b.Sum(nil)

	a := sha512.New()
	a.Write(key)
	a.Write(salt)
	n := len(key)
	for ; n > 64; n -= 64 {
		a.Write(sumB)
	}
	a.Write(sumB[:n])
	for n = len(key); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(sumB)
		} else {
			a.Write(key)
		}
	}
	c := a.Sum(nil)

	dp := sha512.New()
	for range len(key) {
		dp.Write(key)
	}
	p := repeatTo(dp.Sum(nil), len(key))
	ds := sha512.New()
	for range 16 + int(c[0]) {
		ds.Write(salt)
	}
	s := repeatTo(ds.Sum(nil), len(salt))

	h := sha512.New()
	for i := range rounds {
		h.Reset()
		if i&1 != 0 {
			h.Write(p)
		} else {
			h.Write(c)
		}
		if i%3 != 0 {
			h.Write(s)
		}
		if i%7 != 0 {
			h.Write(p)
		}
		if i&1 != 0 {
			h.Write(c)
		} else {
			h.Write(p)
		}
		c = h.Sum(c[:0])
	}
	clear(p)

	out := fmt.Appendf(nil, "$6$rounds=%d$%s$", rounds, salt)
	for i := range 21 {
		// Bytes i, i+21 and i+42, rotated by i mod 3: the spec's table.
		x, y, z := c[i], c[i+21], c[i+42]
		switch i % 3 {
		case 1:
			x, y, z = y, z, x
		case 2:
			x, y, z = z, x, y
		}
		out = crypt64(out, uint(x)<<16|uint(y)<<8|uint(z), 4)
	}
	return crypt64(out, uint(c[63]), 2)
}

func repeatTo(sum []byte, n int) []byte {
	return bytes.Repeat(sum, n/len(sum)+1)[:n]
}

func crypt64(out []byte, w uint, n int) []byte {
	for range n {
		out = append(out, cryptAlphabet[w&0x3f])
		w >>= 6
	}
	return out
}
