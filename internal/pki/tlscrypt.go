package pki

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/secret"
)

// TLSCryptKind is what an OpenVPN tls-crypt key is, which says the directive that uses it and the role that may.
type TLSCryptKind int

const (
	TLSCryptInvalid  TLSCryptKind = iota
	TLSCryptV1                    // a static key every peer shares: tls-crypt
	TLSCryptV2Server              // a server's tls-crypt-v2 key, which wraps each client's key
	TLSCryptV2Client              // a client's tls-crypt-v2 key: its own key and that key wrapped for its server
)

// String is the kind's name in the API: static, v2-server or v2-client, or empty.
func (k TLSCryptKind) String() string {
	return [...]string{"", "static", "v2-server", "v2-client"}[k]
}

const (
	staticKeyBegin = "-----BEGIN OpenVPN Static key V1-----"
	staticKeyEnd   = "-----END OpenVPN Static key V1-----"
	v2ServerPEM    = "OpenVPN tls-crypt-v2 server key"
	v2ClientPEM    = "OpenVPN tls-crypt-v2 client key"
	// The sizes OpenVPN's tls_crypt.c uses: a server key is one struct key (cipher and HMAC keys of 64 bytes each), a
	// client key two, and a wrapped key a tag, the client key and its metadata encrypted, and their length.
	v2ServerKeyLen = 128
	v2ClientKeyLen = 256
	v2TagLen       = 32
	v2MaxWrapped   = 1024
)

// TLSCryptV2ServerKey generates an OpenVPN tls-crypt-v2 server key, as openvpn --genkey tls-crypt-v2-server writes it.
func TLSCryptV2ServerKey() (secret.SecretValue, error) {
	key := make([]byte, v2ServerKeyLen)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return secret.SecretValue(pem.EncodeToMemory(&pem.Block{Type: v2ServerPEM, Bytes: key})), nil
}

// TLSCryptV2ClientKey generates a client key for server, a tls-crypt-v2 server key, as openvpn --genkey
// tls-crypt-v2-client does: a random key, and that key wrapped with the server's so that only the server can read it.
// Its metadata is empty user data rather than OpenVPN's default creation time, which nothing here checks.
func TLSCryptV2ClientKey(server secret.SecretValue) (secret.SecretValue, error) {
	b, ok := pemBody([]byte(server), v2ServerPEM)
	if !ok || len(b) != v2ServerKeyLen {
		return "", errors.New("not a tls-crypt-v2 server key")
	}
	// AES-256-CTR takes the first 32 bytes of the cipher key, HMAC-SHA256 the first 32 of the HMAC key.
	block, err := aes.NewCipher(b[:32])
	if err != nil {
		return "", err
	}
	plain := make([]byte, v2ClientKeyLen, v2ClientKeyLen+1)
	if _, err := rand.Read(plain); err != nil {
		return "", err
	}
	plain = append(plain, 0x00) // metadata: user data, none
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(v2TagLen+len(plain)+len(length)))
	mac := hmac.New(sha256.New, b[64:96])
	mac.Write(length[:])
	mac.Write(plain)
	tag := mac.Sum(nil)
	encrypted := make([]byte, len(plain))
	cipher.NewCTR(block, tag[:aes.BlockSize]).XORKeyStream(encrypted, plain)
	return secret.SecretValue(pem.EncodeToMemory(&pem.Block{Type: v2ClientPEM, Bytes: slices.Concat(plain[:v2ClientKeyLen], tag, encrypted, length[:])})), nil
}

// TLSCryptKeyKind says what key is: an OpenVPN 2048-bit static key (16 lines of 32 hex digits between its markers), a
// tls-crypt-v2 server key or a tls-crypt-v2 client key, or none.
func TLSCryptKeyKind(value secret.SecretValue) TLSCryptKind {
	key := []byte(value)
	if b, ok := pemBody(key, v2ServerPEM); ok {
		if len(b) == v2ServerKeyLen {
			return TLSCryptV2Server
		}
		return TLSCryptInvalid
	}
	if b, ok := pemBody(key, v2ClientPEM); ok {
		// The wrapped part is a tag, the client key and its metadata encrypted, and its own length.
		wrapped := b[min(len(b), v2ClientKeyLen):]
		if n := len(wrapped); n >= v2TagLen+v2ClientKeyLen+2 && n <= v2MaxWrapped && int(binary.BigEndian.Uint16(wrapped[n-2:])) == n {
			return TLSCryptV2Client
		}
		return TLSCryptInvalid
	}
	normalized := strings.ReplaceAll(string(key), "\r\n", "\n")
	lines := strings.Split(strings.TrimSpace(normalized), "\n")
	if len(lines) != 18 || lines[0] != staticKeyBegin || lines[17] != staticKeyEnd {
		return TLSCryptInvalid
	}
	for _, line := range lines[1:17] {
		if _, err := hex.DecodeString(line); err != nil || len(line) != 32 {
			return TLSCryptInvalid
		}
	}
	return TLSCryptV1
}

// TLSCryptKeyBlock is a pasted key without what may come before it: blank lines and the # comments openvpn --genkey
// writes above a static key. Anything else before the key, such as the rest of a profile, is left for
// TLSCryptKeyKind to refuse.
func TLSCryptKeyBlock(paste secret.SecretValue) secret.SecretValue {
	lines := strings.Split(strings.ReplaceAll(string(paste), "\r\n", "\n"), "\n")
	i := 0
	for i < len(lines) && (strings.TrimSpace(lines[i]) == "" || strings.HasPrefix(strings.TrimSpace(lines[i]), "#")) {
		i++
	}
	return secret.SecretValue(strings.TrimSpace(strings.Join(lines[i:], "\n")) + "\n")
}

// pemBody is the bytes of key when it is one PEM block of type kind and nothing else.
func pemBody(key []byte, kind string) ([]byte, bool) {
	block, rest := pem.Decode(key)
	// pem.Decode skips any text before the block; a key is the block alone.
	if block == nil || !bytes.HasPrefix(bytes.TrimSpace(key), []byte("-----BEGIN ")) || block.Type != kind || len(block.Headers) != 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, false
	}
	return block.Bytes, true
}
