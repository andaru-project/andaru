// Package metrics is andaru-metrics, the unprivileged listener that serves the box's metrics to scrapers.
package metrics

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
)

// The files systemd's LoadCredential=metrics:DIR hands the listener, named credential_file.
const (
	configFile      = "metrics_metrics.json"
	certificateFile = "metrics_metrics.crt"
	keyFile         = "metrics_metrics.key"
)

// Auth is how a scraper proves itself: method basic (Username and Digest), bearer (Digest) or none.
// Digest is the lowercase hexadecimal SHA-256 of the password or token.
type Auth struct {
	Method   string `json:"method"`
	Username string `json:"username,omitempty"`
	Digest   string `json:"digest,omitempty"`
}

// Config is metrics.json, and the certificate loaded beside it when TLS is set.
type Config struct {
	// Interfaces and Addresses are where the listener listens: every address the interfaces hold, and Addresses.
	Interfaces   []string     `json:"interfaces"`
	Addresses    []netip.Addr `json:"addresses"`
	Port         int          `json:"port"`
	TLS          bool         `json:"tls"`
	NodeExporter bool         `json:"nodeExporter"`
	Auth         Auth         `json:"auth"`

	Certificate *tls.Certificate `json:"-"`
}

// LoadConfig reads the listener's credentials from dir: metrics.json, and its certificate and key when it asks for TLS.
func LoadConfig(dir string) (Config, error) {
	data, err := os.ReadFile(filepath.Join(dir, configFile))
	if err != nil {
		return Config{}, err
	}
	config, err := parseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", configFile, err)
	}
	if config.TLS {
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, certificateFile), filepath.Join(dir, keyFile))
		if err != nil {
			return Config{}, fmt.Errorf("load TLS certificate: %w", err)
		}
		config.Certificate = &pair
	}
	return config, nil
}

func parseConfig(data []byte) (Config, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("data after the configuration")
	}
	if config.Port < 1 || config.Port > 65535 {
		return Config{}, fmt.Errorf("port %d is not 1-65535", config.Port)
	}
	a := config.Auth
	switch a.Method {
	case "basic":
		if a.Username == "" {
			return Config{}, errors.New("basic auth needs a username")
		}
	case "bearer":
		if a.Username != "" {
			return Config{}, errors.New("bearer auth takes no username")
		}
	case "none":
		if a.Username != "" || a.Digest != "" {
			return Config{}, errors.New("auth none takes no username or digest")
		}
		return config, nil
	default:
		return Config{}, fmt.Errorf("unknown auth method %q", a.Method)
	}
	if _, err := decodeDigest(a.Digest); err != nil {
		return Config{}, err
	}
	return config, nil
}

func decodeDigest(digest string) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != digest {
		return out, errors.New("digest is not a lowercase hexadecimal SHA-256")
	}
	copy(out[:], raw)
	return out, nil
}
