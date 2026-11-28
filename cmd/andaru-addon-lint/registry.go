package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
)

const maxManifestBytes = 4 << 20

var challengeParam = regexp.MustCompile(`(\w+)="([^"]*)"`)

// registryScheme is replaced by tests that serve the registry over plain HTTP.
var registryScheme = "https"

const manifestAccept = "application/vnd.oci.image.index.v1+json, " +
	"application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.oci.image.manifest.v1+json, " +
	"application/vnd.docker.distribution.manifest.v2+json"

// checkImageTag asks the upstream registry which digest runtime.imageTag names and fails unless it is the
// pinned digest and that digest is a multi-arch index (Andaru ships for amd64 and aarch64).
func checkImageTag(c *http.Client, m *addon.Manifest) error {
	name, digest, _ := strings.Cut(m.Runtime.Image, "@")
	host, repo, _ := strings.Cut(name, "/")
	if host == "docker.io" || host == "index.docker.io" {
		host = "registry-1.docker.io"
		if !strings.Contains(repo, "/") {
			repo = "library/" + repo
		}
	}
	body, err := fetchManifest(c, host, repo, m.Runtime.ImageTag)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != digest {
		return fmt.Errorf("tag %s resolves to %s, but runtime.image pins %s", m.Runtime.ImageTag, got, digest)
	}
	var index struct {
		Manifests []struct {
			Platform struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(body, &index); err != nil {
		return fmt.Errorf("tag %s: manifest is not JSON: %w", m.Runtime.ImageTag, err)
	}
	// An index can still be single-platform (buildx adds an unknown/unknown attestation entry), so look
	// for every platform Andaru ships on rather than at the media type.
	if len(index.Manifests) == 0 {
		return errors.New("pinned digest lists no platform images (a single-platform manifest?); pin the multi-arch index digest")
	}
	platforms := map[string]bool{}
	for _, e := range index.Manifests {
		platforms[e.Platform.OS+"/"+e.Platform.Architecture] = true
	}
	for _, want := range []string{"linux/amd64", "linux/arm64"} {
		if !platforms[want] {
			return fmt.Errorf("pinned digest has no %s image; Andaru needs a multi-arch index with linux/amd64 and linux/arm64", want)
		}
	}
	return nil
}

func fetchManifest(c *http.Client, host, repo, tag string) ([]byte, error) {
	u := registryScheme + "://" + host + "/v2/" + repo + "/manifests/" + tag
	resp, err := getManifest(c, u, "")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("WWW-Authenticate")
		resp.Body.Close()
		token, err := anonymousToken(c, challenge)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", u, err)
		}
		if resp, err = getManifest(c, u, token); err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", u, err)
	}
	if len(body) > maxManifestBytes {
		return nil, fmt.Errorf("%s: manifest larger than %d bytes", u, maxManifestBytes)
	}
	return body, nil
}

func getManifest(c *http.Client, u, token string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", manifestAccept)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return c.Do(req)
}

// anonymousToken follows a Bearer challenge (the Docker registry token flow) without credentials, which
// is all a public upstream image needs.
func anonymousToken(c *http.Client, challenge string) (string, error) {
	scheme, params, ok := strings.Cut(challenge, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", fmt.Errorf("registry requires %q authentication; only public images can be checked", scheme)
	}
	var realm string
	q := url.Values{}
	// Quoted values may hold commas (scope="repository:x:pull,push"), so match pairs, not split on ",".
	for _, kv := range challengeParam.FindAllStringSubmatch(params, -1) {
		switch kv[1] {
		case "realm":
			realm = kv[2]
		case "service", "scope":
			q.Set(kv[1], kv[2])
		}
	}
	if realm == "" {
		return "", errors.New("bearer challenge has no realm")
	}
	tokenURL, err := url.Parse(realm)
	if err != nil {
		return "", fmt.Errorf("bearer realm: %w", err)
	}
	query := tokenURL.Query()
	for k, v := range q {
		query[k] = v
	}
	tokenURL.RawQuery = query.Encode()
	resp, err := c.Get(tokenURL.String())
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token request: %s", resp.Status)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return "", fmt.Errorf("token response: %w", err)
	}
	token := cmp.Or(tok.Token, tok.AccessToken)
	if token == "" {
		return "", errors.New("token response holds no token")
	}
	return token, nil
}
