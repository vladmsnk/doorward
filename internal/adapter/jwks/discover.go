package jwks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Discover reads the issuer's metadata (OpenID Connect Discovery, then
// RFC 8414) and returns its jwks_uri. Metadata that names another issuer
// is refused, as both require.
func Discover(ctx context.Context, issuer string, client *http.Client) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("issuer %q is not an http or https URL without query and fragment", issuer)
	}
	path := strings.TrimRight(u.Path, "/")
	var failed []error
	for _, at := range []string{path + "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server" + path} {
		keys, err := jwksIn(ctx, u.Scheme+"://"+u.Host+at, issuer, client)
		if err == nil {
			return keys, nil
		}
		failed = append(failed, err)
	}
	return "", errors.Join(failed...)
}

func jwksIn(ctx context.Context, metadata, issuer string, client *http.Client) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", metadata, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: status %d", metadata, resp.StatusCode)
	}
	var m struct {
		Issuer string `json:"issuer"`
		JWKS   string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKS)).Decode(&m); err != nil {
		return "", fmt.Errorf("%s: %w", metadata, err)
	}
	if m.Issuer != issuer {
		return "", fmt.Errorf("%s names the issuer %q, not %q: use that name if it is yours", metadata, m.Issuer, issuer)
	}
	keys, err := url.Parse(m.JWKS)
	if err != nil || keys.Host == "" || (keys.Scheme != "https" && !strings.HasPrefix(issuer, "http://")) {
		return "", fmt.Errorf("%s has no usable jwks_uri: %q", metadata, m.JWKS)
	}
	return m.JWKS, nil
}
