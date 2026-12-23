package idp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const (
	secretsIgnore  = "ignore"
	secretsDerived = "derived"
)

var errUnknownClient = errors.New("unknown client: register it, or use the host name of an application under a trusted domain as its client ID")

// client is an application allowed to sign users in. Configured clients come from
// [[oidc.clients]] or the admin page; any other client ID is accepted when it is a
// host name under a trusted domain, and then may only receive tokens at that host.
type client struct {
	id           string
	name         string
	secret       string
	secretSHA256 string
	// host is where a client without redirect URI patterns receives tokens.
	host     string
	patterns []string
	groups   []string
	loginURL func(string) string
	// public is true for a client without a secret, which must use PKCE.
	public bool
	// allowed are the redirect URIs of the request being handled that this client
	// may use: zitadel only accepts listed URIs.
	allowed []string
}

// lookupClient returns the configured client with this ID, or an implicit client
// when the ID names a host under a trusted domain.
func (p *Provider) lookupClient(id string) (*client, error) {
	s := p.settings.Load()
	host := strings.ToLower(id)
	if c, ok := s.clients[id]; ok {
		return &client{
			id:           c.id,
			name:         firstOf(c.name, host),
			secret:       c.secret,
			secretSHA256: c.secretSHA256,
			host:         host,
			patterns:     c.redirectURIs,
			groups:       c.groups,
			loginURL:     p.loginURL,
			public:       c.secret == "" && c.secretSHA256 == "" && p.cfg.ClientSecrets != secretsDerived,
		}, nil
	}
	// An implicit client's ID is its host name in lower case, and isn't another case of
	// a configured client's ID, so that one application has one set of limits.
	if id != host || s.configuredHost(host) || !trustedHost(s.trustedDomains, host) ||
		host == strings.ToLower(p.issuer.Hostname()) {
		return nil, errUnknownClient
	}
	return &client{id: id, name: host, host: host, loginURL: p.loginURL, public: p.cfg.ClientSecrets != secretsDerived}, nil
}

// requestClient is lookupClient for zitadel, which checks a request's redirect URIs
// against the client's: it is given those the request names that the client allows.
func (p *Provider) requestClient(ctx context.Context, id string) (*client, error) {
	c, err := p.lookupClient(id)
	if err != nil {
		return nil, err
	}
	uris, _ := ctx.Value(redirectsKey{}).([]string)
	for _, uri := range uris {
		if c.redirectAllowed(uri) {
			c.allowed = append(c.allowed, uri)
		}
	}
	return c, nil
}

type redirectsKey struct{}

// withRedirects passes the redirect URIs a request names to requestClient.
func withRedirects(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var form url.Values
		switch r.Method {
		case http.MethodGet:
			form = r.URL.Query()
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			form = r.Form
		}
		uris := slices.Concat(form["redirect_uri"], form["post_logout_redirect_uri"])
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), redirectsKey{}, uris)))
	})
}

// redirectAllowed reports whether the client may receive tokens, or be sent back
// after signing out, at uri: one matching its patterns, or else any HTTPS URL on its
// own host. The URL is parsed rather than only matched, so that what looks like a
// port can't really be a user name before another host.
func (c *client) redirectAllowed(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil || u.User != nil || u.Opaque != "" || u.Fragment != "" || strings.Contains(uri, "#") || !validPort(u) {
		return false
	}
	if len(c.patterns) == 0 {
		return u.Scheme == "https" && u.Hostname() == c.host
	}
	for _, pattern := range c.patterns {
		if ok, err := doublestar.Match(pattern, uri); err == nil && ok {
			return true
		}
	}
	return false
}

// validPort reports whether a URL has no port, or a port from 1 to 65535.
func validPort(u *url.URL) bool {
	port := u.Port()
	if port == "" {
		return !strings.HasSuffix(u.Host, ":")
	}
	n := 0
	for _, r := range port {
		if r < '0' || r > '9' { // coverage:ignore: url.URL.Port only returns digits, so this only guards against that changing
			return false
		}
		if n = n*10 + int(r-'0'); n > 65535 {
			return false
		}
	}
	return n > 0
}

// trustedHost reports whether host is a valid DNS name under one of the domains.
func trustedHost(domains []string, host string) bool {
	if !validHostname(host) {
		return false
	}
	for _, domain := range domains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

// errBlocked is returned for an application an admin has blocked.
var errBlocked = errors.New("application is blocked")

// checkBlocked fails if an admin has blocked the application.
func (p *Provider) checkBlocked(clientID string) error {
	if _, ok := p.settings.Load().blocked(clientID, time.Now()); ok {
		return errBlocked
	}
	return nil
}

func validHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// checkSecret authenticates a client at the token endpoint.
func (p *Provider) checkSecret(c *client, secret string) error {
	if err := p.checkBlocked(c.id); err != nil {
		return err
	}
	switch {
	case c.secret != "":
		return compareSecret(c.secret, secret)
	case c.secretSHA256 != "":
		return compareSecret(c.secretSHA256, hashSecret(secret))
	case p.cfg.ClientSecrets == secretsDerived:
		return compareSecret(p.keys.derivedSecret(c.id), secret)
	default:
		// Implicit clients are trusted because tokens only go to hosts we control.
		return nil
	}
}

func compareSecret(want, got string) error {
	if subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
		return errors.New("invalid client secret")
	}
	return nil
}

// derivedSecret is the client secret required for clientID when secrets are derived.
func (k *keys) derivedSecret(clientID string) string {
	mac := hmac.New(sha256.New, k.subkey("client-secret"))
	mac.Write([]byte(clientID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// allows reports whether a user in groups may sign in to the client.
func (c *client) allows(groups []string) bool {
	if len(c.groups) == 0 {
		return true
	}
	for _, g := range groups {
		if slices.Contains(c.groups, g) {
			return true
		}
	}
	return false
}

func (c *client) GetID() string                       { return c.id }
func (c *client) RedirectURIs() []string              { return c.allowed }
func (c *client) PostLogoutRedirectURIs() []string    { return c.allowed }
func (c *client) ApplicationType() op.ApplicationType { return op.ApplicationTypeWeb }

// AuthMethod is basic, which also covers secrets sent in the form body, or none for
// a client without a secret, which zitadel then requires to use PKCE.
func (c *client) AuthMethod() oidc.AuthMethod {
	if c.public {
		return oidc.AuthMethodNone
	}
	return oidc.AuthMethodBasic
}
func (c *client) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}
func (c *client) GrantTypes() []oidc.GrantType {
	return []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
}
func (c *client) LoginURL(id string) string            { return c.loginURL(id) }
func (c *client) AccessTokenType() op.AccessTokenType  { return op.AccessTokenTypeJWT }
func (c *client) IDTokenLifetime() time.Duration       { return time.Hour }
func (c *client) DevMode() bool                        { return false }
func (c *client) IsScopeAllowed(string) bool           { return true }
func (c *client) IDTokenUserinfoClaimsAssertion() bool { return true }
func (c *client) ClockSkew() time.Duration             { return 0 }
func (c *client) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(scopes []string) []string { return scopes }
}
func (c *client) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(scopes []string) []string { return scopes }
}
