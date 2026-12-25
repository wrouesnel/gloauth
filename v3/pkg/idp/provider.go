// Package idp is gloauth's OpenID Connect provider. It signs users in against gloauth's
// LDAP server and lets applications under the domains it trusts use it without being
// registered first.
package idp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/text/language"

	_tls "github.com/wrouesnel/gloauth/v3/internal/tls"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

const (
	defaultSessionLifetime  = 12 * time.Hour
	defaultAdminReauthAfter = 15 * time.Minute
	defaultOfflineIdle      = 30 * 24 * time.Hour
)

// Run's defaults, which tests change.
var (
	defaultListen = "0.0.0.0:8080"
	// maintenanceInterval is how often Run expires old state and reloads the admin file.
	maintenanceInterval = time.Minute
)

// Provider is an OpenID Connect provider, served as an http.Handler.
type Provider struct {
	cfg         config.OIDC
	log         zerolog.Logger
	auth        Authenticator
	looker      UserLooker    // looks users up when tokens are refreshed; nil if it can't
	offlineIdle time.Duration // how long an offline sign-in lasts unused
	offlineMax  time.Duration // how long an offline sign-in lasts at most; 0 for no limit
	keys        *keys
	store       *storage
	op          *op.Provider
	issuer      *url.URL
	// origin is the issuer's origin as browsers send it in Origin headers.
	origin     string
	basePath   string
	settings   atomic.Pointer[settings]
	adminPath  string
	adminFresh time.Duration // how recent an admin's password must be; 0 accepts any
	adminMu    sync.Mutex
	adminMtime time.Time
	ui         *ui
	throttle   *throttle
	handler    http.Handler
}

// Issuer returns the issuer URL for cfg: Issuer if set, otherwise https://auth.<Domain>.
func Issuer(cfg config.OIDC) (string, error) {
	if cfg.Issuer != "" {
		return strings.TrimSuffix(cfg.Issuer, "/"), nil
	}
	if cfg.Domain == "" {
		return "", errors.New("oidc: set domain or issuer")
	}
	return "https://auth." + strings.ToLower(cfg.Domain), nil
}

// New creates a provider that signs users in with auth.
func New(cfg config.OIDC, auth Authenticator, log zerolog.Logger) (*Provider, error) {
	issuer, err := Issuer(cfg)
	if err != nil {
		return nil, err
	}
	issuerURL, err := url.Parse(issuer)
	if err != nil || issuerURL.Host == "" || (issuerURL.Scheme != "https" && issuerURL.Scheme != "http") {
		return nil, fmt.Errorf("oidc: issuer %q is not an http(s) URL", issuer)
	}
	switch cfg.ClientSecrets {
	case "":
		cfg.ClientSecrets = secretsIgnore
	case secretsIgnore, secretsDerived:
	default:
		return nil, fmt.Errorf("oidc: clientSecrets must be %q or %q", secretsIgnore, secretsDerived)
	}
	p := &Provider{
		cfg:      cfg,
		log:      log,
		auth:     auth,
		issuer:   issuerURL,
		origin:   browserOrigin(issuerURL),
		basePath: strings.TrimSuffix(issuerURL.Path, "/"),
		throttle: newThrottle(),
	}
	p.adminPath = cfg.AdminFile
	if p.adminPath == "" && cfg.StateDir != "" {
		p.adminPath = filepath.Join(cfg.StateDir, adminFileName)
	}
	switch cfg.AdminReauthAfter {
	case "":
		p.adminFresh = defaultAdminReauthAfter
	case "never":
	default:
		if p.adminFresh, err = time.ParseDuration(cfg.AdminReauthAfter); err != nil || p.adminFresh <= 0 {
			return nil, fmt.Errorf("oidc: adminReauthAfter %q is not a duration such as 15m, or never", cfg.AdminReauthAfter)
		}
	}
	if l, ok := auth.(UserLooker); ok && l.CanLookUp() {
		p.looker = l
	}
	p.offlineIdle, p.offlineMax = cfg.OfflineIdle, cfg.OfflineLifetime
	if p.offlineIdle == 0 {
		p.offlineIdle = defaultOfflineIdle
	}
	if p.offlineIdle < 0 || p.offlineMax < 0 {
		return nil, errors.New("oidc: offlineIdle and offlineLifetime can't be negative")
	}
	if len(cfg.AdminGroups) > 0 && p.adminPath == "" {
		return nil, errors.New("oidc: adminGroups needs stateDir or adminFile, to save what admins change")
	}
	admin, mtime, err := loadAdminSettings(p.adminPath)
	if err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}
	s, err := p.buildSettings(admin)
	if err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}
	p.settings.Store(s)
	p.adminMtime = mtime
	if p.keys, err = loadKeys(cfg.StateDir); err != nil {
		return nil, fmt.Errorf("oidc: loading keys: %w", err)
	}
	if cfg.StateDir == "" {
		log.Warn().Msg("oidc: no stateDir, so signing keys change and everyone is signed out on every restart")
	}
	if p.ui, err = newUI(cfg.Branding); err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}
	var db *stateDB
	if cfg.StateDir != "" {
		if db, err = openStateDB(filepath.Join(cfg.StateDir, stateDBFile), log); err != nil {
			return nil, fmt.Errorf("oidc: %w", err)
		}
	}
	p.store = newStorage(p, db)
	if err := p.store.restore(time.Now()); err != nil {
		db.close()
		return nil, fmt.Errorf("oidc: restoring sessions: %w", err)
	}

	opts := []op.Option{op.WithLogger(slog.New(zerologHandler{log}))}
	if issuerURL.Scheme == "http" {
		opts = append(opts, op.WithAllowInsecure())
	}
	p.op, err = op.NewProvider(&op.Config{
		CryptoKey:                p.keys.cryptoKey(),
		DefaultLogoutRedirectURI: p.basePath + "/logged-out",
		CodeMethodS256:           true,
		AuthMethodPost:           true,
		GrantTypeRefreshToken:    true,
		SupportedUILocales:       []language.Tag{language.English},
		SupportedScopes: []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail,
			oidc.ScopeOfflineAccess, groupsScope},
		SupportedClaims: []string{"sub", "aud", "exp", "iat", "iss", "auth_time", "nonce", "azp",
			"preferred_username", "name", "given_name", "family_name", "email", "email_verified", groupsClaim},
	}, p.store, op.StaticIssuer(issuer), opts...)
	if err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", p.loginPage)
	mux.HandleFunc("POST /login", p.loginSubmit)
	mux.HandleFunc("GET /logout", p.logout)
	mux.HandleFunc("GET /logged-out", p.loggedOut)
	p.adminRoutes(mux)
	mux.Handle("GET /static/", p.ui.static())
	ophandler := withRedirects(p.op)
	mux.Handle("/authorize", p.withBrowser(ophandler))
	mux.Handle("/authorize/callback", p.authCallback(ophandler))
	mux.Handle("/end_session", p.endSession(ophandler))
	mux.Handle("/", ophandler)
	var h http.Handler = mux
	if p.basePath != "" {
		h = http.StripPrefix(p.basePath, h)
	}
	p.handler = securityHeaders(h)
	return p, nil
}

func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.handler.ServeHTTP(w, r)
}

// Run serves the provider on cfg.Listen until ctx ends, and expires old state as it goes.
func (p *Provider) Run(ctx context.Context) error {
	listen := p.cfg.Listen
	if listen == "" {
		listen = defaultListen
	}
	srv := &http.Server{Addr: listen, Handler: p, ReadHeaderTimeout: 10 * time.Second}
	interval := maintenanceInterval
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutdown)
				p.Close()
				return
			case now := <-ticker.C:
				p.store.expire(now)
				p.throttle.expire(now)
				p.reloadAdmin()
			}
		}
	}()
	p.log.Info().Str("listen", listen).Str("issuer", p.issuer.String()).Strs("trustedDomains", p.settings.Load().trustedDomains).Msg("OIDC provider starting")
	var err error
	if p.cfg.TLSCertPath != "" {
		// Renewed certificates are picked up without a restart.
		keypair, kerr := _tls.LoadKeypair(p.cfg.TLSCertPath, p.cfg.TLSKeyPath, p.log)
		if kerr != nil {
			return fmt.Errorf("oidc: loading the TLS certificate: %w", kerr)
		}
		srv.TLSConfig = &tls.Config{GetCertificate: keypair.GetCertificate, MinVersion: tls.VersionTLS12}
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close releases the provider's state file.
func (p *Provider) Close() {
	p.store.db.close()
}

// DerivedSecret is the secret an application must present when clientSecrets is "derived".
func DerivedSecret(cfg config.OIDC, clientID string) (string, error) {
	if cfg.StateDir == "" {
		return "", errors.New("oidc: derived secrets need a stateDir to keep the key they come from")
	}
	k, err := loadKeys(cfg.StateDir)
	if err != nil {
		return "", err
	}
	return k.derivedSecret(clientID), nil
}

func (p *Provider) loginURL(id string) string {
	return p.basePath + "/login?id=" + url.QueryEscape(id)
}

func (p *Provider) secureCookies() bool {
	return p.issuer.Scheme == "https"
}

// formPostHandlerHash allows the one inline script the provider serves: the
// onload="javascript:document.forms[0].submit()" of zitadel's response_mode=form_post
// page, which posts the code to the application. Blocked, it leaves users on a
// blank page after signing in. 'unsafe-hashes' allows only handlers whose hash is
// listed, so nothing else inline runs.
const formPostHandlerHash = "'sha256-FRuPMoCm2v334i+3oP3jLBT4RnmwV1pycDQaxVXK4MY='"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		// Not no-referrer: under it browsers send "Origin: null" with the forms the
		// provider's own pages post, and sameOrigin can't tell them from another
		// site's. same-origin still sends nothing to other sites.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-hashes' "+formPostHandlerHash+
			"; img-src 'self' data:; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// browserOrigin serializes u's origin as browsers do (RFC 6454 section 6.1): in
// lower case, without the scheme's default port.
func browserOrigin(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	defaultPort := map[string]string{"https": "443", "http": "80"}[u.Scheme]
	if port := u.Port(); port != "" && port != defaultPort {
		host += ":" + port
	}
	return u.Scheme + "://" + host
}
