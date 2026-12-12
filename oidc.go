// Package oidc signs users in with any OpenID Connect provider (Keycloak, Okta, Auth0, Entra,
// Authentik...) in a Laravel for Go app: it reads the provider's discovery document, registers
// it as a social login provider, links each identity (issuer + subject) to a user in an
// oidc_identities table, and ships redirect, callback and logout handlers.
//
// A Go take on jeffersongoncalves/laravel-oidc and the flow of filament-oidc. The framework's
// auth/social runs the OAuth part (state, PKCE, code exchange); the profile comes from the
// provider's userinfo endpoint.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth/social"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// Discovery is the part of the provider's /.well-known/openid-configuration this package uses.
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

// ErrDiscovery wraps every discovery failure.
var ErrDiscovery = errors.New("oidc: discovery failed")

// Discover fetches and checks the discovery document of issuer. Plain-HTTP URLs are refused
// unless allowInsecure (local development only).
func Discover(ctx context.Context, client *http.Client, issuer string, allowInsecure bool) (Discovery, error) {
	issuer = strings.TrimRight(issuer, "/")
	if err := checkURL(issuer, allowInsecure); err != nil {
		return Discovery{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return Discovery{}, fmt.Errorf("%w: %v", ErrDiscovery, err)
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return Discovery{}, fmt.Errorf("%w: %v", ErrDiscovery, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return Discovery{}, fmt.Errorf("%w: HTTP %d", ErrDiscovery, res.StatusCode)
	}
	var d Discovery
	if err := json.Unmarshal(body, &d); err != nil {
		return Discovery{}, fmt.Errorf("%w: %v", ErrDiscovery, err)
	}
	if strings.TrimRight(d.Issuer, "/") != issuer {
		return Discovery{}, fmt.Errorf("%w: the document's issuer %q isn't %q", ErrDiscovery, d.Issuer, issuer)
	}
	for _, u := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.UserinfoEndpoint} {
		if u == "" {
			return Discovery{}, fmt.Errorf("%w: the document lacks an authorization, token or userinfo endpoint", ErrDiscovery)
		}
		if err := checkURL(u, allowInsecure); err != nil {
			return Discovery{}, err
		}
	}
	return d, nil
}

func checkURL(raw string, allowInsecure bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: %q is not a URL", ErrDiscovery, raw)
	}
	if u.Scheme != "https" && !(allowInsecure && u.Scheme == "http") {
		return fmt.Errorf("%w: %q must use https (OIDC_ALLOW_INSECURE_URLS for local development)", ErrDiscovery, raw)
	}
	return nil
}

// Config is the provider configuration.
type Config struct {
	Name         social.Provider // social provider name, default oidc (routes /auth/oidc/...)
	IssuerURL    string          // OIDC_ISSUER_URL
	ClientID     string          // OIDC_CLIENT_ID
	ClientSecret string          // OIDC_CLIENT_SECRET
	RedirectURI  string          // OIDC_REDIRECT_URI, default /auth/{name}/callback
	Scopes       []string        // default openid, email, profile
	// FieldMappings maps profile fields (id, nickname, name, email, avatar) to non-standard
	// claims, like {"email": "mail"}.
	FieldMappings map[string]string
	// AllowInsecureURLs accepts http:// issuers (OIDC_ALLOW_INSECURE_URLS). Never in production.
	AllowInsecureURLs bool
	// Discovery skips the discovery request when set (tests, or a pinned configuration).
	Discovery *Discovery
	Client    *http.Client // discovery client, default 5s timeout
}

// Package discovers the provider and registers it, and installs the oidc_identities table.
type Package struct {
	configure []func(cfg *Config)
	config    Config
	discovery Discovery
}

// New returns the package; configure runs after the environment is read.
func New(configure ...func(cfg *Config)) *Package { return &Package{configure: configure} }

// Register fetches the discovery document once, at startup. If it fails (provider down, bad
// URL) the error is logged and the provider stays unregistered, so its routes answer 404 until
// the next start; the app still boots.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		Name:              "oidc",
		IssuerURL:         env.String("OIDC_ISSUER_URL", ""),
		ClientID:          env.String("OIDC_CLIENT_ID", ""),
		ClientSecret:      env.String("OIDC_CLIENT_SECRET", ""),
		RedirectURI:       env.String("OIDC_REDIRECT_URI", ""),
		Scopes:            []string{"openid", "email", "profile"},
		AllowInsecureURLs: env.Bool("OIDC_ALLOW_INSECURE_URLS", false),
	}
	for _, c := range p.configure {
		c(&cfg)
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 5 * time.Second}
	}
	p.config = cfg
	app.Migrations(Migrations...)
	app.Services(p)
	if cfg.IssuerURL == "" || cfg.ClientID == "" {
		return nil // not configured: the routes answer 404
	}
	d := cfg.Discovery
	if d == nil {
		ctx, cancel := context.WithTimeout(context.Background(), cfg.Client.Timeout)
		defer cancel()
		found, err := Discover(ctx, cfg.Client, cfg.IssuerURL, cfg.AllowInsecureURLs)
		if err != nil {
			slog.Warn("oidc: provider not registered", "issuer", cfg.IssuerURL, "error", err)
			return nil
		}
		d = &found
	}
	p.discovery = *d
	app.SocialProvider(cfg.Name, social.OAuth2{
		AuthorizeURL: d.AuthorizationEndpoint,
		TokenURL:     d.TokenEndpoint,
		Scopes:       cfg.Scopes,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURI:  cfg.RedirectURI,
		User:         mapped(social.UserInfo(d.UserinfoEndpoint), cfg.FieldMappings),
	})
	return nil
}

// From returns the registered package.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

// Config returns the configuration in use.
func (p *Package) Config() Config { return p.config }

// Discovery returns the discovery document read at startup (zero when the provider isn't registered).
func (p *Package) Discovery() Discovery { return p.discovery }

// Issuer is the identity issuer: the discovered one, else the configured URL.
func (p *Package) Issuer() string {
	if p.discovery.Issuer != "" {
		return p.discovery.Issuer
	}
	return p.config.IssuerURL
}

func mapped(user func(context.Context, social.Token) (*social.Profile, error), mappings map[string]string) func(context.Context, social.Token) (*social.Profile, error) {
	if len(mappings) == 0 {
		return user
	}
	return func(ctx context.Context, token social.Token) (*social.Profile, error) {
		p, err := user(ctx, token)
		if err != nil || p == nil {
			return p, err
		}
		for field, claim := range mappings {
			v, _ := p.Raw[claim].(string)
			if v == "" {
				continue
			}
			switch field {
			case "id":
				p.ID = v
			case "nickname":
				p.Nickname = v
			case "name":
				p.Name = v
			case "email":
				p.Email, p.EmailVerified = v, false // a remapped email carries no verification
			case "avatar":
				p.Avatar = v
			}
		}
		return p, nil
	}
}

// Identity links an OIDC identity (issuer + subject) to a user. AuthenticatableType is the
// user's table.
type Identity struct {
	ID                  int64                    `json:"id"`
	AuthenticatableType string                   `json:"authenticatable_type"`
	AuthenticatableID   string                   `json:"authenticatable_id"`
	Issuer              string                   `json:"issuer"`
	Subject             string                   `json:"subject"`
	Email               *string                  `json:"email"`
	Name                *string                  `json:"name"`
	Claims              db.JSON[map[string]any]  `json:"claims"`
	IDToken             *string                  `json:"-"`
	AccessToken         *crypt.Encrypted[string] `json:"-"`
	RefreshToken        *crypt.Encrypted[string] `json:"-"`
	ExpiresAt           *time.Time               `json:"expires_at"`
	CreatedAt           time.Time                `json:"created_at"`
	UpdatedAt           time.Time                `json:"updated_at"`
}

func (Identity) TableName() string { return "oidc_identities" }

// Migrations creates the oidc_identities table, as the PHP package does.
var Migrations = []db.Migration{{Name: "2026_12_12_900000_create_oidc_identities_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "oidc_identities", func(t *schema.Blueprint) {
		t.ID()
		t.String("authenticatable_type")
		t.String("authenticatable_id")
		t.String("issuer")
		t.String("subject")
		t.String("email").Nullable()
		t.String("name").Nullable()
		t.JSON("claims").Nullable()
		t.Text("id_token").Nullable()
		t.Text("access_token").Nullable()
		t.Text("refresh_token").Nullable()
		t.Timestamp("expires_at").Nullable()
		t.Timestamps()
		t.Unique("issuer", "subject")
		t.Index("authenticatable_type", "authenticatable_id")
	})
}}}
