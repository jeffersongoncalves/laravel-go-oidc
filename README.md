# Laravel Go OIDC

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-oidc?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-oidc/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-oidc/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-oidc/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-oidc?style=flat-square)](LICENSE.md)

Sign users in with any OpenID Connect provider (Keycloak, Okta, Auth0, Entra ID, Authentik, Zitadel...) in a [Laravel for Go](https://go.laravel.com) app: the package reads the provider's discovery document, registers it as a social login provider, links each identity (issuer + subject) to a user in an `oidc_identities` table, and ships redirect, callback and logout handlers.

Go take on [jeffersongoncalves/laravel-oidc](https://github.com/jeffersongoncalves/laravel-oidc) and the login flow of [filament-oidc](https://github.com/jeffersongoncalves/filament-oidc). The PHP package needed laravel/socialite; here the framework's `auth/social` runs the OAuth part (state, PKCE, code exchange) and the profile comes from the provider's userinfo endpoint.

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-oidc
```

```go
import "github.com/jeffersongoncalves/laravel-go-oidc"

laravel.Options{
	Packages: []laravel.Package{oidc.New()}, // the oidc_identities migration + the "oidc" provider
}
```

| Env | Default | |
|---|---|---|
| `OIDC_ISSUER_URL` | | the issuer; `/.well-known/openid-configuration` is read from it at startup |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | | the client registered at the provider |
| `OIDC_REDIRECT_URI` | `/auth/oidc/callback` | the callback registered at the provider |
| `OIDC_ALLOW_INSECURE_URLS` | `false` | accept `http://` URLs, for local development only |

`Config` also sets the provider `Name` (default `oidc`), `Scopes` (`openid email profile`), `FieldMappings` for non-standard claims (`{"email": "mail"}`) and a pinned `Discovery`. Discovery runs once at startup and checks the document's issuer and HTTPS endpoints; if it fails the error is logged, the app still boots, and the routes answer 404 until the next start.

## Usage

Your users need `TableName()` (the identity's morph type) and the `auth.Session[User]` middleware on these routes.

```go
func Web(route *routing.Router, cfg *config.Config) {
	oidc.Routes(route, "oidc", oidc.Options[models.User]{
		AutoCreate: true,
		CreateUser: func(ctx context.Context, p *social.Profile) (*models.User, error) {
			u := models.User{Name: cmp.Or(p.Name, p.Nickname), Email: p.VerifiedEmail()}
			return &u, model.Create(ctx, &u)
		},
		Allow:         func(r *web.Request, u *models.User) bool { return u.Active },
		LogoutFromIdP: true,
	})
}
```

`Routes` adds `GET /auth/oidc/redirect`, `GET /auth/oidc/callback` and `POST /auth/oidc/logout`. The callback:

1. gets the profile (a denied, stale or failed login goes back to `LoginURL` with a message flashed under `status`);
2. resolves the user: the linked identity first, then a user whose email the provider **verified**, then `CreateUser` when `AutoCreate` is on (`ResolveUser` replaces all of this);
3. refuses users `Allow` rejects, upserts the identity (email, name, claims, the access and refresh tokens encrypted, expiry), logs the user in and dispatches `oidc.UserAuthenticated` (`oidc.UserCreated` for a new user);
4. redirects to the intended URL or `Home`.

Logout logs out locally and, with `LogoutFromIdP`, redirects to the provider's `end_session_endpoint` with `client_id` and `post_logout_redirect_uri`.

The pieces work alone too:

```go
d, err := oidc.Discover(ctx, http.DefaultClient, issuer, false)
user, err := oidc.Find[models.User](ctx, issuer, subject)
identity, err := oidc.Link(ctx, user, issuer, profile)
ids, err := oidc.Identities(ctx, user)
```

## Differences from the PHP package

- No ID token validation (JWKS): `auth/social` exchanges the code over TLS and the profile comes from the userinfo endpoint, so `id_token` stays empty.
- Only provider-verified emails link an existing user.
- Access and refresh tokens are stored encrypted.
- Errors come back as `error`.

## Testing

```bash
go test ./...
```

## License

MIT. See [LICENSE.md](LICENSE.md).
