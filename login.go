package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// User is a user model OIDC identities can link to.
type User interface {
	auth.Authenticatable
	TableName() string
}

// Options configure Resolve and the login routes for users of type U.
type Options[U User] struct {
	// ResolveUser replaces the lookup (linked identity, then verified email, then CreateUser).
	ResolveUser func(ctx context.Context, p *social.Profile) (*U, error)
	// AutoCreate creates a user for an unknown identity with CreateUser (PHP's auto_create_users).
	AutoCreate bool
	CreateUser func(ctx context.Context, p *social.Profile) (*U, error)
	// Allow refuses a resolved user; nil allows everyone.
	Allow func(r *web.Request, user *U) bool
	// Home is where a login lands without an intended URL (default /dashboard); LoginURL where a
	// refused one goes back (default /login) with the reason flashed under "status".
	Home, LoginURL string
	// LogoutFromIdP sends the user to the provider's end_session_endpoint after logging out,
	// back to AfterLogout (default /).
	LogoutFromIdP bool
	AfterLogout   string
}

// UserAuthenticated is dispatched after a user signed in through OIDC.
type UserAuthenticated struct {
	UserID   string
	Identity Identity
}

// UserCreated is dispatched after CreateUser made a user for a new identity.
type UserCreated struct {
	UserID  string
	Profile *social.Profile
}

// Find returns the user linked to the identity issuer + subject, nil when none is.
func Find[U User](ctx context.Context, issuer, subject string) (*U, error) {
	var zero U
	i, err := model.Query[Identity]().WhereEq("issuer", issuer).WhereEq("subject", subject).
		WhereEq("authenticatable_type", zero.TableName()).First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u, err := model.Query[U]().WhereEq("id", i.AuthenticatableID).First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	return &u, err
}

// Resolve finds the user of a profile from issuer: the linked identity first, then a user whose
// email the provider verified, then (with AutoCreate) a new one. It returns nil when none fits.
func Resolve[U User](ctx context.Context, issuer string, p *social.Profile, o Options[U]) (*U, error) {
	if o.ResolveUser != nil {
		return o.ResolveUser(ctx, p)
	}
	if u, err := Find[U](ctx, issuer, p.ID); u != nil || err != nil {
		return u, err
	}
	// ponytail: only provider-verified emails link accounts (filament-oidc trusted any email).
	if email := p.VerifiedEmail(); email != "" {
		u, err := model.Query[U]().WhereEq("email", email).First(ctx)
		if err == nil {
			return &u, nil
		}
		if !db.IsNotFound(err) {
			return nil, err
		}
	}
	if !o.AutoCreate || o.CreateUser == nil {
		return nil, nil
	}
	u, err := o.CreateUser(ctx, p)
	if err != nil || u == nil {
		return u, err
	}
	return u, event.Dispatch(ctx, UserCreated{UserID: (*u).AuthIdentifier(), Profile: p})
}

// Link creates or updates the identity of p from issuer for user, with its claims and tokens
// (the access and refresh tokens encrypted).
func Link[U User](ctx context.Context, user *U, issuer string, p *social.Profile) (Identity, error) {
	values := db.Values{
		"authenticatable_type": (*user).TableName(),
		"authenticatable_id":   (*user).AuthIdentifier(),
		"email":                nilIfEmpty(p.Email),
		"name":                 nilIfEmpty(p.Name),
		"claims":               db.JSON[map[string]any]{V: p.Raw},
		"access_token":         nilIfEmpty(p.Token.Access),
		"refresh_token":        nilIfEmpty(p.Token.Refresh),
		"expires_at":           nil,
	}
	if !p.Token.ExpiresAt.IsZero() {
		values["expires_at"] = p.Token.ExpiresAt.UTC()
	}
	i, err := model.Query[Identity]().WhereEq("issuer", issuer).WhereEq("subject", p.ID).First(ctx)
	if db.IsNotFound(err) {
		i = Identity{AuthenticatableType: (*user).TableName(), AuthenticatableID: (*user).AuthIdentifier(), Issuer: issuer, Subject: p.ID}
		if err := model.Create(ctx, &i); err != nil {
			return i, err
		}
	} else if err != nil {
		return i, err
	}
	return i, model.Update(ctx, &i, values)
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Identities lists the identities linked to a user.
func Identities[U User](ctx context.Context, user *U) ([]Identity, error) {
	return model.Query[Identity]().WhereEq("authenticatable_type", (*user).TableName()).
		WhereEq("authenticatable_id", (*user).AuthIdentifier()).Get(ctx)
}

// Messages flashed under "status" when a login is refused.
const (
	MessageFailed        = "We couldn't sign you in with your identity provider."
	MessageNotRegistered = "No account matches that identity."
	MessageForbidden     = "You can't access this application."
)

// Redirect sends the user to the provider.
func Redirect(r *web.Request) *web.Response {
	return social.Redirect(r, From(r).config.Name)
}

// Callback receives the user back from the provider, resolves and links the identity, logs the
// user in and redirects to the intended URL or Home.
func Callback[U User](o Options[U]) func(*web.Request) *web.Response {
	home, login := o.Home, o.LoginURL
	if home == "" {
		home = "/dashboard"
	}
	if login == "" {
		login = "/login"
	}
	fail := func(r *web.Request, message string) *web.Response {
		r.Session().Flash("status", message)
		return web.Redirect(login)
	}
	return func(r *web.Request) *web.Response {
		p := From(r)
		profile, err := social.User(r, p.config.Name)
		if err != nil {
			var pe *social.ProviderError
			if errors.Is(err, social.ErrDenied) || errors.Is(err, social.ErrInvalidState) || errors.As(err, &pe) {
				return fail(r, MessageFailed)
			}
			return web.Fail(err)
		}
		var identity Identity
		var user *U
		err = db.Transaction(r, func(ctx context.Context) error {
			var err error
			if user, err = Resolve(ctx, p.Issuer(), profile, o); err != nil || user == nil {
				return err
			}
			if o.Allow != nil && !o.Allow(r, user) {
				return nil
			}
			identity, err = Link(ctx, user, p.Issuer(), profile)
			return err
		})
		if err != nil {
			return web.Fail(err)
		}
		if user == nil {
			return fail(r, MessageNotRegistered)
		}
		if o.Allow != nil && !o.Allow(r, user) {
			return fail(r, MessageForbidden)
		}
		if err := auth.Login(r, user, true); err != nil {
			return web.Fail(err)
		}
		if err := event.Dispatch(r, UserAuthenticated{UserID: (*user).AuthIdentifier(), Identity: identity}); err != nil {
			return web.Fail(err)
		}
		return auth.RedirectIntended(home)
	}
}

// Logout logs the user out and, with LogoutFromIdP, ends the provider session too.
func Logout[U User](o Options[U]) func(*web.Request) *web.Response {
	after := o.AfterLogout
	if after == "" {
		after = "/"
	}
	return func(r *web.Request) *web.Response {
		if err := auth.Logout(r); err != nil {
			return web.Fail(err)
		}
		p := From(r)
		end := p.discovery.EndSessionEndpoint
		if !o.LogoutFromIdP || end == "" {
			return web.Redirect(after)
		}
		back := after
		if u, err := url.Parse(after); err == nil && !u.IsAbs() {
			scheme := "https"
			if r.TLS == nil {
				scheme = "http"
			}
			back = scheme + "://" + r.Host + after
		}
		q := url.Values{"client_id": {p.config.ClientID}, "post_logout_redirect_uri": {back}}
		return web.Redirect(end + "?" + q.Encode()).WithStatus(http.StatusFound)
	}
}

// Routes adds GET /auth/{name}/redirect and /auth/{name}/callback and POST /auth/{name}/logout,
// named oidc.redirect, oidc.callback and oidc.logout. Add them to your web routes; the app's
// auth.Session[U] middleware must run on them.
func Routes[U User](route *routing.Router, name social.Provider, o Options[U]) {
	base := "/auth/" + string(name)
	route.Get(base+"/redirect", Redirect).Name("oidc.redirect")
	route.Get(base+"/callback", Callback(o)).Name("oidc.callback")
	route.Post(base+"/logout", Logout(o)).Name("oidc.logout")
}
