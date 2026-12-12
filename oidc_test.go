package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	"github.com/jeffersongoncalves/laravel-go-oidc"
)

type User struct {
	ID            int64   `json:"id"`
	Name          string  `json:"name"`
	Email         string  `json:"email"`
	RememberToken *string `json:"-"`
}

func (User) TableName() string        { return "users" }
func (u User) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }
func (User) AuthPassword() string     { return "" }
func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}
	return *u.RememberToken
}

var usersTable = db.Migration{Name: "2026_01_01_000000_create_users_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "users", func(t *schema.Blueprint) {
		t.ID()
		t.String("name")
		t.String("email").Unique()
		t.String("remember_token").Nullable()
	})
}}

func idp(t *testing.T) *httptest.Server {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
			"userinfo_endpoint":      srv.URL + "/userinfo",
			"end_session_endpoint":   srv.URL + "/logout",
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newApp(t *testing.T, issuer string, o oidc.Options[User]) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Packages:   []laravel.Package{oidc.New()},
		Migrations: []db.Migration{usersTable},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Middleware(auth.Session[User]{}).Group(func(route *routing.Router) {
				oidc.Routes(route, "oidc", o)
				route.Get("/dashboard", func(r *web.Request) *web.Response { return web.Text("hi " + auth.ID(r)) })
			})
		}},
	}, laraveltest.Env(map[string]string{
		"DATABASE_URL":             "sqlite::memory:",
		"APP_KEY":                  "base64:YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
		"OIDC_ISSUER_URL":          issuer,
		"OIDC_CLIENT_ID":           "app",
		"OIDC_CLIENT_SECRET":       "secret",
		"OIDC_ALLOW_INSECURE_URLS": "true",
	}), laraveltest.RefreshDatabase)
}

func TestDiscoverRefusesInsecureAndForeignIssuers(t *testing.T) {
	srv := idp(t)
	if _, err := oidc.Discover(context.Background(), srv.Client(), srv.URL, false); !errors.Is(err, oidc.ErrDiscovery) {
		t.Fatalf("http accepted: %v", err)
	}
	d, err := oidc.Discover(context.Background(), srv.Client(), srv.URL+"/", true)
	if err != nil || d.TokenEndpoint != srv.URL+"/token" {
		t.Fatalf("discover = %+v, %v", d, err)
	}
	if _, err := oidc.Discover(context.Background(), srv.Client(), strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), true); !errors.Is(err, oidc.ErrDiscovery) {
		t.Fatalf("foreign issuer accepted: %v", err)
	}
}

func TestLoginCreatesLinksAndLogsOut(t *testing.T) {
	srv := idp(t)
	client := newApp(t, srv.URL, oidc.Options[User]{
		AutoCreate: true,
		CreateUser: func(ctx context.Context, p *social.Profile) (*User, error) {
			u := User{Name: p.Name, Email: p.VerifiedEmail()}
			return &u, model.Create(ctx, &u)
		},
		LogoutFromIdP: true,
	})
	ctx := client.Context()
	events := eventtest.New(client)
	if oidc.From(ctx).Issuer() != srv.URL {
		t.Fatalf("issuer = %q", oidc.From(ctx).Issuer())
	}
	profile := &social.Profile{ID: "sub-1", Name: "Ana", Email: "ana@example.com", EmailVerified: true,
		Token: social.Token{Access: "at"}, Raw: map[string]any{"groups": []any{"admins"}}}

	client.FakeSocial("oidc", profile).Get("/auth/oidc/callback").AssertRedirect("/dashboard")
	client.Get("/dashboard").AssertOK()
	events.AssertDispatched(func(e oidc.UserCreated) bool { return e.Profile.ID == "sub-1" })
	events.AssertDispatched(func(e oidc.UserAuthenticated) bool { return e.Identity.Subject == "sub-1" })

	user, err := oidc.Find[User](ctx, srv.URL, "sub-1")
	if err != nil || user == nil || user.Email != "ana@example.com" {
		t.Fatalf("find = %+v, %v", user, err)
	}
	ids, _ := oidc.Identities(ctx, user)
	if len(ids) != 1 || ids[0].AccessToken == nil || ids[0].AccessToken.Value != "at" || ids[0].Claims.V["groups"] == nil {
		t.Fatalf("identities = %+v", ids)
	}

	// Same subject, new email at the provider: still the same user, no second account.
	profile.Email = "ana@new.example.com"
	client.FakeSocial("oidc", profile).Get("/auth/oidc/callback").AssertRedirect("/dashboard")
	if n, _ := model.Query[User]().Count(ctx); n != 1 {
		t.Fatalf("users = %d", n)
	}

	res := client.WithoutRedirects().Post("/auth/oidc/logout", nil)
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, srv.URL+"/logout?") || !strings.Contains(loc, "client_id=app") {
		t.Fatalf("logout location = %q", loc)
	}
}

func TestUnknownIdentityWithoutAutoCreate(t *testing.T) {
	srv := idp(t)
	client := newApp(t, srv.URL, oidc.Options[User]{})
	client.FakeSocial("oidc", &social.Profile{ID: "x", Email: "x@example.com", EmailVerified: true}).
		Get("/auth/oidc/callback").AssertRedirect("/login")
	client.FakeSocialDenied("oidc").Get("/auth/oidc/callback").AssertRedirect("/login")
}
