package navigaid_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/navigacontentlab/panurge/navigaid"
	"github.com/sirupsen/logrus"
	"github.com/twitchtv/twirp"
)

// Authentication / authorization flow tests: HTTP middleware, Twirp hook,
// permission helpers.

type annotation struct{ org, user string }

type annotationRecorder struct{ calls []annotation }

func (a *annotationRecorder) fn() navigaid.AnnotationFunc {
	return func(_ context.Context, org, user string) {
		a.calls = append(a.calls, annotation{org: org, user: user})
	}
}

// authOutcome is what the downstream handler saw.
type authOutcome struct {
	called bool
	auth   navigaid.AuthInfo
	err    error
}

func runHTTPMiddleware(t *testing.T, jwks *navigaid.JWKS, authz string, setHeader bool) (authOutcome, *annotationRecorder) {
	t.Helper()

	var out authOutcome

	rec := &annotationRecorder{}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out.called = true
		out.auth, out.err = navigaid.GetAuth(r.Context())
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if setHeader {
		req.Header.Set("Authorization", authz)
	}

	navigaid.HTTPMiddleware(jwks, next, rec.fn()).ServeHTTP(httptest.NewRecorder(), req)

	return out, rec
}

func TestHTTPMiddleware_Characterization(t *testing.T) {
	jwks, _ := newTrustedJWKS(t)

	valid := mint(t, nil)
	expired := mint(t, withClaimTime("exp", -time.Hour))
	idToken := mint(t, withClaim("ntt", "id_token"))
	noKidTok := mintSigned(t, jwt.SigningMethodRS512, trustedPrivateKey(t), noKid)
	futureIat := mint(t, withClaimTime("iat", 2*time.Minute))

	cases := []struct {
		name      string
		header    string
		setHeader bool
		wantOK    bool
		wantNoTok bool // error must be ErrNoToken
	}{
		{name: "no Authorization header", wantNoTok: true},
		{name: "empty Authorization header", setHeader: true, header: "", wantNoTok: true},
		{name: "Basic scheme", setHeader: true, header: "Basic dXNlcjpwYXNz", wantNoTok: true},
		{name: "scheme only", setHeader: true, header: "Bearer", wantNoTok: true},
		{name: "scheme with trailing space only", setHeader: true, header: "Bearer ", wantNoTok: true},
		{name: "token without scheme", setHeader: true, header: valid, wantNoTok: true},
		{name: "Bearer valid", setHeader: true, header: "Bearer " + valid, wantOK: true},
		{name: "bearer lowercase", setHeader: true, header: "bearer " + valid, wantOK: true},
		{name: "BEARER uppercase", setHeader: true, header: "BEARER " + valid, wantOK: true},
		{name: "NPB-3205: slightly future iat", setHeader: true, header: "Bearer " + futureIat, wantOK: true},
		{name: "expired token", setHeader: true, header: "Bearer " + expired},
		{name: "id_token instead of access_token", setHeader: true, header: "Bearer " + idToken},
		{name: "garbage token", setHeader: true, header: "Bearer not-a-jwt"},
		{name: "token with a space inside", setHeader: true, header: "Bearer " + valid + " extra"},
		{name: "token without kid", setHeader: true, header: "Bearer " + noKidTok},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, rec := runHTTPMiddleware(t, jwks, tc.header, tc.setHeader)

			// The middleware never blocks the request itself: the handler decides.
			if !out.called {
				t.Fatal("the next handler must always be called")
			}

			switch {
			case tc.wantOK:
				if out.err != nil {
					t.Fatalf("expected authenticated request, got error: %v", out.err)
				}

				if out.auth.Claims.Org != "sampleorg" || out.auth.Claims.Subject == "" {
					t.Errorf("unexpected claims: %+v", out.auth.Claims)
				}

				if out.auth.AccessToken != valid && out.auth.AccessToken != futureIat {
					t.Errorf("access token on the context does not match the presented token")
				}

				if len(rec.calls) != 1 || rec.calls[0].org != "sampleorg" || rec.calls[0].user != out.auth.Claims.Subject {
					t.Errorf("annotation calls = %+v, want exactly one with org and subject", rec.calls)
				}
			case tc.wantNoTok:
				if !errors.As(out.err, &navigaid.ErrNoToken{}) {
					t.Fatalf("expected ErrNoToken, got: %v", out.err)
				}

				if len(rec.calls) != 0 {
					t.Errorf("annotation must not be called for unauthenticated requests: %+v", rec.calls)
				}
			default:
				if out.err == nil {
					t.Fatal("expected an authentication error")
				}

				if errors.As(out.err, &navigaid.ErrNoToken{}) {
					t.Errorf("a presented but invalid token must not be reported as ErrNoToken: %v", out.err)
				}

				if out.auth.AccessToken != "" || out.auth.Claims.Org != "" {
					t.Errorf("no auth info may be exposed for a rejected token: %+v", out.auth)
				}

				if len(rec.calls) != 0 {
					t.Errorf("annotation must not be called for rejected tokens: %+v", rec.calls)
				}
			}
		})
	}
}

func TestGetAuth_WithoutMiddleware(t *testing.T) {
	if _, err := navigaid.GetAuth(context.Background()); err == nil {
		t.Fatal("expected an error when the context has no authentication information")
	}
}

func twirpCtx(t *testing.T, headers http.Header) context.Context {
	t.Helper()

	ctx, err := twirp.WithHTTPRequestHeaders(context.Background(), headers)
	if err != nil {
		t.Fatalf("failed to set twirp headers: %v", err)
	}

	return ctx
}

func requireUnauthenticated(t *testing.T, err error) {
	t.Helper()

	if err == nil {
		t.Fatal("expected an Unauthenticated twirp error, got nil")
	}

	var terr twirp.Error
	if !errors.As(err, &terr) {
		t.Fatalf("expected a twirp error, got %T: %v", err, err)
	}

	if terr.Code() != twirp.Unauthenticated {
		t.Errorf("code = %q, want %q", terr.Code(), twirp.Unauthenticated)
	}

	// The message must not reveal why authentication failed.
	if terr.Msg() != "Unauthenticated" {
		t.Errorf("msg = %q, want the generic %q", terr.Msg(), "Unauthenticated")
	}
}

func TestTwirpAuthHook_Characterization(t *testing.T) {
	jwks, _ := newTrustedJWKS(t)

	valid := mint(t, nil)
	expired := mint(t, withClaimTime("exp", -time.Hour))
	wrongKey := mintSigned(t, jwt.SigningMethodRS512, otherPrivateKey(t), dummyPrivatePemKeyId)
	noKidTok := mintSigned(t, jwt.SigningMethodRS512, trustedPrivateKey(t), noKid)
	futureIat := mint(t, withClaimTime("iat", 2*time.Minute))

	rec := &annotationRecorder{}
	hooks := navigaid.NewTwirpAuthHook(logrus.New(), jwks, rec.fn())

	if hooks.RequestRouted == nil {
		t.Fatal("the auth hook must authenticate in RequestRouted")
	}

	t.Run("valid token", func(t *testing.T) {
		rec.calls = nil

		ctx, err := hooks.RequestRouted(twirpCtx(t, http.Header{"Authorization": {"Bearer " + valid}}))
		if err != nil {
			t.Fatalf("expected success, got: %v", err)
		}

		auth, err := navigaid.GetAuth(ctx)
		if err != nil {
			t.Fatalf("GetAuth: %v", err)
		}

		if auth.Claims.Org != "sampleorg" || auth.AccessToken != valid {
			t.Errorf("unexpected auth info: %+v", auth)
		}

		if len(rec.calls) != 1 || rec.calls[0].org != "sampleorg" {
			t.Errorf("annotation calls = %+v", rec.calls)
		}
	})

	t.Run("NPB-3205: slightly future iat", func(t *testing.T) {
		_, err := hooks.RequestRouted(twirpCtx(t, http.Header{"Authorization": {"Bearer " + futureIat}}))
		if err != nil {
			t.Fatalf("a token with a slightly future iat must be accepted: %v", err)
		}
	})

	rejected := map[string]http.Header{
		"no headers in the context":      nil,
		"empty Authorization":            {"Authorization": {""}},
		"Basic scheme":                   {"Authorization": {"Basic dXNlcjpwYXNz"}},
		"Bearer without token":           {"Authorization": {"Bearer"}},
		"expired token":                  {"Authorization": {"Bearer " + expired}},
		"token signed by an unknown key": {"Authorization": {"Bearer " + wrongKey}},
		"token without kid":              {"Authorization": {"Bearer " + noKidTok}},
		"garbage":                        {"Authorization": {"Bearer garbage"}},
	}

	for name, headers := range rejected {
		t.Run("rejects "+name, func(t *testing.T) {
			rec.calls = nil

			ctx := context.Background()
			if headers != nil {
				ctx = twirpCtx(t, headers)
			}

			outCtx, err := hooks.RequestRouted(ctx)
			requireUnauthenticated(t, err)

			if _, authErr := navigaid.GetAuth(outCtx); authErr == nil {
				t.Error("no authentication info may be placed on the context of a rejected request")
			}

			if len(rec.calls) != 0 {
				t.Errorf("annotation must not be called: %+v", rec.calls)
			}
		})
	}

	t.Run("TwirpAuthenticate matches the hook", func(t *testing.T) {
		ctx, err := navigaid.TwirpAuthenticate(
			twirpCtx(t, http.Header{"Authorization": {"Bearer " + valid}}), jwks, rec.fn())
		if err != nil {
			t.Fatal(err)
		}

		if _, err := navigaid.GetAuth(ctx); err != nil {
			t.Fatal(err)
		}
	})
}

func TestPermissionHelpers(t *testing.T) {
	claims := navigaid.Claims{
		Permissions: navigaid.PermissionsClaim{
			Org: []string{"org-read", "org-write"},
			Units: map[string][]string{
				"unit-a": {"unit-a-edit", "shared"},
				"unit-b": {"unit-b-edit"},
			},
		},
	}

	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"org permission present", claims.HasPermissionsInOrganisation("org-read"), true},
		{"all org permissions present", claims.HasPermissionsInOrganisation("org-read", "org-write"), true},
		{"one org permission missing", claims.HasPermissionsInOrganisation("org-read", "org-admin"), false},
		{"unit permission is not an org permission", claims.HasPermissionsInOrganisation("unit-a-edit"), false},
		{"no permissions asked for", claims.HasPermissionsInOrganisation(), true},

		{"unit permission present", claims.HasPermissionsInUnit("unit-a", "unit-a-edit"), true},
		{"org permission is inherited by a unit", claims.HasPermissionsInUnit("unit-a", "org-read"), true},
		{"unit and inherited permissions together", claims.HasPermissionsInUnit("unit-a", "unit-a-edit", "org-write"), true},
		{"permission of another unit is not granted", claims.HasPermissionsInUnit("unit-a", "unit-b-edit"), false},
		{"unknown unit only gets org permissions", claims.HasPermissionsInUnit("unit-x", "org-read"), true},
		{"unknown unit has no unit permissions", claims.HasPermissionsInUnit("unit-x", "unit-a-edit"), false},
		{"one permission missing", claims.HasPermissionsInUnit("unit-a", "unit-a-edit", "nope"), false},
		{"no permissions asked for", claims.HasPermissionsInUnit("unit-a"), true},
		{"permissions are case sensitive", claims.HasPermissionsInOrganisation("ORG-READ"), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Errorf("got %v, want %v", tc.got, tc.want)
			}
		})
	}

	t.Run("empty claims grant nothing", func(t *testing.T) {
		var empty navigaid.Claims

		if empty.HasPermissionsInOrganisation("x") || empty.HasPermissionsInUnit("u", "x") {
			t.Error("empty claims must not grant any permission")
		}
	})

	t.Run("permission maps", func(t *testing.T) {
		org := claims.Permissions.PermissionsInOrganisation()
		if len(org) != 2 || !org["org-read"] || !org["org-write"] {
			t.Errorf("PermissionsInOrganisation = %v", org)
		}

		unit := claims.Permissions.PermissionsInUnit("unit-a")
		if len(unit) != 4 || !unit["unit-a-edit"] || !unit["shared"] || !unit["org-read"] || !unit["org-write"] {
			t.Errorf("PermissionsInUnit = %v", unit)
		}
	})

	// The publisher_api style check: the configured permission must be an
	// organisation permission of a validated token.
	t.Run("publisher style organisation permission check on a validated token", func(t *testing.T) {
		jwks, _ := newTrustedJWKS(t)

		res := validate(jwks, mint(t, nil))
		res.requireAccepted(t)

		if !res.Claims.HasPermissionsInOrganisation("pagehub:publish") {
			t.Error("token should carry the org permission pagehub:publish")
		}

		if res.Claims.HasPermissionsInOrganisation("pagehub:admin") {
			t.Error("token must not carry a permission it was not issued with")
		}

		if !res.Claims.HasPermissionsInUnit("unit-a", "write", "pagehub:publish") {
			t.Error("unit permissions plus inherited org permissions expected")
		}

		if res.Claims.HasPermissionsInUnit("unit-b", "write") {
			t.Error("no permissions in a unit that is not in the token")
		}
	})
}
