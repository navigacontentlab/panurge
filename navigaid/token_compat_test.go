package navigaid_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/navigacontentlab/panurge/navigaid"
)

// Compatibility tests: tokens that were issued before the dependency upgrade
// (frozen fixtures, see fixtures_test.go) and tokens issued by the existing
// mock service must keep validating exactly as before.

func TestFrozenFixtures(t *testing.T) {
	jwks, _ := newTrustedJWKS(t)

	t.Run("valid token from before the upgrade is accepted with all claims", func(t *testing.T) {
		res := validate(jwks, fixtureValid)
		if res.Panic != nil || res.Err != nil {
			t.Fatalf("frozen valid token must be accepted: %s", res.describe())
		}

		c := res.Claims

		if c.Subject != "75255a64-58f8-4b25-b102-af1304641096" || c.Org != "sampleorg" {
			t.Errorf("sub/org = %q/%q", c.Subject, c.Org)
		}

		if len(c.Groups) != 2 || c.Groups[0] != "editors" || c.Groups[1] != "admins" {
			t.Errorf("groups = %v", c.Groups)
		}

		if c.Userinfo.GivenName != "Jane" || c.Userinfo.FamilyName != "Doe" ||
			c.Userinfo.Email != "jane.doe@example.com" || c.Userinfo.Picture != "https://example.com/jane.png" {
			t.Errorf("userinfo = %+v", c.Userinfo)
		}

		if c.TokenType != "access_token" || c.ID != "da20dda4-c8ce-4dac-98dc-435f2f0128f1" {
			t.Errorf("ntt/jti = %q/%q", c.TokenType, c.ID)
		}

		if c.ExpiresAt == nil || c.ExpiresAt.Unix() != 4102444800 {
			t.Errorf("exp = %v", c.ExpiresAt)
		}

		if c.IssuedAt == nil || c.IssuedAt.Unix() != 1700000000 {
			t.Errorf("iat = %v", c.IssuedAt)
		}

		if c.NotBefore == nil || c.NotBefore.Unix() != 1700000000 {
			t.Errorf("nbf = %v", c.NotBefore)
		}

		if !c.HasPermissionsInOrganisation("pagehub:publish") {
			t.Error("org permission pagehub:publish expected")
		}

		if !c.HasPermissionsInUnit("unit-a", "read", "write", "pagehub:publish") {
			t.Error("unit-a permissions expected")
		}

		if c.HasPermissionsInUnit("unit-b", "read") {
			t.Error("unit-b must have no unit permissions")
		}
	})

	t.Run("token signed by jwt v4 is accepted", func(t *testing.T) {
		res := validate(jwks, fixtureV4Signed)
		if res.Panic != nil || res.Err != nil {
			t.Fatalf("a token signed by another JWT library must be accepted: %s", res.describe())
		}

		if res.Claims.Org != "sampleorg" || !res.Claims.HasPermissionsInOrganisation("pagehub:publish") {
			t.Errorf("claims = %+v", res.Claims)
		}
	})

	t.Run("expired token is rejected", func(t *testing.T) {
		res := validate(jwks, fixtureExpired)
		if res.Panic != nil || !errors.Is(res.Err, jwt.ErrTokenExpired) {
			t.Fatalf("expected ErrTokenExpired, got: %s", res.describe())
		}
	})

	t.Run("recorded: token without exp is accepted", func(t *testing.T) {
		res := validate(jwks, fixtureNoExp)
		if res.Panic != nil || res.Err != nil {
			t.Fatalf("current behaviour accepts a token without exp: %s", res.describe())
		}

		if res.Claims.ExpiresAt != nil {
			t.Errorf("exp = %v, want none", res.Claims.ExpiresAt)
		}
	})

	t.Run("recorded: token with far-future iat is accepted (NPB-3205 behaviour)", func(t *testing.T) {
		res := validate(jwks, fixtureFarFutureIat)
		if res.Panic != nil || res.Err != nil {
			t.Fatalf("current behaviour does not validate iat: %s", res.describe())
		}
	})

	t.Run("id_token is rejected as access token, accepted as id_token", func(t *testing.T) {
		if res := validate(jwks, fixtureIDToken); res.Panic != nil || res.Err == nil {
			t.Errorf("Validate must reject an id_token: %s", res.describe())
		}

		if res := validateTyped(jwks, fixtureIDToken, navigaid.TokenTypeIDToken); res.Panic != nil || res.Err != nil {
			t.Errorf("ValidateToken(id_token) must accept it: %s", res.describe())
		}
	})

	t.Run("RS256 token is rejected because the JWKS advertises RS512", func(t *testing.T) {
		res := validate(jwks, fixtureRS256)
		if res.Panic != nil || res.Err == nil || !strings.Contains(res.Err.Error(), "algorithm is not the same") {
			t.Fatalf("got: %s", res.describe())
		}
	})

	t.Run("frozen token is rejected by a JWKS that does not publish its key", func(t *testing.T) {
		other := newFakeIMAS(t, jwksBody(jwkMap(dummyPrivatePemKeyId, "RS512", &otherPrivateKey(t).PublicKey)))

		res := validate(other.jwks(), fixtureValid)
		if res.Panic != nil || !errors.Is(res.Err, jwt.ErrTokenSignatureInvalid) {
			t.Fatalf("expected signature error, got: %s", res.describe())
		}
	})
}

func mustGet(t *testing.T, client *http.Client, req *http.Request) []byte {
	t.Helper()

	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	defer func() { _ = res.Body.Close() }()

	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

// TestMockService_IssuedTokens covers the mock token service that Panurge ships
// for tests (also used by `panurge navigaid-mock`): its tokens must be accepted
// by the real validator.
func TestMockService_IssuedTokens(t *testing.T) {
	opts := navigaid.MockServerOptions{
		Claims: navigaid.Claims{
			Org: "mockorg",
			RegisteredClaims: jwt.RegisteredClaims{
				Subject: "mock-user",
			},
			Permissions: navigaid.PermissionsClaim{
				Org:   []string{"pagehub:publish"},
				Units: map[string][]string{"unit-a": {"read"}},
			},
		},
	}

	mock, err := navigaid.NewMockServer(opts)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(mock.Server.Close)

	jwks := navigaid.NewJWKS(
		navigaid.ImasJWKSEndpoint(mock.Server.URL),
		navigaid.WithJwksClient(mock.Client),
	)

	ats := navigaid.New(
		navigaid.AccessTokenEndpoint(mock.Server.URL),
		navigaid.WithAccessTokenClient(mock.Client),
	)

	t.Run("issued token validates and carries the configured claims", func(t *testing.T) {
		resp, err := ats.NewAccessToken("any-naviga-id-token")
		if err != nil {
			t.Fatal(err)
		}

		if resp.TokenType != "Bearer" || resp.ExpiresIn != 600 {
			t.Errorf("response = %+v, want Bearer / 600", resp)
		}

		res := validate(jwks, resp.AccessToken)
		if res.Panic != nil || res.Err != nil {
			t.Fatalf("mock token must validate: %s", res.describe())
		}

		c := res.Claims
		if c.Org != "mockorg" || c.Subject != "mock-user" || c.TokenType != navigaid.TokenTypeAccessToken {
			t.Errorf("claims = %+v", c)
		}

		if !c.HasPermissionsInOrganisation("pagehub:publish") || !c.HasPermissionsInUnit("unit-a", "read") {
			t.Errorf("permissions = %+v", c.Permissions)
		}

		// The mock stamps iat = now: it must be accepted straight away.
		if c.IssuedAt == nil || time.Since(c.IssuedAt.Time) > time.Minute {
			t.Errorf("iat = %v", c.IssuedAt)
		}
	})

	t.Run("ttl query parameter", func(t *testing.T) {
		short := navigaid.New(
			navigaid.AccessTokenEndpoint(mock.Server.URL)+"?ttl=30",
			navigaid.WithAccessTokenClient(mock.Client),
		)

		resp, err := short.NewAccessToken("x")
		if err != nil {
			t.Fatal(err)
		}

		res := validate(jwks, resp.AccessToken)
		if res.Panic != nil || res.Err != nil {
			t.Fatal(res.describe())
		}

		if got := res.Claims.ExpiresAt.Sub(res.Claims.IssuedAt.Time); got != 30*time.Second {
			t.Errorf("ttl = %v, want 30s", got)
		}
	})

	t.Run("claims overridden by the mock claims header", func(t *testing.T) {
		get := func(overrides string) string {
			req, err := http.NewRequest(http.MethodPost, navigaid.AccessTokenEndpoint(mock.Server.URL), strings.NewReader(""))
			if err != nil {
				t.Fatal(err)
			}

			req.Header.Set("X-NAVIGA-ID-MOCK-CLAIMS", overrides)

			var resp navigaid.AccessTokenResponse
			if err := json.Unmarshal(mustGet(t, mock.Client, req), &resp); err != nil {
				t.Fatal(err)
			}

			return resp.AccessToken
		}

		res := validate(jwks, get(`{"org":"another-org"}`))
		if res.Panic != nil || res.Err != nil || res.Claims.Org != "another-org" {
			t.Errorf("org override: %s (org=%q)", res.describe(), res.Claims.Org)
		}

		// A mock token that claims to be an id_token must not pass as access token.
		idTok := get(`{"ntt":"id_token"}`)

		if res := validate(jwks, idTok); res.Panic != nil || res.Err == nil {
			t.Errorf("an id_token from the mock must be rejected by Validate: %s", res.describe())
		}

		if res := validateTyped(jwks, idTok, navigaid.TokenTypeIDToken); res.Panic != nil || res.Err != nil {
			t.Errorf("an id_token from the mock must be accepted by ValidateToken(id_token): %s", res.describe())
		}
	})

	t.Run("token from another mock instance is rejected", func(t *testing.T) {
		otherMock, err := navigaid.NewMockServer(opts)
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(otherMock.Server.Close)

		otherATS := navigaid.New(
			navigaid.AccessTokenEndpoint(otherMock.Server.URL),
			navigaid.WithAccessTokenClient(otherMock.Client),
		)

		resp, err := otherATS.NewAccessToken("x")
		if err != nil {
			t.Fatal(err)
		}

		if res := validate(jwks, resp.AccessToken); res.Panic != nil || res.Err == nil {
			t.Errorf("a token signed by a different mock key must be rejected: %s", res.describe())
		}
	})
}

func TestMockService_CustomPrivateKey(t *testing.T) {
	mock, err := navigaid.NewMockServer(navigaid.MockServerOptions{
		Claims:          navigaid.Claims{Org: "pemorg", RegisteredClaims: jwt.RegisteredClaims{Subject: "pem-user"}},
		PrivatePemKey:   dummyPrivatePemKey,
		PrivatePemKeyId: dummyPrivatePemKeyId,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(mock.Server.Close)

	jwks := navigaid.NewJWKS(navigaid.ImasJWKSEndpoint(mock.Server.URL), navigaid.WithJwksClient(mock.Client))

	// Tokens issued by the mock validate...
	ats := navigaid.New(navigaid.AccessTokenEndpoint(mock.Server.URL), navigaid.WithAccessTokenClient(mock.Client))

	resp, err := ats.NewAccessToken("x")
	if err != nil {
		t.Fatal(err)
	}

	if res := validate(jwks, resp.AccessToken); res.Panic != nil || res.Err != nil {
		t.Fatalf("mock token with custom key: %s", res.describe())
	}

	// ...and so do the frozen fixtures signed with the same published key.
	if res := validate(jwks, fixtureValid); res.Panic != nil || res.Err != nil {
		t.Fatalf("frozen fixture against the mock JWKS: %s", res.describe())
	}
}
