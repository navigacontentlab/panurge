package panurge_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-xray-sdk-go/xray"
	"github.com/golang-jwt/jwt/v5"
	"github.com/navigacontentlab/panurge"
	"github.com/navigacontentlab/panurge/internal/rpc/testservice"
	"github.com/navigacontentlab/panurge/navigaid"
	"github.com/navigacontentlab/panurge/pt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twitchtv/twirp"
)

// otherRSAKey is a key that the mock IMAS does not publish.
func otherRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	k, err := rsa.GenerateKey(rand.Reader, 2048)
	pt.Must(t, err, "failed to generate key")

	return k
}

// bearerTransport adds a fixed Authorization header to every request.
type bearerTransport struct {
	token string
	next  http.RoundTripper
}

func (b bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	if b.token != "" {
		req.Header.Set("Authorization", "Bearer "+b.token)
	}

	return b.next.RoundTrip(req)
}

// TestStandardApp_AuthenticationEndToEnd sends real HTTP requests through the
// complete standard application stack (X-Ray handler, annotations, CORS,
// Twirp hooks with the navigaid auth hook, JWKS fetched over HTTP from a mock
// IMAS) and checks which tokens get through.
func TestStandardApp_AuthenticationEndToEnd(t *testing.T) {
	var testServers panurge.TestServers

	logger := panurge.Logger("warning")
	logger.Out = pt.NewTestLogWriter(t)

	mock, err := navigaid.NewMockServer(navigaid.MockServerOptions{
		Claims: navigaid.Claims{
			Org:              "testorg",
			RegisteredClaims: jwt.RegisteredClaims{Subject: "75255a64-58f8-4b25-b102-af1304641096"},
		},
	})
	pt.Must(t, err, "failed to create NavigaID mock server")
	t.Cleanup(mock.Server.Close)

	err = xray.Configure(xray.Config{SamplingStrategy: SamplingStrategy(false)})
	pt.Must(t, err, "failed to configure XRay")

	_, err = panurge.NewStandardApp(logger, "authtest",
		panurge.WithAppTestServers(&testServers),
		panurge.WithImasURL(mock.Server.URL),
		panurge.WithTwirpMetricsOptions(
			panurge.WithTwirpMetricsRegisterer(prometheus.NewPedanticRegistry()),
		),
		panurge.WithAppService(
			testservice.TestPathPrefix,
			func(hooks *twirp.ServerHooks) http.Handler {
				return testservice.NewTestServer(&Greeter{}, hooks)
			},
		),
	)
	pt.Must(t, err, "failed to create test application")
	t.Cleanup(testServers.Close)

	server := testServers.GetPublic()

	sign := func(t *testing.T, key any, kid any, mutate func(c jwt.MapClaims)) string {
		t.Helper()

		now := time.Now()
		claims := jwt.MapClaims{
			"sub":         "75255a64-58f8-4b25-b102-af1304641096",
			"org":         "testorg",
			"ntt":         "access_token",
			"iat":         now.Unix(),
			"exp":         now.Add(time.Hour).Unix(),
			"permissions": map[string]any{"org": []string{"pagehub:publish"}},
		}
		if mutate != nil {
			mutate(claims)
		}

		tok := jwt.NewWithClaims(jwt.SigningMethodRS512, claims)
		if kid != nil {
			tok.Header["kid"] = kid
		}

		s, err := tok.SignedString(key)
		pt.Must(t, err, "failed to sign token")

		return s
	}

	call := func(token string) (*testservice.ThingRes, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		client := testservice.NewTestJSONClient(server.URL, &http.Client{
			Transport: bearerTransport{token: token, next: server.Client().Transport},
		})

		return client.DoThing(ctx, &testservice.ThingReq{Name: "Ada"})
	}

	good := func(t *testing.T) string { return sign(t, mock.PrivateKey, mock.PrivateKeyId, nil) }

	t.Run("valid token", func(t *testing.T) {
		res, err := call(good(t))
		if err != nil {
			t.Fatalf("expected success, got: %v", err)
		}

		if res.Response != "Hello Ada!" {
			t.Errorf("response = %q", res.Response)
		}
	})

	t.Run("NPB-3205: iat a few minutes in the future is accepted", func(t *testing.T) {
		tok := sign(t, mock.PrivateKey, mock.PrivateKeyId, func(c jwt.MapClaims) {
			c["iat"] = time.Now().Add(3 * time.Minute).Unix()
		})

		if _, err := call(tok); err != nil {
			t.Fatalf("expected success, got: %v", err)
		}
	})

	rejected := map[string]func(t *testing.T) string{
		"no token": func(t *testing.T) string { return "" },
		"garbage":  func(t *testing.T) string { return "not-a-jwt" },
		"expired": func(t *testing.T) string {
			return sign(t, mock.PrivateKey, mock.PrivateKeyId, func(c jwt.MapClaims) {
				c["exp"] = time.Now().Add(-time.Hour).Unix()
			})
		},
		"not valid yet (nbf)": func(t *testing.T) string {
			return sign(t, mock.PrivateKey, mock.PrivateKeyId, func(c jwt.MapClaims) {
				c["nbf"] = time.Now().Add(time.Hour).Unix()
			})
		},
		"id_token instead of access_token": func(t *testing.T) string {
			return sign(t, mock.PrivateKey, mock.PrivateKeyId, func(c jwt.MapClaims) { c["ntt"] = "id_token" })
		},
		"unknown kid": func(t *testing.T) string { return sign(t, mock.PrivateKey, "other-kid", nil) },
		// These used to panic inside the validator (unchecked type assertion on
		// the kid header) and the connection was dropped instead of a proper
		// Unauthenticated response.
		"missing kid":         func(t *testing.T) string { return sign(t, mock.PrivateKey, nil, nil) },
		"numeric kid":         func(t *testing.T) string { return sign(t, mock.PrivateKey, 42, nil) },
		"array kid":           func(t *testing.T) string { return sign(t, mock.PrivateKey, []string{"a"}, nil) },
		"signed by other key": func(t *testing.T) string { return sign(t, otherRSAKey(t), mock.PrivateKeyId, nil) },
	}

	for name, mk := range rejected {
		t.Run("rejects "+name, func(t *testing.T) {
			_, err := call(mk(t))
			if err == nil {
				t.Fatal("expected the request to be rejected")
			}

			var terr twirp.Error
			if !errors.As(err, &terr) {
				t.Fatalf("expected a Twirp error response (not a dropped connection), got: %v", err)
			}

			if terr.Code() != twirp.Unauthenticated {
				t.Errorf("code = %q, want %q", terr.Code(), twirp.Unauthenticated)
			}
		})
	}

	t.Run("server still serves valid tokens after the rejected ones", func(t *testing.T) {
		if _, err := call(good(t)); err != nil {
			t.Fatalf("expected success, got: %v", err)
		}
	})
}
