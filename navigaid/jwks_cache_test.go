package navigaid_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/navigacontentlab/panurge/navigaid"
)

// Characterization tests for how the validator fetches, caches and refreshes
// the IMAS JWKS, and what it does when the endpoint misbehaves.
//
// The cache clock is the real clock and cannot be injected, so the tests are
// written to be independent of machine speed:
//   - assertions about "still cached" use a TTL of an hour;
//   - assertions about "expired" use a short TTL and then wait much longer than
//     it. Waiting longer than needed can never make an expiry assertion fail.

const (
	longTTL    = time.Hour
	shortTTL   = 20 * time.Millisecond
	waitForTTL = 150 * time.Millisecond // comfortably more than shortTTL
)

func TestJWKS_Endpoints(t *testing.T) {
	cases := []struct{ got, want string }{
		{navigaid.ImasJWKSEndpoint("https://imas.example"), "https://imas.example/v1/jwks"},
		{navigaid.ImasJWKSEndpoint("https://imas.example/"), "https://imas.example/v1/jwks"},
		{navigaid.AccessTokenEndpoint("https://ats.example/"), "https://ats.example/v1/token"},
	}

	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("endpoint = %q, want %q", tc.got, tc.want)
		}
	}
}

func TestJWKS_CachesKeysWithinTTL(t *testing.T) {
	jwks, imas := newTrustedJWKS(t)
	tok := mint(t, nil)

	for i := 0; i < 5; i++ {
		validate(jwks, tok).requireAccepted(t)
	}

	if got := imas.fetches(); got != 1 {
		t.Errorf("JWKS fetched %d times for 5 validations within the TTL, want 1", got)
	}
}

func TestJWKS_FetchesLazilyOnFirstUse(t *testing.T) {
	_, imas := newTrustedJWKS(t)

	if got := imas.fetches(); got != 0 {
		t.Errorf("JWKS fetched %d times before any validation, want 0", got)
	}
}

func TestJWKS_MalformedTokensDoNotTriggerFetch(t *testing.T) {
	jwks, imas := newTrustedJWKS(t)

	for _, tok := range []string{"", "abc", "a.b", "!!!.e30.c2ln"} {
		_ = validate(jwks, tok)
	}

	if got := imas.fetches(); got != 0 {
		t.Errorf("malformed tokens triggered %d JWKS fetches, want 0", got)
	}
}

func TestJWKS_RefetchesAfterTTL(t *testing.T) {
	jwks, imas := newTrustedJWKS(t, navigaid.WithJwksTTL(shortTTL))
	tok := mint(t, nil)

	validate(jwks, tok).requireAccepted(t)
	time.Sleep(waitForTTL)
	validate(jwks, tok).requireAccepted(t)

	if got := imas.fetches(); got != 2 {
		t.Errorf("JWKS fetched %d times across the TTL, want 2", got)
	}
}

// rotation is the scenario "IMAS publishes a new key and withdraws the old one".
type rotation struct {
	imas            *fakeIMAS // initially publishes the old key
	oldTok          string    // signed by the old key
	rotatedTok      string    // signed by the new key
	rotatedKeysBody string    // the JWKS after the rotation
}

func newRotation(t *testing.T) rotation {
	t.Helper()

	return rotation{
		imas:            newFakeIMAS(t, trustedJWKS(t)),
		oldTok:          mint(t, nil),
		rotatedTok:      mintSigned(t, jwt.SigningMethodRS512, otherPrivateKey(t), "rotated-key"),
		rotatedKeysBody: jwksBody(jwkMap("rotated-key", "RS512", &otherPrivateKey(t).PublicKey)),
	}
}

// Current behaviour: an unknown kid does not trigger a refetch while the cache
// is fresh, so a rotated-in key is unknown until the TTL expires, and the old
// key keeps working until then.
func TestJWKS_KeyRotation_NotVisibleWithinTTL(t *testing.T) {
	r := newRotation(t)
	jwks := r.imas.jwks(navigaid.WithJwksTTL(longTTL))

	validate(jwks, r.oldTok).requireAccepted(t)

	r.imas.set(http.StatusOK, r.rotatedKeysBody)

	validate(jwks, r.rotatedTok).requireRejected(t)
	validate(jwks, r.oldTok).requireAccepted(t)

	if got := r.imas.fetches(); got != 1 {
		t.Errorf("JWKS fetched %d times, want 1: an unknown kid must not force a refetch", got)
	}
}

func TestJWKS_KeyRotation_VisibleAfterTTL(t *testing.T) {
	r := newRotation(t)
	jwks := r.imas.jwks(navigaid.WithJwksTTL(shortTTL))

	validate(jwks, r.oldTok).requireAccepted(t)

	r.imas.set(http.StatusOK, r.rotatedKeysBody)
	time.Sleep(waitForTTL)

	validate(jwks, r.rotatedTok).requireAccepted(t)
	// the withdrawn key must stop working
	validate(jwks, r.oldTok).requireRejected(t)
}

func TestJWKS_MultipleKeysSelectedByKid(t *testing.T) {
	imas := newFakeIMAS(t, jwksBody(
		jwkMap("key-one", "RS512", &otherPrivateKey(t).PublicKey),
		jwkMap(dummyPrivatePemKeyId, "RS512", &trustedPrivateKey(t).PublicKey),
	))
	jwks := imas.jwks()

	validate(jwks, mint(t, nil)).requireAccepted(t)
	validate(jwks, mintSigned(t, jwt.SigningMethodRS512, otherPrivateKey(t), "key-one")).requireAccepted(t)

	// The kid selects the key: a token claiming key-one but signed by the other key fails.
	validate(jwks, mintSigned(t, jwt.SigningMethodRS512, trustedPrivateKey(t), "key-one")).requireRejected(t)
}

func TestJWKS_EndpointFailures(t *testing.T) {
	tok := mint(t, nil)

	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"500 internal error", http.StatusInternalServerError, "boom"},
		{"503 unavailable", http.StatusServiceUnavailable, ""},
		{"404 not found", http.StatusNotFound, "not found"},
		{"401 unauthorized", http.StatusUnauthorized, ""},
		{"200 with invalid JSON", http.StatusOK, "<html>not json</html>"},
		{"200 with empty body", http.StatusOK, ""},
		{"200 with truncated JSON", http.StatusOK, `{"keys": [{"kid":`},
		{"200 with no keys", http.StatusOK, `{"keys": []}`},
		{"200 with empty object", http.StatusOK, `{}`},
		{"200 with keys of the wrong type", http.StatusOK, `{"keys": "none"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := validate(newFakeIMASWithStatus(t, tc.status, tc.body).jwks(), tok)
			t.Logf("result: %s", res.describe())

			// A token must be rejected (not accepted, no panic) when the JWKS cannot be used.
			res.requireRejected(t)
		})
	}

	t.Run("unreachable endpoint", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close() // nothing listens any more

		res := validate(navigaid.NewJWKS(navigaid.ImasJWKSEndpoint(url)), tok)
		t.Logf("result: %s", res.describe())

		res.requireRejected(t)

		if !strings.Contains(res.Err.Error(), "failed to parse token") {
			t.Errorf("unexpected error: %v", res.Err)
		}
	})

	t.Run("fetch failure is reported as an unknown key id", func(t *testing.T) {
		// The keyfunc maps every key lookup failure to the same error.
		res := validate(newFakeIMASWithStatus(t, http.StatusInternalServerError, "").jwks(), tok)
		res.requireRejected(t)

		if !strings.Contains(res.Err.Error(), "unknown key id") {
			t.Errorf("unexpected error: %v", res.Err)
		}
	})
}

func TestJWKS_RecoversWhenEndpointComesBack(t *testing.T) {
	imas := newFakeIMASWithStatus(t, http.StatusInternalServerError, "")
	jwks := imas.jwks()
	tok := mint(t, nil)

	for i := 0; i < 3; i++ {
		validate(jwks, tok).requireRejected(t)
	}

	// Failures are not cached: every attempt retries.
	if got := imas.fetches(); got != 3 {
		t.Errorf("fetches while down = %d, want 3 (failures are not cached)", got)
	}

	imas.set(http.StatusOK, trustedJWKS(t))

	validate(jwks, tok).requireAccepted(t)
}

func TestJWKS_NoStaleKeysWhenRefreshFails(t *testing.T) {
	imas := newFakeIMAS(t, trustedJWKS(t))
	jwks := imas.jwks(navigaid.WithJwksTTL(shortTTL))
	tok := mint(t, nil)

	validate(jwks, tok).requireAccepted(t)

	imas.set(http.StatusServiceUnavailable, "")
	time.Sleep(waitForTTL)

	// Current behaviour: once the cache is stale and the refresh fails, the
	// previously fetched keys are NOT used as a fallback (fail closed).
	validate(jwks, tok).requireRejected(t)
}

// TestJWKS_ConcurrentValidationFetchesOnce is meant to be run with -race: many
// goroutines validate at once against one cold cache.
func TestJWKS_ConcurrentValidationFetchesOnce(t *testing.T) {
	jwks, imas := newTrustedJWKS(t)
	tok := mint(t, nil)

	const goroutines = 32

	var wg sync.WaitGroup

	errs := make(chan string, goroutines)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			if res := validate(jwks, tok); res.Panic != nil || res.Err != nil {
				errs <- res.describe()
			}
		}()
	}

	wg.Wait()
	close(errs)

	for e := range errs {
		t.Errorf("concurrent validation failed: %s", e)
	}

	if got := imas.fetches(); got != 1 {
		t.Errorf("JWKS fetched %d times for %d concurrent validations, want 1", got, goroutines)
	}
}

// TestJWKS_ConcurrentRefreshAndValidation exercises the cache while it expires
// and refreshes repeatedly under concurrent use (again meant for -race).
func TestJWKS_ConcurrentRefreshAndValidation(t *testing.T) {
	jwks, _ := newTrustedJWKS(t, navigaid.WithJwksTTL(time.Millisecond))
	tok := mint(t, nil)

	const goroutines, rounds = 8, 40

	var wg sync.WaitGroup

	errs := make(chan string, goroutines*rounds)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < rounds; j++ {
				if res := validate(jwks, tok); res.Panic != nil || res.Err != nil {
					errs <- res.describe()
				}

				time.Sleep(time.Millisecond)
			}
		}()
	}

	wg.Wait()
	close(errs)

	for e := range errs {
		t.Errorf("validation during refresh failed: %s", e)
	}
}
