package navigaid_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/navigacontentlab/panurge/navigaid"
)

// Helpers shared by the JWT / authentication regression tests.

// ----- keys ---------------------------------------------------------------

var (
	trustedKeyOnce sync.Once
	trustedKey     *rsa.PrivateKey

	otherKeyOnce sync.Once
	otherKey     *rsa.PrivateKey
)

// trustedPrivateKey is the key whose public half the fake IMAS publishes in
// its JWKS (kid dummyPrivatePemKeyId, alg RS512).
func trustedPrivateKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()

	trustedKeyOnce.Do(func() {
		k, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(dummyPrivatePemKey))
		if err != nil {
			t.Fatalf("failed to parse test private key: %v", err)
		}

		trustedKey = k
	})

	return trustedKey
}

// otherPrivateKey is a second key that is NOT published in the JWKS.
func otherPrivateKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()

	otherKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("failed to generate key: %v", err)
		}

		otherKey = k
	})

	return otherKey
}

func publicKeyPEM(t testing.TB, pub *rsa.PublicKey) []byte {
	t.Helper()

	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("failed to marshal public key: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// ----- JWKS and the fake IMAS service --------------------------------------

// jwkMap builds a JWKS key entry the way the IMAS service publishes it.
func jwkMap(kid, alg string, pub *rsa.PublicKey) map[string]string {
	return map[string]string{
		"kty": "RSA",
		"use": "sig",
		"alg": alg,
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   "AQAB",
	}
}

func jwksBody(keys ...map[string]string) string {
	if keys == nil {
		keys = []map[string]string{}
	}

	b, err := json.Marshal(map[string]any{"keys": keys, "maxTokenTTL": 604800})
	if err != nil {
		panic(err)
	}

	return string(b)
}

// trustedJWKS is the normal JWKS: one RS512 key, kid dummyPrivatePemKeyId.
func trustedJWKS(t testing.TB) string {
	t.Helper()

	return jwksBody(jwkMap(dummyPrivatePemKeyId, "RS512", &trustedPrivateKey(t).PublicKey))
}

// fakeIMAS is a minimal stand-in for the IMAS service. It serves a
// configurable /v1/jwks response and counts the requests it receives.
type fakeIMAS struct {
	srv  *httptest.Server
	hits atomic.Int32

	mu     sync.Mutex
	status int
	body   string
}

// newFakeIMAS starts a fake IMAS that answers 200 with body.
func newFakeIMAS(t testing.TB, body string) *fakeIMAS {
	t.Helper()

	f := &fakeIMAS{status: http.StatusOK, body: body}

	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)

		if r.Method != http.MethodGet || r.URL.Path != "/v1/jwks" {
			http.NotFound(w, r)
			return
		}

		f.mu.Lock()
		status, resp := f.status, f.body
		f.mu.Unlock()

		w.WriteHeader(status)
		_, _ = w.Write([]byte(resp))
	}))

	t.Cleanup(f.srv.Close)

	return f
}

// newFakeIMASWithStatus starts a fake IMAS that answers with the given status.
func newFakeIMASWithStatus(t testing.TB, status int, body string) *fakeIMAS {
	t.Helper()

	f := newFakeIMAS(t, body)
	f.set(status, body)

	return f
}

func (f *fakeIMAS) set(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.status, f.body = status, body
}

func (f *fakeIMAS) fetches() int { return int(f.hits.Load()) }

func (f *fakeIMAS) jwks(opts ...navigaid.JWKSOption) *navigaid.JWKS {
	opts = append([]navigaid.JWKSOption{navigaid.WithJwksClient(f.srv.Client())}, opts...)

	return navigaid.NewJWKS(navigaid.ImasJWKSEndpoint(f.srv.URL), opts...)
}

// newTrustedJWKS returns a validator backed by a fake IMAS that publishes the
// trusted key.
func newTrustedJWKS(t testing.TB, opts ...navigaid.JWKSOption) (*navigaid.JWKS, *fakeIMAS) {
	t.Helper()

	imas := newFakeIMAS(t, trustedJWKS(t))

	return imas.jwks(opts...), imas
}

// ----- building tokens ------------------------------------------------------

// noKid is passed as the "kid" argument to signToken to leave the kid header out.
var noKid = struct{}{}

// goodClaims are the claims of a normal, currently valid access token.
func goodClaims(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"sub":    "75255a64-58f8-4b25-b102-af1304641096",
		"org":    "sampleorg",
		"groups": []string{"editors", "admins"},
		"userinfo": map[string]string{
			"given_name":  "Jane",
			"family_name": "Doe",
			"email":       "jane.doe@example.com",
		},
		"permissions": map[string]any{
			"org":   []string{"pagehub:publish"},
			"units": map[string][]string{"unit-a": {"read", "write"}},
		},
		"ntt": "access_token",
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"jti": "da20dda4-c8ce-4dac-98dc-435f2f0128f1",
	}
}

// claimsMutator changes the claims of a token before it is signed. now is the
// time the token is being minted at.
type claimsMutator func(c jwt.MapClaims, now time.Time)

// withClaim replaces (or adds) a claim.
func withClaim(key string, value any) claimsMutator {
	return func(c jwt.MapClaims, _ time.Time) { c[key] = value }
}

// withClaimTime sets a NumericDate claim to now+offset.
func withClaimTime(key string, offset time.Duration) claimsMutator {
	return func(c jwt.MapClaims, now time.Time) { c[key] = now.Add(offset).Unix() }
}

// withoutClaims removes claims.
func withoutClaims(keys ...string) claimsMutator {
	return func(c jwt.MapClaims, _ time.Time) {
		for _, k := range keys {
			delete(c, k)
		}
	}
}

// signToken signs claims with the given method and key. kid is added to the
// JOSE header as-is (any JSON type), unless it is noKid.
func signToken(t testing.TB, method jwt.SigningMethod, key any, kid any, claims jwt.MapClaims) string {
	t.Helper()

	tok := jwt.NewWithClaims(method, claims)
	if kid != noKid {
		tok.Header["kid"] = kid
	}

	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	return s
}

// signGood signs claims with the trusted key as RS512 and the published kid:
// exactly what IMAS issues.
func signGood(t testing.TB, claims jwt.MapClaims) string {
	t.Helper()

	return signToken(t, jwt.SigningMethodRS512, trustedPrivateKey(t), dummyPrivatePemKeyId, claims)
}

// mint creates a valid-looking IMAS token, with the claims changed by mutate
// (which may be nil).
func mint(t testing.TB, mutate claimsMutator) string {
	t.Helper()

	now := time.Now()
	c := goodClaims(now)

	if mutate != nil {
		mutate(c, now)
	}

	return signGood(t, c)
}

// goodToken is mint as a lazy builder, for use in test tables.
func goodToken(mutate claimsMutator) func(*testing.T) string {
	return func(t *testing.T) string {
		t.Helper()

		return mint(t, mutate)
	}
}

// mintSigned is like mint but signs with another method/key/kid. The token
// carries unchanged goodClaims.
func mintSigned(t testing.TB, method jwt.SigningMethod, key any, kid any) string {
	t.Helper()

	return signToken(t, method, key, kid, goodClaims(time.Now()))
}

// deleted removes a field when passed as the value to rewriteHeader.
var deleted = struct{}{}

// rewriteHeader changes one field of a token's JOSE header. The payload and
// signature are left untouched, so the signature no longer matches the header.
func rewriteHeader(t testing.TB, token, field string, value any) string {
	t.Helper()

	return mutateSegment(token, 0, func(seg string) string {
		m := decodeSegment(t, seg)
		if value == deleted {
			delete(m, field)
		} else {
			m[field] = value
		}

		return encodeSegment(t, m)
	})
}

// rewritePayload changes the claims of a token without re-signing it.
func rewritePayload(t testing.TB, token string, mutate func(m map[string]any)) string {
	t.Helper()

	return mutateSegment(token, 1, func(seg string) string {
		m := decodeSegment(t, seg)
		mutate(m)

		return encodeSegment(t, m)
	})
}

// mutateSegment applies fn to the idx-th (0-based) dot-separated segment.
func mutateSegment(token string, idx int, fn func(string) string) string {
	parts := strings.Split(token, ".")
	parts[idx] = fn(parts[idx])

	return strings.Join(parts, ".")
}

// decodeSegment decodes a base64url JSON segment into a generic map.
func decodeSegment(t testing.TB, seg string) map[string]any {
	t.Helper()

	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		t.Fatalf("bad segment: %v", err)
	}

	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("bad segment json: %v", err)
	}

	return m
}

func encodeSegment(t testing.TB, m map[string]any) string {
	t.Helper()

	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("failed to marshal segment: %v", err)
	}

	return base64.RawURLEncoding.EncodeToString(raw)
}

// ----- validating ------------------------------------------------------------

// validateResult is the outcome of a validation, including a recovered panic.
type validateResult struct {
	Claims navigaid.Claims
	Err    error
	Panic  any
}

// capture runs a validation and turns a panic into a recorded value. A panic
// caused by an untrusted token then shows up as a failure that names the
// token instead of aborting the whole test binary.
func capture(validate func() (navigaid.Claims, error)) (res validateResult) {
	defer func() {
		if r := recover(); r != nil {
			res.Panic = r
		}
	}()

	res.Claims, res.Err = validate()

	return res
}

// validate runs JWKS.Validate (access tokens).
func validate(jwks *navigaid.JWKS, token string) validateResult {
	return capture(func() (navigaid.Claims, error) { return jwks.Validate(token) })
}

// validateTyped runs JWKS.ValidateToken for a given token type.
func validateTyped(jwks *navigaid.JWKS, token, tokenType string) validateResult {
	return capture(func() (navigaid.Claims, error) { return jwks.ValidateToken(token, tokenType) })
}

func (r validateResult) describe() string {
	switch {
	case r.Panic != nil:
		return fmt.Sprintf("PANIC: %v", r.Panic)
	case r.Err != nil:
		return fmt.Sprintf("rejected: %v", r.Err)
	default:
		return "accepted"
	}
}

// requireAccepted fails the test unless the token was accepted without a panic.
func (r validateResult) requireAccepted(t testing.TB) {
	t.Helper()

	if r.Panic != nil || r.Err != nil {
		t.Fatalf("expected the token to be accepted: %s", r.describe())
	}
}

// requireRejected fails the test unless the token was rejected with an error
// (and without a panic).
func (r validateResult) requireRejected(t testing.TB) {
	t.Helper()

	if r.Panic != nil || r.Err == nil {
		t.Fatalf("expected the token to be rejected with an error: %s", r.describe())
	}
}

// allocatedBytes reports how many bytes fn allocated on the heap.
func allocatedBytes(fn func()) uint64 {
	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	fn()

	runtime.ReadMemStats(&after)

	return after.TotalAlloc - before.TotalAlloc
}
