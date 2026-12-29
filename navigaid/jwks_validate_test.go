package navigaid_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/navigacontentlab/panurge/navigaid"
)

// These are characterization / regression tests for JWKS.Validate and
// JWKS.ValidateToken. They pin down which tokens the validator accepts and
// rejects, so that a dependency upgrade (in particular golang-jwt/jwt) cannot
// silently change authentication behaviour.
//
// Cases named "recorded: ..." document behaviour that is accepted today even
// though it may not be what one would design from scratch. They are here so a
// change in that behaviour is a conscious decision, not an accident.
//
// Every case also asserts that validation never panics on untrusted input.

type validateCase struct {
	name string
	// token builds the token under test.
	token func(t *testing.T) string
	// wantOK says whether the token must be accepted.
	wantOK bool
	// wantIs lists jwt sentinel errors the returned error must match.
	wantIs []error
	// wantMsg is a substring the error message must contain.
	wantMsg string
}

func runValidateCases(t *testing.T, jwks *navigaid.JWKS, cases []validateCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := validate(jwks, tc.token(t))
			t.Logf("result: %s", res.describe())

			if res.Panic != nil {
				t.Fatalf("validation must never panic on untrusted input, got panic: %v", res.Panic)
			}

			if tc.wantOK {
				res.requireAccepted(t)

				return
			}

			res.requireRejected(t)

			if res.Claims.Org != "" || res.Claims.Subject != "" {
				t.Errorf("claims must not be returned for a rejected token, got org=%q sub=%q",
					res.Claims.Org, res.Claims.Subject)
			}

			for _, want := range tc.wantIs {
				if !errors.Is(res.Err, want) {
					t.Errorf("error %q should match %v", res.Err, want)
				}
			}

			if tc.wantMsg != "" && !strings.Contains(res.Err.Error(), tc.wantMsg) {
				t.Errorf("error %q should contain %q", res.Err, tc.wantMsg)
			}
		})
	}
}

// constToken is a token builder that ignores the test (for fixed strings).
func constToken(s string) func(*testing.T) string { return func(*testing.T) string { return s } }

func TestValidate_Characterization_ValidAndTime(t *testing.T) {
	jwks, _ := newTrustedJWKS(t)

	accepted := func(name string, m claimsMutator) validateCase {
		return validateCase{name: name, token: goodToken(m), wantOK: true}
	}

	rejected := func(name string, m claimsMutator, is error) validateCase {
		return validateCase{name: name, token: goodToken(m), wantIs: []error{is}}
	}

	runValidateCases(t, jwks, []validateCase{
		accepted("valid token", nil),
		rejected("expired token", withClaimTime("exp", -time.Hour), jwt.ErrTokenExpired),
		rejected("expired one second ago (no leeway)", withClaimTime("exp", -2*time.Second), jwt.ErrTokenExpired),
		rejected("exp is zero", withClaim("exp", 0), jwt.ErrTokenExpired),
		rejected("nbf one hour in the future", withClaimTime("nbf", time.Hour), jwt.ErrTokenNotValidYet),
		rejected("nbf a few seconds in the future (no leeway configured)", withClaimTime("nbf", 30*time.Second), jwt.ErrTokenNotValidYet),
		accepted("nbf in the past", withClaimTime("nbf", -time.Hour)),

		// NPB-3205: "token used before issued". jwt v4 rejected tokens whose
		// iat was slightly ahead of this server's clock (clock skew between IMAS and
		// the service). Panurge v1.14.2 moved to jwt v5, which does not check iat
		// unless asked to. This behaviour MUST be preserved.
		accepted("NPB-3205 iat 5 seconds in the future is accepted", withClaimTime("iat", 5*time.Second)),
		accepted("NPB-3205 iat 30 seconds in the future is accepted", withClaimTime("iat", 30*time.Second)),
		accepted("NPB-3205 iat 5 minutes in the future is accepted", withClaimTime("iat", 5*time.Minute)),
		// Current behaviour, recorded (not necessarily desirable): iat is not
		// validated at all, so even a far-future iat is accepted.
		accepted("recorded: iat 10 years in the future is accepted", withClaimTime("iat", 10*365*24*time.Hour)),
		accepted("iat missing", withoutClaims("iat")),

		// Current behaviour that is preserved on purpose: exp is optional.
		accepted("recorded: missing exp is accepted", withoutClaims("exp")),
		accepted("recorded: no exp, iat or nbf at all is accepted", withoutClaims("exp", "iat", "nbf")),
		{
			name:    "exp has the wrong JSON type",
			token:   goodToken(withClaim("exp", "tomorrow")),
			wantIs:  []error{jwt.ErrTokenMalformed},
			wantMsg: "failed to parse token",
		},

		// Registered claims that are intentionally not checked by Panurge.
		accepted("recorded: any issuer is accepted", withClaim("iss", "https://someone-else.example")),
		accepted("recorded: aud as a string is accepted", withClaim("aud", "some-audience")),
		accepted("recorded: aud as an array is accepted", withClaim("aud", []string{"a", "b"})),
	})
}

func TestValidate_Characterization_Structure(t *testing.T) {
	jwks, _ := newTrustedJWKS(t)

	valid := goodToken(nil)

	malformed := func(name, token string) validateCase {
		return validateCase{name: name, token: constToken(token), wantIs: []error{jwt.ErrTokenMalformed}}
	}

	// flipSignatureChar changes a character in the middle of the signature. (The
	// last character of a base64 segment can carry unused bits, so it is not a
	// reliable flip.)
	flipSignatureChar := func(t *testing.T) string {
		return mutateSegment(valid(t), 2, func(sig string) string {
			b := []byte(sig)
			if b[10] == 'A' {
				b[10] = 'B'
			} else {
				b[10] = 'A'
			}

			return string(b)
		})
	}

	// withSegment replaces one segment of a valid token.
	withSegment := func(idx int, fn func(string) string) func(*testing.T) string {
		return func(t *testing.T) string { return mutateSegment(valid(t), idx, fn) }
	}

	insertLF := func(s string) string { return s[:10] + "\n" + s[10:] }

	runValidateCases(t, jwks, []validateCase{
		malformed("empty token", ""),
		malformed("whitespace token", "   "),
		malformed("not a jwt", "abc"),
		malformed("two segments", "a.b"),
		malformed("four segments", "a.b.c.d"),
		malformed("only dots", ".."),
		malformed("header is not base64", "!!!.e30.c2ln"),
		malformed("header is not json", "bm90anNvbg.e30.c2ln"),
		{
			name:   "valid token with a fourth segment appended",
			token:  func(t *testing.T) string { return valid(t) + ".extra" },
			wantIs: []error{jwt.ErrTokenMalformed},
		},
		{
			name:   "payload is not json",
			token:  withSegment(1, func(string) string { return "bm90anNvbg" }),
			wantIs: []error{jwt.ErrTokenMalformed},
		},
		{
			name:   "signature is not base64",
			token:  withSegment(2, func(string) string { return "!!!not-base64!!!" }),
			wantIs: []error{jwt.ErrTokenMalformed},
		},
		{
			name:   "signature is empty",
			token:  withSegment(2, func(string) string { return "" }),
			wantIs: []error{jwt.ErrTokenSignatureInvalid},
		},
		{name: "invalid signature (one character changed)", token: flipSignatureChar, wantIs: []error{jwt.ErrTokenSignatureInvalid}},
		{
			name: "modified payload keeps old signature",
			token: func(t *testing.T) string {
				return rewritePayload(t, valid(t), func(m map[string]any) { m["org"] = "some-other-org" })
			},
			wantIs: []error{jwt.ErrTokenSignatureInvalid},
		},
		{
			name: "modified payload: permissions escalated, old signature",
			token: func(t *testing.T) string {
				return rewritePayload(t, valid(t), func(m map[string]any) {
					m["permissions"] = map[string]any{"org": []string{"pagehub:publish", "admin"}}
				})
			},
			wantIs: []error{jwt.ErrTokenSignatureInvalid},
		},
		{
			name: "signed by a different key but published kid",
			token: func(t *testing.T) string {
				return mintSigned(t, jwt.SigningMethodRS512, otherPrivateKey(t), dummyPrivatePemKeyId)
			},
			wantIs: []error{jwt.ErrTokenSignatureInvalid},
		},
		{name: "trailing space is rejected", token: func(t *testing.T) string { return valid(t) + " " }, wantIs: []error{jwt.ErrTokenMalformed}},
		{
			name:   "LF inside the payload changes the signed bytes and is rejected",
			token:  withSegment(1, insertLF),
			wantIs: []error{jwt.ErrTokenSignatureInvalid},
		},

		// Recorded (jwt v5.2.x / v5.3.x): Go's base64 decoder ignores CR and LF, so
		// a token with line breaks around or inside the signature still verifies.
		// jwt v5.4.0 changes this (such tokens become "malformed"); this is one
		// of the reasons the upgrade target is v5.3.1 and not v5.4.0. HTTP header
		// values cannot carry raw line breaks, so this is not reachable through the
		// HTTP middleware or the Twirp hook.
		{name: "recorded: trailing LF after the signature is accepted", token: func(t *testing.T) string { return valid(t) + "\n" }, wantOK: true},
		{name: "recorded: trailing CRLF after the signature is accepted", token: func(t *testing.T) string { return valid(t) + "\r\n" }, wantOK: true},
		{name: "recorded: LF inside the signature is accepted", token: withSegment(2, insertLF), wantOK: true},
	})
}

func TestValidate_Characterization_AlgorithmsAndKid(t *testing.T) {
	jwks, _ := newTrustedJWKS(t)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	trusted := func(t *testing.T) any { return trustedPrivateKey(t) }

	// --- signing algorithms / algorithm confusion
	algorithms := []struct {
		name    string
		method  jwt.SigningMethod
		key     func(t *testing.T) any
		wantMsg string
	}{
		{"alg none (unsigned token)", jwt.SigningMethodNone, func(*testing.T) any { return jwt.UnsafeAllowNoneSignatureType }, "unexpected signing method"},
		{"alg confusion: HS256 signed with the public key PEM as secret", jwt.SigningMethodHS256,
			func(t *testing.T) any { return publicKeyPEM(t, &trustedPrivateKey(t).PublicKey) }, "unexpected signing method"},
		{"alg confusion: HS512 signed with an arbitrary secret", jwt.SigningMethodHS512, func(*testing.T) any { return []byte("secret") }, "unexpected signing method"},
		{"alg ES256", jwt.SigningMethodES256, func(*testing.T) any { return ecKey }, "unexpected signing method"},
		{"alg PS512 (RSA-PSS is not accepted)", jwt.SigningMethodPS512, trusted, "unexpected signing method"},
		{"alg RS256 while the JWKS says RS512", jwt.SigningMethodRS256, trusted, "algorithm is not the same"},
		{"alg RS384 while the JWKS says RS512", jwt.SigningMethodRS384, trusted, "algorithm is not the same"},
	}

	// --- kid values: an unknown string is "unknown key id"; anything that is not
	// a string must be a plain rejection and never a panic.
	kids := []struct {
		name    string
		kid     any
		wantMsg string
	}{
		{"kid is unknown", "no-such-key", "unknown key id"},
		{"kid is an empty string", "", "unknown key id"},
		{"kid differs only by case", strings.ToUpper(dummyPrivatePemKeyId), "unknown key id"},
		{"kid is missing", noKid, "missing or invalid key id"},
		{"kid is a number", 12345, "missing or invalid key id"},
		{"kid is null", nil, "missing or invalid key id"},
		{"kid is an array", []string{dummyPrivatePemKeyId}, "missing or invalid key id"},
		{"kid is an object", map[string]string{"kid": dummyPrivatePemKeyId}, "missing or invalid key id"},
		{"kid is a boolean", true, "missing or invalid key id"},
	}

	// --- tampering with the JOSE header of an otherwise valid token
	validTok := goodToken(nil)

	headerRewrites := []struct {
		name    string
		field   string
		value   any
		wantIs  error
		wantMsg string
	}{
		{"header alg rewritten RS512 -> HS512, payload and signature untouched", "alg", "HS512", jwt.ErrTokenUnverifiable, "unexpected signing method"},
		{"header alg rewritten RS512 -> RS256, signature untouched", "alg", "RS256", jwt.ErrTokenUnverifiable, "algorithm is not the same"},
		{"header alg is unknown", "alg", "XX999", jwt.ErrTokenUnverifiable, ""},
		{"header alg is missing", "alg", deleted, jwt.ErrTokenUnverifiable, "signing method (alg) is unspecified"},
	}

	// The case builders are separate functions, so each case gets its own copy
	// of its parameters. (Closures created directly in a range loop would share
	// the loop variable on Go versions before 1.22.)
	algCase := func(name string, method jwt.SigningMethod, key func(*testing.T) any, wantMsg string) validateCase {
		return validateCase{
			name:    name,
			token:   func(t *testing.T) string { return mintSigned(t, method, key(t), dummyPrivatePemKeyId) },
			wantIs:  []error{jwt.ErrTokenUnverifiable},
			wantMsg: wantMsg,
		}
	}

	headerCase := func(name, field string, value any, wantIs error, wantMsg string) validateCase {
		return validateCase{
			name:    name,
			token:   func(t *testing.T) string { return rewriteHeader(t, validTok(t), field, value) },
			wantIs:  []error{wantIs},
			wantMsg: wantMsg,
		}
	}

	kidCase := func(name string, kid any, wantMsg string) validateCase {
		return validateCase{
			name:    name,
			token:   func(t *testing.T) string { return mintSigned(t, jwt.SigningMethodRS512, trustedPrivateKey(t), kid) },
			wantIs:  []error{jwt.ErrTokenUnverifiable},
			wantMsg: wantMsg,
		}
	}

	var cases []validateCase

	for _, a := range algorithms {
		cases = append(cases, algCase(a.name, a.method, a.key, a.wantMsg))
	}

	for _, h := range headerRewrites {
		cases = append(cases, headerCase(h.name, h.field, h.value, h.wantIs, h.wantMsg))
	}

	for _, k := range kids {
		cases = append(cases, kidCase(k.name, k.kid, k.wantMsg))
	}

	runValidateCases(t, jwks, cases)
}

func TestValidate_Characterization_TokenTypeAndClaims(t *testing.T) {
	jwks, _ := newTrustedJWKS(t)

	rejected := func(name string, m claimsMutator, is error, msg string) validateCase {
		return validateCase{name: name, token: goodToken(m), wantIs: []error{is}, wantMsg: msg}
	}

	runValidateCases(t, jwks, []validateCase{
		rejected("ntt is id_token", withClaim("ntt", "id_token"), jwt.ErrTokenUnverifiable, `unexpected token type "id_token"`),
		rejected("ntt is missing", withoutClaims("ntt"), jwt.ErrTokenUnverifiable, `unexpected token type ""`),
		rejected("ntt is empty", withClaim("ntt", ""), jwt.ErrTokenUnverifiable, `unexpected token type ""`),
		rejected("ntt differs by case", withClaim("ntt", "ACCESS_TOKEN"), jwt.ErrTokenUnverifiable, "unexpected token type"),
		rejected("ntt has the wrong JSON type", withClaim("ntt", 5), jwt.ErrTokenMalformed, ""),
		rejected("permissions has the wrong JSON type", withClaim("permissions", "everything"), jwt.ErrTokenMalformed, ""),

		// Application specific claims that are absent are not an error: the
		// caller decides what zero values mean.
		{
			name:   "recorded: missing org, groups and permissions are accepted",
			token:  goodToken(withoutClaims("org", "groups", "permissions", "userinfo")),
			wantOK: true,
		},
	})

	t.Run("ValidateToken accepts the requested token type only", func(t *testing.T) {
		idTok := mint(t, withClaim("ntt", "id_token"))
		accessTok := mint(t, nil)

		validateTyped(jwks, idTok, navigaid.TokenTypeIDToken).requireAccepted(t)
		validateTyped(jwks, idTok, navigaid.TokenTypeAccessToken).requireRejected(t)
		validateTyped(jwks, accessTok, navigaid.TokenTypeIDToken).requireRejected(t)
	})

	t.Run("claims are extracted", func(t *testing.T) {
		now := time.Now()

		res := validate(jwks, signGood(t, goodClaims(now)))
		res.requireAccepted(t)

		c := res.Claims

		if c.Subject != "75255a64-58f8-4b25-b102-af1304641096" {
			t.Errorf("subject = %q", c.Subject)
		}

		if c.Org != "sampleorg" {
			t.Errorf("org = %q", c.Org)
		}

		if len(c.Groups) != 2 || c.Groups[0] != "editors" || c.Groups[1] != "admins" {
			t.Errorf("groups = %v", c.Groups)
		}

		if c.Userinfo.GivenName != "Jane" || c.Userinfo.FamilyName != "Doe" || c.Userinfo.Email != "jane.doe@example.com" {
			t.Errorf("userinfo = %+v", c.Userinfo)
		}

		if c.TokenType != navigaid.TokenTypeAccessToken {
			t.Errorf("ntt = %q", c.TokenType)
		}

		if c.ID != "da20dda4-c8ce-4dac-98dc-435f2f0128f1" {
			t.Errorf("jti = %q", c.ID)
		}

		if c.ExpiresAt == nil || c.ExpiresAt.Unix() != now.Add(time.Hour).Unix() {
			t.Errorf("exp = %v", c.ExpiresAt)
		}

		if len(c.Permissions.Org) != 1 || c.Permissions.Org[0] != "pagehub:publish" {
			t.Errorf("permissions.org = %v", c.Permissions.Org)
		}

		if got := c.Permissions.Units["unit-a"]; len(got) != 2 || got[0] != "read" || got[1] != "write" {
			t.Errorf("permissions.units = %v", c.Permissions.Units)
		}
	})
}

// TestValidate_Characterization_JWKValues feeds the validator JWKS entries with
// broken public key material. A broken key must lead to a rejection (never an
// acceptance, never a panic).
func TestValidate_Characterization_JWKValues(t *testing.T) {
	good := jwkMap(dummyPrivatePemKeyId, "RS512", &trustedPrivateKey(t).PublicKey)

	// with returns the good JWK with one field replaced.
	with := func(key, value string) map[string]string {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}

		m[key] = value

		return m
	}

	// sign signs a normal token with the trusted key and the given kid.
	sign := func(t *testing.T, kid any) string {
		return mintSigned(t, jwt.SigningMethodRS512, trustedPrivateKey(t), kid)
	}

	broken := []struct {
		name string
		jwk  map[string]string
	}{
		{"n is not base64", with("n", "!!!not-base64!!!")},
		{"n is empty", with("n", "")},
		{"n is far too small", with("n", "AQ")},
		{"n belongs to another key", with("n", jwkMap("x", "RS512", &otherPrivateKey(t).PublicKey)["n"])},
		{"e is not base64", with("e", "!!!")},
		{"e is empty", with("e", "")},
		{"e is zero", with("e", "AA")},
		{"e is one", with("e", "AQ")},
		{"e is longer than 8 bytes", with("e", "AQABAQABAQAB")},
		{"jwk alg is empty", with("alg", "")},
		{"jwk alg is RS256 while token is RS512", with("alg", "RS256")},
		{"jwk alg is none", with("alg", "none")},
	}

	for _, tc := range broken {
		t.Run(tc.name, func(t *testing.T) {
			res := validate(newFakeIMAS(t, jwksBody(tc.jwk)).jwks(), sign(t, dummyPrivatePemKeyId))
			t.Logf("result: %s", res.describe())

			// A token must not be accepted with broken JWK public key material.
			res.requireRejected(t)
		})
	}

	t.Run("recorded: a JWK published with an empty kid matches a token with kid empty string", func(t *testing.T) {
		imas := newFakeIMAS(t, jwksBody(with("kid", "")))

		validate(imas.jwks(), sign(t, "")).requireAccepted(t)
	})

	t.Run("a token WITHOUT kid is rejected even if the JWKS publishes a key with an empty kid", func(t *testing.T) {
		// A missing kid must never be treated as the empty string.
		imas := newFakeIMAS(t, jwksBody(with("kid", "")))

		validate(imas.jwks(), sign(t, noKid)).requireRejected(t)
	})

	t.Run("recorded: kty and use are not inspected", func(t *testing.T) {
		// Current behaviour: only kid, alg, n and e are read from the JWK.
		odd := with("kty", "oct")
		odd["use"] = "enc"

		validate(newFakeIMAS(t, jwksBody(odd)).jwks(), sign(t, dummyPrivatePemKeyId)).requireAccepted(t)
	})
}

// TestValidate_ManySegmentsAllocation is the regression test for
// GO-2025-3553 / CVE-2025-30204 (golang-jwt/jwt: excessive memory allocation
// during header parsing). A token that consists of many '.' characters used
// to be split into millions of strings before being rejected. With the fixed
// library the token is rejected after at most four cuts.
func TestValidate_ManySegmentsAllocation(t *testing.T) {
	jwks, _ := newTrustedJWKS(t)

	token := strings.Repeat(".", 1<<20) // one million dots

	// Warm up so one-off allocations do not count.
	_ = validate(jwks, "a.b.c")

	var res validateResult

	allocated := allocatedBytes(func() { res = validate(jwks, token) })
	t.Logf("allocated %d bytes validating a 1 MiB token of dots", allocated)

	if res.Panic != nil || !errors.Is(res.Err, jwt.ErrTokenMalformed) {
		t.Fatalf("expected a malformed token error, got: %s", res.describe())
	}

	// strings.Split on 1M dots allocates ~16 MiB. The fixed parser allocates a
	// few hundred bytes.
	const limit = 1 << 20

	if allocated > limit {
		t.Errorf("validating a token of dots allocated %d bytes (limit %d): the JWT library still splits the whole token", allocated, limit)
	}
}
