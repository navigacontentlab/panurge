package panurge_test

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/navigacontentlab/panurge"
	"github.com/rs/cors"
)

// Regression tests for the CORS middleware (cors.go), which wraps
// github.com/rs/cors. They pin the origin / method / header decisions so that a
// dependency upgrade cannot change them, and cover GO-2024-2883
// (CVE-2025-47908: DoS through preflight requests with a huge
// Access-Control-Request-Headers value).

func corsHandler(opts panurge.CORSOptions) http.Handler {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	return panurge.NewCORSMiddleware(opts).Handler(next)
}

func preflight(h http.Handler, origin, method, headers string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodOptions, "/twirp/x.Y/Z", nil)
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", method)

	if headers != "" {
		req.Header.Set("Access-Control-Request-Headers", headers)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	return rec
}

func actualRequest(h http.Handler, method, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/twirp/x.Y/Z", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	return rec
}

func TestCORS_DefaultDomains(t *testing.T) {
	got := panurge.DefaultCORSDomains()
	if len(got) != 2 || got[0] != ".infomaker.io" || got[1] != ".navigacloud.com" {
		t.Errorf("DefaultCORSDomains = %v", got)
	}
}

func TestCORS_Origins(t *testing.T) {
	h := corsHandler(panurge.CORSOptions{})

	cases := []struct {
		origin  string
		allowed bool
	}{
		{"https://app.infomaker.io", true},
		{"https://a.b.infomaker.io", true},
		{"https://app.navigacloud.com", true},
		{"http://app.infomaker.io", false}, // plain http not allowed by default
		{"https://infomaker.io", false},    // bare domain: suffix needs the leading dot
		{"https://evilinfomaker.io", false},
		{"https://infomaker.io.evil.com", false},
		{"https://example.com", false},
		{"null", false},
		{"", false},
	}

	for _, tc := range cases {
		t.Run("preflight "+tc.origin, func(t *testing.T) {
			rec := preflight(h, tc.origin, http.MethodPost, "")

			got := rec.Header().Get("Access-Control-Allow-Origin")
			if tc.allowed && got != tc.origin {
				t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, tc.origin)
			}

			if !tc.allowed && got != "" {
				t.Errorf("origin %q must not be allowed, got Access-Control-Allow-Origin %q", tc.origin, got)
			}
		})

		t.Run("actual request "+tc.origin, func(t *testing.T) {
			rec := actualRequest(h, http.MethodPost, tc.origin)

			// The wrapped handler always runs: CORS only controls the headers.
			if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
				t.Errorf("handler response = %d %q", rec.Code, rec.Body.String())
			}

			got := rec.Header().Get("Access-Control-Allow-Origin")
			if tc.allowed && got != tc.origin {
				t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, tc.origin)
			}

			if !tc.allowed && got != "" {
				t.Errorf("origin %q must not be allowed, got %q", tc.origin, got)
			}
		})
	}
}

func TestCORS_AllowHTTP(t *testing.T) {
	h := corsHandler(panurge.CORSOptions{AllowHTTP: true})

	if got := preflight(h, "http://dev.infomaker.io", http.MethodPost, "").Header().Get("Access-Control-Allow-Origin"); got != "http://dev.infomaker.io" {
		t.Errorf("AllowHTTP: origin header = %q", got)
	}

	if got := preflight(h, "http://example.com", http.MethodPost, "").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("AllowHTTP must still require an allowed domain, got %q", got)
	}
}

func TestCORS_CustomDomains(t *testing.T) {
	h := corsHandler(panurge.CORSOptions{AllowedDomains: []string{".example.org"}})

	if got := preflight(h, "https://x.example.org", http.MethodPost, "").Header().Get("Access-Control-Allow-Origin"); got != "https://x.example.org" {
		t.Errorf("custom domain not allowed: %q", got)
	}

	// Replacing the domains replaces the defaults.
	if got := preflight(h, "https://app.infomaker.io", http.MethodPost, "").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("default domain must not be allowed when custom domains are set: %q", got)
	}
}

func TestCORS_CustomOriginFuncIsAddedToDefault(t *testing.T) {
	h := corsHandler(panurge.CORSOptions{
		Custom: cors.Options{
			AllowOriginFunc: func(origin string) bool { return origin == "https://special.example.net" },
		},
	})

	for origin, want := range map[string]bool{
		"https://special.example.net": true,  // via custom function
		"https://app.infomaker.io":    true,  // via default rule
		"https://other.example.net":   false, // neither
	} {
		got := preflight(h, origin, http.MethodPost, "").Header().Get("Access-Control-Allow-Origin") == origin
		if got != want {
			t.Errorf("origin %q allowed = %v, want %v", origin, got, want)
		}
	}
}

func TestCORS_Methods(t *testing.T) {
	const origin = "https://app.infomaker.io"

	t.Run("default allows POST only", func(t *testing.T) {
		h := corsHandler(panurge.CORSOptions{})

		rec := preflight(h, origin, http.MethodPost, "")
		if got := rec.Header().Get("Access-Control-Allow-Methods"); got != http.MethodPost {
			t.Errorf("Access-Control-Allow-Methods = %q, want POST", got)
		}

		for _, m := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch} {
			rec := preflight(h, origin, m, "")
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Errorf("preflight for %s must be refused, got Allow-Origin %q", m, got)
			}

			if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "" {
				t.Errorf("preflight for %s must not list methods, got %q", m, got)
			}
		}
	})

	t.Run("custom methods", func(t *testing.T) {
		h := corsHandler(panurge.CORSOptions{Custom: cors.Options{AllowedMethods: []string{http.MethodGet, http.MethodPost}}})

		if rec := preflight(h, origin, http.MethodGet, ""); rec.Header().Get("Access-Control-Allow-Origin") != origin {
			t.Error("GET should be allowed with custom methods")
		}

		if rec := preflight(h, origin, http.MethodDelete, ""); rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Error("DELETE should still be refused")
		}
	})
}

func TestCORS_Headers(t *testing.T) {
	const origin = "https://app.infomaker.io"

	t.Run("default header allow-list", func(t *testing.T) {
		h := corsHandler(panurge.CORSOptions{})

		// Content-Type is in the library's default allow-list.
		rec := preflight(h, origin, http.MethodPost, "content-type")
		t.Logf("content-type: Allow-Origin=%q Allow-Headers=%q",
			rec.Header().Get("Access-Control-Allow-Origin"), rec.Header().Get("Access-Control-Allow-Headers"))

		if rec.Header().Get("Access-Control-Allow-Origin") != origin {
			t.Error("Content-Type must be allowed by default")
		}

		// Authorization is not, unless the service configures AllowedHeaders.
		rec = preflight(h, origin, http.MethodPost, "authorization")
		t.Logf("authorization: Allow-Origin=%q Allow-Headers=%q",
			rec.Header().Get("Access-Control-Allow-Origin"), rec.Header().Get("Access-Control-Allow-Headers"))

		if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Access-Control-Allow-Headers") != "" {
			t.Error("Authorization is not in the default allow-list; the preflight must be refused")
		}
	})

	t.Run("custom allowed headers", func(t *testing.T) {
		h := corsHandler(panurge.CORSOptions{Custom: cors.Options{AllowedHeaders: []string{"Authorization", "Content-Type", "X-Imid-Token"}}})

		rec := preflight(h, origin, http.MethodPost, "authorization, content-type")
		if rec.Header().Get("Access-Control-Allow-Origin") != origin {
			t.Error("Authorization + Content-Type must be allowed when configured")
		}

		if got := rec.Header().Get("Access-Control-Allow-Headers"); !strings.EqualFold(got, "authorization, content-type") {
			t.Errorf("Access-Control-Allow-Headers = %q", got)
		}

		rec = preflight(h, origin, http.MethodPost, "x-not-configured")
		if rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Error("a header that is not configured must be refused")
		}
	})

	t.Run("credentials are not enabled by default", func(t *testing.T) {
		h := corsHandler(panurge.CORSOptions{})

		rec := preflight(h, origin, http.MethodPost, "")
		if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
			t.Errorf("Access-Control-Allow-Credentials = %q, want unset", got)
		}
	})
}

// TestCORS_PreflightManyCommasAllocation is the regression test for
// GO-2024-2883 / CVE-2025-47908: a preflight with an
// Access-Control-Request-Headers value full of commas used to cause a
// prohibitive number of heap allocations.
func TestCORS_PreflightManyCommasAllocation(t *testing.T) {
	h := corsHandler(panurge.CORSOptions{})

	evil := strings.Repeat(",", 1<<19) // ~512k commas

	// Warm up.
	_ = preflight(h, "https://app.infomaker.io", http.MethodPost, "content-type")

	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	rec := preflight(h, "https://app.infomaker.io", http.MethodPost, evil)

	runtime.ReadMemStats(&after)

	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("allocated %d bytes for a preflight with %d commas; status %d, Allow-Origin %q",
		allocated, len(evil), rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))

	const limit = 1 << 20

	if allocated > limit {
		t.Errorf("preflight with a comma-filled Access-Control-Request-Headers allocated %d bytes (limit %d)", allocated, limit)
	}
}
