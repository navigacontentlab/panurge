package panurge_test

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/navigacontentlab/panurge"
	"github.com/navigacontentlab/panurge/pt"
	"github.com/twitchtv/twirp"
)

func TestStandardServer_Configuration(t *testing.T) {
	h := http.NewServeMux()
	srv := panurge.StandardServer(8123, h)

	if srv.Addr != ":8123" {
		t.Errorf("Addr = %q", srv.Addr)
	}

	if srv.ReadTimeout != 5*time.Minute || srv.WriteTimeout != 5*time.Minute {
		t.Errorf("timeouts = %v / %v, want 5m / 5m", srv.ReadTimeout, srv.WriteTimeout)
	}

	if srv.Handler != http.Handler(h) {
		t.Error("handler not set")
	}
}

func TestInternalMux(t *testing.T) {
	logger := panurge.Logger("fatal")
	logger.Out = io.Discard

	get := func(mux http.Handler, path string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		return rec
	}

	t.Run("health passes", func(t *testing.T) {
		mux := panurge.StandardInternalMux(logger, panurge.NoopHealthcheck)

		rec := get(mux, "/health", nil)
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"status": "pass"}` {
			t.Errorf("response = %d %q", rec.Code, rec.Body.String())
		}

		if got := rec.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
	})

	t.Run("health fails", func(t *testing.T) {
		mux := panurge.StandardInternalMux(logger, func(_ context.Context) error { return errors.New("db down") })

		rec := get(mux, "/health", nil)
		if rec.Code != http.StatusInternalServerError || strings.TrimSpace(rec.Body.String()) != `{"status": "fail"}` {
			t.Errorf("response = %d %q", rec.Code, rec.Body.String())
		}
	})

	t.Run("metrics plain", func(t *testing.T) {
		mux := panurge.StandardInternalMux(logger, panurge.NoopHealthcheck)

		rec := get(mux, "/metrics", nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "go_goroutines") {
			t.Errorf("metrics response = %d, body has go_goroutines: %v", rec.Code, strings.Contains(rec.Body.String(), "go_goroutines"))
		}
	})

	t.Run("metrics gzip", func(t *testing.T) {
		mux := panurge.StandardInternalMux(logger, panurge.NoopHealthcheck)

		rec := get(mux, "/metrics", map[string]string{"Accept-Encoding": "gzip"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}

		if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", got)
		}

		zr, err := gzip.NewReader(rec.Body)
		pt.Must(t, err, "response is not valid gzip")

		body, err := io.ReadAll(zr)
		pt.Must(t, err, "failed to decompress metrics")

		if !strings.Contains(string(body), "go_goroutines") {
			t.Error("decompressed metrics do not contain go_goroutines")
		}
	})

	t.Run("debug endpoints", func(t *testing.T) {
		mux := panurge.StandardInternalMux(logger, panurge.NoopHealthcheck)

		for _, p := range []string{"/debug/pprof/", "/debug/pprof/heap", "/debug/pprof/goroutine", "/debug/vars"} {
			if rec := get(mux, p, nil); rec.Code != http.StatusOK {
				t.Errorf("%s status = %d", p, rec.Code)
			}
		}

		var vars map[string]any

		rec := get(mux, "/debug/vars", nil)
		if err := json.Unmarshal(rec.Body.Bytes(), &vars); err != nil || vars["memstats"] == nil {
			t.Errorf("/debug/vars is not the expvar JSON: %v", err)
		}
	})
}

func TestAddTwirpRequestHeaders(t *testing.T) {
	var seen http.Header

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = twirp.HTTPRequestHeaders(r.Context())
	})

	h := panurge.AddTwirpRequestHeaders(next, "Authorization", "x-imid-token")

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	req.Header.Set("X-Imid-Token", "legacy")
	req.Header.Set("X-Other", "dropped")

	h.ServeHTTP(httptest.NewRecorder(), req)

	if seen.Get("Authorization") != "Bearer abc" || seen.Get("x-imid-token") != "legacy" {
		t.Errorf("headers on the context = %v", seen)
	}

	if seen.Get("X-Other") != "" {
		t.Errorf("only the named headers may be copied, got %v", seen)
	}
}
