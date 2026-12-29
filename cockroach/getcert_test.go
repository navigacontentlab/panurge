package cockroach_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/ssm"
	"github.com/navigacontentlab/panurge/cockroach"
)

// fakeSSM serves the one SSM operation the package uses (GetParameter) over
// plain HTTP, so the real aws-sdk-go client code (signing, JSON protocol,
// retries) is exercised without any AWS access.
type fakeSSM struct {
	srv *httptest.Server

	mu       sync.Mutex
	requests []map[string]any
	target   string
	status   int
	value    string
}

func newFakeSSM(t *testing.T, value string) *fakeSSM {
	t.Helper()

	f := &fakeSSM{status: http.StatusOK, value: value}

	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)

		var req map[string]any
		_ = json.Unmarshal(body, &req)

		f.mu.Lock()
		f.requests = append(f.requests, req)
		f.target = r.Header.Get("X-Amz-Target")
		status, value := f.status, f.value
		f.mu.Unlock()

		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(status)

		if status != http.StatusOK {
			_, _ = w.Write([]byte(`{"__type":"ParameterNotFound","message":"nope"}`))
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"Parameter": map[string]any{"Name": req["Name"], "Type": "SecureString", "Value": value},
		})
	}))

	t.Cleanup(f.srv.Close)

	return f
}

func (f *fakeSSM) client(t *testing.T) *ssm.SSM {
	t.Helper()

	sess, err := session.NewSession(&aws.Config{
		Region:      aws.String("eu-west-1"),
		Endpoint:    aws.String(f.srv.URL),
		Credentials: credentials.NewStaticCredentials("AKIATEST", "secret", ""),
		MaxRetries:  aws.Int(0),
	})
	if err != nil {
		t.Fatal(err)
	}

	return ssm.New(sess)
}

const credsJSON = `{"ca":"CA-PEM","certificate":"CERT-PEM","key":"KEY-PEM"}`

func TestNewConnectionConfig_FetchesAndWritesCertificates(t *testing.T) {
	f := newFakeSSM(t, credsJSON)
	dir := filepath.Join(t.TempDir(), "certs")

	cc, err := cockroach.NewConnectionConfig(context.Background(), "myapp", cockroach.ConnectionOptions{
		SSM:                  f.client(t),
		CertificateDirectory: dir,
		Host:                 "db.example.com:26257",
	})
	if err != nil {
		t.Fatal(err)
	}

	// The right parameter is requested, with decryption.
	if len(f.requests) != 1 {
		t.Fatalf("SSM requests = %d, want 1", len(f.requests))
	}

	if f.target != "AmazonSSM.GetParameter" {
		t.Errorf("X-Amz-Target = %q", f.target)
	}

	if name := f.requests[0]["Name"]; name != "/cockroach/certs/clients/myapp" && name != `\cockroach\certs\clients\myapp` {
		t.Errorf("parameter name = %v", name)
	}

	if f.requests[0]["WithDecryption"] != true {
		t.Errorf("WithDecryption = %v, want true", f.requests[0]["WithDecryption"])
	}

	// The certificate files are written with the right contents.
	for name, want := range map[string]string{
		"ca.crt":           "CA-PEM",
		"client.myapp.crt": "CERT-PEM",
		"client.myapp.key": "KEY-PEM",
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if string(got) != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	if cc.CertificateDir() != dir {
		t.Errorf("CertificateDir = %q", cc.CertificateDir())
	}
}

func TestConnectionConfig_DatabaseURL(t *testing.T) {
	f := newFakeSSM(t, credsJSON)
	dir := t.TempDir()

	cc, err := cockroach.NewConnectionConfig(context.Background(), "myapp", cockroach.ConnectionOptions{
		SSM:                  f.client(t),
		CertificateDirectory: dir,
		Host:                 "db.example.com:26257",
		DatabaseParameters:   url.Values{"application_name": {"panurge test"}, "connect_timeout": {"9"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	raw := cc.DatabaseURL("mydb")

	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("not a valid URL %q: %v", raw, err)
	}

	if u.Scheme != "postgresql" || u.Host != "db.example.com:26257" || u.Path != "/mydb" || u.User.Username() != "myapp" {
		t.Errorf("url = %s", raw)
	}

	q := u.Query()

	if q.Get("sslmode") != "verify-full" {
		t.Errorf("sslmode = %q, must always be verify-full", q.Get("sslmode"))
	}

	if q.Get("sslcert") != filepath.Join(dir, "client.myapp.crt") ||
		q.Get("sslkey") != filepath.Join(dir, "client.myapp.key") ||
		q.Get("sslrootcert") != filepath.Join(dir, "ca.crt") {
		t.Errorf("ssl paths = %q %q %q", q.Get("sslcert"), q.Get("sslkey"), q.Get("sslrootcert"))
	}

	if q.Get("application_name") != "panurge test" {
		t.Errorf("custom parameter lost: %v", q)
	}

	if q.Get("connect_timeout") != "9" {
		t.Errorf("connect_timeout = %q: a caller supplied value must override the default of 5", q.Get("connect_timeout"))
	}

	// Callers cannot weaken TLS verification through DatabaseParameters ordering:
	// the ssl* settings are applied after the caller's parameters.
	weak, err := cockroach.NewConnectionConfig(context.Background(), "myapp", cockroach.ConnectionOptions{
		SSM:                  f.client(t),
		CertificateDirectory: dir,
		Host:                 "db.example.com",
		DatabaseParameters:   url.Values{"sslmode": {"disable"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	wu, _ := url.Parse(weak.DatabaseURL("mydb"))
	if got := wu.Query().Get("sslmode"); got != "verify-full" {
		t.Errorf("sslmode = %q, a caller must not be able to disable verification", got)
	}
}

func TestNewConnectionConfig_Errors(t *testing.T) {
	t.Run("missing host", func(t *testing.T) {
		_, err := cockroach.NewConnectionConfig(context.Background(), "myapp", cockroach.ConnectionOptions{})
		if err == nil || !strings.Contains(err.Error(), "missing database host") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("parameter not found", func(t *testing.T) {
		f := newFakeSSM(t, "")
		f.status = http.StatusBadRequest

		_, err := cockroach.NewConnectionConfig(context.Background(), "myapp", cockroach.ConnectionOptions{
			SSM: f.client(t), CertificateDirectory: t.TempDir(), Host: "h",
		})
		if err == nil || !strings.Contains(err.Error(), "failed to fetch certificate") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("stored credentials are not JSON", func(t *testing.T) {
		f := newFakeSSM(t, "this is not json")

		_, err := cockroach.NewConnectionConfig(context.Background(), "myapp", cockroach.ConnectionOptions{
			SSM: f.client(t), CertificateDirectory: t.TempDir(), Host: "h",
		})
		if err == nil || !strings.Contains(err.Error(), "failed to parse stored credentials") {
			t.Errorf("err = %v", err)
		}
	})
}
