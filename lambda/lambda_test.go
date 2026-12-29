package lambda_test

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"testing"

	"github.com/navigacontentlab/panurge/lambda"
	"github.com/sirupsen/logrus"
)

func quietLogger() *logrus.Logger {
	l := logrus.New()
	l.Out = io.Discard

	return l
}

// Characterization tests for the Lambda adapter: an ALB or API Gateway v2
// event is turned into an http.Request, run through a normal http.Handler and
// the result is turned back into a Lambda response.

func albEvent() lambda.LambdaRequest {
	var ev lambda.LambdaRequest

	ev.HTTPMethod = http.MethodPost
	ev.Path = "/twirp/test.Test/DoThing"
	ev.Headers = map[string]string{"Host": "api.example.com", "Content-Type": "application/json", "Authorization": "Bearer tok"}
	ev.QueryStringParameters = map[string]string{"a": "1"}
	ev.Body = `{"name":"Ada"}`

	return ev
}

func TestAWSRequestToHTTPRequest_ALB(t *testing.T) {
	req, err := lambda.AWSRequestToHTTPRequest(context.Background(), albEvent())
	if err != nil {
		t.Fatal(err)
	}

	if req.Method != http.MethodPost || req.URL.Path != "/twirp/test.Test/DoThing" || req.Host != "api.example.com" {
		t.Errorf("method/path/host = %s %s %s", req.Method, req.URL.Path, req.Host)
	}

	if req.URL.Query().Get("a") != "1" {
		t.Errorf("query = %v", req.URL.Query())
	}

	if req.Header.Get("Authorization") != "Bearer tok" || req.Header.Get("content-type") != "application/json" {
		t.Errorf("headers = %v", req.Header)
	}

	body, _ := io.ReadAll(req.Body)
	if string(body) != `{"name":"Ada"}` {
		t.Errorf("body = %q", body)
	}
}

func TestAWSRequestToHTTPRequest_Base64Body(t *testing.T) {
	ev := albEvent()
	ev.Body = base64.StdEncoding.EncodeToString([]byte{0x00, 0x01, 0xfe, 0xff})
	ev.IsBase64Encoded = true

	req, err := lambda.AWSRequestToHTTPRequest(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}

	body, _ := io.ReadAll(req.Body)
	if len(body) != 4 || body[0] != 0 || body[3] != 0xff {
		t.Errorf("decoded body = %v", body)
	}
}

func TestAWSRequestToHTTPRequest_APIGatewayV2(t *testing.T) {
	var ev lambda.LambdaRequest

	ev.Version = "2.0"
	ev.RawPath = "/twirp/test.Test/DoThing"
	ev.RawQueryString = "x=1&y=2"
	ev.RequestContext.HTTP.Method = http.MethodPost
	ev.Headers = map[string]string{"host": "gw.example.com"}

	req, err := lambda.AWSRequestToHTTPRequest(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}

	if req.Method != http.MethodPost || req.URL.Path != "/twirp/test.Test/DoThing" || req.URL.RawQuery != "x=1&y=2" {
		t.Errorf("method/path/query = %s %s %s", req.Method, req.URL.Path, req.URL.RawQuery)
	}
}

func TestAWSRequestToHTTPRequest_EscapedPathAndBadPath(t *testing.T) {
	ev := albEvent()
	ev.Path = "/a%20b/c"

	req, err := lambda.AWSRequestToHTTPRequest(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}

	if req.URL.Path != "/a b/c" {
		t.Errorf("Path = %q, want unescaped", req.URL.Path)
	}

	ev.Path = "/bad%zzpath"
	if _, err := lambda.AWSRequestToHTTPRequest(context.Background(), ev); err == nil {
		t.Error("an invalid percent-escape must be reported as an error")
	}
}

func TestLambdaHandler_RoundTrip(t *testing.T) {
	var gotAuth, gotBody string

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)

		w.Header().Set("Content-Type", "application/json")
		w.Header().Add("X-Multi", "a")
		w.Header().Add("X-Multi", "b")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	resp, err := lambda.LambdaHandler(h, quietLogger())(context.Background(), albEvent())
	if err != nil {
		t.Fatal(err)
	}

	if gotAuth != "Bearer tok" || gotBody != `{"name":"Ada"}` {
		t.Errorf("handler saw auth=%q body=%q", gotAuth, gotBody)
	}

	if resp.StatusCode != http.StatusAccepted || resp.Body != `{"ok":true}` || resp.IsBase64Encoded {
		t.Errorf("response = %+v", resp)
	}

	if resp.Headers["Content-Type"] != "application/json" {
		t.Errorf("single-value headers = %v", resp.Headers)
	}

	if _, ok := resp.Headers["X-Multi"]; ok {
		t.Error("multi-value headers must not appear in the single-value map")
	}

	if got := resp.MultiValueHeaders["X-Multi"]; len(got) != 2 {
		t.Errorf("multi value headers = %v", resp.MultiValueHeaders)
	}
}

func TestLambdaHandler_BinaryBodyIsBase64(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte{0xff, 0xfe, 0x00})
	})

	resp, err := lambda.LambdaHandler(h, quietLogger())(context.Background(), albEvent())
	if err != nil {
		t.Fatal(err)
	}

	if !resp.IsBase64Encoded || resp.Body != base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe, 0x00}) {
		t.Errorf("response = %+v", resp)
	}
}

func TestLambdaHandler_HandlerThatWritesNothingIsAnError(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	if _, err := lambda.LambdaHandler(h, quietLogger())(context.Background(), albEvent()); err == nil {
		t.Error("a handler that never sets a status must produce an error (status code not set)")
	}
}
