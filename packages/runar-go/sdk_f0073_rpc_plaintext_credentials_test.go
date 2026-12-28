package runar

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// F-0073: RPCProvider sent the node's user and password as HTTP Basic, which is
// not encrypted, to any http:// host. Proves: with the shared URL vectors
// (conformance/sdk-rpc/url-vectors.json) a refused URL never reaches the HTTP
// transport, an allowed one does, and a redirect is not followed. Does not
// prove anything about TLS itself, or about a DNS or hosts-file override of
// `localhost`.

type countingTransport struct{ calls int }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls++
	return &http.Response{StatusCode: 200, Header: http.Header{},
		Body: io.NopCloser(strings.NewReader(`{"result":"00","error":null}`))}, nil
}

func TestF0073_RPCURLVectors(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	b, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "..", "..", "conformance", "sdk-rpc", "url-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			URL         string `json:"url"`
			Credentials bool   `json:"credentials"`
			Verdict     string `json:"verdict"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Vectors) == 0 {
		t.Fatalf("vectors: %v (%d)", err, len(f.Vectors))
	}
	refusal := map[string]string{
		"plaintext": "refusing to send RPC credentials over plaintext http to non-loopback host",
		"userinfo":  "credentials in the URL",
		"scheme":    "unsupported URL scheme",
	}
	for _, v := range f.Vectors {
		t.Run(fmt.Sprintf("%s creds=%v", v.URL, v.Credentials), func(t *testing.T) {
			user, pass := "user", "s3cret"
			if !v.Credentials {
				user, pass = "", ""
			}
			p := NewRPCProvider(v.URL, user, pass)
			rt := &countingTransport{}
			p.client.Transport = rt
			_, err := p.GetRawTransaction("00")
			if v.Verdict == "allowed" {
				if err != nil || rt.calls != 1 {
					t.Fatalf("want one request, got %d, err %v", rt.calls, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), refusal[v.Verdict]) {
				t.Errorf("want %q, got %v", refusal[v.Verdict], err)
			}
			if rt.calls != 0 {
				t.Errorf("the request was sent %d time(s)", rt.calls)
			}
		})
	}
}

func TestF0073_RPCRedirectIsNotFollowed(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/moved" {
			http.Redirect(w, r, "/moved", http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, `{"result":"00","error":null}`)
	}))
	defer server.Close()
	for _, p := range []*RPCProvider{NewRPCProvider(server.URL, "u", "p"), NewRegtestRPCProvider(server.URL, "u", "p")} {
		hits = 0
		if _, err := p.GetRawTransaction("00"); err == nil || hits != 1 {
			t.Errorf("want an error after one request, got %d request(s), err %v", hits, err)
		}
	}
}
