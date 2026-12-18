package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// F-0699 (CX-BUG-117): rpcCall discarded the error from http.NewRequest and
// then called SetBasicAuth on the nil request, so a misconfigured RPC_URL
// panicked the handler goroutine instead of returning an error. It also
// ignored json.Marshal and io.ReadAll errors: a reply cut off after a
// complete JSON body was taken as a full answer.
//
// What these tests prove: an unusable RPC_URL (unparseable, no scheme, an
// unsupported scheme, no host) returns a local error naming RPC_URL and never
// reaches the HTTP transport (a counting RoundTripper records zero requests);
// a response whose body read fails after a complete JSON body is an error.
// What they do not prove: behaviour of a real node, or URLs that parse but
// do not resolve (those fail at the transport, as before).

type countingTransport struct{ n atomic.Int64 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, http.ErrNotSupported
}

func TestF0699_InvalidRPCURLIsALocalError(t *testing.T) {
	for _, url := range []string{
		"://bad",
		"http://[::1",
		"http://host\x7f/",
		"localhost:18332",
		"ftp://localhost:18332",
		"http://",
	} {
		t.Run(url, func(t *testing.T) {
			t.Setenv("RPC_URL", url)
			ct := &countingTransport{}
			old := http.DefaultClient.Transport
			http.DefaultClient.Transport = ct
			t.Cleanup(func() { http.DefaultClient.Transport = old })

			var err error
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("rpcCall panicked on RPC_URL %q: %v", url, r)
					}
				}()
				_, err = rpcCall("getblockcount")
			}()
			if err == nil {
				t.Fatalf("RPC_URL %q: no error", url)
			}
			if !strings.Contains(err.Error(), "RPC_URL") {
				t.Fatalf("RPC_URL %q: want an error naming RPC_URL, got: %v", url, err)
			}
			if n := ct.n.Load(); n != 0 {
				t.Fatalf("RPC_URL %q reached the transport %d time(s)", url, n)
			}
		})
	}
}

func TestF0699_TruncatedResponseBodyIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const body = `{"result":"ok","error":null,"id":1}`
		w.Header().Set("Content-Length", "500")
		w.Write([]byte(body))
		w.(http.Flusher).Flush()
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}))
	t.Cleanup(srv.Close)
	t.Setenv("RPC_URL", srv.URL)

	res, err := rpcCall("getblockcount")
	if err == nil {
		t.Fatalf("a body cut off mid-response was accepted as the result %s", string(res))
	}
	if !strings.Contains(err.Error(), "getblockcount") {
		t.Fatalf("want an error naming the method, got: %v", err)
	}
}
