package helpers

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The parallel vector tests each mine when they finish. Overlapping generate
// calls make SV Node build competing blocks on one tip, so Mine must never
// have two of them in flight. A stub node counts them; no live node is needed.
func TestMine_NeverOverlapsGenerate(t *testing.T) {
	var inFlight, peak, calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method != "generate" {
			t.Errorf("unexpected RPC %q", req.Method)
		}
		atomic.AddInt32(&calls, 1)
		n := atomic.AddInt32(&inFlight, 1)
		for p := atomic.LoadInt32(&peak); n > p && !atomic.CompareAndSwapInt32(&peak, p, n); p = atomic.LoadInt32(&peak) {
		}
		time.Sleep(5 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		_, _ = io.WriteString(w, `{"result":[],"error":null,"id":1}`)
	}))
	defer srv.Close()
	t.Setenv("RPC_URL", srv.URL)
	t.Setenv("NODE_TYPE", "svnode")

	const miners = 10
	var wg sync.WaitGroup
	for i := 0; i < miners; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Mine(1); err != nil {
				t.Errorf("Mine: %v", err)
			}
		}()
	}
	wg.Wait()
	if calls != miners || peak != 1 {
		t.Fatalf("generate calls = %d, most in flight = %d; want %d and 1", calls, peak, miners)
	}
}
