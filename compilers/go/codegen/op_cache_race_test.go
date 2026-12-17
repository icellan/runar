package codegen

import (
	"sync"
	"testing"
)

// resetCompressOpCaches puts the package-level SHA-256 and BLAKE3 op caches
// back to their never-populated state so a test can race their first fill.
func resetCompressOpCaches() {
	sha256CompressOpsCache = nil
	sha256CompressOpsOnce = sync.Once{}
	sha256GuardedCompressOpsCache = nil
	sha256GuardedCompressOpsOnce = sync.Once{}
	blake3CompressOpsCache = nil
	blake3CompressOpsOnce = sync.Once{}
}

// TestCompressOpCaches_ConcurrentFirstUseIsRaceFree pins F-0326/AG-BUG-081:
// the SHA-256 and BLAKE3 compress-op caches were plain package variables
// filled with an unsynchronised nil check, so two concurrent compilations
// that both needed a not-yet-built cache raced on it. Run under
// `go test -race` (CI's go-compiler job does), the unfixed code reports a
// data race here; without -race the test only checks that every caller
// gets the same non-empty op list.
//
// Proves: concurrent first use of the three op getters is race-free and
// yields identical op lists. Does not prove: that the rest of codegen is
// free of package-level mutable state (only these caches were audited), nor
// anything about op contents (the pinned conformance bytes cover that).
func TestCompressOpCaches_ConcurrentFirstUseIsRaceFree(t *testing.T) {
	resetCompressOpCaches()
	t.Cleanup(resetCompressOpCaches)

	const workers = 8
	type got struct{ sha, guarded, blake int }
	results := make([]got, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = got{
				sha:     len(getCompressOps()),
				guarded: len(getGuardedCompressOps()),
				blake:   len(getBlake3CompressOps()),
			}
		}(i)
	}
	wg.Wait()

	for i, r := range results {
		if r.sha == 0 || r.guarded == 0 || r.blake == 0 {
			t.Fatalf("worker %d got an empty op list: %+v", i, r)
		}
		if r != results[0] {
			t.Fatalf("worker %d saw %+v, worker 0 saw %+v", i, r, results[0])
		}
	}
}
