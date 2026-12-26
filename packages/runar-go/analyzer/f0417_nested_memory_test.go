package analyzer

import (
	"runtime"
	"strings"
	"testing"
)

// F-0417 (CL-BUG-103): collecting a path's opcodes recursed once per nested
// OP_IF and reserved a buffer for the rest of the script at every level, so
// memory grew with the square of the nesting. A 24 KB script took 2.7 GB.
//
// Proves: doubling the nesting depth about doubles what the
// analysis allocates, and a deeply nested script is still analyzed correctly.
func nestedElse(n int) string {
	return strings.Repeat("6367", n) + "51" + strings.Repeat("68", n)
}

func TestNestedBranchesAllocateLinearly(t *testing.T) {
	allocated := func(n int) uint64 {
		script := nestedElse(n)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := AnalyzeScript(script); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := allocated(500), allocated(2000)
	if large > 6*small {
		t.Errorf("4x the nesting allocated %.1fx the memory (%d vs %d bytes)", float64(large)/float64(small), large, small)
	}
}

func TestDeeplyNestedScriptIsAnalyzed(t *testing.T) {
	r, err := AnalyzeScript(nestedElse(4000))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Paths) != maxPaths {
		t.Fatalf("got %d paths, want %d", len(r.Paths), maxPaths)
	}
	// Path 0 takes every ELSE and reaches OP_1; path 1 takes the first THEN.
	if r.Paths[0].StackDepthAtEnd != 1 || r.Paths[1].StackDepthAtEnd != 0 {
		t.Errorf("depths %d, %d; want 1, 0", r.Paths[0].StackDepthAtEnd, r.Paths[1].StackDepthAtEnd)
	}
}
