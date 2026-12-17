package main

import (
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// F-0224 (CX-BUG-129) -- the packaged container omits the contract needed at
// runtime.
//
// The Dockerfile's final stage holds only the compiled binary, but
// readContractSource looked for BlackjackBet.runar.ts on disk: next to the
// source file the binary was built from (a path baked in at build time), next
// to the executable, and in the working directory. In the container none of
// those exist, so the first deal failed with "BlackjackBet.runar.ts not found".
//
// The contract source is now embedded in the binary.
//
// The reproduction is the container's situation: the test builds this
// package's own test binary with -trimpath (so runtime.Caller no longer names
// the checkout), copies nothing next to it, and runs it from an empty
// directory. In that child process compileBlackjackBet must still compile.
//
// What this test proves: a binary built from this package, stripped of its
// source paths and run from an empty directory, compiles BlackjackBet.
// What it does not prove: that the Docker image builds or starts (see the
// Dockerfile test in tests/f0224-f0245-blackjack-dockerfile.test.ts and the
// report), or anything on a regtest node.
func TestContractCompilesWithoutSourceCheckout(t *testing.T) {
	if os.Getenv("F0224_CHILD") == "1" {
		hex, _, err := compileBlackjackBet(
			"03"+strings.Repeat("11", 32),
			"02"+strings.Repeat("22", 32),
			big.NewInt(12345), 100, 5000,
		)
		if err != nil {
			t.Fatalf("compile without a source checkout: %v", err)
		}
		if len(hex)/2 < 1000 {
			t.Fatalf("script is only %d bytes", len(hex)/2)
		}
		return
	}

	dir := t.TempDir()
	bin := filepath.Join(dir, "bb.test")
	build := exec.Command("go", "test", "-c", "-trimpath", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build trimmed test binary: %v\n%s", err, out)
	}
	run := exec.Command(bin, "-test.run", "^TestContractCompilesWithoutSourceCheckout$")
	run.Dir = dir
	run.Env = append(os.Environ(), "F0224_CHILD=1")
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("a binary without the source checkout cannot compile its contract: %v\n%s", err, out)
	}
}
