#!/usr/bin/env bash
set -euo pipefail

# Wave 29: Randomized Bitcoin Script VM differential fuzzer
# Compares Lean 4's Stack/Eval.lean (vmOracle) against @bsv/sdk Spend across
# deterministic seeded random Bitcoin Script programs (0 drifts allowed).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$VERIF_DIR/.." && pwd)"

if [[ ! -x "$VERIF_DIR/.lake/build/bin/vmOracle" ]]; then
  (cd "$VERIF_DIR" && lake build vmOracle)
fi

# Wave 63: Build independent Go BSV VM oracle (github.com/bsv-blockchain/go-sdk)
# when Go is available, enabling 3-way differential fuzzing (Lean == @bsv/sdk == go-sdk).
if command -v go >/dev/null 2>&1 && [[ -f "$REPO_ROOT/conformance/cmd/go-vm-oracle/main.go" ]]; then
  (cd "$REPO_ROOT/conformance" && go build -o "$VERIF_DIR/.lake/build/bin/goVmOracle" ./cmd/go-vm-oracle)
fi

cd "$REPO_ROOT"
exec npx --no-install tsx "$SCRIPT_DIR/vm-fuzz-bsv.cts" "$@"
