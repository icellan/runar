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

cd "$REPO_ROOT"
exec npx --no-install tsx "$SCRIPT_DIR/vm-fuzz-bsv.cts" "$@"
